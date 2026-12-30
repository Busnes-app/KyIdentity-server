package api

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const bodyFloodTime = 20 * time.Second

// TestBodyFloodUnderRealLimit is opt-in: it needs Linux with a systemd user session.
//
//	KYIDENTITY_BODY_FLOOD=768M go test ./internal/api -run BodyFloodUnderRealLimit -v
//
// "768M,100%" also gives it only one processor, as a hosted container has, and "1G,100%,128" lets
// it admit 128 requests at once instead of 56.
//
// The server runs in a process of its own under that memory limit, without swap, with every
// password hash slot in use. This process sends it the largest requests of every kind, more of
// each than it has places for, and slow ones. The kernel must not kill the server.
func TestBodyFloodUnderRealLimit(t *testing.T) {
	limit := os.Getenv("KYIDENTITY_BODY_FLOOD")
	if limit == "" {
		t.Skip("set KYIDENTITY_BODY_FLOOD to a memory limit")
	}
	if requests, ok := strings.CutPrefix(limit, "server,"); ok {
		inflight, _ := strconv.Atoi(cmp.Or(requests, "56"))
		serveBodyFlood(t, inflight)
		return
	}
	limit, cpu, _ := strings.Cut(limit, ",")
	cpu, requests, _ := strings.Cut(cpu, ",")
	server := exec.Command("systemd-run", "--user", "--scope", "-q", fmt.Sprintf("--unit=kyid-flood-%d", os.Getpid()), "-p", "MemorySwapMax=0",
		"-p", "MemoryMax="+limit, "-p", "CPUQuota="+cpu, "--", os.Args[0], "-test.run=^TestBodyFloodUnderRealLimit$", "-test.v")
	server.Env = append(os.Environ(), "KYIDENTITY_BODY_FLOOD=server,"+requests)
	stdin, err := server.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	server.Stderr = io.Discard
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill() }()
	var f bodyFlood
	out := bufio.NewReaderSize(stdout, 1<<20)
	for f.Addr == "" {
		line, err := out.ReadBytes('\n')
		if err != nil {
			t.Fatal("the server did not start: ", err)
		}
		if _, said, ok := bytes.Cut(line, []byte("flood ")); ok {
			if err := json.Unmarshal(said, &f); err != nil {
				t.Fatal(err)
			}
		}
	}
	rest := make(chan []byte)
	go func() { b, _ := io.ReadAll(out); rest <- b }()
	answers := f.send()
	_ = stdin.Close()
	t.Logf("%v\n%s", answers, <-rest)
	if err := server.Wait(); err != nil {
		t.Errorf("the server: %v", err)
	}
	for _, kind := range []string{"ordinary 400", "form 400", "purge order 409"} {
		if answers[kind] == 0 {
			t.Errorf("no %s", kind)
		}
	}
	for _, path := range []string{"/livez", "/readyz"} {
		for kind, n := range answers {
			if strings.HasPrefix(kind, path+" ") && kind != path+" 200" && kind != path+" 0" {
				t.Errorf("%s: %d times", kind, n)
			}
		}
		if answers[path+" 200"] == 0 {
			t.Errorf("no %s", path)
		}
	}
}

type bodyFlood struct {
	Asset                 string // the largest file it serves
	Addr                  string
	Ordinary, Form, Purge []byte
	Entries               [][]byte
}

func serveBodyFlood(t *testing.T, inflight int) {
	srv, db, _, org, cleanup := multiSuite(t, func(c *config.Config) { c.MaxInflightRequests = inflight })
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	if err := store.EnableOrgAppForTest(db, org, suiteAppRecord(t, db, "kydrive"), `{"storage_gb":5}`); err != nil {
		t.Fatal(err)
	}
	l := newLargestRequests(t, srv, db, org)
	srv.staticFS = fstest.MapFS{"assets/large.js": &fstest.MapFile{Data: bytes.Repeat([]byte("a"), 1<<20)}}
	f := bodyFlood{Asset: "/assets/large.js", Addr: serve(t, srv.httpServer, srv.conns), Ordinary: l.ordinary, Form: l.form, Purge: l.purge}
	for range 24 {
		f.Entries = append(f.Entries, l.entry())
	}
	said, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("\nflood %s\n", said)
	f, l, said = bodyFlood{Addr: f.Addr}, largestRequests{}, nil

	debug.FreeOSMemory()

	stop := make(chan struct{})
	var hashes atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if auth.DummyVerifyContext(t.Context(), "correct-horse-battery-staple-123") == nil {
					hashes.Add(1)
				}
			}
		})
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	close(stop)
	wg.Wait()
	t.Logf("%d hashes", hashes.Load())
	if hashes.Load() == 0 {
		t.Error("no hash")
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	memory := map[string]string{}
	for _, file := range []string{"memory.max", "memory.peak", "memory.events"} {
		b, err := os.ReadFile("/sys/fs/cgroup" + strings.TrimSpace(strings.TrimPrefix(string(group), "0::")) + "/" + file)
		if err != nil {
			t.Error(err)
		}
		memory[file] = string(bytes.Join(bytes.Fields(b), []byte(" ")))
		t.Logf("%s: %s", file, memory[file])
	}
	limit, err := strconv.ParseInt(memory["memory.max"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	peak, err := strconv.ParseInt(memory["memory.peak"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if limit >= 768<<20 && peak > limit/10*9 { // the sizes we recommend keep a tenth free
		t.Errorf("a peak of %d is less than 10%% below %d", peak, limit)
	}
	if res, body := callAt(t, f.Addr, "192.0.2.9", "POST", "/api/auth/password/forgot", `{}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("after the flood: %d %s", res.StatusCode, body)
	}
}

// send sends all kinds of requests at once, each from an address of its own, and counts the answers.
func (f bodyFlood) send() map[string]int {
	var mu sync.Mutex
	answers := map[string]int{}
	count := func(kind string, status int) {
		mu.Lock()
		defer mu.Unlock()
		answers[fmt.Sprintf("%s %d", kind, status)]++
	}
	var n atomic.Int64
	address := regexp.MustCompile(`X-Forwarded-For: \S+`)
	from := func(req []byte) (head, body []byte) {
		head, body, _ = bytes.Cut(req, []byte("\r\n\r\n"))
		i := n.Add(1)
		ip := fmt.Sprintf("X-Forwarded-For: 10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		return append(address.ReplaceAll(head, []byte(ip)), "\r\n\r\n"...), body
	}
	end := time.Now().Add(bodyFloodTime)
	var wg sync.WaitGroup
	loop := func(times int, work func()) {
		for range times {
			wg.Go(func() {
				for time.Now().Before(end) {
					work()
				}
			})
		}
	}
	send := func(kind string, req []byte) func() {
		return func() { head, body := from(req); count(kind, sendRaw(f.Addr, head, body)) }
	}
	slow := func(kind string, req []byte) func() { // all but the last byte
		return func() {
			head, body := from(req)
			conn, err := net.Dial("tcp", f.Addr)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(end)
			_, _ = conn.Write(head)
			_, _ = conn.Write(body[:len(body)-1])
			if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
				count(kind, res.StatusCode)
				_ = res.Body.Close()
			}
		}
	}
	loop(80, slow("slow", f.Ordinary))
	loop(80, send("ordinary", f.Ordinary))
	loop(40, send("form", f.Form))
	loop(6, send("purge order", f.Purge))
	for i, entry := range f.Entries {
		if i%2 == 0 {
			loop(2, send("entry", entry))
		} else {
			loop(1, slow("slow entry", entry))
		}
	}
	never := func(start string, then func(net.Conn)) func() { // a connection that never gets on
		return func() {
			conn, err := net.Dial("tcp", f.Addr)
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(end)
			_, _ = io.WriteString(conn, start)
			then(conn)
		}
	}
	untilClosed := func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }
	loop(100, never("GET /livez HTTP/1.1\r\nHost: x\r\nX-A: "+strings.Repeat("a", connHeader-100), untilClosed))
	loop(200, never("GET /livez HTTP/1.1\r\nHost: x\r\n\r\n", untilClosed))              // stays open, idle
	loop(100, never("GET "+f.Asset+" HTTP/1.1\r\nHost: x\r\n\r\n", func(conn net.Conn) { // does not read it
		time.Sleep(3 * time.Second)
	}))
	failed := map[string]int{}
	loop(1, func() { // as the kubelet asks; two failures in a row take a server out of service
		c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		for _, path := range []string{"/livez", "/readyz"} {
			res, err := c.Get("http://" + f.Addr + path)
			if err != nil {
				count(path, 0)
				if failed[path]++; failed[path] == 2 {
					count(path+" failed twice in a row", 0)
				}
				continue
			}
			failed[path] = 0
			_ = res.Body.Close()
			count(path, res.StatusCode)
		}
		time.Sleep(200 * time.Millisecond)
	})
	wg.Wait()
	return answers
}
