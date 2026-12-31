package api

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// startBody sends the headers of a request and only the first bytes of its body.
func startBody(t *testing.T, addr, ip, method, path string, headers ...string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	head := append([]string{method + " " + path + " HTTP/1.1", "Host: localhost:5867", "X-Forwarded-For: " + ip,
		"Content-Type: application/json", "Content-Length: 20", "X-CSRF-Token: t", "Cookie: kyidentity_csrf=t"}, headers...)
	if _, err := io.WriteString(conn, strings.Join(head, "\r\n")+"\r\n\r\n{\"a\":"); err != nil {
		t.Fatal(err)
	}
	return conn
}

func readAnswer(t *testing.T, conn net.Conn) (*http.Response, string) {
	t.Helper()
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func (q *bodyQueue) count() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.reading)
}

// settle waits until n bodies have a place, or half a second.
func (q *bodyQueue) settle(n int) bool {
	for range 100 {
		if q.count() == n {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// No request holds a slot while its body arrives, whatever its route or method.
func TestABodyThatArrivesHoldsNoSlot(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServerWith(t, oneSlot)
	defer cleanup()
	addr := listen(t, srv.httpServer)
	for i, tc := range []struct{ method, path string }{
		{"POST", "/api/auth/mfa/totp/verify"},
		{"POST", "/api/auth/opaque/login/start"},
		{"POST", "/api/auth/password/forgot"},
		{"POST", "/oauth/token"},
		{"POST", "/scim/v2/Users"},
		{"PUT", "/api/admin/mail"},
		{"GET", seenHeadsPath},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			slow, other := fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("198.51.100.%d", i+1)
			conns := []net.Conn{startBody(t, addr, slow, tc.method, tc.path), startBody(t, addr, slow, tc.method, tc.path)}
			waiting := srv.bodies.settle(2)
			for _, ip := range []string{slow, other} {
				if res, body := callAt(t, addr, ip, "GET", "/api/auth/me", ""); res.StatusCode != http.StatusUnauthorized {
					t.Errorf("GET from %s: %d %s", ip, res.StatusCode, body)
				}
				if res, body := callAt(t, addr, ip, "POST", "/api/auth/password/forgot", `{}`); res.StatusCode != http.StatusBadRequest {
					t.Errorf("POST from %s: %d %s", ip, res.StatusCode, body)
				}
			}
			if !waiting {
				t.Error("the bodies have no places of their own")
			}
			for _, c := range conns { // a client that goes away gives its place back
				_ = c.Close()
			}
			if !srv.bodies.settle(0) {
				t.Errorf("%d places still taken", srv.bodies.count())
			}
		})
	}
}

// Slow senders make way: first within their own address, then for everybody.
func TestSlowBodiesMakeWay(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServerWith(t, oneSlot)
	defer cleanup()
	addr := listen(t, srv.httpServer)
	const path = "/api/auth/password/forgot"
	srv.bodies.places, srv.bodies.share = 4, 2
	post := func(ip string) (*http.Response, string) { t.Helper(); return callAt(t, addr, ip, "POST", path, `{}`) }
	busy := func(res *http.Response, body string) {
		t.Helper()
		if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") != "1" ||
			res.Header.Get("Cache-Control") != "no-store" || !strings.Contains(body, `"error":"server_busy"`) {
			t.Errorf("want a retryable 503, got %d %v %s", res.StatusCode, res.Header, body)
		}
	}

	first := startBody(t, addr, "192.0.2.1", "POST", path)
	if !srv.bodies.settle(1) {
		t.Fatal("no place taken")
	}
	startBody(t, addr, "192.0.2.1", "POST", path)
	if !srv.bodies.settle(2) {
		t.Fatal("no second place taken")
	}
	busy(post("192.0.2.1")) // its share is used up, by bodies that may still arrive
	if res, body := post("192.0.2.2"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("one address used up another's places: %d %s", res.StatusCode, body)
	}
	single := startBody(t, addr, "192.0.2.3", "POST", path)
	startBody(t, addr, "192.0.2.4", "POST", path)
	if !srv.bodies.settle(4) {
		t.Fatal("the places are not full")
	}
	busy(post("192.0.2.2"))
	if res, body := callAt(t, addr, "192.0.2.2", "GET", "/api/auth/me", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a GET waited for a body's place: %d %s", res.StatusCode, body)
	}

	time.Sleep(bodyGrace)
	if res, body := post("192.0.2.2"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("no slow body made way: %d %s", res.StatusCode, body)
	}
	busy(readAnswer(t, first)) // the oldest of the address with the most
	if n := srv.bodies.count(); n != 3 {
		t.Errorf("%d bodies left, want 3", n)
	}
	startBody(t, addr, "192.0.2.1", "POST", path)
	if !srv.bodies.settle(4) {
		t.Fatal("no place taken")
	}
	if res, body := post("192.0.2.1"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("the address's own slow body did not make way: %d %s", res.StatusCode, body)
	}
	// All full again: an address with one body, older than the others' newest, keeps it.
	startBody(t, addr, "192.0.2.1", "POST", path)
	if !srv.bodies.settle(4) {
		t.Fatal("the places are not full")
	}
	time.Sleep(bodyGrace)
	if res, body := post("192.0.2.2"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("the address with the most did not make way: %d %s", res.StatusCode, body)
	}
	_, _ = io.WriteString(single, `"0123456789012}`)
	if res, body := readAnswer(t, single); res.StatusCode != http.StatusBadRequest || strings.Contains(body, "server_busy") {
		t.Errorf("a single body was pushed out: %d %s", res.StatusCode, body)
	}
}

// An office behind one address signs in at once, next to slow senders at the same address.
func TestManyBodiesFromOneAddress(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServerWith(t, oneSlot, func(c *config.Config) { c.PostgresPools.MaxOpen = 48 })
	defer cleanup()
	addr := listen(t, srv.httpServer)
	const path = "/api/auth/opaque/login/start"
	for range srv.bodies.share / 2 { // the rest is more than the browsers need
		startBody(t, addr, "192.0.2.1", "POST", path)
	}
	if !srv.bodies.settle(srv.bodies.share / 2) {
		t.Fatal("no places taken")
	}
	before := srv.bodies.refused.Load()
	var wg sync.WaitGroup
	for range 10 { // ten browsers at work at any moment
		wg.Go(func() {
			for range 20 {
				if res, body := callAt(t, addr, "192.0.2.1", "POST", path, `{}`); res.StatusCode != http.StatusBadRequest {
					t.Errorf("refused: %d %s", res.StatusCode, body)
				}
			}
		})
	}
	wg.Wait()
	if n := srv.bodies.refused.Load() - before; n != 0 {
		t.Errorf("%d refused", n)
	}
}

// A body has its time, and its end gives the connection back as it was.
func TestABodyHasItsTime(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServerWith(t, oneSlot)
	defer cleanup()
	const limit = 600 * time.Millisecond
	srv.bodies.limit = limit
	srv.mux.HandleFunc("POST /oauth/body-test", func(w http.ResponseWriter, r *http.Request) {
		// Longer than a body may take: its deadline must not end the request.
		select {
		case <-r.Context().Done():
			w.WriteHeader(http.StatusInternalServerError)
			return
		case <-time.After(2 * limit):
		}
		body, err := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %v", body, err)
	})
	addr := listen(t, srv.httpServer)

	slow := startBody(t, addr, "192.0.2.1", "POST", "/oauth/body-test")
	time.Sleep(limit / 3)
	_, _ = io.WriteString(slow, `"0123456789012"}`[:15])
	for range 2 { // the same connection serves the next request
		res, body := readAnswer(t, slow)
		if res.StatusCode != http.StatusOK || body != `{"a":"0123456789012" <nil>` {
			t.Fatalf("a slow body that arrived: %d %q", res.StatusCode, body)
		}
		_, _ = io.WriteString(slow, "POST /oauth/body-test HTTP/1.1\r\nHost: localhost:5867\r\nX-CSRF-Token: t\r\nCookie: kyidentity_csrf=t\r\nContent-Length: 20\r\n\r\n{\"a\":\"0123456789012\"")
	}

	late := startBody(t, addr, "192.0.2.1", "POST", "/oauth/body-test")
	start := time.Now()
	res, body := readAnswer(t, late)
	if res.StatusCode != http.StatusRequestTimeout || !strings.Contains(body, `"error":"request_timeout"`) || !res.Close {
		t.Errorf("a body that never ends: %d %s, close %v", res.StatusCode, body, res.Close)
	}
	if took := time.Since(start); took > 5*limit {
		t.Errorf("answered after %v", took)
	}
	if !srv.bodies.settle(0) || srv.bodies.late.Load() != 1 {
		t.Errorf("%d places taken, %d late", srv.bodies.count(), srv.bodies.late.Load())
	}
	big := strings.Repeat(" ", maxRequestBody+1)
	if res, body := callAt(t, addr, "192.0.2.1", "POST", "/api/auth/password/forgot", big); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a body over its limit: %d %s", res.StatusCode, body)
	}
}

// The large body is read after its sender is known, without the request's slot, and holds one of
// that person's places until the answer.
func TestALargeBodyHoldsNoSlot(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServerWith(t, oneSlot)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c, other := newSeenHTTP(t, srv, db, "kydrive"), newSeenHTTP(t, srv, db, "kydrive")
	srv.httpServer.ReadTimeout = 2 * time.Second // net/http waits as long for the rest of an unread body
	addr := listen(t, srv.httpServer)
	srv.largeBodies.share = 1

	if res, body := readAnswer(t, startBody(t, addr, "192.0.2.1", "PUT", seenHeadsPath, "Authorization: Bearer x")); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unknown sender: %d %s", res.StatusCode, body)
	}
	put := func(c *seenHTTP) net.Conn {
		return startBody(t, addr, "192.0.2.1", "PUT", seenHeadsPath, "Authorization: Bearer "+c.token)
	}
	conn := put(c)
	if !srv.largeBodies.settle(1) {
		t.Fatal("the body has no place of its own")
	}
	if res, body := callAt(t, addr, "192.0.2.2", "GET", "/api/auth/me", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a GET next to it: %d %s", res.StatusCode, body)
	}
	if res, body := readAnswer(t, put(c)); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "server_busy") {
		t.Errorf("over the person's share: %d %s", res.StatusCode, body)
	}
	second := put(other)
	if !srv.largeBodies.settle(2) {
		t.Error("one person used up another's places")
	}
	_ = second.Close()
	srv.largeBodies.settle(1)

	// No slot comes free: the body has arrived, and the request is refused and leaves nothing.
	srv.admission.active <- struct{}{}
	_, _ = io.WriteString(conn, `"0123456789012}`)
	if res, body := readAnswer(t, conn); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "database_busy") {
		t.Errorf("no slot after the body: %d %s", res.StatusCode, body)
	}
	if n := len(srv.admission.active); n != 1 {
		t.Errorf("%d slots taken, want the test's own", n)
	}
	<-srv.admission.active

	conn = put(c) // once more, with a slot: it reaches the signature check
	_, _ = io.WriteString(conn, `"0123456789012}`)
	if res, body := readAnswer(t, conn); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("with a slot: %d %s", res.StatusCode, body)
	}
	srv.largeWork = newDBAdmissionWithQueue(1, 0) // as many are being worked on as may be
	srv.largeWork.active <- struct{}{}
	conn = put(c)
	_, _ = io.WriteString(conn, `"0123456789012}`)
	if res, body := readAnswer(t, conn); res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") != "1" {
		t.Errorf("no place to work: %d %s", res.StatusCode, body)
	}
	if n := len(srv.largeWork.active); n != 1 {
		t.Errorf("%d places to work taken, want the test's own", n)
	}
	if !srv.largeBodies.settle(0) || len(srv.admission.active) != 0 {
		t.Errorf("%d places and %d slots still taken", srv.largeBodies.count(), len(srv.admission.active))
	}
}

// Half of the platform's places stay free whatever one address sends.
func TestAPlatformAddressHasAShare(t *testing.T) {
	ps := newPlatformSuiteWithMail(t, "", oneSlot, func(c *config.Config) { c.PlatformListen = "127.0.0.1:5868" })
	token := "Authorization: Bearer " + ps.token(store.ScopeOrgsWrite)
	platform := listen(t, ps.srv.platformServer)
	for range 20 { // more than all places, none old enough to make way
		startBody(t, platform, "192.0.2.1", "POST", "/platform/v1/orgs", token)
	}
	time.Sleep(200 * time.Millisecond)
	conn := startBody(t, platform, "192.0.2.2", "POST", "/platform/v1/orgs", token)
	_, _ = io.WriteString(conn, `"0123456789012}`)
	if res, body := readAnswer(t, conn); res.StatusCode != http.StatusBadRequest {
		t.Errorf("another address: %d %s", res.StatusCode, body)
	}
}

// allocated is the heap with the garbage that the collector hasn't come to yet.
func allocated() int {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

// reachable is what the last collection found in use. For work that makes much garbage: how much of
// that is left at any moment depends on the machine and on what earlier tests left in memory.
func reachable() int {
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	return int(sample[0].Value.Uint64())
}

// peakMemory is how far the heap grows while work runs, as read by allocated or reachable. The
// collector runs all the time, so little garbage counts.
func peakMemory(heap func() int, work func()) int {
	defer debug.SetGCPercent(debug.SetGCPercent(1))
	runtime.GC()
	before := heap()
	most := before
	done := make(chan struct{})
	go func() { defer close(done); work() }()
	for {
		select {
		case <-done:
			return most - before
		case <-time.After(200 * time.Microsecond):
			most = max(most, heap())
		}
	}
}

// Everything that request bodies can take at once, over real connections: those that arrive, those
// that wait for a slot, and what the server needs besides to work on them. Together with every
// password hash, every connection and the program it stays below the pod's memory.
func TestTheMemoryOfAllBodies(t *testing.T) {
	srv, db, _, org, cleanup := multiSuite(t, func(c *config.Config) {
		c.MaxInflightRequests = 56
		oneSlot(c)
	})
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	if err := store.EnableOrgAppForTest(db, org, suiteAppRecord(t, db, "kydrive"), `{"storage_gb":5}`); err != nil {
		t.Fatal(err)
	}
	addr, l := listen(t, srv.httpServer), newLargestRequests(t, srv, db, org)
	runtime.GC()
	var idle runtime.MemStats
	runtime.ReadMemStats(&idle)
	const rest = 32 << 20 // the heap without requests
	if idle.HeapAlloc > rest {
		t.Errorf("%d KiB without requests, want at most %d", idle.HeapAlloc>>10, rest>>10)
	}
	measure := func(name string, req func() []byte, want, body, most int) {
		t.Helper()
		status, used := 0, math.MaxInt
		for range 3 { // the least: some garbage is not yet collected at a peak
			b := req()
			used = min(used, peakMemory(allocated, func() { status = sendRaw(addr, b) }))
		}
		t.Logf("%s: %d, %d KiB besides its body", name, status, (used-body)>>10)
		if status != want {
			t.Errorf("%s: status %d, want %d", name, status, want)
		}
		if used-body > most && !raceDetector { // which allocates too
			t.Errorf("%s: %d KiB besides its body, want at most %d", name, (used-body)>>10, most>>10)
		}
	}
	same := func(b []byte) func() []byte { return func() []byte { return b } }
	const ordinaryWork, purgeWork, entryWork = 1 << 20, 20 << 20, 8 << 20
	measure("an ordinary body", same(l.ordinary), http.StatusBadRequest, maxRequestBody, ordinaryWork)
	measure("one without a declared size", same(chunked(l.ordinary)), http.StatusBadRequest, maxRequestBody, ordinaryWork)
	measure("a form", same(l.form), http.StatusBadRequest, maxRequestBody, ordinaryWork)
	measure("a purge order", same(l.purge), http.StatusConflict, maxPurgeOrderBody, purgeWork)
	measure("a record entry", l.entry, http.StatusOK, seenHeadsMaxBody, entryWork)

	// An order that has been checked needs no more than its place, whose body is gone by then,
	// neither while it waits to be signed nor while it is.
	live := func() int {
		runtime.GC()
		runtime.GC() // what pools kept
		return allocated()
	}
	waits, signs, status := math.MaxInt, math.MaxInt, 0
	for range 3 { // the least, as above: garbage only adds
		srv.purge.signing.active <- struct{}{}
		before, answered := live(), make(chan int, 1)
		go func() { answered <- sendRaw(addr, l.purge) }()
		for deadline := time.Now().Add(20 * time.Second); len(srv.purge.signing.waiting) == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the order does not wait to be signed")
			}
		}
		waited := live() - before
		waits = min(waits, waited)
		signs = min(signs, waited+peakMemory(reachable, func() { <-srv.purge.signing.active; status = <-answered }))
	}
	runtime.KeepAlive(l) // else the request itself, once sent, hides as much
	t.Logf("a checked purge order: %d, %d KiB while it waits, %d KiB at most after that", status, waits>>10, signs>>10)
	if status != http.StatusConflict {
		t.Errorf("a purge order that waited: status %d", status)
	}
	if signs > maxPurgeOrderBody && !raceDetector {
		t.Errorf("a checked purge order: %d KiB, want at most its body's %d", signs>>10, maxPurgeOrderBody>>10)
	}

	const program, hash = 40 << 20, 64 << 20                     // code, stacks and tables; one Argon2id call outside tests
	for _, pod := range []struct{ limit, inflight, hashes int }{ // hashes as TestArgonSlotsFitMemoryLimit has them
		{768 << 20, 56, 5}, {1024 << 20, 128, 8},
	} {
		conns := connLimit(pod.inflight, int64(pod.limit)) + spareConns + maxPlatformConns + 4
		bodies := (srv.bodies.places+platformBodies+2*pod.inflight)*maxRequestBody + pod.inflight*ordinaryWork +
			srv.largeBodies.places*seenHeadsMaxBody + cap(srv.largeWork.active)*entryWork +
			cap(srv.purge.places.active)*maxPurgeOrderBody + cap(srv.purge.checking.active)*purgeWork
		total := pod.hashes*hash + conns*(connMemory+connHeader) + program + rest + bodies
		t.Logf("%d requests at once: bodies %d, all %d of %d MiB", pod.inflight, bodies>>20, total>>20, pod.limit>>20)
		if total > pod.limit {
			t.Errorf("%d requests at once: %d MiB, more than the pod's %d", pod.inflight, total>>20, pod.limit>>20)
		}
	}
}

// chunked is req without a Content-Length.
func chunked(req []byte) []byte {
	head, body, _ := bytes.Cut(req, []byte("\r\n\r\n"))
	head = regexp.MustCompile(`(?i)content-length: \d+`).ReplaceAll(head, []byte("Transfer-Encoding: chunked"))
	return fmt.Appendf(nil, "%s\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", head, len(body), body)
}

// A body takes one buffer, of its limit at most, and a GET's takes none: a GET may wait in a
// queue of its own, which TestTheMemoryOfAllBodies does not count.
func TestABodyTakesOneBuffer(t *testing.T) {
	const most = maxRequestBody
	for _, c := range []struct {
		method     string
		sent       int
		declared   int64
		kept, room int
		tooLarge   bool
	}{
		{"GET", most, most, 1, 1, false},
		{"GET", most, -1, 1, 1, false},
		{"HEAD", 10, 10, 1, 1, false},
		{"GET", most + 1, -1, 1, 1, true},
		{"POST", 0, 0, 0, 0, false},
		{"POST", 10, 10, 10, 10, false},
		{"POST", 10, -1, 10, most, false},
		{"POST", most, -1, most, most, false},
		{"POST", most + 1, -1, most, most, true},
		{"POST", most + 1, most + 1, most, most, true},
	} {
		r := httptest.NewRequest(c.method, "/api/auth/pow", iotest.HalfReader(strings.NewReader(strings.Repeat("a", c.sent))))
		r.ContentLength = c.declared
		var body []byte
		var err error
		limitRequestBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { body, err = readWhole(r) })).
			ServeHTTP(httptest.NewRecorder(), r)
		_, tooLarge := errors.AsType[*http.MaxBytesError](err)
		if len(body) != c.kept || cap(body) != c.room || tooLarge != c.tooLarge || err != nil && !tooLarge {
			t.Errorf("%s of %d, declared %d: %d bytes in %d, %v", c.method, c.sent, c.declared, len(body), cap(body), err)
		}
	}
	r := httptest.NewRequest("POST", "/", io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(io.ErrUnexpectedEOF)))
	if body, err := readWhole(r); string(body) != "abc" || err != io.ErrUnexpectedEOF {
		t.Errorf("a body that breaks off: %q, %v", body, err)
	}
}

// A GET whose handler refuses a body still does.
func TestAGETWithABodyIsStillRefused(t *testing.T) {
	r := httptest.NewRequest("GET", "/", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	newBodyQueue(1, 1, bodyTime).wrap(func(*http.Request) string { return "" }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if keyringNoBody(w, r) {
			t.Error("the body went unseen")
		}
	})).ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status %d", w.Code)
	}
}

func TestAPlatformBodyHoldsNoSlot(t *testing.T) {
	ps := newPlatformSuiteWithMail(t, "", oneSlot, func(c *config.Config) { c.PlatformListen = "127.0.0.1:5868" })
	token := "Authorization: Bearer " + ps.token(store.ScopeOrgsWrite)
	public, platform := listen(t, ps.srv.httpServer), listen(t, ps.srv.platformServer)
	conn := startBody(t, platform, "192.0.2.1", "POST", "/platform/v1/orgs", token)
	time.Sleep(200 * time.Millisecond)
	if res, body := callAt(t, public, "192.0.2.2", "GET", "/api/auth/me", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a GET next to it: %d %s", res.StatusCode, body)
	}
	_, _ = io.WriteString(conn, `"0123456789012}`)
	if res, body := readAnswer(t, conn); res.StatusCode != http.StatusBadRequest {
		t.Errorf("once it arrived: %d %s", res.StatusCode, body)
	}
}

// A reader whose request already has its answer must not touch the connection any more.
func TestNoReadDeadlineAfterTheAnswer(t *testing.T) {
	tw := &deadlineWriter{h: http.Header{}, timedOut: true}
	if err := tw.SetReadDeadline(time.Now()); err != http.ErrHandlerTimeout {
		t.Fatalf("got %v", err)
	}
}
