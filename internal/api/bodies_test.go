package api

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// oneSlot is a server with a single slot, so one request that keeps it stops every other. The
// tests come from many addresses, through a trusted proxy.
func oneSlot(c *config.Config) {
	c.PostgresPools.MaxOpen = 1
	c.TrustedProxyCIDRs, c.ForwardedHeader = []string{"127.0.0.1/32"}, "X-Forwarded-For"
}

// listen serves s, with its timeouts, on a loopback port.
func listen(t *testing.T, s *http.Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return ln.Addr().String()
}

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

func callAt(t *testing.T, addr, ip, method, path, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("X-CSRF-Token", "t")
	req.Header.Set("Cookie", "kyidentity_csrf=t")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	return res, string(got)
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

// One of the largest entries takes at most entryMemory from its last byte to its answer, besides
// its body. With the numbers in NewServer that keeps everything below what the hashes leave.
func TestTheMemoryOfALargeBody(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServerWith(t, oneSlot)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c, dev := newSeenHTTP(t, srv, db, "kydrive"), p256Device(t)
	account, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	full := bytes.Repeat([]byte{1}, store.SeenHeadsMaxSealed/4*3)
	link := seenLink(1, "", full)
	body := c.appendBody(account, 0, true, 0, link, full)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res := c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, body)
	runtime.ReadMemStats(&after)
	c.want(res, http.StatusOK)
	const entryMemory = 16 << 20
	used := int(after.TotalAlloc-before.TotalAlloc) - len(body)
	t.Logf("%d KiB", used>>10)
	if used > entryMemory {
		t.Errorf("%d MiB, want at most %d", used>>20, entryMemory>>20)
	}
	inflight := 56 // the standard hosted server's
	total := (srv.bodies.places+16+inflight)*maxRequestBody + srv.largeBodies.places*seenHeadsMaxBody + cap(srv.largeWork.active)*entryMemory
	if total > 192<<20 {
		t.Errorf("%d MiB of bodies at most, more than the hashes leave", total>>20)
	}
	if len(srv.largeWork.active) != 0 {
		t.Error("a place to work is still taken")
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
