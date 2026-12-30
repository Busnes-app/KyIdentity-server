package api

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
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

// wireRequest is a whole request, to be written to a connection as it is.
func wireRequest(ip, method, path string, body []byte, headers http.Header) []byte {
	h := headers.Clone()
	if h == nil {
		h = http.Header{}
	}
	for k, v := range map[string]string{"X-Forwarded-For": ip, "Content-Type": "application/json", "X-CSRF-Token": "t",
		"Cookie": "kyidentity_csrf=t", "Content-Length": strconv.Itoa(len(body))} {
		h.Set(k, v)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: localhost:5867\r\n", method, path)
	_ = h.Write(&b)
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

// sendRaw writes a request, in parts, on a new connection and returns the status of its answer, 0
// without one.
func sendRaw(addr string, req ...[]byte) int {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(40 * time.Second))
	for _, part := range req { // a refused body's connection ends early, with its answer sent
		_, _ = conn.Write(part)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

// peakMemory is how far the live heap grows while work runs. The collector runs all the time, so
// next to no garbage counts.
func peakMemory(work func()) int {
	defer debug.SetGCPercent(debug.SetGCPercent(1))
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	before, most := m.HeapAlloc, m.HeapAlloc
	done := make(chan struct{})
	go func() { defer close(done); work() }()
	for {
		select {
		case <-done:
			return int(most - before)
		case <-time.After(200 * time.Microsecond):
			runtime.ReadMemStats(&m)
			most = max(most, m.HeapAlloc)
		}
	}
}

// largestRequests are the requests that take the most memory, by kind, as they go over a
// connection. Each call makes new ones, since a record entry is good once.
type largestRequests struct {
	ordinary, form, purge []byte
	entry                 func() []byte
}

func newLargestRequests(t *testing.T, srv *Server, db *store.Store, org store.OrgID) largestRequests {
	t.Helper()
	var l largestRequests
	l.ordinary = wireRequest("192.0.2.1", "POST", "/api/auth/opaque/login/start",
		[]byte(`{"username":"`+strings.Repeat("a", maxRequestBody-20)+`"}`), nil)
	l.form = wireRequest("192.0.2.2", "POST", "/oauth/token", []byte("grant_type="+strings.Repeat("a", maxRequestBody-20)),
		nil)
	l.form = bytes.Replace(l.form, []byte("application/json"), []byte("application/x-www-form-urlencoded"), 1)

	var lines strings.Builder // as KyPost writes it, for as many people as the limit allows
	for i := 0; lines.Len() < maxPurgeOrderBody/4*3-1024; i++ {
		fmt.Fprintf(&lines, "subject\t%s\t%036d\n", srv.cfg.IssuerURL, i)
	}
	order, err := json.Marshal(map[string]any{"org_id": org.String(), "issuer": "", "subject": "", "database": strings.Repeat("0a", 16),
		"list": []byte(lines.String())})
	if err != nil || len(order) > maxPurgeOrderBody {
		t.Fatal(len(order), err)
	}
	basic := http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("kypost:post-secret"))}}
	l.purge = wireRequest("192.0.2.3", "POST", purgeOrderPath, order, basic)

	full := bytes.Repeat([]byte{1}, store.SeenHeadsMaxSealed/4*3)
	account, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	l.entry = func() []byte {
		u, _ := eraseMember(t, srv, db, org, uuid.NewString())
		c := seenHTTPFor(t, srv, db, u, "kydrive")
		jwt, err := srv.keyManager.SignJWT(map[string]any{"iss": srv.cfg.IssuerURL, "sub": c.sub, "aud": "kydrive", "org_id": org.String(),
			"exp": time.Now().Add(time.Hour).Unix(), "jti": c.jti, "token_use": "access_token"})
		if err != nil {
			t.Fatal(err)
		}
		c.token = jwt
		body := c.appendBody(account, 0, true, 0, seenLink(1, "", full), full)
		r := c.request(p256Device(t), "PUT", seenHeadsPath, store.SeenHeadsZero, body)
		return wireRequest("192.0.2.4", "PUT", seenHeadsPath, body, r.Header)
	}
	return l
}

// Everything that request bodies can take at once, over real connections: those that arrive, those
// that wait for a slot, and what the server needs besides to work on them. Together with the rest
// of the process it stays below what the hashes leave of the pod's memory.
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
	entry := l.entry()
	measure := func(name string, req []byte, want, body, most int) {
		t.Helper()
		status := 0
		used := peakMemory(func() { status = sendRaw(addr, req) })
		t.Logf("%s: %d, %d KiB besides its body", name, status, (used-body)>>10)
		if status != want {
			t.Errorf("%s: status %d, want %d", name, status, want)
		}
		if used-body > most {
			t.Errorf("%s: %d KiB besides its body, want at most %d", name, (used-body)>>10, most>>10)
		}
	}
	const ordinaryWork, purgeWork, entryWork = 1 << 20, 16 << 20, 12 << 20
	measure("an ordinary body", l.ordinary, http.StatusBadRequest, maxRequestBody, ordinaryWork)
	measure("a form", l.form, http.StatusBadRequest, maxRequestBody, ordinaryWork)
	measure("a purge order", l.purge, http.StatusConflict, maxPurgeOrderBody, purgeWork)
	measure("a record entry", entry, http.StatusOK, seenHeadsMaxBody, entryWork)

	const rest = 32 << 20 // the process without requests
	for _, pod := range []struct{ limit, inflight int }{{768 << 20, 56}, {1024 << 20, 128}} {
		total := rest + (srv.bodies.places+platformBodies+2*pod.inflight)*maxRequestBody + pod.inflight*ordinaryWork +
			srv.largeBodies.places*seenHeadsMaxBody + cap(srv.largeWork.active)*entryWork +
			cap(srv.purge.places.active)*maxPurgeOrderBody + cap(srv.purge.signing.active)*purgeWork
		left := pod.limit - 512<<20 // what eight hashes leave
		t.Logf("%d requests at once: %d of %d MiB", pod.inflight, total>>20, left>>20)
		if total > left {
			t.Errorf("%d requests at once: %d MiB, more than the %d the hashes leave", pod.inflight, total>>20, left>>20)
		}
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
