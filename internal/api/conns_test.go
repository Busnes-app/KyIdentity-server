package api

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// connServer serves limit places and spare more. /slow answers once release is closed.
func connServer(t *testing.T, limit, spare int, hangs ...*atomic.Bool) (addr string, p *connPlaces, release chan struct{}) {
	t.Helper()
	release = make(chan struct{})
	hang := new(atomic.Bool) // the database does not answer /readyz
	if len(hangs) > 0 {
		hang = hangs[0]
	}
	s := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" || r.URL.Path == "/readyz" && hang.Load() {
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	})}
	p = limitConns(s, limit, spare)
	return serve(t, s, p), p, release
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	return conn
}

func ask(t *testing.T, conn net.Conn, path string) *http.Response {
	t.Helper()
	_, _ = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: x\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res
}

// state waits until want holds for the places in use.
func (p *connPlaces) state(t *testing.T, want func(open, serving, idle int) bool) {
	t.Helper()
	var open, serving, idle int
	for range 200 {
		p.mu.Lock()
		open, serving, idle = len(p.conns), 0, 0
		for c := range p.conns {
			if c.serving {
				serving++
			}
			if c.idle {
				idle++
			}
		}
		p.mu.Unlock()
		if want(open, serving, idle) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d open, %d serving, %d idle", open, serving, idle)
}

// A proxy's idle connections use up no place: the one idle for longest makes way.
func TestIdleConnectionsMakeWay(t *testing.T) {
	addr, p, _ := connServer(t, 4, 0)
	var idle []net.Conn
	for i := range 4 {
		conn := dial(t, addr)
		res := ask(t, conn, "/")
		if want := i == 3; res.Close != want { // most places are taken
			t.Fatalf("connection %d: close %v", i, res.Close)
		}
		if res.Close {
			conn = dial(t, addr) // open, nothing sent yet
		}
		idle = append(idle, conn)
	}
	p.state(t, func(open, _, idle int) bool { return open == 4 && idle == 3 })
	for range 3 {
		if res := ask(t, dial(t, addr), "/"); res.StatusCode != http.StatusOK {
			t.Fatal(res.StatusCode)
		}
	}
	if _, err := idle[0].Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the oldest idle connection: %v", err)
	}
	if res := ask(t, idle[2], "/"); res.StatusCode != http.StatusOK {
		t.Error("a newer idle connection was closed first")
	}
}

// A connection that sends no request makes way after connGrace.
func TestSilentConnectionsMakeWay(t *testing.T) {
	addr, p, _ := connServer(t, 2, 0)
	dial(t, addr)
	dial(t, addr)
	p.state(t, func(open, _, _ int) bool { return open == 2 })
	time.Sleep(connGrace)
	if res := ask(t, dial(t, addr), "/"); res.StatusCode != http.StatusOK {
		t.Fatal(res.StatusCode)
	}
}

// With a request in every place, the health checks are answered and the rest gets a 503.
func TestHealthChecksWhenAllPlacesAreTaken(t *testing.T) {
	addr, p, release := connServer(t, 3, 2)
	var slow []net.Conn
	for range 3 {
		conn := dial(t, addr)
		_, _ = io.WriteString(conn, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
		slow = append(slow, conn)
	}
	p.state(t, func(_, serving, _ int) bool { return serving == 3 })
	for range 5 { // silent ones do not keep the spare places
		dial(t, addr)
	}
	for range 5 {
		for path, want := range map[string]int{"/livez": 200, "/readyz": 200, "/api/auth/me": 503} {
			res := ask(t, dial(t, addr), path)
			if res.StatusCode != want || !res.Close || want == 503 && res.Header.Get("Retry-After") != "1" {
				t.Fatalf("%s: %d %v", path, res.StatusCode, res.Header)
			}
		}
	}
	conn := dial(t, addr) // a body that never comes delays no answer
	start := time.Now()
	_, _ = io.WriteString(conn, "POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n")
	if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || res.StatusCode != 503 || time.Since(start) > time.Second {
		t.Fatalf("%v %v after %v", res, err, time.Since(start))
	}
	close(release)
	for _, conn := range slow {
		if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || res.StatusCode != 200 {
			t.Fatalf("a request that had its place: %v %v", res, err)
		}
	}
	if res := ask(t, dial(t, addr), "/api/auth/me"); res.StatusCode != http.StatusOK {
		t.Fatalf("afterwards: %d", res.StatusCode)
	}
}

// Closing the listener ends an Accept that waits for a place.
func TestCloseWhileWaitingForAPlace(t *testing.T) {
	addr, p, release := connServer(t, 1, 0)
	defer close(release)
	_, _ = io.WriteString(dial(t, addr), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
	p.state(t, func(_, serving, _ int) bool { return serving == 1 })
	c := &placedConn{places: p}
	done := make(chan bool)
	go func() { done <- p.enter(c) }()
	select {
	case <-done:
		t.Fatal("no place was free")
	case <-time.After(50 * time.Millisecond):
	}
	_ = (&placedListener{Listener: new(net.TCPListener), places: p}).Close()
	if <-done {
		t.Fatal("entered a closed listener")
	}
}

// Readiness checks that hang do not keep the spare places from /livez, and get the last answer.
func TestSlowReadinessKeepsNoSparePlace(t *testing.T) {
	var hang atomic.Bool
	addr, p, release := connServer(t, 1, 2, &hang)
	defer close(release)
	_, _ = io.WriteString(dial(t, addr), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
	p.state(t, func(_, serving, _ int) bool { return serving == 1 })
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusOK {
		t.Fatal(res.StatusCode)
	}
	time.Sleep(spareGrace)
	hang.Store(true)
	for range 4 {
		_, _ = io.WriteString(dial(t, addr), "GET /readyz HTTP/1.1\r\nHost: x\r\n\r\n")
	}
	start := time.Now()
	if res := ask(t, dial(t, addr), "/livez"); res.StatusCode != http.StatusOK || time.Since(start) > 2*time.Second {
		t.Fatalf("/livez: %d after %v", res.StatusCode, time.Since(start))
	}
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusOK {
		t.Fatalf("the last answer: %d", res.StatusCode)
	}
	time.Sleep(readyAge)
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("an old answer: %d", res.StatusCode)
	}
}

// A request that arrives as its connection makes way for another never runs without a place.
func TestNoRequestWithoutAPlace(t *testing.T) {
	addr, p, _ := connServer(t, 1, 0)
	conn := dial(t, addr)
	ask(t, conn, "/")
	conn = dial(t, addr)
	p.state(t, func(open, _, _ int) bool { return open == 1 })
	p.mu.Lock()
	for c := range p.conns {
		p.leave(c) // as enter does, before it closes the connection
	}
	p.mu.Unlock()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil && res.StatusCode != http.StatusBadRequest {
		t.Fatalf("answered %d", res.StatusCode)
	}
}

// The configured number of requests never raises the connections past a tenth of the memory.
func TestConnLimitFitsMemory(t *testing.T) {
	for _, c := range []struct {
		admission int
		mib       int64
		want      int
	}{{56, 768, 256}, {56, 1024, 256}, {128, 1024, 384}, {5000, 768, 307}, {1 << 62, 1024, 409}, {512, 4096, 1152}, {56, 384, 153}, {56, 64, 32}, {56, 1 << 40, 256}} {
		if got := connLimit(c.admission, c.mib<<20); got != c.want {
			t.Errorf("%d requests, %d MiB: %d, want %d", c.admission, c.mib, got, c.want)
		}
	}
}
