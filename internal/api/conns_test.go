package api

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// connServer serves limit places and spare more. /slow answers once release is closed.
func connServer(t *testing.T, limit, spare int, hangs ...*atomic.Bool) (addr string, p *connPlaces, release chan struct{}) {
	t.Helper()
	release = make(chan struct{})
	hang := new(atomic.Bool) // the database does not answer the readiness check
	if len(hangs) > 0 {
		hang = hangs[0]
	}
	s := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/early" { // the answer is there before the handler ends
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "ok")
			_ = http.NewResponseController(w).Flush()
			<-release
			return
		}
		if r.URL.Path == "/slow" {
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	})}
	p = limitConns(s, limit, spare)
	p.check = func(ctx context.Context) bool {
		if !hang.Load() {
			return true
		}
		select {
		case <-release:
			return true
		case <-ctx.Done():
			return false
		}
	}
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
			// The server gives the place back a moment after its answer; until then the new
			// connection would take an idle one's.
			p.state(t, func(open, _, _ int) bool { return open == 3 })
			conn = dial(t, addr) // open, nothing sent yet
		} else {
			// The server marks a connection idle a moment after its answer; until then the next one
			// could be marked first and count as idle for longer.
			p.state(t, func(_, _, idle int) bool { return idle == i+1 })
		}
		idle = append(idle, conn)
	}
	p.state(t, func(open, _, idle int) bool { return open == 4 && idle == 3 })
	for range 3 {
		if res := ask(t, dial(t, addr), "/"); res.StatusCode != http.StatusOK {
			t.Fatal(res.StatusCode)
		}
		p.state(t, func(open, _, _ int) bool { return open == 3 })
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
		t.Fatalf("a check that hangs: %d", res.StatusCode)
	}
	hang.Store(false)
	time.Sleep(readyTimeout + 2*readyEvery) // the check that hangs ends, and the next one is good
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusOK {
		t.Fatalf("after the hang: %d", res.StatusCode)
	}
}

// A slow check is not a failed one, also without an earlier answer.
func TestSlowReadinessIsWaitedFor(t *testing.T) {
	var hang atomic.Bool
	hang.Store(true)
	addr, p, release := connServer(t, 1, 2, &hang)
	_, _ = io.WriteString(dial(t, addr), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
	p.state(t, func(_, serving, _ int) bool { return serving == 1 })
	time.AfterFunc(3*spareGrace, func() { close(release) })
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusOK {
		t.Fatal(res.StatusCode)
	}
}

// Under steady load a spare connection goes before a slow check ends. A health check then gets the
// answer of the server's own checks.
func TestSlowReadinessUnderLoad(t *testing.T) {
	release := make(chan struct{})
	s := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	})}
	p := limitConns(s, 1, 4)
	p.check = func(context.Context) bool { time.Sleep(4 * spareGrace); return true }
	addr := serve(t, s, p)
	_, _ = io.WriteString(dial(t, addr), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
	p.state(t, func(_, serving, _ int) bool { return serving == 1 })
	var load sync.WaitGroup
	defer load.Wait()
	defer close(release)
	stop := make(chan struct{})
	defer close(stop)
	for range 8 {
		load.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if conn, err := net.Dial("tcp", addr); err == nil {
					_ = conn.SetDeadline(time.Now().Add(time.Second))
					_, _ = io.Copy(io.Discard, conn) // sends nothing, until it is closed
					_ = conn.Close()
				}
			}
		})
	}
	for range 3 {
		time.Sleep(readyAge + 500*time.Millisecond) // no answer to an earlier health check is left
		for _, path := range []string{"/readyz", "/livez"} {
			start := time.Now()
			if res := ask(t, dial(t, addr), path); res.StatusCode != http.StatusOK || time.Since(start) > 2*time.Second {
				t.Fatalf("%s: %d after %v", path, res.StatusCode, time.Since(start))
			}
		}
	}
}

// What one caller sends to /readyz never becomes the answer to another's health check.
func TestReadinessIsNotTheCallers(t *testing.T) {
	addr, p, release := connServer(t, 1, 2)
	defer close(release)
	_, _ = io.WriteString(dial(t, addr), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
	p.state(t, func(_, serving, _ int) bool { return serving == 1 })
	for _, method := range []string{"POST", "HEAD", "GET"} {
		conn := dial(t, addr)
		_, _ = io.WriteString(conn, method+" /readyz HTTP/1.1\r\nHost: x\r\n\r\n")
		res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if want := map[string]int{"POST": 503}[method]; want == 0 && res.StatusCode != 200 || want != 0 && res.StatusCode != want {
			t.Errorf("%s: %d", method, res.StatusCode)
		}
	}
}

// fullServer starts srv with one place, which a request has taken, and two spare ones.
func fullServer(t *testing.T, srv *Server) (addr string) {
	t.Helper()
	if srv.conns == nil { // no memory limit where the test runs
		srv.conns = limitConns(srv.httpServer, 1, 2)
		srv.conns.check = func(ctx context.Context) bool { _, ready := srv.checkReady(ctx); return ready }
	}
	srv.conns.limit, srv.conns.spare = 1, 2
	addr = serve(t, srv.httpServer, srv.conns)
	_, _ = io.WriteString(dial(t, addr), "POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
	srv.conns.state(t, func(_, serving, _ int) bool { return serving == 1 })
	return addr
}

// A stopping server is not ready from that moment, whatever the last check said.
func TestStoppingServerIsNotReady(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	addr := fullServer(t, srv)
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusOK {
		t.Fatal(res.StatusCode)
	}
	srv.StartDraining()
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("while stopping: %d", res.StatusCode)
	}
}

// A check that is under way when the server begins to stop does not make it ready again.
func TestStoppingWinsOverARunningCheck(t *testing.T) {
	began, end := make(chan struct{}), make(chan struct{})
	p := connPlaces{check: func(context.Context) bool { close(began); <-end; return true }}
	got := make(chan bool)
	go func() { got <- p.readiness() }()
	<-began
	p.notReady()
	close(end)
	if <-got || p.readiness() {
		t.Fatal("ready while stopping")
	}
}

// The outcome follows the server: good, bad, good. One that is too old counts as bad, also when
// a check ignores its timeout.
func TestReadinessFollowsTheServer(t *testing.T) {
	var good, stuck atomic.Bool
	var running, most atomic.Int64
	end := make(chan struct{})
	defer close(end)
	p := connPlaces{check: func(context.Context) bool {
		most.Store(max(most.Load(), running.Add(1)))
		defer running.Add(-1)
		if stuck.Load() {
			<-end
		}
		return good.Load()
	}}
	for _, want := range []bool{true, false, true} {
		good.Store(want)
		time.Sleep(spareGrace)
		if got := p.readiness(); got != want {
			t.Fatalf("ready %v, want %v", got, want)
		}
	}
	stuck.Store(true)
	time.Sleep(readyAge + 100*time.Millisecond)
	var askers sync.WaitGroup
	for range 5 {
		askers.Go(func() {
			if p.readiness() {
				t.Error("ready from an old outcome")
			}
		})
	}
	askers.Wait()
	if most.Load() != 1 {
		t.Errorf("%d checks at once", most.Load())
	}
}

// The server's own checks go on only while spare connections come, and end with the listener.
func TestOwnReadinessChecksEnd(t *testing.T) {
	kept := func(p *connPlaces) bool {
		p.readyMu.Lock()
		defer p.readyMu.Unlock()
		return p.readyKept
	}
	for name, stop := range map[string]func(p *connPlaces){
		"no more pressure": func(p *connPlaces) { p.readyMu.Lock(); p.readyUntil = time.Now(); p.readyMu.Unlock() },
		"listener closed":  func(p *connPlaces) { _ = (&placedListener{Listener: new(net.TCPListener), places: p}).Close() },
		"stopping":         (*connPlaces).notReady,
	} {
		t.Run(name, func(t *testing.T) {
			_, p, _ := connServer(t, 1, 1)
			p.wantReady()
			if !kept(p) {
				t.Fatal("no checks")
			}
			stop(p)
			for range 100 {
				if !kept(p) {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatal("the checks go on")
		})
	}
}

// With every place taken, /livez does not need the database and /readyz tells that it is gone.
func TestFullServerWithoutADatabase(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	addr := fullServer(t, srv)
	if res := ask(t, dial(t, addr), "/readyz"); res.StatusCode != http.StatusOK {
		t.Fatal(res.StatusCode)
	}
	_ = db.Close()
	time.Sleep(readyEvery + spareGrace)
	for path, want := range map[string]int{"/livez": 200, "/readyz": 503} {
		if res := ask(t, dial(t, addr), path); res.StatusCode != want {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
}

// The start of the next request may be read along with the last one, or while that is answered.
// Such a connection is not idle, but it still makes way after connGrace.
func TestStartedRequestIsNotIdle(t *testing.T) {
	const get = " HTTP/1.1\r\nHost: x\r\n\r\n"
	for name, early := range map[string]bool{"with the last request": false, "during the answer": true} {
		t.Run(name, func(t *testing.T) {
			addr, p, release := connServer(t, 4, 0)
			conn := dial(t, addr)
			answers := bufio.NewReader(conn)
			answer := func() {
				t.Helper()
				res, err := http.ReadResponse(answers, nil)
				if err != nil || res.StatusCode != http.StatusOK {
					t.Fatal(res, err)
				}
				_, _ = io.Copy(io.Discard, res.Body)
			}
			if early {
				_, _ = io.WriteString(conn, "GET /early"+get)
				answer()
				_, _ = io.WriteString(conn, "G")
				time.Sleep(50 * time.Millisecond) // net/http reads it
				close(release)
			} else {
				_, _ = io.WriteString(conn, "GET /"+get+"G")
				answer()
			}
			p.state(t, func(_, serving, _ int) bool { return serving == 0 })
			time.Sleep(50 * time.Millisecond)
			p.state(t, func(open, _, idle int) bool { return open == 1 && idle == 0 })
			_, _ = io.WriteString(conn, "ET /"+get)
			answer()
			p.state(t, func(open, _, idle int) bool { return open == 1 && idle == 1 })
		})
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
