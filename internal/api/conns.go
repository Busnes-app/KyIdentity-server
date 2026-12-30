package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxConns is how many connections a listener serves at once when the container has a memory
	// limit. Each costs up to twice connBuffer in the kernel for each direction, and a header of
	// up to connHeader; the limit counts all of that.
	maxConns         = 256
	maxPlatformConns = 32
	// connMemory is what the kernel may use for one connection's buffers.
	connMemory = 4 * connBuffer
	// spareConns come on top. They only get /livez and /readyz answered, and a 503 for the rest.
	spareConns = 32
	connBuffer = 64 << 10
	connHeader = 64 << 10
	// connGrace is how long a connection may take to send its first request whatever else arrives.
	connGrace = time.Second
	// spareGrace is the same for a spare connection, also while it waits for its /readyz.
	spareGrace = 250 * time.Millisecond
	// readyWait is how long that may take: longer than the check waits for the database, and
	// shorter than the three seconds a health check usually allows.
	readyWait = 2500 * time.Millisecond
	// readyAge is how old an answer to /readyz a spare connection may get.
	readyAge = 3 * time.Second
)

// connLimit is how many connections the public listener may have open for this many admitted
// requests: a tenth of the memory limit holds all their buffers, whatever is configured.
func connLimit(admission int, memory int64) int {
	want := maxConns
	if admission > (maxConns-128)/2 {
		want = 2*min(admission, 1<<20) + 128
	}
	return int(max(min(int64(want), memory/10/connMemory), spareConns))
}

// connPlaces bounds a listener's open connections. An idle connection never uses up a place: when
// all are taken, the one idle for longest is closed for the new one, then one that has sent no
// request within connGrace. A proxy keeps many idle connections, so once most places are taken,
// answers also ask for the connection to be closed, which no request can run into.
//
// With every place taken by a request, spare more connections are accepted, so that the health
// checks still get their answer. Past those, accepting waits until one has its answer or has
// sent no request within spareGrace.
type connPlaces struct {
	limit, spare int

	mu           sync.Mutex
	changed      *sync.Cond
	conns        map[*placedConn]struct{}
	spares       int // how many of conns
	down         bool
	closed, busy atomic.Uint64 // closed for another; answered 503

	readyMu      sync.Mutex
	ready        *readyAnswer  // the last one
	readyRunning chan struct{} // closed when the check under way ends; nil without one
}

// readyAnswer is an http.ResponseWriter that keeps an answer to /readyz.
type readyAnswer struct {
	at     time.Time
	header http.Header
	status int
	body   []byte
}

func (a *readyAnswer) Header() http.Header { return a.header }

func (a *readyAnswer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *readyAnswer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	a.body = append(a.body, b...)
	return len(b), nil
}

// readiness answers /readyz for a spare connection. All of them share one check. After spareGrace
// an answer newer than readyAge will do, and without one it waits for readyWait in all; it is nil
// if there is none even then. The check is a request of its own: nothing a caller sends reaches
// the answer the others get.
func (p *connPlaces) readiness(next http.Handler) *readyAnswer {
	p.readyMu.Lock()
	running := p.readyRunning
	if running == nil {
		if p.ready != nil && time.Since(p.ready.at) < spareGrace {
			defer p.readyMu.Unlock()
			return p.ready
		}
		running = make(chan struct{})
		p.readyRunning = running
		check := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/readyz"}, RequestURI: "/readyz",
			Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody}
		go func() {
			a := &readyAnswer{header: http.Header{}}
			defer func() {
				failed := recover() != nil // as net/http does for a handler
				p.readyMu.Lock()
				defer p.readyMu.Unlock()
				if p.readyRunning == running { // else it began before forgetReadiness
					if a.at = time.Now(); !failed && a.status != 0 {
						p.ready = a
					}
					p.readyRunning = nil
				}
				close(running)
			}()
			next.ServeHTTP(a, check)
		}()
	}
	p.readyMu.Unlock()
	for _, wait := range []time.Duration{spareGrace, readyWait - spareGrace} {
		select {
		case <-running:
		case <-time.After(wait):
		}
		p.readyMu.Lock()
		ready := p.ready
		p.readyMu.Unlock()
		if ready != nil && time.Since(ready.at) <= readyAge {
			return ready
		}
	}
	return nil
}

// forgetReadiness makes every later answer to /readyz come from a check that begins after it.
func (p *connPlaces) forgetReadiness() {
	if p == nil {
		return
	}
	p.readyMu.Lock()
	defer p.readyMu.Unlock()
	p.ready, p.readyRunning = nil, nil
}

type placedConn struct {
	*net.TCPConn
	places *connPlaces
	// Under places.mu:
	since   time.Time // when it last became idle, or arrived
	between bool      // the last answer is sent, and nothing has been read since
	idle    bool      // between, and net/http has no byte of the next request either
	serving bool      // from a request's handler until its answer is sent
	spare   bool
	done    bool // a spare one's answer is sent
	buffer  int  // the size of net/http's read buffer
}

type placedConnKey struct{}

// limitConns bounds the connections of s. Its listener must be wrapped with listener.
func limitConns(s *http.Server, limit, spare int) *connPlaces {
	p := &connPlaces{limit: limit, spare: spare, conns: map[*placedConn]struct{}{}}
	p.changed = sync.NewCond(&p.mu)
	s.Handler = p.wrap(s.Handler)
	s.MaxHeaderBytes = connHeader
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, placedConnKey{}, c)
	}
	s.ConnState = func(c net.Conn, state http.ConnState) {
		if c, ok := c.(*placedConn); ok && (state == http.StateIdle || state == http.StateActive) {
			p.mu.Lock()
			defer p.mu.Unlock()
			c.between, c.idle, c.serving, c.since = state == http.StateIdle, false, false, time.Now()
			p.changed.Signal()
		}
	}
	return p
}

type placedListener struct {
	net.Listener
	places *connPlaces
}

// listener is ln with the limit; a nil p has none.
func (p *connPlaces) listener(ln net.Listener) net.Listener {
	if p == nil {
		return ln
	}
	return &placedListener{ln, p}
}

func (l *placedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return conn, nil
	}
	// Fixed sizes: left alone, the kernel grows them to several MiB for one connection.
	_ = tcp.SetReadBuffer(connBuffer)
	_ = tcp.SetWriteBuffer(connBuffer)
	c := &placedConn{TCPConn: tcp, places: l.places}
	if !l.places.enter(c) {
		_ = tcp.Close()
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *placedListener) Close() error {
	l.places.mu.Lock()
	l.places.down = true
	l.places.changed.Broadcast()
	l.places.mu.Unlock()
	return l.Listener.Close()
}

// Read is where a connection becomes idle: net/http waits for the next request with its whole
// buffer free. It may have read the start of that request along with the one before, or while
// answering it; then it asks for less, or not at all.
//
// The first byte of a request ends that at once. A connection closed for another a moment before
// gives nothing, so no request runs without a place.
func (c *placedConn) Read(b []byte) (int, error) {
	c.places.mu.Lock()
	if c.buffer == 0 {
		c.buffer = len(b)
	}
	if c.between && !c.idle && len(b) == c.buffer {
		c.idle = true
		c.places.changed.Signal()
	}
	c.places.mu.Unlock()
	n, err := c.TCPConn.Read(b)
	if n > 0 {
		c.places.mu.Lock()
		defer c.places.mu.Unlock()
		if _, ok := c.places.conns[c]; !ok {
			return 0, net.ErrClosed
		}
		if c.idle {
			c.since = time.Now()
		}
		c.between, c.idle = false, false
	}
	return n, err
}

func (c *placedConn) Close() error {
	c.places.mu.Lock()
	c.places.leave(c)
	c.places.mu.Unlock()
	return c.TCPConn.Close()
}

// leave gives c's place back; p.mu is held.
func (p *connPlaces) leave(c *placedConn) {
	if _, ok := p.conns[c]; !ok {
		return
	}
	delete(p.conns, c)
	if c.spare {
		p.spares--
	}
	p.changed.Signal()
}

// enter waits for a place for c. It reports false once the listener is closed.
func (p *connPlaces) enter(c *placedConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for !p.down {
		now := time.Now()
		c.since = now
		if len(p.conns)-p.spares >= p.limit {
			old := p.oldest(func(o *placedConn) bool { return !o.spare && o.idle })
			if old == nil {
				old = p.oldest(func(o *placedConn) bool { return !o.spare && !o.serving && now.Sub(o.since) >= connGrace })
			}
			if old == nil {
				c.spare = true
				if p.spares >= p.spare {
					old = p.oldest(func(o *placedConn) bool { return o.done })
					if old == nil {
						old = p.oldest(func(o *placedConn) bool { return o.spare && !o.serving && now.Sub(o.since) >= spareGrace })
					}
					if old == nil {
						c.spare = false
						again := time.AfterFunc(spareGrace/10, func() {
							p.mu.Lock() // not before Wait has begun
							defer p.mu.Unlock()
							p.changed.Broadcast()
						})
						p.changed.Wait()
						again.Stop()
						continue
					}
				}
			}
			if old != nil {
				p.leave(old)
				p.closed.Add(1)
				_ = old.TCPConn.Close()
			}
		}
		p.conns[c] = struct{}{}
		if c.spare {
			p.spares++
		}
		return true
	}
	return false
}

// oldest is the connection that has been as it is for longest, of those that may go.
func (p *connPlaces) oldest(may func(*placedConn) bool) *placedConn {
	var old *placedConn
	for o := range p.conns {
		if may(o) && (old == nil || o.since.Before(old.since)) {
			old = o
		}
	}
	return old
}

func (p *connPlaces) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := r.Context().Value(placedConnKey{}).(*placedConn)
		if !ok { // a test's recorder
			next.ServeHTTP(w, r)
			return
		}
		p.mu.Lock()
		if _, ok := p.conns[c]; !ok { // closed for another
			p.mu.Unlock()
			panic(http.ErrAbortHandler)
		}
		c.serving = true
		spare, many := c.spare, len(p.conns)-p.spares > p.limit/4*3
		p.mu.Unlock()
		if spare || many {
			w.Header().Set("Connection", "close")
		}
		if !spare {
			next.ServeHTTP(w, r)
			return
		}
		answer := http.NewResponseController(w)
		if r.ContentLength != 0 { // net/http would wait for the body before it answers
			_ = answer.SetReadDeadline(time.Now())
		}
		var ready *readyAnswer
		if r.URL.Path == "/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			p.mu.Lock() // a slow check keeps no spare place that another connection needs
			c.serving, c.since = false, time.Now()
			p.mu.Unlock()
			ready = p.readiness(next)
			p.mu.Lock()
			c.serving = true
			p.mu.Unlock()
		}
		switch {
		case r.URL.Path == "/livez":
			next.ServeHTTP(w, r)
		case ready != nil:
			for name, values := range ready.header {
				w.Header()[name] = values
			}
			w.Header().Set("Connection", "close")
			w.WriteHeader(ready.status)
			_, _ = w.Write(ready.body)
		default:
			p.busy.Add(1)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "1")
			writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Server is busy. Try again shortly.")
		}
		_ = answer.Flush()
		p.mu.Lock() // answered: the next one may have its place
		c.serving, c.done = false, true
		p.changed.Signal()
		p.mu.Unlock()
	})
}
