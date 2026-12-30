package api

import (
	"context"
	"log"
	"net"
	"net/http"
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
	// readyWait is how long that may take: longer than readyTimeout, and shorter than the three
	// seconds a health check usually allows.
	readyWait = 2500 * time.Millisecond
	// readyTimeout ends a check: the server is not ready.
	readyTimeout = 2 * time.Second
	// readyAge is how old the outcome of a check may be for a spare connection's /readyz.
	readyAge = 3 * time.Second
	// readyEvery is the pause between the server's own checks, which keep that outcome fresh, and
	// readyKeep how long they go on after the last spare connection.
	readyEvery = 500 * time.Millisecond
	readyKeep  = 10 * time.Second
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
	// check tells whether the server is ready; nil on a listener without /readyz.
	check func(context.Context) bool

	mu           sync.Mutex
	changed      *sync.Cond
	conns        map[*placedConn]struct{}
	spares       int // how many of conns
	down         bool
	closed, busy atomic.Uint64 // closed for another; answered 503

	readyMu      sync.Mutex
	ready        bool          // what the last check found,
	readyAt      time.Time     // and when it ended
	readyRunning chan struct{} // closed when the check under way ends; nil without one
	readyUntil   time.Time     // when keepReady ends
	readyKept    bool          // keepReady runs
	stopping     bool          // not ready, whatever a check finds
}

// readiness answers /readyz for a spare connection. All of them share one check. After spareGrace
// an outcome newer than readyAge will do, and without one it waits for readyWait in all; with none
// even then, the server is not ready.
func (p *connPlaces) readiness() bool {
	p.readyMu.Lock()
	if p.check == nil || p.stopping {
		p.readyMu.Unlock()
		return false
	}
	if p.readyRunning == nil && time.Since(p.readyAt) < spareGrace {
		defer p.readyMu.Unlock()
		return p.ready
	}
	running := p.checkReadiness()
	p.readyMu.Unlock()
	for _, wait := range []time.Duration{spareGrace, readyWait - spareGrace} {
		select {
		case <-running:
		case <-time.After(wait):
		}
		p.readyMu.Lock()
		ready, known := p.ready && !p.stopping, p.stopping || time.Since(p.readyAt) <= readyAge
		p.readyMu.Unlock()
		if known {
			return ready
		}
	}
	return false
}

// checkReadiness begins a check unless one is under way, and returns what is closed at its end;
// p.readyMu is held.
func (p *connPlaces) checkReadiness() chan struct{} {
	if p.readyRunning != nil {
		return p.readyRunning
	}
	running := make(chan struct{})
	p.readyRunning = running
	go func() {
		ready := false
		defer func() {
			if err := recover(); err != nil { // as net/http does for a handler
				log.Printf("readiness: panic: %v", err)
			}
			p.readyMu.Lock()
			defer p.readyMu.Unlock()
			p.ready, p.readyAt, p.readyRunning = ready, time.Now(), nil
			close(running)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), readyTimeout)
		defer cancel()
		ready = p.check(ctx) && ctx.Err() == nil
	}()
	return running
}

// wantReady is called for each spare connection. While they come, the server checks its readiness
// by itself, so that a health check has its answer soon: under load a spare connection may have
// to go before a slow check ends.
func (p *connPlaces) wantReady() {
	p.readyMu.Lock()
	defer p.readyMu.Unlock()
	if p.check == nil || p.stopping {
		return
	}
	p.readyUntil = time.Now().Add(readyKeep)
	if !p.readyKept {
		p.readyKept = true
		go p.keepReady()
	}
}

func (p *connPlaces) keepReady() {
	for {
		p.mu.Lock()
		down := p.down
		p.mu.Unlock()
		p.readyMu.Lock()
		if down || p.stopping || time.Now().After(p.readyUntil) {
			p.readyKept = false
			p.readyMu.Unlock()
			return
		}
		running := p.checkReadiness()
		p.readyMu.Unlock()
		<-running
		time.Sleep(readyEvery)
	}
}

// notReady makes every later answer to /readyz a 503: the server is stopping.
func (p *connPlaces) notReady() {
	if p == nil {
		return
	}
	p.readyMu.Lock()
	defer p.readyMu.Unlock()
	p.stopping = true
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
			p.wantReady()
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
		switch {
		case r.URL.Path == "/livez":
			next.ServeHTTP(w, r)
		case p.check != nil && r.URL.Path == "/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			p.mu.Lock() // a slow check keeps no spare place that another connection needs
			c.serving, c.since = false, time.Now()
			p.mu.Unlock()
			ready := p.readiness()
			p.mu.Lock()
			c.serving = true
			p.mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			if ready {
				writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
			} else {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready"})
			}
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
