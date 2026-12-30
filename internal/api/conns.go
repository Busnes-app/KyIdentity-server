package api

import (
	"context"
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
	// spareConns come on top. They only get the health checks answered, and a 503 for the rest.
	spareConns = 32
	connBuffer = 64 << 10
	connHeader = 64 << 10
	// connGrace is how long a connection may take to send its first request whatever else arrives.
	connGrace = time.Second
	// spareGrace is the same for a spare connection.
	spareGrace = 250 * time.Millisecond
)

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
}

type placedConn struct {
	*net.TCPConn
	places *connPlaces
	// Under places.mu:
	since   time.Time // when it last became idle, or arrived
	idle    bool      // between two requests
	serving bool      // from a request's handler until its answer is sent
	spare   bool
	done    bool // a spare one's answer is sent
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
			c.idle, c.serving, c.since = state == http.StateIdle, false, time.Now()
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
						again := time.AfterFunc(spareGrace/10, p.changed.Broadcast)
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
		switch r.URL.Path {
		case "/livez", "/readyz", "/healthz":
			next.ServeHTTP(w, r)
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
