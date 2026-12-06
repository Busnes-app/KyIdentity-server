package api

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

type tracedStatement struct {
	pool, sql, at string
	start, took   time.Duration
}

type tracedRequest struct {
	route       string
	start, took time.Duration
	stmts       []tracedStatement
}

// count is how many statements the request sent on pool.
func (r *tracedRequest) count(pool string) int {
	n := 0
	for _, s := range r.stmts {
		if s.pool == pool {
			n++
		}
	}
	return n
}

// traceSignIn makes one warm sign-in (browserSignIn: proof, login/start, login/finish, /me,
// sign-out) across two replicas, each with the cell's budget, and returns its requests in
// order with the statements each sent. Statements of detached work are not counted.
func traceSignIn(t *testing.T) []*tracedRequest {
	t.Helper()
	pools := config.PostgresPoolConfig{MaxOpen: 9, AtomicOpen: 4}
	f := newPoWFixture(t, withSpray, func(c *config.Config) { c.Replicated, c.PostgresPools = true, pools })
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	upgradeFixturePassword(t, f.srv, f.user.Username, f.pass)
	for i := range 3 {
		if w := browserSignIn(t, f.srv, other, fmt.Sprintf("192.0.2.%d", 60+i), f.user.Username, f.pass); w != nil {
			t.Fatal("warm-up", w.Code, w.Body.String())
		}
	}
	var mu sync.Mutex
	var reqs []*tracedRequest
	var current *tracedRequest
	began := time.Now()
	for _, s := range []*Server{f.srv, other} {
		inner := s.httpServer.Handler
		s.httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req := &tracedRequest{route: r.Method + " " + r.URL.Path, start: time.Since(began)}
			mu.Lock()
			current = req
			reqs = append(reqs, req)
			mu.Unlock()
			inner.ServeHTTP(w, r)
			req.took = time.Since(began) - req.start
			mu.Lock()
			current = nil
			mu.Unlock()
		})
	}
	stop := pgdialect.TraceQueriesForTest(func(pool, sql string) func() {
		mu.Lock()
		req := current
		mu.Unlock()
		if req == nil || !inTracedHandler() {
			return func() {}
		}
		s := tracedStatement{pool: pool, sql: strings.Join(strings.Fields(sql), " "), at: callers(), start: time.Since(began)}
		return func() {
			s.took = time.Since(began) - s.start
			mu.Lock()
			req.stmts = append(req.stmts, s)
			mu.Unlock()
		}
	})
	w := browserSignIn(t, f.srv, other, "192.0.2.70", f.user.Username, f.pass)
	stop()
	if w != nil {
		t.Fatal("traced sign-in", w.Code, w.Body.String())
	}
	return reqs
}

// TestPostgresSignInTrace lists every statement of one warm sign-in by request, with its
// pool, its time and the store and handler lines that sent it, and how long each request
// held its admission slot. It measures; it does not pass or fail. KY_SIGNIN_TRACE=1 runs
// it; run it against a database with injected latency (tc netem) to see where a far
// replica waits.
func TestPostgresSignInTrace(t *testing.T) {
	if !store.OnPostgresTest() || os.Getenv("KY_SIGNIN_TRACE") == "" {
		t.Skip("set KY_SIGNIN_TRACE=1 with a PostgreSQL test database")
	}
	var total time.Duration
	trips := map[string]int{}
	reqs := traceSignIn(t)
	for _, r := range reqs {
		total += r.took
		t.Logf("%-40s slot held %6.1f ms, %d statements", r.route, ms(r.took), len(r.stmts))
		for _, s := range r.stmts {
			trips[s.pool]++
			sql := s.sql
			if len(sql) > 70 {
				sql = sql[:70] + "…"
			}
			t.Logf("    +%6.1f ms %6.1f ms %-6s %-60s %s", ms(s.start-r.start), ms(s.took), s.pool, s.at, sql)
		}
	}
	t.Logf("sign-in total: slot held %.1f ms over %d requests; statements by pool %v", ms(total), len(reqs), trips)
}

// Every round trip a request makes holds its admission slot and a pool connection; at a
// far replica's 3 ms each, Run 17 Part A's 40/s queued on them. A warm sign-in's /me and
// sign-out stay within these statements per pool (Run 17: /me 9 reads; sign-out 3 reads
// and 14 writer statements, all under its writer lock).
func TestPostgresSignInRoundTrips(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("PostgreSQL pools")
	}
	limits := map[string]map[string]int{
		"GET /api/auth/me":      {"read": maxMeReads, "write": 0},
		"POST /api/auth/logout": {"read": 1, "write": 8}, // begin, lock, user, deliveries, grants, session, audit, commit
	}
	seen := 0
	for _, r := range traceSignIn(t) {
		for pool, max := range limits[r.route] {
			if n := r.count(pool); n > max {
				t.Errorf("%s sent %d statements on the %s pool, want at most %d", r.route, n, pool, max)
			}
		}
		if limits[r.route] != nil {
			seen++
			if r.count("read") == 0 { // its session: a trace that sees nothing proves nothing
				t.Errorf("%s: no read statement traced", r.route)
			}
		}
	}
	if seen != len(limits) {
		t.Fatalf("traced %d of the %d requests", seen, len(limits))
	}
}

// inTracedHandler reports whether the caller runs on a request's own goroutine, the one
// withDeadline serves it on, not in detached work (goDB) or a background worker: those
// start on goroutines of their own. Requests are traced one at a time, so the request
// it serves is the current one.
func inTracedHandler() bool {
	pc := make([]uintptr, 256)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		fr, more := frames.Next()
		if strings.Contains(fr.Function, "/internal/api.withDeadline.func") {
			return true
		}
		if !more {
			return false
		}
	}
}

// callers names the store and handler lines (non-test) on the current stack.
func callers() string {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	var at []string
	for {
		fr, more := frames.Next()
		file := fr.File
		if i := strings.Index(file, "/internal/"); i >= 0 && !strings.HasSuffix(file, "_test.go") && !strings.Contains(file, "/pgdialect/") {
			name := fr.Function[strings.LastIndex(fr.Function, ".")+1:]
			at = append(at, fmt.Sprintf("%s:%d(%s)", file[i+len("/internal/"):], fr.Line, name))
			if len(at) == 3 {
				break
			}
		}
		if !more {
			break
		}
	}
	return strings.Join(at, " < ")
}
