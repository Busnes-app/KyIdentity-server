package api

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"
)

const dbAdmissionWait = time.Second

// dbAdmission bounds the requests that can reach the pools, as well as the queue
// in front of them. Both listeners share it because they share the pools.
type dbAdmission struct {
	active, waiting chan struct{}
	rejected        atomic.Uint64
}

func newDBAdmission(maxOpen int) *dbAdmission {
	if maxOpen == 0 {
		return nil
	}
	return &dbAdmission{active: make(chan struct{}, maxOpen), waiting: make(chan struct{}, maxOpen)}
}

// powAdmissionLimit computes the separate /api/auth/pow admission capacity on PostgreSQL.
// When MaxInflightRequests is unset (e.g. unit tests bounding by raw pool size), it leaves
// one atomic connection outside the PoW queue. When MaxInflightRequests is set, it scales
// up to half the inflight budget (capped at 64) so login bursts do not drop on /api/auth/pow.
func powAdmissionLimit(atomicOpen, maxInflight int) int {
	if atomicOpen <= 1 {
		return 0
	}
	limit := atomicOpen - 1
	if maxInflight > 0 {
		limit = max(limit, min(maxInflight/2, 64))
	}
	return limit
}

func (a *dbAdmission) wrapPublic(pow *dbAdmission, mux *http.ServeMux, next http.Handler) http.Handler {
	if a == nil {
		return next
	}
	limited := a.wrap(next)
	powLimited := limited
	if pow != nil {
		powLimited = pow.wrap(next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Match the registered route, not a path prefix: a more specific handler can use the DB.
		_, pattern := mux.Handler(r)
		switch pattern {
		case "GET /livez", "GET /readyz", "GET /healthz",
			"GET /.well-known/openid-configuration", "GET /.well-known/jwks.json", "GET /api/auth/csrf",
			"GET /", "GET /css/", "GET /fonts/", "GET /favicon.svg", "GET /favicon.ico":
			next.ServeHTTP(w, r)
		case "GET /api/auth/pow":
			powLimited.ServeHTTP(w, r)
		default:
			limited.ServeHTTP(w, r)
		}
	})
}

func (a *dbAdmission) wrap(next http.Handler) http.Handler {
	if a == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.acquire(r) {
			if r.Context().Err() == nil {
				a.rejected.Add(1)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "1")
				writeAPIError(w, http.StatusServiceUnavailable, "database_busy", "The server is busy. Try again shortly.")
			}
			return
		}
		// This runs inside the request deadline: keep the slot until the handler exits,
		// even if the client has already received a timeout.
		permit := &dbPermit{active: a.active}
		permit.refs.Store(1)
		defer permit.release()
		if r.Context().Err() == nil {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), dbPermitKey{}, permit)))
		}
	})
}

func (a *dbAdmission) acquire(r *http.Request) bool {
	select {
	case a.active <- struct{}{}:
		return true
	default:
	}
	select {
	case a.waiting <- struct{}{}:
		defer func() { <-a.waiting }()
	default:
		return false
	}
	deadline := time.Now().Add(dbAdmissionWait)
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case a.active <- struct{}{}:
		if time.Now().Before(deadline) {
			return true
		}
		<-a.active
		return false
	case <-timer.C:
		return false
	case <-r.Context().Done():
		return false
	}
}

// A permit stays checked out until the request and any detached database work finish.
type dbPermit struct {
	active chan struct{}
	refs   atomic.Int64
}

type dbPermitKey struct{}

func (p *dbPermit) release() {
	if p.refs.Add(-1) == 0 {
		<-p.active
	}
}

func goDB(ctx context.Context, work func()) {
	permit, _ := ctx.Value(dbPermitKey{}).(*dbPermit)
	if permit != nil {
		permit.refs.Add(1)
	}
	go func() {
		if permit != nil {
			defer permit.release()
		}
		work()
	}()
}
