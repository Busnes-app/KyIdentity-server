package api

import (
	"cmp"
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
	wait            time.Duration // how long a waiting request waits; 0: dbAdmissionWait
	rejected        atomic.Uint64
}

func newDBAdmission(maxOpen int) *dbAdmission {
	return newDBAdmissionWithQueue(maxOpen, maxOpen)
}

func newDBAdmissionWithQueue(activeCap, waitingCap int) *dbAdmission {
	if activeCap <= 0 {
		return nil
	}
	if waitingCap < 0 {
		waitingCap = 0
	}
	return &dbAdmission{active: make(chan struct{}, activeCap), waiting: make(chan struct{}, waitingCap)}
}

// powAdmissionLimits computes the separate /api/auth/pow admission capacities on PostgreSQL
// from the effective atomic pool size. Active handlers are capped at max(1, atomicOpen-1)
// so when atomicOpen >= 2 (enforced by config validation and NewServer), at least one atomic
// pool connection remains reserved for non-PoW authentication work (proof spends, MFA updates,
// leases). Overflow PoW requests sit in a separate bounded waiting queue without holding a
// database connection, scaling up to min(maxInflight/2, 64) when maxInflight > 0.
// It never returns zero capacities so PoW admission can never silently degrade to unbounded.
func powAdmissionLimits(atomicOpen, maxInflight int) (active, waiting int) {
	active = max(1, atomicOpen-1)
	waiting = active
	if maxInflight > 0 {
		waiting = max(waiting, min(maxInflight/2, 64))
	}
	return active, waiting
}

// newPurgeAdmission is the queue of the purge order route: one request signs, which takes
// about a second, two wait, and a further one is told to come back before it takes one of the
// slots that every other request needs.
func newPurgeAdmission() *dbAdmission {
	a := newDBAdmissionWithQueue(1, 2)
	a.wait = 10 * time.Second // below requestDeadline
	return a
}

func (a *dbAdmission) wrapPublic(pow, purge *dbAdmission, mux *http.ServeMux, next http.Handler) http.Handler {
	if a == nil && pow == nil && purge == nil {
		return next
	}
	limited := next
	if a != nil {
		limited = a.wrap(next)
	}
	powLimited := limited
	if pow != nil {
		powLimited = pow.wrap(next)
	}
	purgeLimited := purge.wrap(limited)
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
		case "POST " + purgeOrderPath:
			purgeLimited.ServeHTTP(w, r)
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
	deadline := time.Now().Add(cmp.Or(a.wait, dbAdmissionWait))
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
