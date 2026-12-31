package api

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// DBMetrics is for the opt-in loopback listener, not either application router.
func (s *Server) DBMetrics() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if (err != nil || host != "127.0.0.1") && r.Host != "127.0.0.1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		stats := s.store.PostgresPoolStats()
		acquired := pgdialect.Acquisitions()
		for _, pool := range []string{"read", "write", "atomic"} {
			p, ok := stats[pool]
			if !ok {
				continue
			}
			fmt.Fprintf(w, "kyidentity_db_pool_max_open{pool=%q} %d\n", pool, p.MaxOpenConnections)
			fmt.Fprintf(w, "kyidentity_db_pool_open{pool=%q} %d\n", pool, p.OpenConnections)
			fmt.Fprintf(w, "kyidentity_db_pool_in_use{pool=%q} %d\n", pool, p.InUse)
			fmt.Fprintf(w, "kyidentity_db_pool_idle{pool=%q} %d\n", pool, p.Idle)
			fmt.Fprintf(w, "kyidentity_db_pool_acquisitions_total{pool=%q} %d\n", pool, acquired[pool])
			fmt.Fprintf(w, "kyidentity_db_pool_wait_total{pool=%q} %d\n", pool, p.WaitCount)
			fmt.Fprintf(w, "kyidentity_db_pool_wait_seconds_total{pool=%q} %g\n", pool, p.WaitDuration.Seconds())
			fmt.Fprintf(w, "kyidentity_db_pool_closed_total{pool=%q,reason=\"max_idle\"} %d\n", pool, p.MaxIdleClosed)
			fmt.Fprintf(w, "kyidentity_db_pool_closed_total{pool=%q,reason=\"idle_time\"} %d\n", pool, p.MaxIdleTimeClosed)
			fmt.Fprintf(w, "kyidentity_db_pool_closed_total{pool=%q,reason=\"lifetime\"} %d\n", pool, p.MaxLifetimeClosed)
		}
		if len(stats) != 0 {
			fmt.Fprintf(w, "kyidentity_db_writer_uses_total %d\n", pgdialect.WriterUses())
			for _, lock := range pgdialect.LockWaitStats() {
				fmt.Fprintf(w, "kyidentity_db_writer_lock_attempts_total{caller=%q,scope=%q} %d\n", lock.Caller, lock.Scope, lock.Attempts)
				fmt.Fprintf(w, "kyidentity_db_writer_lock_seconds_total{caller=%q,scope=%q} %g\n", lock.Caller, lock.Scope, lock.Seconds)
			}
		}
		// Operator tasks (refused removals); alert on > 0. A count only, no labels.
		if n, err := s.store.CountRefusedRemovals(); err == nil {
			fmt.Fprintf(w, "kyidentity_directory_refused_removals %d\n", n)
		}
		// When removals were last repeated to each connector (resync-system --removed-only), by its
		// opaque ID; alert once it is hours old. A run that was skipped or blocked, or that
		// found an earlier repeat unanswered, does not count.
		if times, err := s.store.RemovalReplayTimes(); err == nil {
			for _, id := range slices.Sorted(maps.Keys(times)) {
				fmt.Fprintf(w, "kyidentity_directory_removals_repeated_timestamp_seconds{system=%q} %d\n", id, times[id])
			}
		}
		// Accounts that get alert mail right now; alert on 0. A count only.
		if n, err := s.store.AlertRecipientCount(); err == nil {
			fmt.Fprintf(w, "kyidentity_alert_recipients %d\n", n)
		}
		// What became of the mail of the last 24 hours, and whether this replica can look it up.
		if s.mailChecks != nil {
			s.mailChecks.writeMetrics(w)
		}
		s.writeMailRoute(w)
		// Time since this replica's handle sweep last caught up: refused sign-in starts' audit
		// rows wait at most opaqueLoginTTL plus this. Alert well above the 5 s pass.
		fmt.Fprintf(w, "kyidentity_login_audit_sweep_lag_seconds %g\n", s.sweepLag(time.Now()).Seconds())
		// Answers of the routes that take a name, and how many took longer than the minimum time.
		fmt.Fprintf(w, "kyidentity_name_answers_total %d\n", s.answers.Load())
		fmt.Fprintf(w, "kyidentity_name_answers_late_total %d\n", s.lateAnswers.Load())
		// Bodies refused for want of a place, and bodies that did not arrive in time.
		fmt.Fprintf(w, "kyidentity_request_bodies_refused_total %d\n", s.bodies.refused.Load()+s.largeBodies.refused.Load()+s.largeWork.rejected.Load())
		fmt.Fprintf(w, "kyidentity_request_bodies_late_total %d\n", s.bodies.late.Load()+s.largeBodies.late.Load())
		if s.pow != nil {
			s.pow.WriteMetrics(w)
		}
		var rejected uint64
		if a := s.admission; a != nil {
			fmt.Fprintf(w, "kyidentity_db_admission_active %d\n", len(a.active))
			fmt.Fprintf(w, "kyidentity_db_admission_waiting %d\n", len(a.waiting))
			rejected += a.rejected.Load()
		}
		if p := s.powAdmission; p != nil {
			rejected += p.rejected.Load()
			fmt.Fprintf(w, "kyidentity_db_pow_admission_active %d\n", len(p.active))
			fmt.Fprintf(w, "kyidentity_db_pow_admission_waiting %d\n", len(p.waiting))
			fmt.Fprintf(w, "kyidentity_db_pow_admission_rejected_total %d\n", p.rejected.Load())
		}
		if s.admission != nil || s.powAdmission != nil {
			fmt.Fprintf(w, "kyidentity_db_admission_rejected_total %d\n", rejected)
		}
	})
	return mux
}
