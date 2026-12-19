package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// Every name login/start answers does the same work before the answer: the same reads and
// the same writes, and none of them an audit row. A refused start's audit row is recorded by
// the handle sweep once the handle is spent or has expired, with the start's time and the
// content it always had.
func TestLoginStartDoesTheSameWorkForEveryName(t *testing.T) {
	t.Parallel()
	for _, legacyOpen := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy window closed", true: "legacy window open"}[legacyOpen], func(t *testing.T) {
			t.Parallel()
			srv, db, _, _, _, cleanup := setupTestServer(t)
			defer cleanup()
			if legacyOpen {
				srv.SetLegacyWindow(time.Now().Add(time.Hour))
			}
			const ip = "192.0.2.77"
			newAccount := func(status string, pending bool) *store.User {
				u := &store.User{ID: uuid.NewString(), Username: "work-" + uuid.NewString()[:8], DisplayName: "W", Email: uuid.NewString()[:8] + "@work.test", Role: "user", Status: status, Pending: pending}
				if err := db.DefaultOrg().CreateUser(u); err != nil {
					t.Fatal(err)
				}
				registerFixturePassword(t, srv, u.ID, "correct-horse-battery")
				return u
			}
			member, disabled, pending, locked := newAccount("active", false), newAccount("disabled", false), newAccount("disabled", true), newAccount("active", false)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.RemoteAddr = ip + ":1234"
			for range store.MaxFailedLogins {
				if _, err := db.RecordFailedLogin(locked.ID, srv.middleware.rateLimitIP(req)); err != nil {
					t.Fatal(err)
				}
			}
			names := []struct {
				kind, name, actor, outcome, reason string
			}{
				{"member", member.Username, "", "", ""},
				{"unknown", "nobody-" + uuid.NewString()[:8], "", "failure", "user_not_found"},
				{"disabled", disabled.Username, disabled.ID, "denied", "user_disabled"},
				{"pending", pending.Username, pending.ID, "denied", "user_pending"},
				{"locked", locked.Username, locked.ID, "denied", "account_locked"},
			}
			// Warm every statement once, so the count below is of this request alone.
			for _, n := range names {
				workStart(t, srv, ip, n.name)
			}
			reads, err := db.CountReadsForTest()
			if err != nil {
				t.Fatal(err)
			}
			writes, err := db.CountWritesForTest()
			if err != nil {
				t.Fatal(err)
			}
			type work struct{ reads, writes, audits int64 }
			var want work
			handles := map[string]string{}
			for i, n := range names {
				audits := auditCount(t, srv)
				r0, w0 := reads(), writes()
				handles[n.kind] = workStart(t, srv, ip, n.name)
				got := work{reads() - r0, writes() - w0, auditCount(t, srv) - audits}
				t.Logf("%s: %d reads, %d writes, %d audit rows before the answer", n.kind, got.reads, got.writes, got.audits)
				if got.audits != 0 {
					t.Fatalf("%s: login/start wrote %d audit rows before its answer, want none", n.kind, got.audits)
				}
				if i == 0 {
					want = got
				} else if got != want {
					t.Fatalf("%s: login/start did %+v, the member's start %+v", n.kind, got, want)
				}
			}
			if want.writes != 3 && want.writes != 2 { // SQLite: reserve, count, handle; Postgres: reservation, handle
				t.Fatalf("a start made %d writes, want the reservation and the handle", want.writes)
			}

			// Finish the member's and the disabled account's starts with a wrong password; leave
			// the rest to expire. Nothing is recorded for a refused start until the sweep.
			for _, kind := range []string{"member", "disabled"} {
				w := anonPostFrom(t, srv, ip, "/api/auth/opaque/login/finish", map[string]string{"handle": handles[kind], "ke3": opaqueB64.EncodeToString(make([]byte, 64))})
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("%s finish: %d %s", kind, w.Code, w.Body.String())
				}
			}
			for _, n := range names[1:] {
				if c := refusedStartRows(t, srv, n.actor, n.reason); c != 0 {
					t.Fatalf("%s: %d start rows before the sweep", n.kind, c)
				}
			}
			srv.refreshSpray(time.Now()) // the spent handles
			if c := refusedStartRows(t, srv, disabled.ID, "user_disabled"); c != 1 {
				t.Fatalf("finished refused start: %d rows after the sweep, want 1", c)
			}
			recorded, err := db.SweepOpaqueLogins(t.Context(), time.Now().Add(2*opaqueLoginTTL), time.Now().Add(-time.Hour)) // the expired ones
			if err != nil {
				t.Fatal(err)
			}
			// The four refused warm-up starts and the measured unknown, pending and locked ones.
			if len(recorded) != 7 {
				t.Fatalf("the expiry sweep recorded %d rows, want 7", len(recorded))
			}
			for _, n := range names[1:] {
				// Warm-up starts are swept too: one row for each start of that name.
				if c := refusedStartRows(t, srv, n.actor, n.reason); c != 2 {
					t.Fatalf("%s: %d start rows, want 2 (warm-up and measured)", n.kind, c)
				}
				var outcome, ipStored, at string
				if err := workDB(t, srv).QueryRow(`SELECT outcome, ip_address, created_at FROM audit_events WHERE action='auth.login' AND actor_id=? AND details_json LIKE ? ORDER BY created_at DESC LIMIT 1`,
					n.actor, `%"`+n.reason+`"%`).Scan(&outcome, &ipStored, &at); err != nil {
					t.Fatal(err)
				}
				if outcome != n.outcome || !store.IsIPHashToken(ipStored) || strings.Contains(ipStored, ip) {
					t.Fatalf("%s: row outcome %q ip %q, want %q and a keyed hash", n.kind, outcome, ipStored, n.outcome)
				}
			}
			var memberRows int
			if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM audit_events WHERE (actor_id=? AND details_json NOT LIKE '%invalid_password%') OR details_json LIKE '%"reason":""%'`, member.ID).Scan(&memberRows); err != nil || memberRows != 0 {
				t.Fatalf("the member's starts left %d audit rows besides its finish's (%v), want none", memberRows, err)
			}
			var left int
			if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM opaque_logins`).Scan(&left); err != nil || left != 0 {
				t.Fatalf("%d handles left after the sweeps (%v)", left, err)
			}
		})
	}
}

func workStart(t *testing.T, srv *Server, ip, name string) string {
	t.Helper()
	ke1 := timingKE1s(t, 1)[0]
	body, _ := json.Marshal(map[string]string{"username": name, "ke1": opaqueB64.EncodeToString(ke1)})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/opaque/login/start", bytes.NewReader(body))
	req.RemoteAddr = ip + ":1234"
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: "work-csrf"})
	req.Header.Set("X-CSRF-Token", "work-csrf")
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login/start for %q: %d %s", name, w.Code, w.Body.String())
	}
	var out struct{ Handle string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Handle == "" {
		t.Fatalf("login/start answer: %v %s", err, w.Body.String())
	}
	return out.Handle
}

func auditCount(t *testing.T, srv *Server) int64 {
	t.Helper()
	var n int64
	if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// refusedStartRows counts login/start refusal rows for actor ("" for an unknown name) with
// reason.
func refusedStartRows(t *testing.T, srv *Server, actor, reason string) int {
	t.Helper()
	var n int
	if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='auth.login' AND actor_id=? AND details_json LIKE ?`,
		actor, `%"`+reason+`"%`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// workDB is one raw handle on srv's database for the test, closed with it.
func workDB(t *testing.T, srv *Server) *sql.DB {
	t.Helper()
	if db, ok := workDBs.Load(srv); ok {
		return db.(*sql.DB)
	}
	db, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if prior, loaded := workDBs.LoadOrStore(srv, db); loaded {
		_ = db.Close()
		return prior.(*sql.DB)
	}
	t.Cleanup(func() { workDBs.Delete(srv); _ = db.Close() })
	return db
}

var workDBs gosync.Map
