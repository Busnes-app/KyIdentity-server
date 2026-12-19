package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// workKind is one kind of name login/start answers. reason is "" for a name that may prove
// a password (its start writes no row; its finish does).
type workKind struct{ kind, name, actor, outcome, reason string }

const workIP = "192.0.2.77"

// workFixture is a server holding one account of every kind login/start tells apart inside:
// a member, an account still on its legacy password, a disabled, a pending and a locked one,
// plus a name nobody holds. With legacyOpen the legacy window is open and keyed.
func workFixture(t *testing.T, legacyOpen bool) (*Server, *store.Store, []workKind) {
	t.Helper()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	t.Cleanup(cleanup)
	newAccount := func(status string, pending bool) *store.User {
		u := &store.User{ID: uuid.NewString(), Username: "work-" + uuid.NewString()[:8], DisplayName: "W", Email: uuid.NewString()[:8] + "@work.test", Role: "user", Status: status, Pending: pending}
		if err := db.DefaultOrg().CreateUser(u); err != nil {
			t.Fatal(err)
		}
		registerFixturePassword(t, srv, u.ID, "correct-horse-battery")
		return u
	}
	member, disabled, pending, locked := newAccount("active", false), newAccount("disabled", false), newAccount("disabled", true), newAccount("active", false)
	legacy := newUser(t, db, "user") // a password hash and no OPAQUE record
	if legacyOpen {
		openLegacyWindow(t, srv)
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = workIP + ":1234"
	for range store.MaxFailedLogins {
		if _, err := db.RecordFailedLogin(locked.ID, srv.middleware.rateLimitIP(req)); err != nil {
			t.Fatal(err)
		}
	}
	return srv, db, []workKind{
		{"member", member.Username, member.ID, "", ""},
		{"legacy", legacy.Username, legacy.ID, "", ""},
		{"unknown", "nobody-" + uuid.NewString()[:8], "", "failure", "user_not_found"},
		{"disabled", disabled.Username, disabled.ID, "denied", "user_disabled"},
		{"pending", pending.Username, pending.ID, "denied", "user_pending"},
		{"locked", locked.Username, locked.ID, "denied", "account_locked"},
	}
}

type startWork struct{ reads, writes, audits int64 }

// measureStart runs one login/start for name and counts the pool acquisitions and audit rows
// it made before its answer, and returns the answer.
func measureStart(t *testing.T, srv *Server, db *store.Store, name string) (startWork, *httptest.ResponseRecorder) {
	t.Helper()
	reads, err := db.CountReadsForTest()
	if err != nil {
		t.Fatal(err)
	}
	writes, err := db.CountWritesForTest()
	if err != nil {
		t.Fatal(err)
	}
	audits := auditCount(t, srv)
	r0, w0 := reads(), writes()
	w := postStart(t, srv, workIP, name)
	return startWork{reads() - r0, writes() - w0, auditCount(t, srv) - audits}, w
}

// Every name login/start answers does the same work before the answer: the same reads and
// the same writes, and none of them an audit row. A refused start's audit row is recorded by
// the handle sweep once the handle is spent or has expired, with the start's time and the
// content it always had.
func TestLoginStartDoesTheSameWorkForEveryName(t *testing.T) {
	t.Parallel()
	for _, legacyOpen := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy window closed", true: "legacy window open"}[legacyOpen], func(t *testing.T) {
			t.Parallel()
			srv, db, names := workFixture(t, legacyOpen)
			// Warm every statement once, so the count below is of this request alone.
			for _, n := range names {
				workStart(t, srv, workIP, n.name)
			}
			var want startWork
			handles := map[string]string{}
			for i, n := range names {
				got, w := measureStart(t, srv, db, n.name)
				handles[n.kind] = startHandle(t, w)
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
				w := anonPostFrom(t, srv, workIP, "/api/auth/opaque/login/finish", map[string]string{"handle": handles[kind], "ke3": opaqueB64.EncodeToString(make([]byte, 64))})
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("%s finish: %d %s", kind, w.Code, w.Body.String())
				}
			}
			refused := 0
			for _, n := range names {
				if n.reason == "" {
					continue
				}
				refused++
				if c := refusedStartRows(t, srv, n.actor, n.reason); c != 0 {
					t.Fatalf("%s: %d start rows before the sweep", n.kind, c)
				}
			}
			srv.refreshSpray(time.Now()) // the spent handles
			if c := refusedStartRows(t, srv, names[3].actor, "user_disabled"); c != 1 {
				t.Fatalf("finished refused start: %d rows after the sweep, want 1", c)
			}
			recorded, _, err := db.SweepOpaqueLogins(t.Context(), time.Now().Add(2*opaqueLoginTTL), time.Now().Add(-time.Hour)) // the expired ones
			if err != nil {
				t.Fatal(err)
			}
			// Every refused warm-up start and every measured one but the finished disabled one.
			if want := 2*refused - 1; len(recorded) != want {
				t.Fatalf("the expiry sweep recorded %d rows, want %d", len(recorded), want)
			}
			for _, n := range names {
				if n.reason == "" {
					// A name that may prove a password leaves no start row: only its finish writes.
					var rows int
					if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM audit_events WHERE actor_id=? AND details_json NOT LIKE '%invalid_password%'`, n.actor).Scan(&rows); err != nil || rows != 0 {
						t.Fatalf("%s: its starts left %d audit rows besides its finish's (%v), want none", n.kind, rows, err)
					}
					continue
				}
				// Warm-up starts are swept too: one row for each start of that name.
				if c := refusedStartRows(t, srv, n.actor, n.reason); c != 2 {
					t.Fatalf("%s: %d start rows, want 2 (warm-up and measured)", n.kind, c)
				}
				var outcome, ipStored string
				if err := workDB(t, srv).QueryRow(`SELECT outcome, ip_address FROM audit_events WHERE action='auth.login' AND actor_id=? AND details_json LIKE ? ORDER BY created_at DESC LIMIT 1`,
					n.actor, `%"`+n.reason+`"%`).Scan(&outcome, &ipStored); err != nil {
					t.Fatal(err)
				}
				if outcome != n.outcome || !store.IsIPHashToken(ipStored) || strings.Contains(ipStored, workIP) {
					t.Fatalf("%s: row outcome %q ip %q, want %q and a keyed hash", n.kind, outcome, ipStored, n.outcome)
				}
			}
			var empty int
			if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%"reason":""%'`).Scan(&empty); err != nil || empty != 0 {
				t.Fatalf("%d rows with an empty reason (%v)", empty, err)
			}
			var left int
			if err := workDB(t, srv).QueryRow(`SELECT COUNT(*) FROM opaque_logins`).Scan(&left); err != nil || left != 0 {
				t.Fatalf("%d handles left after the sweeps (%v)", left, err)
			}
		})
	}
}

// The first login/start a freshly opened server answers does the same work for every name:
// nothing a later start reuses is set up by one kind of name and not another.
func TestLoginStartFirstRequestDoesTheSameWork(t *testing.T) {
	t.Parallel()
	for _, legacyOpen := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy window closed", true: "legacy window open"}[legacyOpen], func(t *testing.T) {
			t.Parallel()
			_, _, kinds := workFixture(t, legacyOpen) // only for the list of kinds
			var want startWork
			for i, k := range kinds {
				srv, db, names := workFixture(t, legacyOpen)
				got, w := measureStart(t, srv, db, names[i].name)
				startHandle(t, w)
				t.Logf("%s, first start: %+v", k.kind, got)
				if got.audits != 0 {
					t.Fatalf("%s: the first start wrote %d audit rows before its answer", k.kind, got.audits)
				}
				if i == 0 {
					want = got
				} else if got != want {
					t.Fatalf("%s: the first start did %+v, a member's first start %+v", k.kind, got, want)
				}
			}
		})
	}
}

// A start the database fails answers the same for every name, after the same statements, and
// a refused start whose handle could not be stored still gets its audit row, after the answer.
func TestLoginStartFailsAlikeForEveryName(t *testing.T) {
	t.Parallel()
	srv, db, names := workFixture(t, true)
	for _, n := range names {
		workStart(t, srv, workIP, n.name)
	}
	var held []func()
	srv.auth.later = func(f func()) { held = append(held, f) }
	for _, stage := range []struct {
		name   string
		tables []string
	}{
		{"reservation", []string{"login_failures", "login_decoys"}},
		{"handle", []string{"opaque_logins"}},
	} {
		t.Run(stage.name, func(t *testing.T) {
			failWrites(t, srv, stage.tables...)
			defer failWrites(t, srv)
			var want startWork
			var wantAnswer string
			for i, n := range names {
				before := len(held)
				got, w := measureStart(t, srv, db, n.name)
				answer := fmt.Sprintf("%d %s", w.Code, w.Body.String())
				t.Logf("%s: %+v, %s", n.kind, got, answer)
				if w.Code != http.StatusInternalServerError || got.audits != 0 {
					t.Fatalf("%s: %s and %d audit rows before the answer, want a 500 and none", n.kind, answer, got.audits)
				}
				if i == 0 {
					want, wantAnswer = got, answer
				} else if got != want || answer != wantAnswer {
					t.Fatalf("%s: %+v answering %s, the member's %+v answering %s", n.kind, got, answer, want, wantAnswer)
				}
				// Only a refused start whose handle was not stored owes a row afterwards.
				owed := 0
				if stage.name == "handle" && n.reason != "" {
					owed = 1
				}
				if len(held)-before != owed {
					t.Fatalf("%s: %d rows left for after the answer, want %d", n.kind, len(held)-before, owed)
				}
			}
		})
	}
	before := map[string]int{}
	for _, n := range names {
		if n.reason != "" {
			before[n.kind] = refusedStartRows(t, srv, n.actor, n.reason)
		}
	}
	for _, f := range held {
		f()
	}
	for _, n := range names {
		if n.reason != "" {
			if got := refusedStartRows(t, srv, n.actor, n.reason); got != before[n.kind]+1 {
				t.Fatalf("%s: %d rows after the answer, want %d", n.kind, got, before[n.kind]+1)
			}
		}
	}
}

// A sweep that fails leaves the refused starts' rows in their handles and the lag climbing,
// visible in the metric; the next pass writes each row once and the lag drops back.
func TestLoginAuditSweepLagIsVisible(t *testing.T) {
	t.Parallel()
	srv, _, names := workFixture(t, false)
	unknown := names[2]
	workStart(t, srv, workIP, unknown.name)
	metric := func() string {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/metrics", nil)
		w := httptest.NewRecorder()
		srv.DBMetrics().ServeHTTP(w, req)
		for _, line := range strings.Split(w.Body.String(), "\n") {
			if strings.HasPrefix(line, "kyidentity_login_audit_sweep_lag_seconds ") {
				return line
			}
		}
		t.Fatalf("no sweep lag metric in %s", w.Body.String())
		return ""
	}
	start := time.Now()
	srv.sweptAt.Store(start.Add(-time.Minute).UnixNano())
	failWrites(t, srv, "audit_events")
	srv.refreshSpray(start.Add(2 * opaqueLoginTTL)) // the handle has expired; its row cannot be written
	if lag := srv.sweepLag(start); lag < time.Minute {
		t.Fatalf("lag after a failed sweep %s, want at least a minute", lag)
	}
	if m := metric(); m == "kyidentity_login_audit_sweep_lag_seconds 0" {
		t.Fatalf("the metric hides the backlog: %s", m)
	}
	if n := refusedStartRows(t, srv, "", unknown.reason); n != 0 {
		t.Fatalf("%d rows written by a failed sweep", n)
	}
	failWrites(t, srv)
	srv.refreshSpray(start.Add(2 * opaqueLoginTTL))
	if lag := srv.sweepLag(start.Add(2 * opaqueLoginTTL)); lag != 0 {
		t.Fatalf("lag after the sweep recovered: %s", lag)
	}
	if n := refusedStartRows(t, srv, "", unknown.reason); n != 1 {
		t.Fatalf("%d rows after the recovered sweep, want 1", n)
	}
}

// failWrites makes inserts and updates on tables fail; with no tables it removes what an
// earlier call installed.
func failWrites(t *testing.T, srv *Server, tables ...string) {
	t.Helper()
	db := workDB(t, srv)
	pg := store.OnPostgresTest()
	var stmts []string
	if len(tables) == 0 {
		for _, table := range []string{"login_failures", "login_decoys", "opaque_logins", "audit_events"} {
			if pg {
				stmts = append(stmts, `DROP TRIGGER IF EXISTS test_fail_`+table+` ON `+table)
			} else {
				stmts = append(stmts, `DROP TRIGGER IF EXISTS test_fail_`+table+`_insert`, `DROP TRIGGER IF EXISTS test_fail_`+table+`_update`)
			}
		}
	} else if pg {
		stmts = append(stmts, `CREATE OR REPLACE FUNCTION test_fail_write() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$ LANGUAGE plpgsql`)
	}
	for _, table := range tables {
		if pg {
			stmts = append(stmts, `CREATE TRIGGER test_fail_`+table+` BEFORE INSERT OR UPDATE ON `+table+` FOR EACH ROW EXECUTE FUNCTION test_fail_write()`)
		} else {
			for _, op := range []string{"insert", "update"} {
				stmts = append(stmts, `CREATE TRIGGER test_fail_`+table+`_`+op+` BEFORE `+strings.ToUpper(op)+` ON `+table+` BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
			}
		}
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
}

func workStart(t *testing.T, srv *Server, ip, name string) string {
	t.Helper()
	return startHandle(t, postStart(t, srv, ip, name))
}

func postStart(t *testing.T, srv *Server, ip, name string) *httptest.ResponseRecorder {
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
	return w
}

func startHandle(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("login/start: %d %s", w.Code, w.Body.String())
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
