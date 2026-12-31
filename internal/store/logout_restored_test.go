package store

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// wantRestored checks that every logout queued for the member says a restore ended the login, or
// that none does.
func (f *reasonFixture) wantRestored(want bool) {
	f.t.Helper()
	all, err := f.o.ListLogoutDeliveries(f.member.ID, 0)
	f.ok(err)
	all = slices.DeleteFunc(all, func(d LogoutDelivery) bool { return d.SID == "" })
	if len(all) == 0 {
		f.t.Fatal("no logouts")
	}
	for _, d := range all {
		if d.Restored != want {
			f.t.Fatalf("logout for %s (%s, %s): restored %v, want %v", d.ClientID, d.Status, d.Reason, d.Restored, want)
		}
	}
}

// restore leaves only the logouts of single logins (restore_logout_test.go has the others).
func (f *reasonFixture) restore() {
	f.t.Helper()
	_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
	f.ok(err)
	tenancyExec(f.t, f.s, `DELETE FROM logout_deliveries WHERE sid=''`)
}

// Both ways to restore mark the logouts of the logins they end, also when run again.
func TestARestoreMarksItsLogouts(t *testing.T) {
	t.Parallel()
	for name, restore := range map[string]func(f *reasonFixture, again bool) error{
		"kyidentity restore": func(f *reasonFixture, _ bool) error {
			_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			return err
		},
		"fence-restored-database": func(f *reasonFixture, again bool) error {
			_, err := f.s.FenceRestoredDatabase(fenceAudit(), again, false, true)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			for _, again := range []bool{false, true} {
				f.ok(restore(f, again))
				f.want("app", "queued:"+LogoutSignInAgain)
				f.want("other", "queued:"+LogoutSignInAgain)
				f.wantRestored(true)
			}
		})
	}
}

// A release from before the mark would leave it standing after a password change, so none may start
// on a database that can hold one.
func TestOlderReleasesRefuseADatabaseWithRestoredMarks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restored.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	all := migrations
	t.Cleanup(func() { migrations = all })
	i := slices.IndexFunc(all, func(m migration) bool { return m.version == restoredLogoutsVersion })
	if i < 0 {
		t.Fatal("no schema version for the mark")
	}
	migrations = all[:i]
	if old, err := New(path); err == nil || !strings.Contains(err.Error(), "knows only up to 82") {
		if old != nil {
			old.Close()
		}
		t.Fatalf("a build that knows version 82 opened the database: %v", err)
	}
}

// What was queued before the restore had another cause, and an organisation that is off is one too.
func TestARestoreLeavesEarlierLogoutsUnmarked(t *testing.T) {
	t.Parallel()
	for _, c := range rightsChanges {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			c.end(f)
			tenancyExec(t, f.s, `DELETE FROM sessions`) // only the logouts of before count
			f.restore()
			f.wantRestored(false)
		})
	}
	for name, end := range map[string]func(f *reasonFixture){
		"suspended": (*reasonFixture).suspend,
		"disabled":  (*reasonFixture).disable,
		"suspended, and the app knows": func(f *reasonFixture) {
			f.suspend()
			tenancyExec(f.t, f.s, `UPDATE logout_deliveries SET status='delivered'`)
		},
		"no reason": func(f *reasonFixture) {
			f.suspend()
			tenancyExec(f.t, f.s, `UPDATE logout_deliveries SET reason='',session_id=''`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			end(f)
			f.restore()
			f.wantRestored(false)
		})
	}
}

// Somebody whose own access ended before the restore, with their login still there, is revoked.
func TestARestoreNeverHidesARevocation(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	tenancyExec(t, f.s, `UPDATE users SET status='disabled' WHERE id='`+f.member.ID+`'`)
	f.restore()
	f.want("app", "queued:"+LogoutAccessRevoked)
	f.wantRestored(false)
}

// A later cause takes the mark away: whether the logout waits, was delivered, or is on its way.
func TestALaterCauseEndsTheRestoredMark(t *testing.T) {
	t.Parallel()
	type cause struct {
		name   string
		end    func(f *reasonFixture)
		reason string
	}
	causes := []cause{
		{"account disabled", (*reasonFixture).disable, LogoutAccessRevoked},
		{"sessions revoked", func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) }, LogoutAccessRevoked},
		{"access found over by the repair", func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id IN ('app','other')`)
			f.runExpiries()
		}, LogoutAccessRevoked},
		{"password changed", func(f *reasonFixture) { f.ok(f.changePassword()) }, LogoutSignInAgain},
		{"password reset by link", func(f *reasonFixture) { f.ok(f.resetPassword(false)) }, LogoutSignInAgain},
		{"factors reset", func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) }, LogoutSignInAgain},
		{"demoted", func(f *reasonFixture) { f.ok(f.setRole(f.s, "user")) }, LogoutSignInAgain},
	}
	for _, c := range causes {
		for _, state := range []string{"waiting", "delivered", "in flight"} {
			t.Run(c.name+", "+state, func(t *testing.T) {
				t.Parallel()
				f := newRightsFixture(t)
				f.restore()
				var flying *LogoutDelivery
				switch state {
				case "delivered":
					f.deliver()
					f.want("app", "delivered:"+LogoutSignInAgain)
				case "in flight":
					if flying = f.next(); flying == nil || !flying.Restored {
						t.Fatalf("claimed %+v", flying)
					}
				}
				c.end(f)
				if flying != nil { // the app took the token that still had the claim
					f.finish(flying, nil)
				}
				rows, err := f.o.ListLogoutDeliveries(f.member.ID, 0)
				f.ok(err)
				logins := 0
				for _, d := range rows {
					if d.Restored || d.Reason != c.reason || d.Status != "queued" {
						t.Errorf("%s: %s, %s, restored %v", d.ClientID, d.Status, d.Reason, d.Restored)
					}
					logins++
				}
				if logins < 2 {
					t.Fatalf("%d logouts", logins)
				}
			})
		}
	}
}

// A refused logout keeps the mark for every retry. The next login's own sign-out has none and
// leaves the old one's alone.
func TestTheRestoredMarkStaysWithItsLogin(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	f.restore()
	d := f.next()
	f.finish(d, errBusy)
	f.wantRestored(true)
	f.refused(d.ID, time.Hour)
	if again := f.next(); again == nil || !again.Restored {
		t.Fatalf("retry %+v", again)
	}
	session := f.signIn(f.member.ID)
	f.ok(f.o.SignOut(f.member.ID, session, nil))
	rows, err := f.o.ListLogoutDeliveries(f.member.ID, 0)
	f.ok(err)
	marked := 0
	for _, d := range rows {
		if d.Restored {
			marked++
		}
	}
	if len(rows) != 4 || marked != 2 {
		t.Fatalf("%d logouts, %d marked: %+v", len(rows), marked, rows)
	}
}

// A server that runs beside the restore may be of a release that doesn't know the mark. So there is
// none, and one that the backup already had goes too.
func TestNoRestoredMarkBesideOtherServers(t *testing.T) {
	t.Parallel()
	for name, restore := range map[string]func(f *reasonFixture) error{
		"start on PostgreSQL": func(f *reasonFixture) error {
			_, err := f.s.ApplyRestoredStateUnmarked(time.Now().UTC(), nil)
			return err
		},
		"fence-restored-database": func(f *reasonFixture) error {
			_, err := f.s.FenceRestoredDatabase(fenceAudit(), true, false, false)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			f.restore()
			f.deliver() // with the mark
			f.signIn(f.member.ID)
			f.ok(restore(f))
			f.wantRestored(false)
			rows, err := f.o.ListLogoutDeliveries(f.member.ID, 0)
			f.ok(err)
			for _, d := range rows {
				if d.Status != "queued" || d.Reason != LogoutSignInAgain {
					t.Errorf("%s: %s, %s", d.ClientID, d.Status, d.Reason)
				}
			}
			if len(rows) != 6 { // two logins and the whole person, at two apps
				t.Errorf("%d logouts, want 6", len(rows))
			}
		})
	}
}

// kyidentity restore into PostgreSQL marks its logouts only while no other session uses the
// database.
func TestPostgresRestoreMarksItsLogoutsOnlyAlone(t *testing.T) {
	requirePostgres(t)
	dir := t.TempDir()
	src := liteFixture(t, filepath.Join(dir, "capsule.db"))
	rawSQLite(t, src, `UPDATE users SET status='active'`, `UPDATE app_registry SET access_mode='all_active_users', enabled=1`, `UPDATE oauth_clients SET enabled=1`)
	url := testURL(t, filepath.Join(dir, "pg"))
	if _, err := ImportSQLite(url, src, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	pg := testPostgres(t, filepath.Join(dir, "pg"))
	if n := countRows(t, pg, `SELECT COUNT(*) FROM oidc_client_sessions`); n == 0 {
		t.Fatal("the fixture has no sign-in at an app")
	}
	count := importSessions
	t.Cleanup(func() { importSessions = count })
	real := 0
	for _, alone := range []bool{true, false} {
		importSessions = func(db rowsQuery, app string) ([]DatabaseSession, error) {
			n, err := count(db, app)
			if real = len(n); alone { // tests share one database, so there are always others
				n = nil
			}
			return n, err
		}
		event := &AuditEvent{ID: "restored", Action: "system.restored", Outcome: "success", CreatedAt: time.Now().UTC()}
		res, err := ImportSQLite(url, src, ImportOptions{Replace: true, Restored: event})
		if err != nil {
			t.Fatal(err)
		}
		if real == 0 || (res.OtherSessions == 0) != alone {
			t.Fatalf("alone %v: %d sessions counted, %d reported", alone, real, res.OtherSessions)
		}
		marked := countRows(t, pg, `SELECT COUNT(*) FROM logout_deliveries WHERE `+restoredLogoutSQL)
		plain := countRows(t, pg, `SELECT COUNT(*) FROM logout_deliveries WHERE session_id=''`)
		if alone && marked == 0 || !alone && (marked != 0 || plain == 0) {
			t.Fatalf("alone %v: %d logouts say restored, %d don't", alone, marked, plain)
		}
	}
}

// The count finds a session of any login and leaves out those that carry the caller's own name.
func TestAnyOtherSessions(t *testing.T) {
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	role := "server_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	tenancyExec(t, s, `CREATE ROLE `+role+` LOGIN PASSWORD 'x'`)
	t.Cleanup(func() { _, _ = s.db.Exec(`DROP ROLE ` + role) })
	u, err := url.Parse(os.Getenv("KYIDENTITY_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, "x")
	named, err := WithApplicationName(u.String(), role)
	if err != nil {
		t.Fatal(err)
	}
	server, err := sql.Open("kypg", named)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Ping(); err != nil {
		t.Fatal(err)
	}
	// Other tests' sessions come and go, so look only at this server's.
	if err := s.inTx(func(tx *sql.Tx) error {
		var seen, mine int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM (`+otherSessionsSQL+`) AS o(pid, login, app) WHERE app=?`, "another name", role).Scan(&seen); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT COUNT(*) FROM (`+otherSessionsSQL+`) AS o(pid, login, app) WHERE app=?`, role, role).Scan(&mine); err != nil {
			return err
		}
		if seen != 1 || mine != 0 {
			t.Errorf("another login's session counted %d times, under the caller's own name %d times", seen, mine)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ofRole := func(list []DatabaseSession, err error) (found []DatabaseSession) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range list {
			if d.App == role {
				found = append(found, d)
			}
		}
		return found
	}
	for _, found := range [][]DatabaseSession{ofRole(s.AnyOtherSessions("another name")), ofRole(SessionsOn(os.Getenv("KYIDENTITY_TEST_DATABASE_URL"), "another name"))} {
		if len(found) != 1 || found[0].PID == 0 || found[0].Login != role {
			t.Fatalf("the session isn't named: %v", found)
		}
	}
	if found := ofRole(SessionsOn(os.Getenv("KYIDENTITY_TEST_DATABASE_URL"), role)); len(found) != 0 {
		t.Fatalf("the caller's own sessions are named: %v", found)
	}
	// The other way round: a login without any privilege sees a session of a login above it, whose
	// state PostgreSQL hides from it.
	app := "above_" + role[:12]
	if u, err = url.Parse(os.Getenv("KYIDENTITY_TEST_DATABASE_URL")); err != nil {
		t.Fatal(err)
	}
	if named, err = WithApplicationName(u.String(), app); err != nil {
		t.Fatal(err)
	}
	above, err := sql.Open("kypg", named)
	if err != nil {
		t.Fatal(err)
	}
	defer above.Close()
	if err := above.Ping(); err != nil {
		t.Fatal(err)
	}
	var super, seen bool
	var hidden int
	if err := server.QueryRow(`SELECT rolsuper OR pg_has_role(oid, 'pg_read_all_stats', 'MEMBER') FROM pg_roles WHERE rolname=current_user`).Scan(&super); err != nil || super {
		t.Fatalf("the login has privileges: %v, %v", super, err)
	}
	if err := server.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE application_name=? AND backend_type IS NULL AND state IS NULL`, app).Scan(&hidden); err != nil || hidden != 1 {
		t.Fatalf("%d sessions with a hidden state, %v", hidden, err)
	}
	if err := server.QueryRow(`SELECT EXISTS (SELECT 1 FROM (`+otherSessionsSQL+`) AS o(pid, login, app) WHERE app=?)`, role, app).Scan(&seen); err != nil || !seen {
		t.Fatalf("a login without privileges misses the session: %v", err)
	}
}

// A second fence finds no session left to end, so it can't add the mark that the first one left out.
func TestASecondFenceDoesNotAddTheRestoredMark(t *testing.T) {
	f := newReasonFixture(t)
	fence := func(again, alone bool) {
		t.Helper()
		if _, err := f.s.FenceRestoredDatabase(&AuditEvent{ID: uuid.NewString(), ActorID: "test", Action: "system.restored", Outcome: "success", CreatedAt: time.Now().UTC()}, again, false, alone); err != nil {
			t.Fatal(err)
		}
	}
	fence(false, false)
	f.wantRestored(false)
	fence(true, true)
	f.wantRestored(false)
}
