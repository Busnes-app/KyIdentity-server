package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// wantRestored checks that every logout queued for the member says a restore ended the login, or
// that none does.
func (f *reasonFixture) wantRestored(want bool) {
	f.t.Helper()
	all, err := f.o.ListLogoutDeliveries(f.member.ID, 0)
	f.ok(err)
	if len(all) == 0 {
		f.t.Fatal("no logouts")
	}
	for _, d := range all {
		if d.Restored != want {
			f.t.Fatalf("logout for %s (%s, %s): restored %v, want %v", d.ClientID, d.Status, d.Reason, d.Restored, want)
		}
	}
}

func (f *reasonFixture) restore() {
	f.t.Helper()
	_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
	f.ok(err)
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
			_, err := f.s.FenceRestoredDatabase(fenceAudit(), again, false)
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
