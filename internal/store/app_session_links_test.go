package store

import (
	"database/sql"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// purgeBrowserSessions ages every browser session past its expiry and runs the cleanup, as
// a day passing does.
func purgeBrowserSessions(t *testing.T, s *Store, ids ...string) {
	t.Helper()
	for _, id := range ids {
		mustExec(t, s, `UPDATE sessions SET expires_at=? WHERE id=?`, time.Now().UTC().Add(-time.Minute), id)
	}
	if err := s.CleanupExpiredSessions(); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if n := count(t, s, `SELECT COUNT(*) FROM sessions WHERE id=?`, id); n != 0 {
			t.Fatalf("session %s survived the cleanup", id)
		}
	}
}

// queuedSIDs is every login's queued logout as "client:sid", without the markers.
func queuedSIDs(t *testing.T, s *Store) []string {
	t.Helper()
	out, err := scanStrings(s.db.Query(`SELECT client_id||':'||sid FROM logout_deliveries WHERE sid NOT LIKE '%.%'`))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// markers is userID's queued markers as "client:prefix", once each however often queued.
func markers(t *testing.T, s *Store, userID string) []string {
	t.Helper()
	sids, err := scanStrings(s.db.Query(`SELECT client_id||':'||sid FROM logout_deliveries WHERE user_id=? AND sid LIKE '%.%'`, userID))
	if err != nil {
		t.Fatal(err)
	}
	form := regexp.MustCompile(`^(kydrive:devices\.|(?:kypost|kymessages?):agents\.)(\d+)\.[0-9a-f]{64}$`)
	out := []string{}
	for _, sid := range sids {
		m := form.FindStringSubmatch(sid)
		if m == nil {
			t.Fatalf("marker %q", sid)
		}
		if at, _ := strconv.ParseInt(m[2], 10, 64); time.Since(time.Unix(at, 0)).Abs() > time.Minute {
			t.Fatalf("marker %q has another time", sid)
		}
		out = append(out, m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var everywhereMarkers = []string{"kydrive:devices.", "kymessages:agents.", "kypost:agents."}

type linkFixture struct {
	s                *Store
	user, other      *User
	keep             string
	drive, post, now string // sids of the purged login at two apps, and of the live one
	otherSID         string
}

func newLinkFixture(t *testing.T) linkFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	f := linkFixture{s: s, user: createTestUser(t, s), other: createTestUser(t, s)}
	now := time.Now().UTC()
	seedLogoutClient(t, s, "kydrive", "https://drive.example/bc")
	seedLogoutClient(t, s, "kypost", "https://post.example/bc")
	seedLogoutClient(t, s, "kymessages", "https://messages.example/bc")
	seedLogoutClient(t, s, "silent", "")
	sid := func(client, session, user string) string {
		got, err := s.EnsureClientSession(client, session, user)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	old := seedSession(t, s, f.user.ID, now.Add(time.Hour), now)
	otherOld := seedSession(t, s, f.other.ID, now.Add(time.Hour), now)
	f.keep = seedSession(t, s, f.user.ID, now.Add(time.Hour), now)
	f.drive, f.post, f.now = sid("kydrive", old, f.user.ID), sid("kypost", old, f.user.ID), sid("kydrive", f.keep, f.user.ID)
	sid("silent", old, f.user.ID)
	f.otherSID = sid("kydrive", otherOld, f.other.ID)
	purgeBrowserSessions(t, s, old, otherOld)
	// The expiry itself tells no app anything.
	if got := queuedSIDs(t, s); len(got) != 0 {
		t.Fatalf("the cleanup queued %v", got)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_session_links`); n != 3 {
		t.Fatalf("kept links: %d, want one per login and receiver", n)
	}
	return f
}

// Every event that ends an account's logins also ends those whose browser session is
// already gone, once, and nobody else's.
func TestEventsReachAppSessionsAfterTheBrowserSession(t *testing.T) {
	t.Parallel()
	both := func(f linkFixture) []string { return []string{"kydrive:" + f.drive, "kypost:" + f.post} }
	all := func(f linkFixture) []string { return append(both(f), "kydrive:"+f.now) }
	for _, tc := range []struct {
		name       string
		run        func(f linkFixture) error
		want       func(f linkFixture) []string
		everywhere bool // the markers go out too
		once       bool // a repeat does something else, or is refused
	}{
		{"sign out others", func(f linkFixture) error {
			return f.s.DefaultOrg().RevokeOtherSessions(f.user.ID, f.keep, nil)
		}, both, true, false},
		{"administrator revokes sessions", func(f linkFixture) error { return f.s.DefaultOrg().RevokeUserAccess(f.user.ID, nil) }, all, true, false},
		{"password change", func(f linkFixture) error {
			return f.s.DefaultOrg().ChangePassword(f.user.ID, f.keep, 1, 0, []byte("record"), nil)
		}, both, true, false},
		{"password reset by link", func(f linkFixture) error {
			raw, err := f.s.DefaultOrg().IssueAccountToken(f.user.ID, "reset", "manual", time.Hour, nil)
			if err != nil {
				return err
			}
			_, err = f.s.RedeemAccountToken(raw, "reset", 1, 0, []byte("record"), nil)
			return err
		}, all, true, true},
		{"MFA reset", func(f linkFixture) error { return f.s.DefaultOrg().ResetUserMFA(f.user.ID, nil) }, all, false, false},
		{"one app revoked", func(f linkFixture) error {
			return f.s.DefaultOrg().RevokeUserClientAccess(f.user.ID, "kydrive", nil)
		}, func(f linkFixture) []string { return []string{"kydrive:" + f.drive, "kydrive:" + f.now} }, false, true},
		{"account disabled", func(f linkFixture) error {
			_, err := f.s.DefaultOrg().EditUser(f.user.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return false, nil })
			return err
		}, all, true, false},
		{"made an administrator", func(f linkFixture) error { return editRole(f, "admin") }, all, false, true},
		{"no longer an administrator", func(f linkFixture) error {
			// An earlier promotion, already ended: only the demotion is looked at.
			mustExec(t, f.s, `UPDATE users SET role='admin' WHERE id=?`, f.user.ID)
			mustExec(t, f.s, `UPDATE user_authority SET ended=version`)
			mustExec(t, f.s, `UPDATE users SET role='admin' WHERE id=?`, f.other.ID)
			mustExec(t, f.s, `UPDATE user_authority SET ended=version`)
			return editRole(f, "user")
		}, all, false, true},
		{"delegations changed", func(f linkFixture) error {
			return f.s.DefaultOrg().SetDelegations(f.user.ID, Delegations{Helpdesk: true}, nil)
		}, all, false, false},
		{"rights changed by an older replica", func(f linkFixture) error {
			mustExec(t, f.s, `UPDATE users SET role='admin' WHERE id=?`, f.user.ID)
			_, err := f.s.Platform().EndRaisedAuthority(time.Now().UTC())
			return err
		}, all, false, false},
		{"directory source deactivates", func(f linkFixture) error {
			_, err := f.s.DefaultOrg().EditUser(f.user.ID, nil, func(u *User) (bool, error) {
				u.SourceActive, u.Status = false, "disabled"
				return false, nil
			})
			return err
		}, all, true, false},
		{"end date reached", func(f linkFixture) error {
			mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
			mustExec(t, f.s, `UPDATE users SET ends_at=? WHERE id=?`, time.Now().Add(-time.Minute).Unix(), f.user.ID)
			_, err := f.s.Platform().RunDueExpiries(time.Now().UTC())
			return err
		}, all, true, false},
		{"role in one app changed", func(f linkFixture) error {
			rows, _, err := f.s.ListAppRecords("kydrive", 25, 0)
			if err != nil || len(rows) != 1 {
				return fmt.Errorf("%d apps, %w", len(rows), err)
			}
			role, err := f.s.CreateAppRole(rows[0].ID, "kydrive.editor", "", nil)
			if err != nil {
				return err
			}
			return f.s.DefaultOrg().SetAppRoleAssignment(rows[0].ID, role.ID, "users", f.user.ID, true, nil)
		}, func(f linkFixture) []string { return []string{"kydrive:" + f.drive, "kydrive:" + f.now} }, false, true},
		{"account deleted", func(f linkFixture) error { return f.s.DefaultOrg().DeleteUserAtOnceForTest(f.user.ID, nil) }, all, true, true},
		{"app access lost", func(f linkFixture) error {
			mustExec(t, f.s, `UPDATE app_registry SET access_mode=CASE WHEN client_id='kypost' THEN 'assigned_only' ELSE 'all_active_users' END`)
			_, err := f.s.Platform().RunDueExpiries(time.Now().UTC())
			return err
		}, func(f linkFixture) []string { return []string{"kypost:" + f.post} }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLinkFixture(t)
			for i := range 2 { // The second run finds nothing left to end.
				if i > 0 && tc.once {
					break
				}
				if err := tc.run(f); err != nil {
					t.Fatal(err)
				}
			}
			want := tc.want(f)
			slices.Sort(want)
			if got := queuedSIDs(t, f.s); !slices.Equal(got, want) {
				t.Fatalf("queued %v, want %v", got, want)
			}
			wantMarkers := []string{}
			if tc.everywhere {
				wantMarkers = everywhereMarkers
			}
			if got := markers(t, f.s, f.user.ID); !slices.Equal(got, wantMarkers) {
				t.Fatalf("markers %v, want %v", got, wantMarkers)
			}
			if got := markers(t, f.s, f.other.ID); len(got) != 0 {
				t.Fatalf("another account's markers: %v", got)
			}
			if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE user_id=?`, f.other.ID); n != 1 {
				t.Fatalf("another account's links: %d", n)
			}
		})
	}
}

func editRole(f linkFixture, role string) error {
	_, err := f.s.DefaultOrg().EditUser(f.user.ID, nil, func(u *User) (bool, error) { u.Role = role; return false, nil })
	return err
}

// Each registered app gets a delivery of its own: one that is missing, off or takes no logout
// does not stop another's, and KyMessages gets it under either of its client IDs.
func TestMarkersGoToEachRegisteredApp(t *testing.T) {
	t.Parallel()
	all := []string{"kydrive", "kymessage", "kymessages", "kypost"}
	for _, tc := range []struct {
		name   string
		apps   []string // registered
		change func(t *testing.T, s *Store)
		want   []string
	}{
		{"hosted", []string{"kydrive", "kymessages", "kypost"}, nil, []string{"kydrive:devices.", "kymessages:agents.", "kypost:agents."}},
		{"self-hosted", []string{"kydrive", "kymessage", "kypost"}, nil, []string{"kydrive:devices.", "kymessage:agents.", "kypost:agents."}},
		{"no KyPost", []string{"kymessages"}, nil, []string{"kymessages:agents."}},
		{"no KyMessages", []string{"kypost"}, nil, []string{"kypost:agents."}},
		{"KyPost off", all, func(t *testing.T, s *Store) {
			mustExec(t, s, `UPDATE oauth_clients SET enabled=FALSE WHERE id='kypost'`)
		}, []string{"kydrive:devices.", "kymessage:agents.", "kymessages:agents.", "kypost:agents."}},
		{"KyMessages never took a logout", all, func(t *testing.T, s *Store) {
			mustExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='', had_logout_receiver=FALSE WHERE id LIKE 'kymessage%'`)
		}, []string{"kydrive:devices.", "kypost:agents."}},
		{"KyPost's address removed", all, func(t *testing.T, s *Store) {
			mustExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='' WHERE id='kypost'`)
		}, []string{"kydrive:devices.", "kymessage:agents.", "kymessages:agents.", "kypost:agents."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			for _, app := range tc.apps {
				seedLogoutClient(t, s, app, "https://"+app+".example/bc")
			}
			if tc.change != nil {
				tc.change(t, s)
			}
			u := createTestUser(t, s)
			if err := s.DefaultOrg().RevokeUserAccess(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			if got := markers(t, s, u.ID); !slices.Equal(got, tc.want) {
				t.Fatalf("markers %v, want %v", got, tc.want)
			}
			if n := countDeliveries(t, s, `TRUE`); n != len(tc.want) {
				t.Fatalf("%d deliveries, want %d", n, len(tc.want))
			}
		})
	}
}

// The markers need no sign-in at the app and no kept link, a repeat queues them again with a
// time of its own, and an app that never took a logout gets none.
func TestMarkersNeedNoSignIn(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedLogoutClient(t, s, "kydrive", "https://drive.example/bc")
	seedLogoutClient(t, s, "kypost", "https://post.example/bc")
	seedLogoutClient(t, s, "kymessages", "https://messages.example/bc")
	seedLogoutClient(t, s, "kynotes", "https://notes.example/bc")
	u := createTestUser(t, s)
	revoke := func() {
		t.Helper()
		if err := s.DefaultOrg().RevokeUserAccess(u.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	revoke()
	if got := markers(t, s, u.ID); !slices.Equal(got, everywhereMarkers) {
		t.Fatalf("markers %v", got)
	}
	if n := countDeliveries(t, s, `user_id=?`, u.ID); n != 3 {
		t.Fatalf("%d deliveries, want the three markers", n)
	}
	revoke()
	if n := count(t, s, `SELECT COUNT(DISTINCT sid) FROM logout_deliveries`); n != 6 {
		t.Fatalf("%d different markers after a repeat, want 6", n)
	}
	mustExec(t, s, `DELETE FROM logout_deliveries`)
	mustExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='', had_logout_receiver=FALSE`)
	revoke()
	if n := countDeliveries(t, s, `TRUE`); n != 0 {
		t.Fatalf("%d deliveries to apps that take none", n)
	}
}

// takeDue claims and delivers what is due, as "client:sid", with markers cut to their prefix.
func takeDue(t *testing.T, s *Store) []string {
	t.Helper()
	out := []string{}
	for {
		d, err := s.Platform().ClaimLogoutDelivery(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if d == nil {
			slices.Sort(out)
			return out
		}
		if d.Attempts != 1 {
			t.Fatalf("%s took %d attempts", d.ClientID, d.Attempts)
		}
		if err := s.Platform().FinishLogoutDelivery(d, nil); err != nil {
			t.Fatal(err)
		}
		sid, _, marker := strings.Cut(d.SID, ".")
		if marker {
			sid += "."
		}
		out = append(out, d.ClientID+":"+sid)
	}
}

func setClientEnabled(s *Store, id string, enabled bool) error {
	c, err := s.GetOAuthClientByID(id)
	if err != nil {
		return err
	}
	c.Enabled = enabled
	return s.EditOAuthClient(nil, c, false, nil)
}

// What an app is owed while it is off waits for it: nothing is sent, no attempt is spent and
// no link is dropped. Switching the app off signs nobody out by itself.
func TestLogoutsWaitForAnAppThatIsOff(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
	switchDrive := func(on bool) {
		t.Helper()
		if err := setClientEnabled(f.s, "kydrive", on); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	switchDrive(false)
	switchDrive(true)
	if got := takeDue(t, f.s); len(got) != 0 {
		t.Fatalf("switching the app off and on sent %v", got)
	}
	switchDrive(false)
	if stale, err := scanStrings(f.s.db.Query(accessRepairSQL, time.Now().UTC())); err != nil || len(stale) != 0 {
		t.Fatalf("the repair finds %v again and again while the app is off (%v)", stale, err)
	}
	if err := f.s.DefaultOrg().RevokeOtherSessions(f.user.ID, f.keep, nil); err != nil {
		t.Fatal(err)
	}
	others := []string{"kymessages:agents.", "kypost:" + f.post, "kypost:agents."}
	slices.Sort(others)
	if got, want := takeDue(t, f.s), others; !slices.Equal(got, want) {
		t.Fatalf("while the app is off: %v, want %v", got, want)
	}
	switchDrive(true)
	want := []string{"kydrive:" + f.drive, "kydrive:devices."}
	slices.Sort(want)
	if got := takeDue(t, f.s); !slices.Equal(got, want) {
		t.Fatalf("once the app is on: %v, want %v", got, want)
	}
	// The browser that was kept still has its login there, under the same sid.
	if sid, err := f.s.EnsureClientSession("kydrive", f.keep, f.user.ID); err != nil || sid != f.now {
		t.Fatalf("the kept browser's sid %q %v, want %q", sid, err, f.now)
	}
}

// Signing out one browser while the app is off ends its login there, once the app is on.
func TestOneBrowsersSignOutWhileAnAppIsOff(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
	if err := setClientEnabled(f.s, "kydrive", false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DefaultOrg().RevokeSession(f.user.ID, f.keep, nil); err != nil {
		t.Fatal(err)
	}
	if got := takeDue(t, f.s); len(got) != 0 {
		t.Fatalf("sent %v while the app is off", got)
	}
	if err := setClientEnabled(f.s, "kydrive", true); err != nil {
		t.Fatal(err)
	}
	if got, want := takeDue(t, f.s), []string{"kydrive:" + f.now}; !slices.Equal(got, want) {
		t.Fatalf("once the app is on: %v, want %v", got, want)
	}
}

// A delivery also waits while the app has no receiver, and for 90 days at most.
func TestLogoutsWaitNinetyDays(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	if err := f.s.DefaultOrg().RevokeUserClientAccess(f.user.ID, "kypost", nil); err != nil {
		t.Fatal(err)
	}
	age := func(d time.Duration) int {
		t.Helper()
		mustExec(t, f.s, `UPDATE logout_deliveries SET created_at=?, updated_at=?`, time.Now().UTC().Add(-d), time.Now().UTC().Add(-d))
		if err := f.s.Platform().GiveUpOldLogouts(time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return countDeliveries(t, f.s, `status='queued' AND attempts=0`)
	}
	for _, off := range []string{`enabled=FALSE`, `backchannel_logout_uri=''`} {
		mustExec(t, f.s, `UPDATE oauth_clients SET `+off+` WHERE id='kypost'`)
		if got := takeDue(t, f.s); len(got) != 0 {
			t.Fatalf("%s: sent %v", off, got)
		}
		if n := age(logoutWaitLimit - time.Hour); n != 1 {
			t.Fatalf("%s: %d left before the limit, want 1", off, n)
		}
		mustExec(t, f.s, `UPDATE oauth_clients SET enabled=TRUE, backchannel_logout_uri='https://post.example/bc' WHERE id='kypost'`)
	}
	mustExec(t, f.s, `UPDATE oauth_clients SET enabled=FALSE WHERE id='kypost'`)
	if n := age(logoutWaitLimit + time.Hour); n != 0 {
		t.Fatalf("%d left past the limit, want none", n)
	}
}

// Removing an app's logout address loses nothing it is owed: a live login, a kept link and the
// marker wait until it has one again. An app that never had one is owed nothing.
func TestLogoutsWaitForARemovedAddress(t *testing.T) {
	t.Parallel()
	setAddress := func(t *testing.T, s *Store, id, uri string) {
		t.Helper()
		c, err := s.GetOAuthClientByID(id)
		if err != nil {
			t.Fatal(err)
		}
		c.BackchannelLogoutURI = uri
		if err := s.EditOAuthClient(nil, c, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		remove func(t *testing.T, s *Store)
	}{
		{"by this release", func(t *testing.T, s *Store) { setAddress(t, s, "kydrive", "") }},
		{"by an older replica", func(t *testing.T, s *Store) {
			// It writes the address alone, first a new one, then none.
			mustExec(t, s, `UPDATE oauth_clients SET had_logout_receiver=FALSE, backchannel_logout_uri='' WHERE id='kydrive'`)
			mustExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='https://old.example/bc' WHERE id='kydrive'`)
			mustExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='' WHERE id='kydrive'`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLinkFixture(t)
			tc.remove(t, f.s)
			// The browser session of f.now ends by itself while the address is gone.
			purgeBrowserSessions(t, f.s, f.keep)
			live := seedSession(t, f.s, f.user.ID, time.Now().UTC().Add(time.Hour), time.Now().UTC())
			sid, err := f.s.EnsureClientSession("kydrive", live, f.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.s.EnsureClientSession("silent", live, f.user.ID); err != nil {
				t.Fatal(err)
			}
			if err := f.s.DefaultOrg().RevokeUserAccess(f.user.ID, nil); err != nil {
				t.Fatal(err)
			}
			for _, got := range takeDue(t, f.s) {
				if strings.HasPrefix(got, "kydrive:") {
					t.Fatalf("sent %s without an address", got)
				}
			}
			setAddress(t, f.s, "kydrive", "https://new.example/bc")
			want := []string{"kydrive:" + f.drive, "kydrive:" + f.now, "kydrive:" + sid, "kydrive:devices."}
			slices.Sort(want)
			if got := takeDue(t, f.s); !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			if n := countDeliveries(t, f.s, `client_id='silent'`); n != 0 {
				t.Fatalf("%d deliveries owed to an app that never had an address", n)
			}
		})
	}
}

// A new app with a deleted app's id is told of its own sign-ins only, neither of the old one's
// live logins nor of its kept links.
func TestAReusedClientIDForgetsTheOldLogins(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t) // a live login and a kept link at kydrive, a kept link at kypost
	for _, id := range []string{"kydrive", "kypost"} {
		if gone, err := f.s.DeleteOAuthClient(id, nil); err != nil || !gone {
			t.Fatalf("delete %s: %v, %v", id, gone, err)
		}
		if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE client_id=?`, id); n != 0 {
			t.Fatalf("%d links left of %s", n, id)
		}
		seedLogoutClient(t, f.s, id, "https://new-"+id+".example/bc")
	}
	sid, err := f.s.EnsureClientSession("kydrive", f.keep, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.DefaultOrg().RevokeUserAccess(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := queuedSIDs(t, f.s), []string{"kydrive:" + sid}; !slices.Equal(got, want) {
		t.Fatalf("queued %v, want only the new app's own login %v", got, want)
	}
}

// Access lost while the app is off ends the login at that moment, as it does while the app is
// on. The app is told as soon as it is on again, also when the person has access again by then.
// Whoever keeps access is not signed out.
func TestAccessLostWhileAnAppIsOff(t *testing.T) {
	t.Parallel()
	policy := func(t *testing.T, s *Store, mode string, enabled bool) {
		t.Helper()
		var id string
		var revision int
		if err := s.db.QueryRow(`SELECT id,revision FROM app_registry WHERE client_id='kydrive'`).Scan(&id, &revision); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAppPolicy(id, mode, enabled, revision, nil); err != nil {
			t.Fatal(err)
		}
	}
	repair := func(t *testing.T, s *Store) {
		t.Helper()
		if _, err := s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	const appSwitch = "the app itself is switched off too"
	for name, lose := range map[string]func(t *testing.T, s *Store){
		"removed": func(t *testing.T, s *Store) { policy(t, s, "assigned_only", true) },
		"removed and given back": func(t *testing.T, s *Store) {
			policy(t, s, "assigned_only", true)
			policy(t, s, "all_active_users", true)
		},
		appSwitch: func(t *testing.T, s *Store) { policy(t, s, "all_active_users", false) },
		"an assignment ends": func(t *testing.T, s *Store) {
			mustExec(t, s, `INSERT INTO app_user_assignments(app_id,user_id,expires_at) SELECT a.id,u.id,? FROM app_registry a CROSS JOIN users u
 WHERE a.client_id='kydrive' AND NOT EXISTS(SELECT 1 FROM app_user_assignments d WHERE d.app_id=a.id AND d.user_id=u.id)`, time.Now().Add(-time.Second).Unix())
			mustExec(t, s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='kydrive'`)
			repair(t, s)
		},
		"found by the repair": func(t *testing.T, s *Store) {
			mustExec(t, s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='kydrive'`)
			repair(t, s)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLinkFixture(t)
			// Somebody with a live sign-in and no kept link is found by that alone.
			now, third := time.Now().UTC(), createTestUser(t, f.s).ID
			live, err := f.s.EnsureClientSession("kydrive", seedSession(t, f.s, third, now.Add(time.Hour), now), third)
			if err != nil {
				t.Fatal(err)
			}
			mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
			mustExec(t, f.s, `INSERT INTO app_user_assignments(app_id,user_id) SELECT id,? FROM app_registry WHERE client_id='kydrive'`, f.other.ID)
			// And somebody with only a kept link, by that.
			mustExec(t, f.s, `INSERT INTO app_session_links(sid,client_id,user_id,ended_at) VALUES('link-only','kydrive',?,?)`, createTestUser(t, f.s).ID, now.Unix())
			if err := setClientEnabled(f.s, "kydrive", false); err != nil {
				t.Fatal(err)
			}
			repair(t, f.s)
			lose(t, f.s)
			want := []string{"kydrive:" + f.drive, "kydrive:" + f.now, "kydrive:" + live, "kydrive:link-only"}
			if name == appSwitch {
				want = append(want, "kydrive:"+f.otherSID)
			}
			slices.Sort(want)
			if got := queuedSIDs(t, f.s); !slices.Equal(got, want) {
				t.Fatalf("queued %v while the app is off, want %v", got, want)
			}
			if got := takeDue(t, f.s); len(got) != 0 {
				t.Fatalf("sent %v while the app is off", got)
			}
			if err := setClientEnabled(f.s, "kydrive", true); err != nil {
				t.Fatal(err)
			}
			if got := takeDue(t, f.s); !slices.Equal(got, want) {
				t.Fatalf("once the app is on: %v, want %v", got, want)
			}
			repair(t, f.s)
			if got := takeDue(t, f.s); len(got) != 0 {
				t.Fatalf("told again: %v", got)
			}
			// With access back, a new sign-in is a login of its own and stays.
			mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users', enabled=TRUE WHERE client_id='kydrive'`)
			again, err := f.s.EnsureClientSession("kydrive", seedSession(t, f.s, third, now.Add(time.Hour), now), third)
			if err != nil || again == "" || slices.Contains(want, "kydrive:"+again) {
				t.Fatalf("signing in again got %q, %v", again, err)
			}
			repair(t, f.s)
			if got := takeDue(t, f.s); len(got) != 0 {
				t.Fatalf("the new login was ended: %v", got)
			}
		})
	}
}

// A revocation and the app's return at the same moment: whichever commits first, the app
// hears of the login and gets the marker.
func TestRevocationMeetsAnAppComingBack(t *testing.T) {
	t.Parallel()
	for range 8 {
		f := newLinkFixture(t)
		mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
		if err := setClientEnabled(f.s, "kydrive", false); err != nil {
			t.Fatal(err)
		}
		start, done := make(chan struct{}), make(chan error, 2)
		go func() { <-start; done <- setClientEnabled(f.s, "kydrive", true) }()
		go func() { <-start; done <- f.s.DefaultOrg().RevokeOtherSessions(f.user.ID, f.keep, nil) }()
		close(start)
		if err := errors.Join(<-done, <-done); err != nil {
			t.Fatal(err)
		}
		got := takeDue(t, f.s)
		for _, want := range []string{"kydrive:" + f.drive, "kydrive:devices."} {
			if !slices.Contains(got, want) {
				t.Fatalf("got %v, without %s", got, want)
			}
		}
	}
}

// KyDrive's reset ends the app's logins but not the browser's: the next sign-in there gets a
// sid of its own, and the old one is not ended twice.
func TestSeenHeadsResetForgetsTheLogin(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	mustExec(t, f.s, `UPDATE oauth_clients SET backchannel_logout_uri='https://drive.example/bc' WHERE id=?`, seenHeadsClient)
	session := seedSession(t, f.s, f.user.ID, now.Add(time.Hour), now)
	old, err := f.s.EnsureClientSession(seenHeadsClient, session, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	p := KeyringSession{UserID: f.user.ID, SessionID: session}
	if err := f.org.SeenHeadsResetKey(p, keyringTestGrant(t, f.s, p, "reset"), accountKey, false, signedBy(accountKey), nil); err != nil {
		t.Fatal(err)
	}
	next, err := f.s.EnsureClientSession(seenHeadsClient, session, f.user.ID)
	if err != nil || next == old {
		t.Fatalf("the sign-in after the reset has the ended sid (%v)", err)
	}
	if err := f.s.DefaultOrg().RevokeSession(f.user.ID, session, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{seenHeadsClient + ":" + old, seenHeadsClient + ":" + next}
	slices.Sort(want)
	if got := queuedSIDs(t, f.s); !slices.Equal(got, want) {
		t.Fatalf("queued %v, want each login once: %v", got, want)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links`); n != 0 {
		t.Fatalf("%d links left of ended logins", n)
	}
}

// A marker's time is when the event takes effect, not when its request began to wait for the
// write lock: what the subject created meanwhile ends too.
func TestMarkerTimeIsTakenUnderTheLock(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedLogoutClient(t, s, "kypost", "https://post.example/bc")
	seedLogoutClient(t, s, "kymessages", "https://messages.example/bc")
	u := createTestUser(t, s)
	before := time.Now().Unix()
	if err := s.inTx(func(tx *sql.Tx) error {
		return endEverywhereTx(tx, time.Now().UTC().Add(-time.Hour), logoutPasswordChange, []string{u.ID})
	}); err != nil {
		t.Fatal(err)
	}
	var sid string
	if err := s.db.QueryRow(`SELECT sid FROM logout_deliveries`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if at, err := strconv.ParseInt(strings.Split(sid, ".")[1], 10, 64); err != nil || at < before {
		t.Fatalf("marker %q is from before the event", sid)
	}
}

// Only the four events the owner's decision names mean "everywhere", with an account that is
// disabled or deleted, and a logout without an
// event is refused.
func TestOnlySignOutEverywhereSendsMarkers(t *testing.T) {
	t.Parallel()
	var got []logoutEvent
	for e := logoutEvent(0); e <= logoutLinkLimit+1; e++ {
		if e.everywhere() {
			got = append(got, e)
		}
	}
	if want := []logoutEvent{logoutOtherSessions, logoutAdminRevoke, logoutPasswordChange, logoutPasswordReset, logoutAccountDisabled, logoutAccountDeleted}; !slices.Equal(got, want) {
		t.Fatalf("everywhere: %v, want %v", got, want)
	}
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.inTx(func(tx *sql.Tx) error { return enqueueLogoutTx(tx, time.Now(), 0, `TRUE`) }); err == nil {
		t.Fatal("a logout without an event was queued")
	}
}

// A password reset by a recovery ticket ends everything and sends the markers, as one by a
// link does.
func TestRecoveryResetSendsMarkers(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedLogoutClient(t, s, "kydrive", "https://drive.example/bc")
	seedLogoutClient(t, s, "kypost", "https://post.example/bc")
	seedLogoutClient(t, s, "kymessages", "https://messages.example/bc")
	mustExec(t, s, `UPDATE app_registry SET access_mode='all_active_users'`)
	now := time.Now().UTC()
	user, raw := guidedHolder(t, s, now).AccountHolderUserID, strings.Repeat("b", 64)
	if err := s.IssuePasskeyTicket(user, RecoveryProof{ID: "ticket", Proof: crypto.HashSHA256(raw), Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemRecoveryTicket(raw, 1, 0, []byte("record"), nil, func([]RecoveryContact) ([]RecoveryMessage, error) { return nil, nil }, nil); err != nil {
		t.Fatal(err)
	}
	if got := markers(t, s, user); !slices.Equal(got, everywhereMarkers) {
		t.Fatalf("markers %v", got)
	}
	if n := countDeliveries(t, s, `user_id=? AND reason=?`, user, LogoutSignInAgain); n != len(everywhereMarkers) {
		t.Fatalf("%d markers ask to sign in again", n)
	}
}

// Moving an organisation's account holder ends the kept links of the old and the new holder;
// suspending it or scheduling its deletion ends those of every member. Neither, nor resuming
// it, sends a marker: linked devices and agent tokens stay.
func TestOrganisationEventsReachKeptLinks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		run  func(p *PlatformStore, tx *sql.Tx, now time.Time, org string, next *User) (*PlatformOrg, error)
		left int
	}{
		{"holder moves", func(p *PlatformStore, tx *sql.Tx, now time.Time, org string, next *User) (*PlatformOrg, error) {
			o, _, err := p.PatchOrg(tx, now, testCaller, org, OrgPatch{Revision: 2, AccountHolderUserID: &next.ID})
			return o, err
		}, 1},
		{"suspended", func(p *PlatformStore, tx *sql.Tx, now time.Time, org string, _ *User) (*PlatformOrg, error) {
			return p.SuspendOrg(tx, now, testCaller, org, "payment", 2)
		}, 0},
		{"deletion scheduled", func(p *PlatformStore, tx *sql.Tx, now time.Time, org string, _ *User) (*PlatformOrg, error) {
			return p.ScheduleDeletion(tx, now, testCaller, org, 30, 2)
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			platformTestTokenRow(t, s)
			seedLogoutClient(t, s, "kydrive", "https://drive.example/bc")
			seedLogoutClient(t, s, "kypost", "https://post.example/bc")
			seedLogoutClient(t, s, "kymessages", "https://messages.example/bc")
			org, holder := platformOrg(t, s, "links")
			mustExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id=?`, org.ID)
			mustExec(t, s, `UPDATE users SET status='active', pending=FALSE WHERE id=?`, holder.ID)
			next, member := testOrgUser(t, s.Org(holder.Org()), "user"), testOrgUser(t, s.Org(holder.Org()), "user")
			now := time.Now().UTC()
			for _, u := range []*User{holder, next, member} {
				sess := seedSession(t, s, u.ID, now.Add(time.Hour), now)
				if _, err := s.EnsureClientSession("kydrive", sess, u.ID); err != nil {
					t.Fatal(err)
				}
				purgeBrowserSessions(t, s, sess)
			}
			if _, err := lifecycle(s, tc.name, func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
				return tc.run(s.Platform(), tx, now, org.ID, next)
			}); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM app_session_links`); n != tc.left {
				t.Fatalf("%d links left, want %d", n, tc.left)
			}
			if got := queuedSIDs(t, s); len(got) != 3-tc.left {
				t.Fatalf("queued %v", got)
			}
			if tc.left == 0 {
				if _, err := lifecycle(s, "resume", func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
					return s.Platform().ResumeOrg(tx, now, testCaller, org.ID, 3)
				}); err != nil {
					t.Fatal(err)
				}
			}
			if n := countDeliveries(t, s, `TRUE`); n != 3-tc.left {
				t.Fatalf("%d deliveries, want the %d logouts and no marker", n, 3-tc.left)
			}
		})
	}
}

// Every path that ends a session is one of three: a revokeSessionsTx call that names whose
// kept links end too, a call that says none do, or a deletion of its own. The last two are
// listed here with the reason, so a new one fails until somebody has decided about the
// logins whose browser session is already gone.
func TestEverySessionEndingPathIsKnown(t *testing.T) {
	t.Parallel()
	known := map[string]string{
		// noKeptLinks
		"endSession":                 "one named session",
		"SetSessionLimits":           "browser sessions past a new limit: an expiry",
		"DeleteOAuthClient":          "the client is gone, and what it was owed with it",
		"endSessionsAtVersion44Tx":   "browser sessions past the hosted limit: an expiry",
		"revokeUsersLostAppAccessTx": "workstation sessions; enqueueLogoutTx covers the apps' links",
		"endUserClientTx":            "workstation sessions; enqueueLogoutTx covers the app's links",
		"endWorkstationsTx":          "for those two",
		"UpdateWorkstationApp":       "one workstation app's sessions",
		"invalidateAppGrantsTx":      "one app for everybody; enqueueLogoutTx covers its links",
		"EndReplayedDeviceCode":      "one named workstation session",
		"EnrollTOTP":                 "sessions that may only enroll a factor; they opened no app",
		// Deletions outside revokeSessionsTx
		"revokeSessionsPipelineTx":     "revokeSessionsTx itself",
		"DeleteSession":                "a sign-in that failed half-way; it told no app",
		"CleanupExpiredSessions":       "expiry: the trigger keeps the links",
		"endKeptLinksTx":               "queues the logout first",
		"DeleteExpiredAppSessionLinks": "the end of the retention",
		"deleteUserAtOnceTx":           "offboardUserTx ends everything first",
		"eraseUsersTx":                 "offboardErasedTx ends everything first",
	}
	deletes := regexp.MustCompile(`(?i)DELETE\s+FROM\s+(sessions|oidc_client_sessions|app_session_links|users)\b`)
	found := map[string]bool{}
	files, err := filepath.Glob("../../internal/*/*.go")
	if err != nil || len(files) < 100 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			owner := filepath.Base(name) // a package-level statement
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					for _, arg := range n.Args {
						if id, ok := arg.(*ast.Ident); ok && id.Name == "noKeptLinks" {
							found[owner] = true
						}
					}
				case *ast.CompositeLit:
					if id, ok := n.Type.(*ast.Ident); ok && id.Name == "keptLinks" && owner != "keptLinksOf" {
						t.Errorf("%s builds keptLinks itself; use keptLinksOf or noKeptLinks", owner)
					}
				case *ast.BasicLit:
					if n.Kind == token.STRING && deletes.MatchString(n.Value) {
						found[owner] = true
					}
				}
				return true
			})
		}
	}
	for owner := range found {
		if known[owner] == "" {
			t.Errorf("%s ends sessions without the kept links: use keptLinksOf(user), or list it here with the reason", owner)
		}
	}
	for owner := range known {
		if !found[owner] {
			t.Errorf("%s no longer ends sessions: remove it from the list", owner)
		}
	}
}

// The retention covers a device paired at the very end of an app's web session that began as
// the browser session ended, and a link goes exactly at its end.
func TestAppSessionLinkRetentionCoversPairedDevices(t *testing.T) {
	t.Parallel()
	const appWebSession, pairingCode, pairedDevice = config.HostedMaxSessionTTL, 2 * time.Minute, 30 * 24 * time.Hour
	last := appWebSession + pairingCode + pairedDevice
	if AppSessionLinkRetention < last+24*time.Hour {
		t.Fatalf("retention %v leaves less than a day after %v", AppSessionLinkRetention, last)
	}
	f := newLinkFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	mustExec(t, f.s, `UPDATE app_session_links SET ended_at=? WHERE sid=?`, now.Add(-last).Unix(), f.post)
	mustExec(t, f.s, `UPDATE app_session_links SET ended_at=? WHERE sid=?`, now.Add(-AppSessionLinkRetention).Unix(), f.drive)
	mustExec(t, f.s, `UPDATE app_session_links SET ended_at=? WHERE sid=?`, now.Add(-AppSessionLinkRetention).Unix()-1, f.otherSID)
	if err := f.s.Platform().DeleteExpiredAppSessionLinks(now); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE sid=?`, f.otherSID); n != 0 {
		t.Fatal("a link outlived its retention")
	}
	if err := f.s.DefaultOrg().RevokeOtherSessions(f.user.ID, f.keep, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"kydrive:" + f.drive, "kypost:" + f.post}
	slices.Sort(want)
	if got := queuedSIDs(t, f.s); !slices.Equal(got, want) {
		t.Fatalf("queued %v, want %v", got, want)
	}
}

// A paired phone opens sign-ins of its own (device sign-on). Once it is removed, by itself or
// on the devices page, their links stay with the account: the next event that ends the
// account's logins reaches the apps the phone had signed in to.
func TestARemovedPhonesLinksStayReachable(t *testing.T) {
	t.Parallel()
	for name, remove := range map[string]func(s *Store, d *NativeDevice) error{
		"by itself": func(s *Store, d *NativeDevice) error {
			return s.DeleteNativeDeviceByKey(d.ID, d.UserID, d.PublicKey, time.Now().Add(time.Minute).UnixMilli(), nil)
		},
		"on the devices page": func(s *Store, d *NativeDevice) error { return s.DeleteNativeDevice(d.ID, d.UserID, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinkFixture(t)
			phone := &NativeDevice{ID: "phone", UserID: f.user.ID, DeviceName: "Phone", DeviceIdentifier: "phone", Platform: "android", PublicKey: "key", IsMFAApprover: true, CanSignOn: true}
			if err := f.s.UpsertNativeDevice(phone); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			sess := seedSession(t, f.s, f.user.ID, now.Add(time.Hour), now)
			sid, err := f.s.EnsureClientSession("kypost", sess, f.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			purgeBrowserSessions(t, f.s, sess)
			if err := remove(f.s, phone); err != nil {
				t.Fatal(err)
			}
			if got := queuedSIDs(t, f.s); len(got) != 0 {
				t.Fatalf("removing the phone queued %v", got)
			}
			if err := f.s.DefaultOrg().RevokeOtherSessions(f.user.ID, f.keep, nil); err != nil {
				t.Fatal(err)
			}
			if got := queuedSIDs(t, f.s); !slices.Contains(got, "kypost:"+sid) {
				t.Fatalf("queued %v, want kypost:%s among them", got, sid)
			}
		})
	}
}

// Signing out one browser ends that login and nothing more: not the logins whose browser
// session is gone, and no linked device.
func TestOneBrowsersSignOutEndsOnlyItself(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	if err := f.s.DefaultOrg().RevokeSession(f.user.ID, f.keep, nil); err != nil {
		t.Fatal(err)
	}
	if got := queuedSIDs(t, f.s); !slices.Equal(got, []string{"kydrive:" + f.now}) {
		t.Fatalf("queued %v", got)
	}
	if got := markers(t, f.s, f.user.ID); len(got) != 0 {
		t.Fatalf("an ordinary sign-out queued %v", got)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE user_id=?`, f.user.ID); n != 2 {
		t.Fatalf("kept links: %d", n)
	}
}

// Tighter session limits end browser sessions, not app sessions whose browser session had
// already expired.
func TestSessionLimitsLeaveKeptLinks(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	mustExec(t, f.s, `UPDATE sessions SET created_at=? WHERE id=?`, time.Now().UTC().Add(-2*time.Hour), f.keep)
	if _, err := f.s.SetSessionLimits(SessionLimits{Absolute: 3600, Idle: 1800}, nil); err != nil {
		t.Fatal(err)
	}
	if got := queuedSIDs(t, f.s); !slices.Equal(got, []string{"kydrive:" + f.now}) {
		t.Fatalf("queued %v", got)
	}
}

// A second app sign-in in one browser session keeps one link, dated from the end of the
// browser session; a new browser session adds its own; and a link goes at the end of its
// retention without a logout.
func TestAppSessionLinksEndWithTheirRetention(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	again, err := f.s.EnsureClientSession("kydrive", f.keep, f.user.ID)
	if err != nil || again != f.now {
		t.Fatalf("a second sign-in minted %q, %v", again, err)
	}
	purgeBrowserSessions(t, f.s, f.keep)
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE user_id=? AND client_id='kydrive'`, f.user.ID); n != 2 {
		t.Fatalf("links: %d", n)
	}
	now := time.Now().UTC()
	if err := f.s.Platform().DeleteExpiredAppSessionLinks(now.Add(AppSessionLinkRetention - time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links`); n != 4 {
		t.Fatalf("links before the end of retention: %d", n)
	}
	if err := f.s.Platform().DeleteExpiredAppSessionLinks(now.Add(AppSessionLinkRetention + time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links`); n != 0 {
		t.Fatalf("links after the end of retention: %d", n)
	}
	if got := queuedSIDs(t, f.s); len(got) != 0 {
		t.Fatalf("retention queued %v", got)
	}
}

// Past the bound the oldest logins are ended, never dropped unannounced.
func TestAppSessionLinksAreBounded(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	for i := range 5 {
		mustExec(t, f.s, `INSERT INTO app_session_links(sid,client_id,user_id,ended_at) VALUES(?,'kydrive',?,?)`, fmt.Sprintf("old-%d", i), f.user.ID, 1000+i)
	}
	if err := f.s.Platform().trimAppSessionLinks(time.Now().UTC(), 4); err != nil {
		t.Fatal(err)
	}
	if got := queuedSIDs(t, f.s); !slices.Equal(got, []string{"kydrive:old-0", "kydrive:old-1"}) {
		t.Fatalf("queued %v", got)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE user_id=? AND client_id='kydrive'`, f.user.ID); n != 4 {
		t.Fatalf("links: %d", n)
	}
}

// Each logout goes out in its user's org, and one org's event leaves the other's alone.
func TestKeptLinksStayInTheirOrg(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedLogoutClient(t, s, "kydrive", "https://drive.example/bc")
	now := time.Now().UTC()
	users, sids, orgs := map[string]*User{}, map[string]string{}, map[string]*OrgStore{}
	for _, name := range []string{"org-a", "org-b"} {
		orgs[name] = testOrg(t, s, "customer")
		u := testOrgUser(t, orgs[name], "user")
		users[name] = u
		sess := seedSession(t, s, u.ID, now.Add(time.Hour), now)
		sid, err := s.EnsureClientSession("kydrive", sess, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		sids[name] = sid
		purgeBrowserSessions(t, s, sess)
	}
	if err := orgs["org-b"].RevokeUserAccess(users["org-a"].ID, nil); err == nil {
		t.Fatal("another org's user was accepted")
	}
	if got := queuedSIDs(t, s); len(got) != 0 {
		t.Fatalf("the refused call queued %v", got)
	}
	if err := orgs["org-a"].RevokeUserAccess(users["org-a"].ID, nil); err != nil {
		t.Fatal(err)
	}
	if got := queuedSIDs(t, s); !slices.Equal(got, []string{"kydrive:" + sids["org-a"]}) {
		t.Fatalf("queued %v", got)
	}
	if n := countDeliveries(t, s, `org_id<>(SELECT org_id FROM users u WHERE u.id=logout_deliveries.user_id)`); n != 0 {
		t.Fatalf("%d deliveries in the wrong org", n)
	}
}

// An older replica ends and cleans up sessions with its own SQL. The trigger keeps the link
// of a login it only cleaned up, and none for a login it signed out.
func TestOlderReplicasKeepLinksToo(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	now := time.Now().UTC()
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := enqueueLogoutFromTx(tx, now, logoutSessionRevoked, "oidc_client_sessions", `cs.session_id=?`, f.keep); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE id=?`, f.keep); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE sid=?`, f.now); n != 0 {
		t.Fatal("a login that was signed out left a link")
	}
}

// Logins an administrator already ended at one app are announced again when the app signed
// in with the same browser session afterwards.
func TestAppSignInAfterARevocationKeepsItsLink(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	if err := f.s.DefaultOrg().RevokeUserClientAccess(f.user.ID, "kydrive", nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, f.s, `UPDATE logout_deliveries SET status='delivered', attempts=1`)
	sid, err := f.s.EnsureClientSession("kydrive", f.keep, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	purgeBrowserSessions(t, f.s, f.keep)
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE sid=?`, sid); n != 1 {
		t.Fatalf("links of the later sign-in: %d", n)
	}
}

// A queued logout survives a restart between the event and its delivery, and two replicas
// deliver each once.
func TestKeptLinkLogoutsSurviveARestart(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/kept.db"
	first, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	u := createTestUser(t, first)
	seedLogoutClient(t, first, "app", "https://app.example/bc")
	now := time.Now().UTC()
	sess := seedSession(t, first, u.ID, now.Add(time.Hour), now)
	sid, err := first.EnsureClientSession("app", sess, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	purgeBrowserSessions(t, first, sess)
	if err := first.DefaultOrg().RevokeUserAccess(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	first.Close()

	var replicas []*Store
	for range 2 {
		s, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		replicas = append(replicas, s)
	}
	var delivered []string
	for range 3 {
		for _, s := range replicas {
			d, err := s.Platform().ClaimLogoutDelivery(time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if d != nil {
				delivered = append(delivered, d.SID)
				if err := s.Platform().FinishLogoutDelivery(d, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if !slices.Equal(delivered, []string{sid}) {
		t.Fatalf("delivered %v, want one logout of %s", delivered, sid)
	}
}

// A restore keeps the links of logins whose browser session had already ended: their app
// sessions live on, and a later event must still reach them.
func TestRestoreKeepsAppSessionLinks(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	if _, err := f.s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, f.s, `DELETE FROM logout_deliveries WHERE sid=''`) // TestARestoreSignsEverybodyOut
	if got := queuedSIDs(t, f.s); !slices.Equal(got, []string{"kydrive:" + f.now}) {
		t.Fatalf("queued %v", got)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links`); n != 3 {
		t.Fatalf("links: %d", n)
	}
}
