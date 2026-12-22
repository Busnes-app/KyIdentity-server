package store

import (
	"fmt"
	"slices"
	"testing"
	"time"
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

// queuedSIDs is every login's queued logout as "client:sid", without the linked-device rows.
func queuedSIDs(t *testing.T, s *Store) []string {
	t.Helper()
	out, err := scanStrings(s.db.Query(`SELECT client_id||':'||sid FROM logout_deliveries WHERE sid NOT LIKE 'devices.%'`))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func deviceLogouts(t *testing.T, s *Store, userID string) int {
	t.Helper()
	return countDeliveries(t, s, `client_id='kydrive' AND user_id=? AND sid LIKE 'devices.%'`, userID)
}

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
		name    string
		run     func(f linkFixture) error
		want    func(f linkFixture) []string
		devices int
		once    bool // a repeat does something else, or is refused
	}{
		{"sign out others", func(f linkFixture) error {
			return f.s.DefaultOrg().RevokeOtherSessions(f.user.ID, f.keep, nil)
		}, both, 1, false},
		{"administrator revokes sessions", func(f linkFixture) error { return f.s.DefaultOrg().RevokeUserAccess(f.user.ID, nil) }, all, 1, false},
		{"password change", func(f linkFixture) error {
			return f.s.DefaultOrg().ChangePassword(f.user.ID, f.keep, 1, 0, []byte("record"), nil)
		}, both, 1, false},
		{"MFA reset", func(f linkFixture) error { return f.s.DefaultOrg().ResetUserMFA(f.user.ID, nil) }, all, 0, false},
		{"one app revoked", func(f linkFixture) error {
			return f.s.DefaultOrg().RevokeUserClientAccess(f.user.ID, "kydrive", nil)
		}, func(f linkFixture) []string { return []string{"kydrive:" + f.drive, "kydrive:" + f.now} }, 0, true},
		{"account disabled", func(f linkFixture) error {
			_, err := f.s.DefaultOrg().EditUser(f.user.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return false, nil })
			return err
		}, all, 0, false},
		{"account deleted", func(f linkFixture) error { return f.s.DefaultOrg().DeleteUserWithSyncEvents(f.user.ID, nil) }, all, 0, true},
		{"app access lost", func(f linkFixture) error {
			mustExec(t, f.s, `UPDATE app_registry SET access_mode=CASE WHEN client_id='kypost' THEN 'assigned_only' ELSE 'all_active_users' END`)
			_, err := f.s.Platform().RunDueExpiries(time.Now().UTC())
			return err
		}, func(f linkFixture) []string { return []string{"kypost:" + f.post} }, 0, false},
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
			if n := deviceLogouts(t, f.s, f.user.ID); (n > 0) != (tc.devices > 0) {
				t.Fatalf("linked-device logouts: %d", n)
			}
			if n := deviceLogouts(t, f.s, f.other.ID); n != 0 {
				t.Fatal("another account's devices were named")
			}
			if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links WHERE user_id=?`, f.other.ID); n != 1 {
				t.Fatalf("another account's links: %d", n)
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
	if n := deviceLogouts(t, f.s, f.user.ID); n != 0 {
		t.Fatal("an ordinary sign-out named the linked devices")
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
	if err := enqueueLogoutFromTx(tx, now, "oidc_client_sessions", `cs.session_id=?`, f.keep); err != nil {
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
	if got := queuedSIDs(t, f.s); !slices.Equal(got, []string{"kydrive:" + f.now}) {
		t.Fatalf("queued %v", got)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links`); n != 3 {
		t.Fatalf("links: %d", n)
	}
}
