package store

import (
	"database/sql"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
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
		{"made an administrator", func(f linkFixture) error { return editRole(f, "admin") }, all, 0, true},
		{"no longer an administrator", func(f linkFixture) error {
			// An earlier promotion, already ended: only the demotion is looked at.
			mustExec(t, f.s, `UPDATE users SET role='admin' WHERE id=?`, f.user.ID)
			mustExec(t, f.s, `UPDATE user_authority SET ended=version`)
			mustExec(t, f.s, `UPDATE users SET role='admin' WHERE id=?`, f.other.ID)
			mustExec(t, f.s, `UPDATE user_authority SET ended=version`)
			return editRole(f, "user")
		}, all, 0, true},
		{"delegations changed", func(f linkFixture) error {
			return f.s.DefaultOrg().SetDelegations(f.user.ID, Delegations{Helpdesk: true}, nil)
		}, all, 0, false},
		{"rights changed by an older replica", func(f linkFixture) error {
			mustExec(t, f.s, `UPDATE users SET role='admin' WHERE id=?`, f.user.ID)
			_, err := f.s.Platform().EndRaisedAuthority(time.Now().UTC())
			return err
		}, all, 0, false},
		{"directory source deactivates", func(f linkFixture) error {
			_, err := f.s.DefaultOrg().EditUser(f.user.ID, nil, func(u *User) (bool, error) {
				u.SourceActive, u.Status = false, "disabled"
				return false, nil
			})
			return err
		}, all, 0, false},
		{"end date reached", func(f linkFixture) error {
			mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
			mustExec(t, f.s, `UPDATE users SET ends_at=? WHERE id=?`, time.Now().Add(-time.Minute).Unix(), f.user.ID)
			_, err := f.s.Platform().RunDueExpiries(time.Now().UTC())
			return err
		}, all, 0, false},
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
		}, func(f linkFixture) []string { return []string{"kydrive:" + f.drive, "kydrive:" + f.now} }, 0, true},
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

func editRole(f linkFixture, role string) error {
	_, err := f.s.DefaultOrg().EditUser(f.user.ID, nil, func(u *User) (bool, error) { u.Role = role; return false, nil })
	return err
}

// Moving an organisation's account holder ends the kept links of the old and the new holder;
// suspending the organisation ends those of every member.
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			platformTestTokenRow(t, s)
			seedLogoutClient(t, s, "kydrive", "https://drive.example/bc")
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
		"RevokeSession":               "one named session",
		"SetSessionLimits":            "browser sessions past a new limit: an expiry",
		"migrateHostedSessionCeiling": "browser sessions past the hosted limit: an expiry",
		"revokeUsersLostAppAccessTx":  "workstation sessions; enqueueLogoutTx covers the apps' links",
		"endUserClientTx":             "workstation sessions; enqueueLogoutTx covers the app's links",
		"UpdateWorkstationApp":        "one workstation app's sessions",
		"invalidateAppGrantsTx":       "one app for everybody; enqueueLogoutTx covers its links",
		"EndReplayedDeviceCode":       "one named workstation session",
		// Deletions outside revokeSessionsTx
		"revokeSessionsPipelineTx":     "revokeSessionsTx itself",
		"DeleteSession":                "a sign-in that failed half-way; it told no app",
		"CleanupExpiredSessions":       "expiry: the trigger keeps the links",
		"endKeptLinksTx":               "queues the logout first",
		"DeleteExpiredAppSessionLinks": "the end of the retention",
		"deleteUserTx":                 "offboardUserTx ends everything first",
		"eraseUserTx":                  "offboardErasedTx ends everything first",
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
