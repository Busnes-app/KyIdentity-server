package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The authority version (user_authority) moves on with every change of rights read live per request, on
// any writer (plain SQL here stands for an older replica), and nothing else moves it; a
// session or second-factor step proven against an older value starts nothing.
func TestAuthorityVersionFollowsEveryChangeOfRights(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	v := createTestUserNamed(t, s, "other")
	version := func(id string) int64 {
		t.Helper()
		got, err := s.DefaultOrg().GetUserByID(id)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		return got.AuthorityVersion
	}
	step := func(what string, q string, args ...any) {
		t.Helper()
		bu, bv := version(u.ID), version(v.ID)
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(what, err)
		}
		if version(u.ID) == bu {
			t.Fatalf("%s kept the authority", what)
		}
		if what != "holder moves" && version(v.ID) != bv {
			t.Fatalf("%s moved another account's authority", what)
		}
	}
	unchanged := func(what string, q string, args ...any) {
		t.Helper()
		bu := version(u.ID)
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(what, err)
		}
		if version(u.ID) != bu {
			t.Fatalf("%s moved the authority", what)
		}
	}
	stale := version(u.ID)
	step("promotion", `UPDATE users SET role='admin' WHERE id=?`, u.ID)
	unchanged("the same role", `UPDATE users SET role='admin' WHERE id=?`, u.ID)
	unchanged("a rename", `UPDATE users SET display_name='Renamed' WHERE id=?`, u.ID)
	step("a delegation", `INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',?)`, u.ID, time.Now().UTC())
	step("a removed delegation", `DELETE FROM admin_delegations WHERE user_id=?`, u.ID)
	if err := SetAccountHolderForTest(s, u.Org(), u.ID); err != nil {
		t.Fatal(err)
	}
	bv := version(v.ID)
	step("holder moves", `UPDATE orgs SET account_holder_user_id=? WHERE id=?`, v.ID, DefaultOrgID)
	if version(v.ID) == bv {
		t.Fatal("the new holder kept its authority")
	}

	// The sign-in read the account at stale; the session and the step are refused.
	err := s.CreateSession(&Session{ID: "stale", UserID: u.ID, SessionTokenHash: "stale", ExpiresAt: time.Now().UTC().Add(time.Hour), ProvenAuthority: AuthorityStamp(stale)})
	if !errors.Is(err, ErrSignInAgain) {
		t.Fatalf("a session from a stale read: %v", err)
	}
	err = s.CreateMFAToken(&MFAToken{ID: "stale", UserID: u.ID, TokenHash: "stale", ExpiresAt: time.Now().UTC().Add(time.Minute), ProvenAuthority: AuthorityStamp(stale)})
	if !errors.Is(err, ErrSignInAgain) {
		t.Fatalf("a second-factor step from a stale read: %v", err)
	}
	current := AuthorityStamp(version(u.ID))
	if err := s.CreateSession(&Session{ID: "fresh", UserID: u.ID, SessionTokenHash: "fresh", ExpiresAt: time.Now().UTC().Add(time.Hour), ProvenAuthority: current}); err != nil {
		t.Fatalf("a session from a current read: %v", err)
	}
	if err := s.CreateMFAToken(&MFAToken{ID: "fresh", UserID: u.ID, TokenHash: "fresh", ExpiresAt: time.Now().UTC().Add(time.Minute), ProvenAuthority: current}); err != nil {
		t.Fatalf("a second-factor step from a current read: %v", err)
	}
}

// oldBinarySession opens a session the way a release before session_authority does: no
// recorded version (plain SQL stands for its write).
func oldBinarySession(t *testing.T, s *Store, id, userID string) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := s.db.Exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at) VALUES(?,?,?,'','',?,?,?)`,
		id, userID, id, now.Add(time.Hour), now, now); err != nil {
		t.Fatal(err)
	}
}

func sessionLive(t *testing.T, s *Store, hash string) bool {
	t.Helper()
	sess, err := s.GetSessionByTokenHash(hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return sess != nil
}

// An older replica promotes a user without ending anything (plain SQL stands for its
// write). The session opened before is refused at once, with the token it minted, without
// waiting for the tick. A session with no recorded version
// counts as version 0: one an older release opened is refused once its account's rights
// change, and the upgrade itself refuses none.
func TestOlderReplicaPromotionRefusesEarlierSessionsAtOnce(t *testing.T) {
	t.Parallel()
	s, u, _, _ := rolesFixture(t)
	other := createTestUserNamed(t, s, "unchanged")
	oldBinarySession(t, s, "old-binary", u.ID)
	oldBinarySession(t, s, "untouched", other.ID)
	if err := s.RecordIssuedToken(&IssuedToken{JTI: "before", UserID: u.ID, ClientID: "billing", SessionID: "session", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, hash := range []string{"hash", "old-binary", "untouched"} {
		if !sessionLive(t, s, hash) {
			t.Fatalf("%s refused before any change of rights", hash)
		}
	}
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	for hash, want := range map[string]bool{"hash": false, "old-binary": false, "untouched": true} {
		if sessionLive(t, s, hash) != want {
			t.Fatalf("after the promotion: session %s live=%v, want %v", hash, !want, want)
		}
	}
	if revoked, err := s.IsTokenRevoked("before"); err != nil || !revoked {
		t.Fatalf("a token minted before the promotion is still valid (%v)", err)
	}
	// A sign-in after the change opens a session that holds.
	if err := s.CreateSession(&Session{ID: "after", UserID: u.ID, SessionTokenHash: "after", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if !sessionLive(t, s, "after") {
		t.Fatal("a session opened after the promotion is refused")
	}
}

// An older replica moves the account holder without ending anything (plain SQL stands for
// its write). Every write or read admitted by an access token alone refuses the new holder's
// earlier token at once, without waiting for the tick; the next sign-in's token is admitted.
func TestEarlierTokensAreRefusedAfterAnOlderReplicasHolderChange(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const org, next = "moves", "moves-next"
	erasureOrg(t, s, org, map[string]string{"next": "active"})
	for _, client := range []string{"portal", "kydrive"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: client, ClientName: client, ClientType: "confidential",
			RedirectURIsJSON: `["https://` + client + `.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='`+client+`'`,
			`INSERT INTO org_apps(org_id,app_id,enabled) SELECT '`+org+`',id,TRUE FROM app_registry WHERE client_id='`+client+`' ON CONFLICT DO NOTHING`)
	}
	if err := s.SetMFAMethod(&MFAMethod{ID: "m-next", UserID: next, MethodType: "totp", EncryptedSecret: "enc"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=? WHERE id=?`, time.Now().UTC(), next); err != nil {
		t.Fatal(err)
	}
	signIn := func(id string) {
		t.Helper()
		at := time.Now().UTC().Add(-time.Second)
		if err := s.CreateSession(&Session{ID: id, UserID: next, SessionTokenHash: id, ExpiresAt: at.Add(time.Hour),
			AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at, FactorAuthenticatedAt: &at, FactorMethod: "totp"}}); err != nil {
			t.Fatal(err)
		}
		for _, client := range []string{"portal", "kydrive"} {
			if err := s.RecordIssuedToken(&IssuedToken{JTI: id + client, UserID: next, ClientID: client, SessionID: id, ExpiresAt: at.Add(15 * time.Minute)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	p, o := s.Platform(), s.Org(OrgID{org})
	checks := []struct {
		name    string
		run     func(session string) error
		refused error
	}{
		{"member write", func(id string) error {
			return s.inTx(func(tx *sql.Tx) error {
				return p.CheckHolderToken(tx, time.Now().UTC(), org, next, "portal", id+"portal")
			})
		}, ErrHolderToken},
		{"termination", func(id string) error {
			return s.inTx(func(tx *sql.Tx) error {
				return p.CheckHolderStepUp(tx, time.Now().UTC(), org, next, "portal", id+"portal")
			})
		}, ErrHolderToken},
		{"org blocks grant", func(id string) error {
			_, err := p.IssueOrgBlocksGrant(t.Context(), org, next, "portal", id+"portal", PlatformCaller{},
				func(string, string, time.Time) (string, error) { return "grant", nil })
			return err
		}, ErrHolderToken},
		{"keyring read", func(id string) error {
			_, err := o.KeyringAppKeyForToken(next, "kydrive", id+"kydrive")
			if errors.Is(err, sql.ErrNoRows) { // admitted; no key was ever stored
				return nil
			}
			return err
		}, ErrKeyringDenied},
		{"seen heads", func(id string) error {
			_, err := o.SeenHeadsRead(SeenCaller{UserID: next, Client: "kydrive", JTI: id + "kydrive"}, 0, 0, time.Now().UTC())
			return err
		}, ErrSeenHeadsDenied},
	}
	signIn("before")
	for _, c := range checks[3:] { // the first three need the holder
		if err := c.run("before"); err != nil {
			t.Fatalf("%s before the change: %v", c.name, err)
		}
	}
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='`+next+`' WHERE id='`+org+`'`)
	signIn("after")
	for _, c := range checks {
		if err := c.run("before"); !errors.Is(err, c.refused) {
			t.Errorf("%s with the earlier token: %v, want %v", c.name, err, c.refused)
		}
		if err := c.run("after"); err != nil {
			t.Errorf("%s with a token from the next sign-in: %v", c.name, err)
		}
	}
	var revoked bool
	if err := s.db.QueryRow(`SELECT revoked_at IS NOT NULL FROM issued_tokens WHERE jti='beforeportal'`).Scan(&revoked); err != nil || revoked {
		t.Fatalf("the earlier token was revoked before the tick (%v), so this test proves nothing", err)
	}
}

// The two writes that spend a step-up grant beside the session lookup refuse, in their own
// transaction, a grant the new account holder proved before an older replica's change.
func TestEarlierGrantsAreRefusedAfterAnOlderReplicasHolderChange(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "office", 1)
	next := f.members[0]
	n, err := f.request(t, "198.51.100.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.approve(t, n.ID, f.staffB); err != nil {
		t.Fatal(err)
	}
	op := "POST /api/user/office-networks/" + n.ID + "/confirm"
	confirm := func(session, hash string) error {
		return f.orgStore.HolderConfirmOfficeNetwork(OfficeConfirmation{NetworkID: n.ID, HolderID: next, SessionID: session, GrantHash: hash, Operation: op,
			From: netip.MustParseAddr("198.51.100.5"), Attest: true}, nil)
	}
	confirmSession, confirmHash := f.grant(t, next, op, "totp")
	eraseSession, eraseHash := f.grant(t, next, testEraseOp, "totp")
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='`+next+`' WHERE id='office'`)
	if err := confirm(confirmSession, confirmHash); !errors.Is(err, ErrOfficeStepUp) {
		t.Errorf("office network confirmed with the earlier grant: %v", err)
	}
	if _, err := f.orgStore.Erase(next, eraseSession, eraseHash, testEraseOp, &AuditEvent{ID: uuid.NewString()}); !errors.Is(err, ErrErasureStepUp) {
		t.Errorf("erased with the earlier grant: %v", err)
	}
	if err := confirm(f.grant(t, next, op, "totp")); err != nil {
		t.Errorf("office network with the next sign-in's grant: %v", err)
	}
	if _, err := erase(t, s, "office", next, "totp"); err != nil {
		t.Errorf("erasure with the next sign-in's grant: %v", err)
	}
}

// Older replicas change rights the way they always have (plain SQL: a promotion, a
// delegation): nothing ends. The tick ends what was proven before, with back-channel
// logout, and keeps a sign-in completed since. Replicas ticking together take each account
// once, and a change this version makes leaves the tick nothing.
func TestEndRaisedAuthorityEndsWhatOlderReplicasLeft(t *testing.T) {
	stores := replicas(t, 4)
	s := stores[0]
	if err := s.CreateOAuthClient(&OAuthClient{ID: "app", ClientName: "app", ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true, BackchannelLogoutURI: "https://app.example.com/backchannel"}, nil); err != nil {
		t.Fatal(err)
	}
	u, v := createTestUserNamed(t, s, "promoted"), createTestUserNamed(t, s, "delegate")
	for _, x := range []*User{u, v} {
		if err := s.CreateSession(&Session{ID: "before-" + x.ID, UserID: x.ID, SessionTokenHash: "before-" + x.ID, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.EnsureClientSession("app", "before-"+x.ID, x.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateMFAToken(&MFAToken{ID: "pending", UserID: u.ID, TokenHash: "pending", ExpiresAt: time.Now().UTC().Add(time.Minute), ProvenAuthority: AuthorityStamp(0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',?)`, v.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(&Session{ID: "since", UserID: u.ID, SessionTokenHash: "since", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var taken atomic.Int32
	together(t, stores, func(_ int, r *Store) error {
		n, err := r.Platform().EndRaisedAuthority(time.Now().UTC())
		taken.Add(int32(n))
		return err
	})
	if taken.Load() != 2 {
		t.Fatalf("the replicas took %d accounts, want 2 once", taken.Load())
	}
	for _, x := range []*User{u, v} {
		var rows, queued int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, "before-"+x.ID).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM logout_deliveries WHERE user_id=? AND client_id='app'`, x.ID).Scan(&queued); err != nil {
			t.Fatal(err)
		}
		if rows != 0 || queued != 1 {
			t.Fatalf("%s: %d earlier sessions left, %d back-channel logouts queued", x.Username, rows, queued)
		}
	}
	if !sessionLive(t, s, "since") {
		t.Fatal("the tick ended a session opened after the change")
	}
	if tok, err := s.GetValidMFAToken("pending", 5); err != nil || tok != nil {
		t.Fatalf("a second-factor step from before the change survived the tick (%v)", err)
	}
	if n, err := s.Platform().EndRaisedAuthority(time.Now().UTC()); err != nil || n != 0 {
		t.Fatalf("a second tick took %d accounts (%v)", n, err)
	}
	if err := s.DefaultOrg().SetDelegations(v.ID, Delegations{Helpdesk: true}, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Platform().EndRaisedAuthority(time.Now().UTC()); err != nil || n != 0 {
		t.Fatalf("a change this version made left the tick %d accounts (%v)", n, err)
	}
}

// kycalendar.admin opens the browser keyring (calendarAdminSQL), so for an administrator a
// change in who holds it is a change of rights: direct assignment, group membership, the
// membership's expiry and the role's deletion each raise the version and end the session.
// An ordinary user holding it gains nothing in KyIdentity and keeps theirs, as does an
// administrator given another Calendar role.
func TestCalendarAdminRoleIsAChangeOfRights(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kycalendar", ClientName: "Calendar", ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	rows, _, err := s.ListAppRecords("kycalendar", 25, 0)
	if err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	app := rows[0].ID
	admin, member := createTestUserNamed(t, s, "cal-admin"), createTestUserNamed(t, s, "cal-member")
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, admin.ID); err != nil {
		t.Fatal(err)
	}
	calendarAdmin, err := s.CreateAppRole(app, "kycalendar.admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := s.CreateAppRole(app, "kycalendar.viewer", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().CreateGroup(&Group{ID: "signers", Name: "Signers"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(app, calendarAdmin.ID, "groups", "signers", true, nil); err != nil {
		t.Fatal(err)
	}
	version := func(id string) int64 {
		t.Helper()
		u, err := s.DefaultOrg().GetUserByID(id)
		if err != nil || u == nil {
			t.Fatal(err)
		}
		return u.AuthorityVersion
	}
	n := 0
	open := func(u *User) string {
		t.Helper()
		n++
		hash := fmt.Sprintf("%s-%d", u.Username, n)
		if err := s.CreateSession(&Session{ID: hash, UserID: u.ID, SessionTokenHash: hash, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return hash
	}
	step := func(what string, change func() error, u *User, ends bool) {
		t.Helper()
		hash, before := open(u), version(u.ID)
		if err := change(); err != nil {
			t.Fatal(what, err)
		}
		if (version(u.ID) != before) != ends || sessionLive(t, s, hash) == ends {
			t.Fatalf("%s: version %d to %d, session live %v; want it ended: %v", what, before, version(u.ID), sessionLive(t, s, hash), ends)
		}
		if raised, err := s.Platform().EndRaisedAuthority(time.Now().UTC()); err != nil || raised != 0 {
			t.Fatalf("%s left the tick %d accounts (%v)", what, raised, err)
		}
	}
	assign := func(role *AppRole, kind, principal string, on bool) func() error {
		return func() error { return s.DefaultOrg().SetAppRoleAssignment(app, role.ID, kind, principal, on, nil) }
	}
	step("direct assignment to an administrator", assign(calendarAdmin, "users", admin.ID, true), admin, true)
	step("direct removal from an administrator", assign(calendarAdmin, "users", admin.ID, false), admin, true)
	step("direct assignment to an ordinary user", assign(calendarAdmin, "users", member.ID, true), member, false)
	step("another Calendar role for an administrator", assign(viewer, "users", admin.ID, true), admin, false)
	step("joining a group that holds it", func() error { return s.DefaultOrg().SetGroupMembership("signers", admin.ID, true, nil) }, admin, true)
	// Moving the end date moves no right; reaching it does, and the sweep ends the session then.
	now := time.Now().UTC()
	until := func(at time.Time) func() error {
		return func() error { return s.DefaultOrg().SetGroupMembershipUntil("signers", admin.ID, &at, "", nil) }
	}
	sweep := func(at time.Time) func() error {
		return func() error { _, err := s.Platform().RunDueExpiries(at); return err }
	}
	step("that membership gets an end date", until(now.Add(time.Hour)), admin, false)
	step("a later end date", until(now.Add(3*time.Hour)), admin, false)
	step("an earlier end date", until(now.Add(2*time.Hour)), admin, false)
	step("a sweep before it", sweep(now.Add(time.Hour)), admin, false)
	step("the sweep once it is reached", sweep(now.Add(2*time.Hour+time.Second)), admin, true)
	step("assignment again", assign(calendarAdmin, "users", admin.ID, true), admin, true)
	step("the role's deletion", func() error { return s.DeleteAppRole(app, calendarAdmin.ID, nil) }, admin, true)
}

// Whatever writes who holds a role in identityAppRoles, the database raises the version of
// each administrator it names, in that write (plain SQL stands for an older replica) and
// before any tick: a session from before is refused at once. An ordinary holder, and a
// write about any other role, raise nobody.
func TestEveryWriteOfAnIdentityAppRoleRaisesTheVersion(t *testing.T) {
	t.Parallel()
	for i, role := range identityAppRoles {
		t.Run(role.name, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := s.db.Exec(q, args...); err != nil {
					t.Fatal(q, err)
				}
			}
			app := map[string]string{}
			for _, client := range []string{role.client, "another"} {
				if err := s.CreateOAuthClient(&OAuthClient{ID: client, ClientName: client, ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
					t.Fatal(err)
				}
				var id string
				if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id=?`, client).Scan(&id); err != nil {
					t.Fatal(err)
				}
				app[client] = id
			}
			now := time.Now().UTC()
			addRole := func(id, client, name string) {
				t.Helper()
				exec(`INSERT INTO app_roles(id,app_id,name,created_at) VALUES(?,?,?,?)`, id, app[client], name, now)
			}
			addRole("listed", role.client, role.name)
			addRole("viewer", role.client, "viewer")
			addRole("namesake", "another", role.name)
			for _, g := range []string{"signers", "readers"} {
				if err := s.DefaultOrg().CreateGroup(&Group{ID: g, Name: g}, nil); err != nil {
					t.Fatal(err)
				}
			}
			admin := createTestUserNamed(t, s, fmt.Sprintf("admin-%d", i))
			second := createTestUserNamed(t, s, fmt.Sprintf("second-%d", i))
			member := createTestUserNamed(t, s, fmt.Sprintf("member-%d", i))
			exec(`UPDATE users SET role='admin' WHERE id IN (?,?)`, admin.ID, second.ID)
			version := func(id string) (v int64) {
				t.Helper()
				if err := s.db.QueryRow(`SELECT COALESCE((SELECT version FROM user_authority WHERE user_id=?),0)`, id).Scan(&v); err != nil {
					t.Fatal(err)
				}
				return v
			}
			n := 0
			// write runs q and expects it to raise exactly the named accounts.
			write := func(what string, raised []*User, q string, args ...any) {
				t.Helper()
				n++
				before := map[string]int64{}
				for _, u := range []*User{admin, second, member} {
					before[u.ID] = version(u.ID)
					hash := fmt.Sprintf("%s-%d", u.ID, n)
					if err := s.CreateSession(&Session{ID: hash, UserID: u.ID, SessionTokenHash: hash, ExpiresAt: now.Add(time.Hour)}); err != nil {
						t.Fatal(err)
					}
				}
				exec(q, args...)
				for _, u := range []*User{admin, second, member} {
					want := slices.Contains(raised, u)
					if live := sessionLive(t, s, fmt.Sprintf("%s-%d", u.ID, n)); (version(u.ID) != before[u.ID]) != want || live == want {
						t.Fatalf("%s: %s went from version %d to %d, earlier session live %v; want raised %v", what, u.Username, before[u.ID], version(u.ID), live, want)
					}
				}
			}
			a, both := []*User{admin}, []*User{admin, second}
			const users, groups, members = `app_role_user_assignments`, `app_role_group_assignments`, `group_memberships`
			assign := `INSERT INTO ` + users + `(role_id,user_id) VALUES(?,?)`
			write("another role of the client", nil, assign, "viewer", admin.ID)
			write("a role of that name in another app", nil, assign, "namesake", admin.ID)
			write("an ordinary user", nil, assign, "listed", member.ID)
			write("assignment", a, assign, "listed", admin.ID)
			write("the assignment moves to another user", both, `UPDATE `+users+` SET user_id=? WHERE role_id='listed' AND user_id=?`, second.ID, admin.ID)
			write("removal", []*User{second}, `DELETE FROM `+users+` WHERE role_id='listed' AND user_id=?`, second.ID)
			exec(`DELETE FROM ` + users + ` WHERE role_id='namesake'`)
			write("an assignment moves to the role", a, `UPDATE `+users+` SET role_id='listed' WHERE role_id='viewer' AND user_id=?`, admin.ID)
			write("and to another role", a, `UPDATE `+users+` SET role_id='viewer' WHERE role_id='listed' AND user_id=?`, admin.ID)

			join := `INSERT INTO ` + members + `(org_id,group_id,user_id) VALUES('` + DefaultOrgID + `',?,?)`
			write("a group without the role", nil, join, "readers", second.ID)
			write("a group without the role yet", nil, join, "signers", admin.ID)
			write("the group gets the role", a, `INSERT INTO `+groups+`(role_id,group_id) VALUES('listed','signers')`)
			write("the role moves to another group", both, `UPDATE `+groups+` SET group_id='readers' WHERE role_id='listed'`)
			write("and back", both, `UPDATE `+groups+` SET group_id='signers' WHERE role_id='listed'`)
			write("joining", []*User{second}, join, "signers", second.ID)
			until := func(at time.Time) []any { return []any{at.Unix(), admin.ID} }
			const end = `UPDATE ` + members + ` SET expires_at=? WHERE group_id='signers' AND user_id=?`
			write("an end date", nil, end, until(now.Add(time.Hour))...)
			write("the same end date", nil, `UPDATE `+members+` SET expires_at=expires_at WHERE group_id='signers'`)
			write("a later end date", nil, end, until(now.Add(2*time.Hour))...)
			write("an earlier end date", nil, end, until(now.Add(time.Hour))...)
			write("an end date in the past", a, end, until(now.Add(-time.Hour))...)
			write("another one in the past", nil, end, until(now.Add(-2*time.Hour))...)
			write("live again", a, end, until(now.Add(time.Hour))...)
			write("no end date", nil, `UPDATE `+members+` SET expires_at=NULL WHERE group_id='signers' AND user_id=?`, admin.ID)
			write("leaving", []*User{second}, `DELETE FROM `+members+` WHERE group_id='signers' AND user_id=?`, second.ID)
			write("the group loses the role", a, `DELETE FROM `+groups+` WHERE role_id='listed'`)
			exec(`INSERT INTO ` + groups + `(role_id,group_id) VALUES('listed','signers')`)

			write("the role is renamed away", a, `UPDATE app_roles SET name='retired' WHERE id='listed'`)
			write("and back", a, `UPDATE app_roles SET name=? WHERE id='listed'`, role.name)
			write("its description", nil, `UPDATE app_roles SET description='x' WHERE id='listed'`)
			exec(`DELETE FROM app_roles WHERE id='namesake'`)
			write("the role moves to another app", a, `UPDATE app_roles SET app_id=? WHERE id='listed'`, app["another"])
			write("and back", a, `UPDATE app_roles SET app_id=? WHERE id='listed'`, app[role.client])
			write("the group's deletion", a, `DELETE FROM directory_groups WHERE id='signers'`)
			exec(assign, "listed", second.ID)
			write("the role's deletion", []*User{second}, `DELETE FROM app_roles WHERE id='listed'`)

			addRole("listed", role.client, role.name)
			exec(assign, "listed", admin.ID)
			exec(`DELETE FROM users WHERE id=?`, admin.ID)
			if version(admin.ID) != 0 {
				t.Fatal("a deleted account's assignment left a version row")
			}
		})
	}
}

// What sets a credential or enrols a device without a session ends in the change's own
// transaction, whichever release writes it (plain SQL) and before any tick: links, recovery
// codes and tickets with their unsent messages, pairing tokens, passkey grants. One issued
// after the change works. A holder change keeps them all, for the hand-over, and an
// unrelated edit or another account's change ends nothing.
func TestAChangeOfRightsEndsEarlierSessionlessProofs(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	role := identityAppRoles[0]
	if err := s.CreateOAuthClient(&OAuthClient{ID: role.client, ClientName: "c", ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO app_roles(id,app_id,name,created_at) SELECT 'listed',id,?,? FROM app_registry WHERE client_id=?`, role.name, time.Now().UTC(), role.client)

	// issue gives the account one proof of each kind and returns a count of those that live.
	issue := func(u *User) (reset string, live func() map[string]int) {
		t.Helper()
		now := time.Now().UTC()
		reset, err := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		tag := uuid.NewString()
		if err := s.CreateDevicePairingToken(&DevicePairingToken{ID: tag, UserID: u.ID, TokenHash: tag, PINHash: tag, ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
			t.Fatal(err)
		}
		for _, purpose := range []string{hostedPasskeyGrant, "guided_onboarding_grant", "guided_onboarding_session", "hosted_register", "guided_register", "guided_assert", "recovery_assert", "register", "authenticate", "hosted_authenticate"} {
			if err := s.CreateWebAuthnChallenge(&WebAuthnChallenge{ID: purpose + tag, UserID: u.ID, Challenge: purpose + tag, Purpose: purpose, ExpiresAt: now.Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
		}
		for _, purpose := range []string{"verify", "reset", "ticket"} {
			exec(`INSERT INTO recovery_proofs(id,org_id,user_id,purpose,kind,proof,expires_at,created_at) VALUES(?,?,?,?,'email',?,?,?)`, purpose+tag, DefaultOrgID, u.ID, purpose, purpose+tag, now.Add(time.Hour).Unix(), now.Unix())
		}
		for _, notice := range []bool{false, true} {
			exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES(?,'email',?,'d',?,'x',?,0)`, fmt.Sprint(notice, tag), u.ID, notice, now.Add(time.Hour).Unix())
		}
		return reset, func() map[string]int {
			t.Helper()
			out := map[string]int{}
			at := time.Now().UTC()
			for what, q := range map[string]string{
				"links":              `SELECT COUNT(*) FROM account_tokens WHERE user_id=? AND used_at IS NULL AND expires_at>?`,
				"pairing":            `SELECT COUNT(*) FROM device_pairing_tokens WHERE user_id=? AND used_at IS NULL AND expires_at>?`,
				"challenges":         `SELECT COUNT(*) FROM webauthn_challenges WHERE user_id=? AND used_at IS NULL AND expires_at>? AND purpose NOT LIKE '%authenticate'`,
				"sign-in challenges": `SELECT COUNT(*) FROM webauthn_challenges WHERE user_id=? AND used_at IS NULL AND expires_at>? AND purpose LIKE '%authenticate'`,
				"recovery":           `SELECT COUNT(*) FROM recovery_proofs WHERE user_id=? AND created_at<>0`,
				"messages":           `SELECT COUNT(*) FROM recovery_outbox WHERE user_id=? AND NOT notice`,
				"notices":            `SELECT COUNT(*) FROM recovery_outbox WHERE user_id=? AND notice`,
			} {
				var n int
				if err := s.db.QueryRow(q, []any{u.ID, at}[:strings.Count(q, "?")]...).Scan(&n); err != nil {
					t.Fatal(what, err)
				}
				out[what] = n
			}
			return out
		}
	}
	all := map[string]int{"links": 1, "pairing": 1, "challenges": 8, "sign-in challenges": 2, "recovery": 3, "messages": 1, "notices": 1}
	// Sign-in challenges stay: their finish compares the version and says to sign in again.
	ended := map[string]int{"links": 0, "pairing": 0, "challenges": 0, "sign-in challenges": 2, "recovery": 0, "messages": 0, "notices": 1}
	for _, c := range []struct {
		what, setup, change string
		ends                bool
	}{
		{"promotion", ``, `UPDATE users SET role='admin' WHERE id=?`, true},
		{"demotion", `UPDATE users SET role='admin' WHERE id=?`, `UPDATE users SET role='user' WHERE id=?`, true},
		{"delegation", ``, `INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',CURRENT_TIMESTAMP)`, true},
		{"delegation changed", `INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',CURRENT_TIMESTAMP)`, `UPDATE admin_delegations SET kind='helpdesk' WHERE user_id=?`, true},
		{"delegation removed", `INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',CURRENT_TIMESTAMP)`, `DELETE FROM admin_delegations WHERE user_id=?`, true},
		{"identity app role", `UPDATE users SET role='admin' WHERE id=?`, `INSERT INTO app_role_user_assignments(role_id,user_id) VALUES('listed',?)`, true},
		{"account holder", ``, `UPDATE orgs SET account_holder_user_id=? WHERE id='` + DefaultOrgID + `'`, false},
		{"display name", ``, `UPDATE users SET display_name='Renamed' WHERE id=?`, false},
	} {
		t.Run(c.what, func(t *testing.T) {
			u, other := createTestUserNamed(t, s, uuid.NewString()), createTestUserNamed(t, s, uuid.NewString())
			if c.setup != "" {
				exec(c.setup, u.ID)
			}
			reset, live := issue(u)
			_, otherLive := issue(other)
			if got := live(); !maps.Equal(got, all) {
				t.Fatalf("before the change: %v", got)
			}
			exec(c.change, u.ID)
			want := all
			if c.ends {
				want = ended
			}
			if got := live(); !maps.Equal(got, want) {
				t.Fatalf("after the change: %v, want %v", got, want)
			}
			if got := otherLive(); !maps.Equal(got, all) {
				t.Fatalf("another account: %v", got)
			}
			_, err := s.RedeemAccountToken(reset, "reset", 1, 0, []byte("fixture-record"), nil)
			if c.ends != errors.Is(err, ErrNotFound) || (!c.ends && err != nil) {
				t.Fatalf("the earlier reset link: %v", err)
			}
			if c.ends {
				later, _ := issue(u)
				if _, err := s.RedeemAccountToken(later, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
					t.Fatalf("a reset link from after the change: %v", err)
				}
			}
		})
	}
}

// A token without a session (from before sessions were recorded) counts as version 0, like
// a session without a row: valid until its account's rights change, then refused at once.
// The tick revokes it, and ends a forward-auth login whose KyIdentity session is gone.
func TestTokensWithoutASessionFollowTheVersion(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u, other := createTestUserNamed(t, s, "changed"), createTestUserNamed(t, s, "unchanged")
	now := time.Now().UTC()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	exec(`INSERT INTO applications(id,name,url,icon_name,created_at) VALUES('wiki','Wiki','https://wiki.example.com','book',?)`, now)
	exec(`INSERT INTO proxy_apps(application_id,host,secret_hash,login_header,session_seconds,created_at) VALUES('wiki','wiki.example.com','x','X-User',3600,?)`, now.Unix())
	for _, x := range []*User{u, other} {
		exec(`INSERT INTO issued_tokens(jti,user_id,client_id,expires_at) VALUES(?,?,'app',?)`, x.ID, x.ID, now.Add(time.Hour))
		exec(`INSERT INTO forward_sessions(hash,application_id,host,user_id,session_id,created_at,expires_at) VALUES(?,'wiki','wiki.example.com',?,'purged',?,?)`, x.ID, x.ID, now.Unix(), now.Add(time.Hour).Unix())
	}
	revoked := func(id string) bool {
		t.Helper()
		r, err := s.IsTokenRevoked(id)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if revoked(u.ID) || revoked(other.ID) {
		t.Fatal("a token was refused before any change of rights")
	}
	exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID)
	if !revoked(u.ID) || revoked(other.ID) {
		t.Fatalf("after the change: refused %v, another account's %v", revoked(u.ID), revoked(other.ID))
	}
	if n, err := s.Platform().EndRaisedAuthority(now); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	for id, want := range map[string]int{u.ID: 0, other.ID: 1} {
		var tokens, forward int
		if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM issued_tokens WHERE user_id=? AND revoked_at IS NULL),(SELECT COUNT(*) FROM forward_sessions WHERE user_id=?)`, id, id).Scan(&tokens, &forward); err != nil {
			t.Fatal(err)
		}
		if tokens != want || forward != want {
			t.Fatalf("after the tick: %d tokens, %d forward-auth logins, want %d", tokens, forward, want)
		}
	}
}

// A forward-auth cookie, and a code not yet redeemed, hold only under the version their login
// was opened with: after a change an older replica writes (plain SQL) the check, the re-check
// of a shared cached answer and the redemption refuse them at once, before any tick, whether
// or not the login is still there. Another account's keep working, and so does the next
// sign-in's, also once its login is gone.
func TestForwardAuthFollowsTheVersion(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const host = "wiki.test"
	card := &Application{ID: uuid.NewString(), Name: "Wiki", URL: "https://" + host + "/", IconName: "book", Enabled: true}
	if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: host, LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: 3600, SecretHash: "h"}, nil); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	exec(`UPDATE app_registry SET access_mode='all_active_users', auth_factor='password' WHERE launcher_id=?`, card.ID)
	redeem := func(name string) error {
		_, _, err := s.RedeemForwardCode(name, host, "nonce", name, nil)
		return err
	}
	// login opens a session and mints a code in it; both are named name.
	login := func(u *User, name string) {
		t.Helper()
		at := time.Now().UTC()
		if err := s.CreateSession(&Session{ID: name, UserID: u.ID, SessionTokenHash: name, ExpiresAt: at.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateForwardCode(&ForwardCode{Hash: name, AppID: card.ID, Host: host, SessionID: name, UserID: u.ID, NonceHash: "nonce", Path: "/"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	purge := func(name string) { t.Helper(); exec(`DELETE FROM sessions WHERE id=?`, name) }
	works := func(when, name string, want bool) {
		t.Helper()
		fs, err := s.ForwardSessionFor(name, host)
		if err != nil {
			t.Fatal(err)
		}
		live, err := s.ForwardSessionLive(name, host)
		if err != nil {
			t.Fatal(err)
		}
		if (fs != nil) != want || live != want {
			t.Fatalf("%s: %s: check %v, cached answer %v, want %v", when, name, fs != nil, live, want)
		}
	}
	changed, other := createTestUserNamed(t, s, "changed"), createTestUserNamed(t, s, "unchanged")
	for _, u := range []*User{changed, other} {
		for _, kind := range []string{"cookie-", "purged-", "pending-"} {
			login(u, kind+u.Username)
		}
		for _, kind := range []string{"cookie-", "purged-"} {
			if err := redeem(kind + u.Username); err != nil {
				t.Fatal(err)
			}
		}
		purge("purged-" + u.Username)
		works("before the change", "cookie-"+u.Username, true)
		works("before the change", "purged-"+u.Username, true)
	}
	exec(`UPDATE users SET role='admin' WHERE id=?`, changed.ID)
	works("after the change", "cookie-changed", false)
	works("after the change", "purged-changed", false)
	works("after the change", "cookie-unchanged", true)
	works("after the change", "purged-unchanged", true)
	if err := redeem("pending-changed"); !errors.Is(err, ErrForwardDenied) {
		t.Fatalf("a code from before the change: %v", err)
	}
	if err := redeem("pending-unchanged"); err != nil {
		t.Fatalf("another account's code: %v", err)
	}
	login(changed, "since")
	if err := redeem("since"); err != nil {
		t.Fatalf("a code from after the change: %v", err)
	}
	works("signed in again", "since", true)
	if _, err := s.Platform().EndRaisedAuthority(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	works("after the tick", "since", true)
	works("after the tick", "cookie-changed", false)
	works("after the tick", "purged-changed", false)
	purge("since")
	works("after the tick, login gone", "since", true)
}

// Re-authenticating renews the browser's session in place, with its tokens. A session from
// before a change of rights is not renewed: its ID under the new version would bring its
// earlier tokens back. The sign-in opens a session of its own.
func TestASessionFromBeforeAChangeIsNotRenewed(t *testing.T) {
	t.Parallel()
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%v", change), func(t *testing.T) {
			s, u, _, _ := rolesFixture(t)
			now := time.Now().UTC()
			if err := s.RecordIssuedToken(&IssuedToken{JTI: "before", UserID: u.ID, ClientID: "billing", SessionID: "session", ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateAuthorizationInteraction(&AuthorizationInteraction{Hash: "again", BrowserHash: "browser", UserID: u.ID, OriginalSessionID: "session", CreatedAt: now, ExpiresAt: now.Add(time.Minute), Request: "client_id=billing"}); err != nil {
				t.Fatal(err)
			}
			if change {
				if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID); err != nil {
					t.Fatal(err)
				}
			}
			at := time.Now().UTC()
			sess := &Session{ID: "own", UserID: u.ID, SessionTokenHash: "own", ExpiresAt: at.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
			if err := s.CreateSessionForInteraction(sess, "again", "browser"); err != nil {
				t.Fatal(err)
			}
			if want := map[bool]string{false: "session", true: "own"}[change]; sess.ID != want || !sessionLive(t, s, "own") {
				t.Fatalf("the sign-in holds session %q, want %q", sess.ID, want)
			}
			for _, when := range []string{"before", "after"} {
				if revoked, err := s.IsTokenRevoked("before"); err != nil || revoked != change {
					t.Fatalf("%s the tick: the earlier token revoked=%v (%v), want %v", when, revoked, err, change)
				}
				if _, err := s.Platform().EndRaisedAuthority(time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// The writes that take the request's session as proof compare its version in their own
// transaction, so a request already past the session lookup when an older replica writes a
// change (plain SQL) does nothing with the new rights.
func TestARequestUnderWayIsRefusedAfterAChange(t *testing.T) {
	t.Parallel()
	s, u, _, _ := rolesFixture(t)
	org := s.DefaultOrg()
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "current", UserID: u.ID, SessionTokenHash: "current", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateStepUpToken(&StepUpToken{ID: "grant", UserID: u.ID, SessionID: "current", TokenHash: "grant", Operation: "op", ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	policies, err := s.ListEnrollmentPolicies()
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, want bool) {
		t.Helper()
		if ok, err := s.HasValidStepUpToken("grant", u.ID, "current", "op"); err != nil || ok != want {
			t.Fatalf("%s: step-up grant valid %v (%v), want %v", when, ok, err, want)
		}
		if p, err := s.PreviewEnrollmentPolicy(policies[0], "current"); err != nil || p.CanActivate != want {
			t.Fatalf("%s: the administrator may activate a policy %v (%v), want %v", when, p.CanActivate, err, want)
		}
	}
	expect("before the change", true)
	if err := org.ChangePassword(u.ID, "current", 1, 0, []byte("record"), nil); err != nil {
		t.Fatalf("before the change: %v", err)
	}
	if err := s.CreateStepUpToken(&StepUpToken{ID: "grant2", UserID: u.ID, SessionID: "current", TokenHash: "grant2", Operation: "op", ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE step_up_tokens SET token_hash='spent' WHERE id='grant'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE step_up_tokens SET token_hash='grant' WHERE id='grant2'`); err != nil {
		t.Fatal(err)
	}
	expect("after the password change", true)
	if _, err := s.db.Exec(`INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',?)`, u.ID, now); err != nil {
		t.Fatal(err)
	}
	expect("after the change", false)
	if err := org.ChangePassword(u.ID, "current", 1, 1, []byte("record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the change: %v", err)
	}
}

// On PostgreSQL migrations 59 and 60 add columns to the tables of a sign-in under way, and a
// long reader (a dump) can keep them from the lock. They give up each wait quickly and pause,
// so sign-ins never queue behind one for long; it fails while the reader stays, leaving the
// schema as it was, and succeeds within its retries once the reader goes.
func TestPostgresAuthorityMigrationDoesNotHoldUpSignIns(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 59, "opaque_logins", "mfa_tokens", "webauthn_challenges")
}

func TestPostgresPairingMigrationDoesNotHoldUpSignIns(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 60, "mfa_challenges", "native_devices", "device_pairing_tokens")
}

// Migration 67 adds a column to the ledger that every recovery text reserves its place in.
func TestPostgresRecoveryCountryMigrationDoesNotHoldUpSends(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 67, "recovery_sends")
}

// Migration 68 adds a column to the organisations, which every sign-in reads.
func TestPostgresExportFeedMigrationDoesNotHoldUpSignIns(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 68, "orgs")
}

func migrationDoesNotHoldUpSignIns(t *testing.T, version int, tables ...string) {
	t.Helper()
	requirePostgres(t)
	saved, savedTimeout := migrations, pgMigration52LockTimeout
	t.Cleanup(func() { migrations, pgMigration52LockTimeout = saved, savedTimeout })
	migrations = slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version >= version })
	before := slices.MaxFunc(migrations, func(a, b migration) int { return a.version - b.version }).version
	s, err := New(filepath.Join(t.TempDir(), "schema-before.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pgMigration52LockTimeout = "200ms"
	for _, held := range tables {
		migrations = saved
		conn, err := s.rdb.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := conn.QueryRow(`SELECT COUNT(*) FROM ` + held).Scan(&n); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		slowest := make(chan time.Duration)
		go func() {
			var longest time.Duration
			for {
				select {
				case <-stop:
					slowest <- longest
					return
				case <-time.After(10 * time.Millisecond):
				}
				start := time.Now()
				for _, table := range tables {
					var n int
					if err := s.atomicDB().QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
						t.Error(table, err)
					}
				}
				longest = max(longest, time.Since(start))
			}
		}()
		start := time.Now()
		err = s.withMigrationLease(s.migrate)
		took := time.Since(start)
		close(stop)
		// Each wait of the default lock_timeout is 5 s.
		if longest := <-slowest; longest > 3*time.Second {
			t.Errorf("%s: a sign-in's read waited %s behind the migration", held, longest)
		}
		if !isPostgresOnlineIndexRetryable(err) || took > 15*time.Second {
			t.Fatalf("%s held: %v after %s", held, err, took)
		}
		var at int
		if err := s.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&at); err != nil || at != before {
			t.Fatalf("%s held: schema version %d (%v)", held, at, err)
		}
		if held != tables[len(tables)-1] {
			_ = conn.Rollback()
			continue
		}
		time.AfterFunc(500*time.Millisecond, func() { _ = conn.Rollback() })
		if err := s.withMigrationLease(s.migrate); err != nil {
			t.Fatalf("the reader went away: %v", err)
		}
	}
}

// Only identityAppRoles name an app role KyIdentity evaluates. A query in this package that
// compares an app role's name, or spells a listed role, anywhere else fails here: list the
// role (so the triggers treat it as a change of rights) or add the query below with why it
// grants nothing.
func TestOnlyListedAppRolesAreEvaluatedByName(t *testing.T) {
	t.Parallel()
	// Queries that compare an app role's name without granting anything in KyIdentity.
	grantsNothing := map[string]string{
		"installer_setup.go: SELECT id,name,description FROM app_roles WHERE app_id=? AND lower(name)=lower(?)": "finds the installer's role to reuse; holding it is granted by assignment",
		"launcher.go: UPDATE app_roles SET administrator=TRUE WHERE lower(name)=lower(?)":                       "launcher card display only",
	}
	compares := regexp.MustCompile(`(?i)\bname\)?\s*(=|<>|!=|\bIN\s*\(|\bLIKE\b)`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range identityAppRoles {
				if strings.Contains(text, r.name) && !(file == "app_roles.go" && text == r.name) {
					t.Errorf("%s spells the identity app role %q outside identityAppRoles: %q", file, r.name, text)
				}
			}
			// pragma_table_info compares column names, not role names.
			if strings.Contains(text, "app_roles") && !strings.Contains(text, "pragma_table_info") && compares.MatchString(text) {
				key := ""
				for k := range grantsNothing {
					if parts := strings.SplitN(k, ": ", 2); parts[0] == file && strings.Contains(text, parts[1]) {
						key = k
					}
				}
				if key == "" {
					t.Errorf("%s compares an app role's name outside identityAppRoles: %q", file, text)
				}
				seen[key] = true
			}
			return true
		})
	}
	for k := range grantsNothing {
		if !seen[k] {
			t.Errorf("listed query no longer found: %s", k)
		}
	}
}
