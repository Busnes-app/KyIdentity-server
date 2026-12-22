package store

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
// write). The session opened before is refused at once, with the token it minted, instead
// of carrying administrator rights until the tick. A session with no recorded version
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
	step("that membership's expiry", func() error {
		if _, err := s.db.Exec(`UPDATE group_memberships SET expires_at=unixepoch()-1 WHERE user_id=?`, admin.ID); err != nil {
			return err
		}
		_, err := s.Platform().RunDueExpiries(time.Now().UTC())
		return err
	}, admin, true)
	step("assignment again", assign(calendarAdmin, "users", admin.ID, true), admin, true)
	step("the role's deletion", func() error { return s.DeleteAppRole(app, calendarAdmin.ID, nil) }, admin, true)
}

// Only identityAppRoles name an app role KyIdentity evaluates. A query in this package that
// compares an app role's name, or spells a listed role, anywhere else fails here: list the
// role (so roleChangeTx treats it as a change of rights) or add the query below with why it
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
