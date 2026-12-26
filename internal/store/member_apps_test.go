package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// memberAppsOrg is a customer org with the holder fixture's apps plus the billing portal,
// as billing enables them.
func memberAppsOrg(t *testing.T, s *Store, apps map[string]string, name string) OrgID {
	t.Helper()
	org, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"included", "also-included", "globally-disabled", "portal"} {
		if err := EnableOrgAppForTest(s, org, apps[client], `{}`); err != nil {
			t.Fatal(err)
		}
	}
	holder := &User{ID: uuid.NewString(), Username: name + "-holder", Email: name + "-holder@example.test", DisplayName: "Holder", Role: "user", Status: "active"}
	if err := s.Org(org).CreateUser(holder); err != nil {
		t.Fatal(err)
	}
	if err := SetAccountHolderForTest(s, org, holder.ID); err != nil {
		t.Fatal(err)
	}
	return org
}

func memberAppsFixture(t *testing.T, s *Store) map[string]string {
	t.Helper()
	if err := s.CreateOAuthClient(&OAuthClient{ID: "portal", ClientName: "portal", ClientType: "confidential", ClientSecretHash: "fixture", RedirectURIsJSON: `["https://billing.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	return holderAppsFixture(t, s)
}

func newMember(name string) *User {
	return &User{ID: uuid.NewString(), Username: name, Email: name + "@example.test", DisplayName: "Member", Role: "user", Status: "active"}
}

// addPortalMember adds a member as the billing portal does and returns it activated.
func addPortalMember(t *testing.T, s *Store, org OrgID, token, email string) *User {
	t.Helper()
	_, _, err := s.Platform().PlatformMemberWrite(context.Background(), org.id, token, email, email, func(tx *sql.Tx, now time.Time) (int, any, error) {
		status, res, _, _, err := s.Platform().AddMember(tx, now, testCaller, org.id, email, "Member", "", "portal")
		return status, res, err
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.GetUserByEmail(email)
	if err != nil || u == nil {
		t.Fatal(u, err)
	}
	return u
}

func grantsOf(t *testing.T, s *Store, user string) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT a.client_id FROM app_user_assignments d JOIN app_registry a ON a.id=d.app_id WHERE d.user_id=? ORDER BY a.client_id`, user)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func wantGrants(t *testing.T, s *Store, user, when string, want ...string) {
	t.Helper()
	if got := grantsOf(t, s, user); !slices.Equal(got, want) {
		t.Fatalf("%s: grants %v, want %v", when, got, want)
	}
}

// A new member of a customer org is granted every app the org has enabled, whichever way
// they are added; the billing portal, disabled apps and roles are not. Members already
// there keep what they had.
func TestNewMemberGetsTheOrgsApps(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := memberAppsFixture(t, s)
	org := memberAppsOrg(t, s, apps, "a")
	token := scopedMemberToken(t, s)
	existing := newMember("existing")
	if err := s.Org(org).CreateUser(existing); err != nil {
		t.Fatal(err)
	}
	revisions := count(t, s, `SELECT SUM(revision) FROM app_registry`)

	invited := addPortalMember(t, s, org, token, "invited@example.test")
	wantGrants(t, s, invited.ID, "portal", "also-included", "included")
	if ok, err := s.ClientAccessAllowed(invited.ID, "included"); err != nil || ok {
		t.Fatalf("a pending member can open an app: %v %v", ok, err)
	}
	dbExec(t, s, `UPDATE users SET pending=FALSE,status='active' WHERE id=?`, invited.ID)
	created := newMember("created")
	if err := s.Org(org).CreateMemberWithSyncEvents(created, MemberApps{Portal: "portal"}, &AuditEvent{ActorID: "staff-1", Action: "admin.user_created", TargetID: created.ID, TargetType: "user", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*User{invited, created} {
		wantGrants(t, s, u.ID, u.Username, "also-included", "included")
		assertHolderAccess(t, s, u.ID, apps, true)
		if n := count(t, s, `SELECT COUNT(*) FROM app_role_user_assignments WHERE user_id=?`, u.ID); n != 0 {
			t.Fatal("a role was granted")
		}
	}
	for u, action := range map[string]string{invited.ID: "platform.member_apps_assigned", created.ID: "admin.user_apps_assigned"} {
		var actor, details string
		if err := s.db.QueryRow(`SELECT actor_id,details_json FROM audit_events WHERE org_id=? AND target_id=? AND action=?`, org.id, u, action).Scan(&actor, &details); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		ids := []string{apps["included"], apps["also-included"]}
		slices.Sort(ids)
		if want := `{"appIds":["` + ids[0] + `","` + ids[1] + `"],"userId":"` + u + `"}`; details != want || actor == "" {
			t.Fatalf("%s by %q: %s, want %s", action, actor, details, want)
		}
	}
	wantGrants(t, s, existing.ID, "existing member")
	if n := count(t, s, `SELECT SUM(revision) FROM app_registry`); n != revisions {
		t.Fatal("an org's member write changed the shared app records")
	}
}

// What the administrator withholds or removes stays away through every later change, and
// an app enabled later reaches new members only.
func TestRemovedMemberAppStaysRemoved(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := memberAppsFixture(t, s)
	org := memberAppsOrg(t, s, apps, "a")
	token := scopedMemberToken(t, s)

	withheld := newMember("withheld")
	if err := s.Org(org).CreateMemberWithSyncEvents(withheld, MemberApps{Portal: "portal", Chosen: &[]string{apps["included"]}}, nil); err != nil {
		t.Fatal(err)
	}
	removed := addPortalMember(t, s, org, token, "removed@example.test")
	// Before activation, so the activation is one of the later changes.
	if err := s.Org(org).SetAppAssignment(apps["also-included"], "users", removed.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	none := newMember("none")
	if err := s.Org(org).CreateMemberWithSyncEvents(none, MemberApps{Portal: "portal", Chosen: &[]string{}}, nil); err != nil {
		t.Fatal(err)
	}
	dbExec(t, s, `UPDATE users SET pending=FALSE,status='active' WHERE id=?`, removed.ID)

	platform := func(key string, fn func(tx *sql.Tx, now time.Time) error) {
		t.Helper()
		if _, _, err := s.Platform().PlatformWrite(context.Background(), token, key, key, func(tx *sql.Tx, now time.Time) (int, any, error) {
			return 200, nil, fn(tx, now)
		}); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	setApps := func(m map[string]OrgApp) func(*sql.Tx, time.Time) error {
		return func(tx *sql.Tx, _ time.Time) error { _, err := setOrgAppsTx(tx, org.id, m); return err }
	}
	on, off := true, false
	platform("app off", setApps(map[string]OrgApp{"also-included": {Enabled: &off}}))
	platform("app on", setApps(map[string]OrgApp{"also-included": {Enabled: &on}}))
	platform("new app", setApps(map[string]OrgApp{"not-requested": {Enabled: &on}}))
	for _, enable := range []bool{false, true} {
		platform(map[bool]string{false: "disable", true: "enable"}[enable], func(tx *sql.Tx, now time.Time) error {
			_, _, err := s.Platform().SetMemberEnabled(tx, now, testCaller, org.id, removed.ID, enable)
			return err
		})
	}
	platform("added again", func(tx *sql.Tx, now time.Time) error {
		status, _, _, _, err := s.Platform().AddMember(tx, now, testCaller, org.id, removed.Email, "Member", "", "portal")
		if status != 200 {
			t.Errorf("adding the member again: %d", status)
		}
		return err
	})
	if _, err := s.Org(org).EditUser(removed.ID, nil, func(u *User) (bool, error) { u.DisplayName = "Renamed"; return false, nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	wantGrants(t, s, withheld.ID, "withheld at creation", "included")
	wantGrants(t, s, removed.ID, "removed afterwards", "included")
	wantGrants(t, s, none.ID, "every app withheld")
	if ok, err := s.ClientAccessAllowed(removed.ID, "also-included"); err != nil || ok {
		t.Fatalf("the removed app opens again: %v %v", ok, err)
	}
	later := addPortalMember(t, s, org, token, "later@example.test")
	wantGrants(t, s, later.ID, "added after the new app", "also-included", "included", "not-requested")
}

// The grants, their audit row and the account commit together, provisioning included.
func TestNewMemberAppsAreAtomicAndProvisioned(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := memberAppsFixture(t, s)
	org := memberAppsOrg(t, s, apps, "a")
	token := scopedMemberToken(t, s)
	system := provisioningFixture(t, s, "target")
	if err := s.LinkAppRecords(apps["included"], system, 1, 1, nil); err != nil {
		t.Fatal(err)
	}
	u := newMember("provisioned")
	if err := s.Org(org).CreateMemberWithSyncEvents(u, MemberApps{Portal: "portal"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "target", u.ID); len(got) != 1 || got[0].Type != "user.created" {
		t.Fatalf("provisioning work: %+v", got)
	}
	for _, action := range []string{"admin.user_apps_assigned", "platform.member_apps_assigned"} {
		if _, err := s.db.Exec(dialect(s, `CREATE TRIGGER refuse_member_apps_audit BEFORE INSERT ON audit_events WHEN NEW.action='`+action+`' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)); err != nil {
			t.Fatal(err)
		}
		lost := newMember("lost")
		var err error
		if action == "admin.user_apps_assigned" {
			err = s.Org(org).CreateMemberWithSyncEvents(lost, MemberApps{Portal: "portal"}, nil)
		} else {
			_, _, err = s.Platform().PlatformMemberWrite(context.Background(), org.id, token, "lost", "lost", func(tx *sql.Tx, now time.Time) (int, any, error) {
				status, res, _, _, err := s.Platform().AddMember(tx, now, testCaller, org.id, lost.Email, "Member", "", "portal")
				return status, res, err
			})
		}
		if err == nil {
			t.Fatalf("%s: the member was added without its audit row", action)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM users WHERE email=?`, lost.Email); n != 0 {
			t.Fatalf("%s: the account outlived the failure", action)
		}
		dbExec(t, s, dialect(s, `DROP TRIGGER refuse_member_apps_audit`))
	}
}

// One org's apps never reach another org's member, and naming one is refused with nothing
// created; so is naming the billing portal.
func TestMemberAppsStayInTheirOrg(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := memberAppsFixture(t, s)
	a, b := memberAppsOrg(t, s, apps, "a"), memberAppsOrg(t, s, apps, "b")
	if err := EnableOrgAppForTest(s, b, apps["not-requested"], `{}`); err != nil {
		t.Fatal(err)
	}
	token := scopedMemberToken(t, s)
	wantGrants(t, s, addPortalMember(t, s, a, token, "in-a@example.test").ID, "org A", "also-included", "included")
	wantGrants(t, s, addPortalMember(t, s, b, token, "in-b@example.test").ID, "org B", "also-included", "included", "not-requested")
	for _, client := range []string{"not-requested", "portal", "globally-disabled"} {
		u := newMember("refused")
		if err := s.Org(a).CreateMemberWithSyncEvents(u, MemberApps{Portal: "portal", Chosen: &[]string{apps["included"], apps[client]}}, nil); !errors.Is(err, ErrMemberApps) {
			t.Fatalf("%s: %v", client, err)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id=?`, u.ID); n != 0 {
			t.Fatalf("%s: refused member exists", client)
		}
	}
	offered, err := s.Org(a).MemberApps("portal")
	if err != nil || len(offered) != 2 {
		t.Fatalf("offered in A: %+v %v", offered, err)
	}
}

// Staff accounts, dedicated administrators and self-hosted accounts are never granted an
// app, whatever their org has enabled; nor is a member a SCIM source owns.
func TestOnlyCustomerMembersGetApps(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := memberAppsFixture(t, s)
	staff, _ := nameTestOrg(t, s, "staff", "staff-admin")
	def := s.DefaultOrg()
	for _, org := range []OrgID{staff, {DefaultOrgID}} {
		if err := EnableOrgAppForTest(s, org, apps["included"], `{}`); err != nil {
			t.Fatal(err)
		}
	}
	for name, o := range map[string]*OrgStore{"staff": s.Org(staff), "default": def} {
		if offered, err := o.MemberApps("portal"); err != nil || len(offered) != 0 {
			t.Fatalf("%s org is offered %+v %v", name, offered, err)
		}
		for _, role := range []string{"admin", "user"} {
			u := newMember("new-" + name + "-" + role)
			if name == "staff" && role == "admin" {
				u.Username = "adm_" + u.Username
			}
			u.Role = role
			if err := o.CreateMemberWithSyncEvents(u, MemberApps{Portal: "portal"}, nil); err != nil {
				t.Fatal(err)
			}
			wantGrants(t, s, u.ID, name+" "+role)
		}
	}
	// D8 refuses an administrator in a customer org; no grant is left behind either.
	org := memberAppsOrg(t, s, apps, "a")
	admin := newMember("dedicated")
	admin.Role = "admin"
	if err := s.Org(org).CreateMemberWithSyncEvents(admin, MemberApps{Portal: "portal"}, nil); !errors.Is(err, ErrStaffOnly) {
		t.Fatalf("administrator in a customer org: %v", err)
	}
	wantGrants(t, s, admin.ID, "dedicated administrator")

	conn, err := s.Org(org).CreateSCIMConnector("upstream", nil)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{Username: "sourced", Email: "sourced@example.test", DisplayName: "Sourced", SourceConnectorID: conn.ID, ExternalID: "ext-1", SourceActive: true}
	if err := s.CreateUpstreamUser(u, nil); err != nil {
		t.Fatal(err)
	}
	wantGrants(t, s, u.ID, "SCIM member")
}

// While the server does not know the billing portal's client it cannot leave the portal
// out, so members are added without apps, through either path, and staff assign by hand.
func TestUnknownPortalClientGivesNoApps(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := memberAppsFixture(t, s)
	org := memberAppsOrg(t, s, apps, "a")
	for name, portal := range map[string]string{"empty": "", "unregistered": "gone"} {
		if offered, err := s.Org(org).MemberApps(portal); !errors.Is(err, ErrPortalClient) || offered != nil {
			t.Fatalf("%s: offered %+v %v", name, offered, err)
		}
		u := newMember("staff-" + name)
		if err := s.Org(org).CreateMemberWithSyncEvents(u, MemberApps{Portal: portal}, nil); err != nil {
			t.Fatal(err)
		}
		wantGrants(t, s, u.ID, name+" by staff")
		for _, chosen := range []string{"included", "portal"} {
			err := s.Org(org).CreateMemberWithSyncEvents(newMember("chosen"), MemberApps{Portal: portal, Chosen: &[]string{apps[chosen]}}, nil)
			if !errors.Is(err, ErrMemberApps) {
				t.Fatalf("%s: choosing %s: %v", name, chosen, err)
			}
		}
		email := name + "@example.test"
		if _, _, err := s.Platform().PlatformWrite(context.Background(), scopedMemberToken(t, s), name, name, func(tx *sql.Tx, now time.Time) (int, any, error) {
			status, res, inv, _, err := s.Platform().AddMember(tx, now, testCaller, org.id, email, "Member", "", portal)
			if err == nil && (status != 201 || res.Status != "pending" || inv == nil) {
				t.Errorf("%s: AddMember without apps: %d %+v", name, status, res)
			}
			return status, res, err
		}); err != nil {
			t.Fatal(err)
		}
		member, err := s.GetUserByEmail(email)
		if err != nil || member == nil {
			t.Fatal(member, err)
		}
		wantGrants(t, s, member.ID, name+" by the portal")
		if err := s.Org(org).SetAppAssignment(apps["included"], "users", member.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		wantGrants(t, s, member.ID, "assigned by hand", "included")
	}
}
