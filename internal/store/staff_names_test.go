package store

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestStaffNameLookalikes(t *testing.T) {
	t.Parallel()
	customer := namePolicy{domains: []string{"shared.example"}}
	staff := namePolicy{domains: []string{"shared.example"}, staff: true}
	hit := func(p namePolicy, field, value string) (bool, bool) {
		t.Helper()
		ids, operatorOnly, err := p.matches(NameClaim{Field: field, Value: value})
		if err != nil {
			t.Fatalf("%s %q: %v", field, value, err)
		}
		return slices.Contains(ids, staffNameRule), operatorOnly
	}
	// The prefix and what looks the same: refused in every field.
	same := []string{"adm_sam", "ADM_Sam", "Adm_", "аdm_sam", "αdm_sam", "４dm_sam", "4dm_sam", "adrn_sam", "a\u00addm_sam", "adm\u200b_sam",
		"ádm_sam", "adm＿sam", "adm﹍sam", "adm‿sam", "admˍsam", "adm\u0332sam", "adm\u200b\u0332sam", "𝐚𝐝𝐦_sam",
		"AD\u041c_sam", "ad\u043c_sam", "AD\u039c_sam", "A\u13a0M_sam", "AD\u13b7_sam", "A\ua4d3M_sam", "AD\ua4df_sam", "AD\u16d6_sam",
		"\u13aa\u13a0\u13b7_sam", "\uab7a\uab70\uab87_sam", "\u1d00\u1d05\u1d0d_sam", "a\u0111m_sam",
		"\u2800adm_sam", "a\u2800dm_sam", "adm\u2800_sam", "adm\u2017sam"}
	// A line under a space reads as an underscore; no address has a space.
	underlined := []string{"adm \u0332sam", "adm\u00a0\u0333sam"}
	// Another separator: refused where the value is an address or a user name.
	separated := []string{"adm-sam", "adm.sam", "adm–sam", "adm−sam", "ADM-Bau", "Adm.Smith", "adm۔sam"}
	// No separator after the letters, or other letters.
	free := []string{"admiral", "adm", "admin-free", "administration", "adm1", "adam_smith", "ad_sam", "badm_sam", "adn_sam", "madm_x",
		"\u0410\u0434\u043c\u0438\u0440\u0430\u043b", "\u041c\u0430\u0440\u0438\u044f_\u041f\u0435\u0442\u0440\u043e\u0432\u0430", "\u0391\u03b4\u03ac\u03bc_\u039c\u03ac\u03bd\u03bf\u03c2", "\u041c\u0430\u0440\u0438\u044f"}
	for _, value := range same {
		for _, field := range []string{nameOrg, nameDisplay, nameSender, nameGuest, nameUsername} {
			if got, operatorOnly := hit(customer, field, value); !got || !operatorOnly {
				t.Errorf("%s %+q: matched=%v operatorOnly=%v", field, value, got, operatorOnly)
			}
			if got, _ := hit(staff, field, value); got {
				t.Errorf("%s %+q: refused for staff", field, value)
			}
		}
		for _, field := range []string{nameLogin, nameMailbox, nameNative, nameSendAs} {
			if got, operatorOnly := hit(customer, field, value+"@shared.example"); !got || !operatorOnly {
				t.Errorf("%s %+q: matched=%v operatorOnly=%v", field, value, got, operatorOnly)
			}
		}
	}
	for _, value := range append(separated, "ADM GmbH", "Adm. Smith", "adm sam", "adm\u2800sam") {
		if got, _ := hit(customer, nameUsername, value); !got {
			t.Errorf("username %+q passed", value)
		}
		for _, field := range []string{nameOrg, nameDisplay, nameSender, nameGuest} {
			if got, _ := hit(customer, field, value); got {
				t.Errorf("%s %+q: an ordinary name refused", field, value)
			}
		}
	}
	for _, value := range separated {
		for _, field := range []string{nameLogin, nameSendAs} {
			if got, _ := hit(customer, field, value+"@shared.example"); !got {
				t.Errorf("%s %+q passed", field, value)
			}
		}
	}
	for _, value := range underlined {
		for _, field := range []string{nameOrg, nameDisplay, nameSender, nameGuest, nameUsername} {
			if got, _ := hit(customer, field, value); !got {
				t.Errorf("%s %+q passed", field, value)
			}
		}
	}
	for _, value := range free {
		for _, field := range []string{nameOrg, nameDisplay, nameSender, nameGuest, nameUsername} {
			if got, _ := hit(customer, field, value); got {
				t.Errorf("%s %+q refused", field, value)
			}
		}
	}
	// On another domain it counts for signing in only, and another separator is somebody's own
	// address there.
	for _, value := range same {
		if got, operatorOnly := hit(customer, nameLogin, value+"@outside.example"); !got || !operatorOnly {
			t.Errorf("sign-in %+q on another domain: matched=%v operatorOnly=%v", value, got, operatorOnly)
		}
		if got, _ := hit(customer, nameSendAs, value+"@outside.example"); got {
			t.Errorf("send-as %+q on another domain refused", value)
		}
	}
	for _, value := range append(separated, free...) {
		if got, _ := hit(customer, nameLogin, value+"@outside.example"); got {
			t.Errorf("sign-in %+q on another domain refused", value)
		}
	}
	if got, _ := hit(staff, nameLogin, "adm_sam@example.net"); got {
		t.Error("staff sign-in address refused")
	}
	// An address that isn't read the way it is written is refused on every domain.
	for _, hidden := range []string{"\u202e", "\u2067", "\u200f", "\u0007", "\u0085"} {
		for _, field := range []string{nameLogin, nameSendAs} {
			for _, domain := range []string{"shared.example", "outside.example"} {
				if _, _, err := customer.matches(NameClaim{Field: field, Value: hidden + "x_mda@" + domain}); !errors.Is(err, errInvalidName) {
					t.Errorf("%s %+q on %s: %v", field, hidden, domain, err)
				}
			}
		}
	}
}

// A customer meets the rule on every way in; staff and a single-tenant install don't.
func TestStaffNamesAreRefusedForCustomers(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	staff, _ := nameTestOrg(t, s, "staff", "adm_first")
	org, alice := nameTestOrg(t, s, customerKind, "alice")
	add := func(id OrgID, username, email, display string) error {
		return s.Org(id).CreateUserWithSyncEvents(&User{ID: uuid.NewString(), Username: username, Email: email, DisplayName: display, Role: "user", Status: "disabled", Pending: true}, nil)
	}
	for refused, want := range map[[3]string]error{
		{"adm_bob", "bob@outside.example", "Bob"}:  ErrReservedName,
		{"adm-bob", "bob@outside.example", "Bob"}:  ErrReservedName,
		{"bob", "adm_bob@outside.example", "Bob"}:  ErrEmailInUse,
		{"bob", "bob@outside.example", "Adm_ Bob"}: ErrReservedName,
	} {
		if err := add(org, refused[0], refused[1], refused[2]); !errors.Is(err, want) {
			t.Errorf("customer %v: %v, want %v", refused, err, want)
		}
	}
	if err := add(org, "admiral", "admiral@outside.example", "Adm. Smith"); err != nil {
		t.Errorf("an ordinary customer name: %v", err)
	}
	// A member's user name is their sign-in address.
	for _, email := range []string{"adm.smith@outside.example", "adm-office@outside.example"} {
		if ok, err := s.Platform().EmailAvailable(email); err != nil || !ok {
			t.Errorf("sign-up refuses %s: %v %v", email, ok, err)
		}
		if err := add(org, email, email, "Ann Smith"); err != nil {
			t.Errorf("%s: %v", email, err)
		}
	}
	if err := add(org, "adm_smith@outside.example", "adm_smith@outside.example", "Ann Smith"); !errors.Is(err, ErrEmailInUse) {
		t.Errorf("adm_smith@outside.example: %v", err)
	}
	if err := add(org, "adm.smith", "ann@outside.example", "Ann Smith"); !errors.Is(err, ErrReservedName) {
		t.Errorf("a user name that is no address: %v", err)
	}
	if err := add(staff, "adm_bob", "adm_bob@outside.example", "Bob"); err != nil {
		t.Errorf("staff: %v", err)
	}
	if err := add(s.DefaultOrg().ID(), "adm-home", "adm_home@outside.example", "adm_home"); err != nil {
		t.Errorf("the default org: %v", err)
	}
	if ok, err := s.Platform().EmailAvailable("adm_new@outside.example"); err != nil || ok {
		t.Errorf("sign-up offers the address: %v %v", ok, err)
	}
	if ok, err := s.Platform().EmailAvailable("admiral.new@outside.example"); err != nil || !ok {
		t.Errorf("sign-up refuses an ordinary address: %v %v", ok, err)
	}
	// A name from before the rule stays, is listed, and is renamed by nobody.
	if _, err := s.db.Exec(`UPDATE users SET username='adm_alice' WHERE id=?`, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Org(org).EditUser(alice.ID, nil, func(u *User) (bool, error) { u.DisplayName = "Alice Jones"; return false, nil }); err != nil {
		t.Errorf("an account with an older name can't be edited: %v", err)
	}
	// So does an address with a hidden character: only a new one is refused.
	hidden := "\u202ex_mda@outside.example"
	if err := add(org, "bob", hidden, "Bob"); !errors.Is(err, errInvalidName) {
		t.Errorf("a new address with a hidden character: %v", err)
	}
	if ok, err := s.Platform().EmailAvailable(hidden); ok || !errors.Is(err, errInvalidName) {
		t.Errorf("sign-up offers an address with a hidden character: %v %v", ok, err)
	}
	if err := add(org, "carl", "carl@outside.example", "Carl"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email=?,username=?,status='active',pending=FALSE WHERE org_id=? AND username='carl'`, hidden, hidden, org.String()); err != nil {
		t.Fatal(err)
	}
	carl, err := s.GetUserByEmail(hidden)
	if err != nil || carl == nil {
		t.Fatalf("the account can't be found to sign in: %v", err)
	}
	if _, err := s.Org(org).EditUser(carl.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil }); err != nil {
		t.Errorf("disable: %v", err)
	}
	if _, err := s.Org(org).DeleteUser(carl.ID, nil); err != nil {
		t.Errorf("delete: %v", err)
	}
	report, err := s.Org(org).ReservedNameReport(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(report.Matches, func(m NameMatch) bool { return m.Target == alice.ID }) {
		t.Errorf("the report misses the older name: %+v", report)
	}
}

type staffRights struct {
	s             *Store
	o             *OrgStore
	app           AppRecord
	admin, member *AppRole
}

func staffRightsFixture(t *testing.T, kind string) (staffRights, *User, *User) {
	t.Helper()
	s, _, app, _ := rolesFixture(t)
	o, boss := s.DefaultOrg(), (*User)(nil)
	if kind != "" { // "" is a single-tenant install
		org, u := nameTestOrg(t, s, kind, "old_boss")
		o, boss = s.Org(org), u
	}
	staff := &User{ID: uuid.NewString(), Username: "carol", Email: "carol@outside.example", DisplayName: "Carol", Role: "user", Status: "active"}
	if err := o.CreateUser(staff); err != nil {
		t.Fatal(err)
	}
	f := staffRights{s: s, o: o, app: app}
	var err error
	if f.admin, err = s.CreateAppRole(app.ID, "kybilling.Admin", "", nil); err != nil {
		t.Fatal(err)
	}
	if f.member, err = s.CreateAppRole(app.ID, "reader", "", nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"admins", "readers", "later"} {
		if err := o.CreateGroup(&Group{ID: id, Name: id}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.SetAppRoleAssignment(app.ID, f.admin.ID, "groups", "admins", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.SetAppRoleAssignment(app.ID, f.member.ID, "groups", "readers", true, nil); err != nil {
		t.Fatal(err)
	}
	return f, boss, staff
}

// give lists every way an account can get administrator rights.
func (f staffRights) give(u *User) map[string]func() error {
	soon := time.Now().Add(time.Hour)
	return map[string]func() error{
		"administrator": func() error {
			_, err := f.o.EditUser(u.ID, nil, func(n *User) (bool, error) { n.Role = "admin"; return true, nil })
			return err
		},
		"helpdesk":  func() error { return f.o.SetDelegations(u.ID, Delegations{Helpdesk: true}, nil) },
		"auditor":   func() error { return f.o.SetDelegations(u.ID, Delegations{Auditor: true}, nil) },
		"app owner": func() error { return f.o.SetDelegations(u.ID, Delegations{AppOwner: []string{f.app.ID}}, nil) },
		"app role":  func() error { return f.o.SetAppRoleAssignment(f.app.ID, f.admin.ID, "users", u.ID, true, nil) },
		"joins the group": func() error {
			return f.o.SetGroupMembership("admins", u.ID, true, nil)
		},
		"joins for an hour": func() error { return f.o.SetGroupMembershipUntil("admins", u.ID, &soon, "", nil) },
		"group gets the role": func() error {
			if err := f.o.SetGroupMembership("later", u.ID, true, nil); err != nil {
				return err
			}
			return f.o.SetAppRoleAssignment(f.app.ID, f.admin.ID, "groups", "later", true, nil)
		},
	}
}

func TestStaffRightsNeedAStaffName(t *testing.T) {
	t.Parallel()
	for way := range (staffRights{admin: &AppRole{}}).give(&User{}) {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			f, _, carol := staffRightsFixture(t, "staff")
			if err := f.give(carol)[way](); !errors.Is(err, ErrStaffName) {
				t.Fatalf("carol: %v", err)
			}
			var rights bool
			if err := f.s.db.QueryRow(`SELECT `+staffRightsSQL+` FROM users u WHERE u.id=?`, carol.ID).Scan(&rights); err != nil || rights {
				t.Fatalf("a refused change left rights: %v %v", rights, err)
			}
			rename := func(name string) error {
				_, err := f.o.EditUser(carol.ID, nil, func(n *User) (bool, error) { n.Username = name; return false, nil })
				return err
			}
			if err := rename("adm_carol"); err != nil {
				t.Fatal(err)
			}
			if err := f.give(carol)[way](); err != nil {
				t.Fatalf("adm_carol: %v", err)
			}
			if err := rename("carol"); !errors.Is(err, ErrStaffName) {
				t.Fatalf("renamed away while holding rights: %v", err)
			}
			if err := rename("ADM_caroline"); err != nil {
				t.Fatalf("another staff name: %v", err)
			}
		})
		t.Run("customer "+way, func(t *testing.T) {
			t.Parallel()
			f, _, carol := staffRightsFixture(t, customerKind)
			if err := f.give(carol)[way](); errors.Is(err, ErrStaffName) {
				t.Fatalf("the rule reached a customer: %v", err)
			}
		})
	}
}

func TestHandedOutLinksEndWithAdministratorRights(t *testing.T) {
	t.Parallel()
	for way := range (staffRights{admin: &AppRole{}}).give(&User{}) {
		for _, kind := range []string{"", customerKind} {
			for _, link := range []string{"reset", "activation"} {
				t.Run(way+" "+kind+" "+link, func(t *testing.T) {
					t.Parallel()
					f, _, carol := staffRightsFixture(t, kind)
					if link == "activation" {
						if _, err := f.s.db.Exec(`UPDATE users SET pending=TRUE,status='disabled' WHERE id=?`, carol.ID); err != nil {
							t.Fatal(err)
						}
					}
					raw, err := f.o.IssueAccountToken(carol.ID, link, "manual", time.Hour, nil)
					if err != nil {
						t.Fatal(err)
					}
					live := func(want bool) {
						t.Helper()
						if ok, err := f.s.AccountTokenLive(raw, link); err != nil || ok != want {
							t.Fatalf("live %v, want %v: %v", ok, want, err)
						}
					}
					if err := f.o.SetGroupMembership("readers", carol.ID, true, nil); err != nil {
						t.Fatal(err)
					}
					if err := f.o.SetAppRoleAssignment(f.app.ID, f.member.ID, "users", carol.ID, true, nil); err != nil {
						t.Fatal(err)
					}
					live(true)
					if err := f.give(carol)[way](); kind == customerKind && errors.Is(err, ErrStaffOnly) {
						return // no such rights there
					} else if err != nil {
						t.Fatal(err)
					}
					live(false)
				})
			}
		}
	}
	t.Run("none is made for them", func(t *testing.T) {
		f, _, carol := staffRightsFixture(t, "")
		issue := func(ordinaryOnly bool) error {
			_, err := f.o.IssueManualTokenIf(carol.ID, "reset", time.Hour, nil, ordinaryOnly, nil)
			return err
		}
		if err := issue(true); err != nil {
			t.Fatalf("an ordinary account: %v", err)
		}
		if err := f.give(carol)["joins the group"](); err != nil {
			t.Fatal(err)
		}
		if err := issue(true); !errors.Is(err, ErrAdminAccount) {
			t.Fatalf("for helpdesk: %v", err)
		}
		if err := issue(false); err != nil {
			t.Fatalf("for an administrator: %v", err)
		}
	})
	t.Run("a mailed link stays", func(t *testing.T) {
		f, _, carol := staffRightsFixture(t, "")
		raw, _, err := f.o.IssueAccountTokenToEmail(carol.ID, "reset", time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.give(carol)["app role"](); err != nil {
			t.Fatal(err)
		}
		if ok, err := f.s.AccountTokenLive(raw, "reset"); err != nil || !ok {
			t.Fatalf("live %v: %v", ok, err)
		}
	})
}

func TestStaffRightsWithAnOlderName(t *testing.T) {
	t.Parallel()
	f, boss, carol := staffRightsFixture(t, "staff")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// From before the rule: an administrator, and a member of an administrators' group.
	exec(`INSERT INTO group_memberships(org_id,group_id,user_id) VALUES(?,'admins',?)`, f.o.org, carol.ID)
	exec(`INSERT INTO app_role_user_assignments(role_id,user_id) VALUES(?,?)`, f.admin.ID, carol.ID)
	exec(`INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'helpdesk',?)`, carol.ID, rowTime())
	exec(`INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',?)`, carol.ID, rowTime())
	exec(`UPDATE users SET username='ADM_' WHERE id=?`, boss.ID) // nothing after the prefix is no staff name
	ids, err := f.s.Platform().StaffNamesToChange()
	want := []string{boss.ID, carol.ID}
	slices.Sort(want)
	if err != nil || !slices.Equal(ids, want) {
		t.Fatalf("names to change: %v %v, want %v", ids, err, want)
	}
	late, soon := time.Now().Add(48*time.Hour), time.Now().Add(time.Hour)
	allowed := []struct {
		what string
		do   func() error
	}{
		{"edit the display name", func() error {
			_, err := f.o.EditUser(boss.ID, nil, func(n *User) (bool, error) { n.DisplayName = "Old Boss"; return false, nil })
			return err
		}},
		{"an ordinary role", func() error { return f.o.SetAppRoleAssignment(f.app.ID, f.member.ID, "users", carol.ID, true, nil) }},
		{"an ordinary group", func() error { return f.o.SetGroupMembership("readers", carol.ID, true, nil) }},
		{"the same membership", func() error { return f.o.SetGroupMembership("admins", carol.ID, true, nil) }},
		{"an end for the membership", func() error { return f.o.SetGroupMembershipUntil("admins", carol.ID, &late, "", nil) }},
		{"an earlier end", func() error { return f.o.SetGroupMembershipUntil("admins", carol.ID, &soon, "", nil) }},
		{"fewer delegations", func() error { return f.o.SetDelegations(carol.ID, Delegations{Auditor: true}, nil) }},
		{"disable", func() error {
			_, err := f.o.EditUser(carol.ID, nil, func(n *User) (bool, error) { n.Status = "disabled"; return true, nil })
			return err
		}},
		{"enable", func() error {
			_, err := f.o.EditUser(carol.ID, nil, func(n *User) (bool, error) { n.Status = "active"; return false, nil })
			return err
		}},
	}
	for _, step := range allowed {
		if err := step.do(); err != nil {
			t.Errorf("%s: %v", step.what, err)
		}
	}
	for what, do := range map[string]func() error{
		"a later end":        func() error { return f.o.SetGroupMembershipUntil("admins", carol.ID, &late, "", nil) },
		"no end":             func() error { return f.o.SetGroupMembership("admins", carol.ID, true, nil) },
		"another delegation": func() error { return f.o.SetDelegations(carol.ID, Delegations{Auditor: true, Helpdesk: true}, nil) },
	} {
		if err := do(); !errors.Is(err, ErrStaffName) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, step := range []struct {
		what string
		do   func() error
	}{
		{"leave the group", func() error { return f.o.SetGroupMembership("admins", carol.ID, false, nil) }},
		{"lose the role", func() error { return f.o.SetAppRoleAssignment(f.app.ID, f.admin.ID, "users", carol.ID, false, nil) }},
		{"no delegations", func() error { return f.o.SetDelegations(carol.ID, Delegations{}, nil) }},
		{"a plain name without rights", func() error {
			_, err := f.o.EditUser(carol.ID, nil, func(n *User) (bool, error) { n.Username = "caroline"; return false, nil })
			return err
		}},
	} {
		if err := step.do(); err != nil {
			t.Errorf("%s: %v", step.what, err)
		}
	}
	if ids, err := f.s.Platform().StaffNamesToChange(); err != nil || !slices.Equal(ids, []string{boss.ID}) {
		t.Fatalf("names to change afterwards: %v %v", ids, err)
	}
	// A new administrator needs the name from the start.
	for name, want := range map[string]error{"dave": ErrStaffName, "adm_dave": nil} {
		err := f.o.CreateUserWithSyncEvents(&User{ID: uuid.NewString(), Username: name, Email: name + "@outside.example", DisplayName: "Dave", Role: "admin", Status: "disabled", Pending: true}, nil)
		if !errors.Is(err, want) || want == nil && err != nil {
			t.Errorf("create %s: %v", name, err)
		}
	}
}

// A connected directory that puts an account into an administrators' group gives rights too:
// the whole write is refused without a staff name.
func TestStaffRightsThroughAConnectedDirectory(t *testing.T) {
	t.Parallel()
	f, _, _ := staffRightsFixture(t, "staff")
	source, err := f.o.CreateSCIMConnector("upstream", nil)
	if err != nil {
		t.Fatal(err)
	}
	account := func(name string) *User {
		u := &User{Username: name, Email: name + "@upstream.example", ExternalID: name, SourceConnectorID: source.ID, SourceActive: true}
		if err := f.s.CreateUpstreamUser(u, nil); err != nil {
			t.Fatal(err)
		}
		return u
	}
	dora, admDora := account("dora"), account("adm_dora")
	g := &Group{Name: "Upstream", SourceConnectorID: source.ID}
	if err := f.s.CreateUpstreamGroup(g, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.o.SetAppRoleAssignment(f.app.ID, f.admin.ID, "groups", g.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := replaceGroup(f.s, source.ID, g, []string{admDora.ID, dora.ID}, nil); !errors.Is(err, ErrStaffName) {
		t.Fatalf("dora joins: %v", err)
	}
	if got, err := f.s.GetUpstreamGroup(source.ID, g.ID); err != nil || len(got.Members) != 0 {
		t.Fatalf("a refused change left members: %+v %v", got, err)
	}
	if err := replaceGroup(f.s, source.ID, g, []string{admDora.ID}, nil); err != nil {
		t.Fatalf("adm_dora joins: %v", err)
	}
	// The directory can't rename away from it either, but it can always switch the account off.
	update := func(active bool) (*User, error) {
		return f.s.UpdateUpstreamUser(source.ID, admDora.ID, nil, func(u *User) error {
			u.Username, u.SourceActive = "dorothy", active
			return nil
		})
	}
	if _, err := update(true); !errors.Is(err, ErrStaffName) {
		t.Fatalf("renamed away while holding rights: %v", err)
	}
	if got, err := update(false); err != nil || got.SourceActive || got.Username != "adm_dora" {
		t.Fatalf("switched off with another name: %+v %v", got, err)
	}
}

// The apps know a customer's member without a mailbox as "member-" and a part of the ID, so no
// staff account gets such a name, with or without rights, by hand or from a connected directory.
func TestStaffNamesAreNotLikeAMembers(t *testing.T) {
	t.Parallel()
	f, _, _ := staffRightsFixture(t, "staff")
	source, err := f.o.CreateSCIMConnector("upstream", nil)
	if err != nil {
		t.Fatal(err)
	}
	create := func(name string) (*User, error) {
		u := &User{ID: uuid.NewString(), Username: name, Email: uuid.NewString() + "@outside.example", DisplayName: "Dave", Role: "user", Status: "disabled", Pending: true}
		return u, f.o.CreateUserWithSyncEvents(u, nil)
	}
	connected := func(name string) (*User, error) {
		u := &User{Username: name, Email: uuid.NewString() + "@upstream.example", ExternalID: name, SourceConnectorID: source.ID, SourceActive: true}
		return u, f.s.CreateUpstreamUser(u, nil)
	}
	dave, err := create("dave")
	if err != nil {
		t.Fatal(err)
	}
	dora, err := connected("dora")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]error{"member-0a1b2c3d": ErrUserConflict, "Member-X": ErrUserConflict, "membership": nil, "member-services@corp.example": nil} {
		_, byHand := create(name)
		_, renamed := f.o.EditUser(dave.ID, nil, func(u *User) (bool, error) { u.Username = name; return false, nil })
		_, connectedRename := f.s.UpdateUpstreamUser(source.ID, dora.ID, nil, func(u *User) error { u.Username = name; return nil })
		_, byDirectory := connected(name)
		for path, got := range map[string]error{"created": byHand, "renamed": renamed, "connected": byDirectory, "renamed by the directory": connectedRename} {
			if want != nil && !errors.Is(got, want) {
				t.Errorf("%s as %s: %v, want %v", path, name, got, want)
			}
		}
		if want == nil && byHand != nil {
			t.Errorf("created as %s: %v", name, byHand)
		}
	}
	// A customer's own names aren't told to the apps.
	if err := testOrg(t, f.s, customerKind).CreateUser(&User{ID: uuid.NewString(), Username: "member-0a1b2c3d", Email: "m@outside.example", DisplayName: "M", Role: "user", Status: "active"}); err != nil {
		t.Errorf("a customer's: %v", err)
	}
}

// A staff name somebody was renamed from stays theirs for a while: nobody else gets it, by
// any capitals, and the answer is the one for a taken name.
func TestStaffNameStaysWithItsLastHolder(t *testing.T) {
	t.Parallel()
	f, boss, carol := staffRightsFixture(t, "staff")
	rename := func(id, name string) error {
		_, err := f.o.EditUser(id, nil, func(n *User) (bool, error) { n.Username = name; return false, nil })
		return err
	}
	create := func(name string) error {
		return f.o.CreateUserWithSyncEvents(&User{ID: uuid.NewString(), Username: name, Email: uuid.NewString() + "@outside.example", DisplayName: "New", Role: "user", Status: "disabled", Pending: true}, nil)
	}
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrUserConflict) {
			t.Fatalf("%s: %v, want ErrUserConflict", what, err)
		}
	}
	entries := func(want int) {
		t.Helper()
		if n := rowCount(t, f.s, `SELECT COUNT(*) FROM retired_mailbox_addresses`); n != want {
			t.Fatalf("%d entries, want %d", n, want)
		}
	}
	ok("an ordinary name", rename(carol.ID, "caroline"))
	ok("the name it left", create("carol"))
	ok("first staff name", rename(carol.ID, "adm_carol"))
	ok("other capitals", rename(carol.ID, "ADM_Carol"))
	entries(0)
	ok("second staff name", rename(carol.ID, "adm_caroline"))
	entries(1)
	refused("created with the earlier name", create("Adm_carol"))
	refused("renamed to the earlier name", rename(boss.ID, "adm_CAROL"))
	source, err := f.o.CreateSCIMConnector("upstream", nil)
	ok("connector", err)
	refused("an inbound account", f.s.CreateUpstreamUser(&User{Username: "adm_carol", Email: "up@outside.example", ExternalID: "1", SourceConnectorID: source.ID, SourceActive: true}, nil))
	entries(1)
	ok("the holder takes it back", rename(carol.ID, "adm_carol"))
	refused("the other one is kept now", create("adm_caroline"))
	ok("an ordinary name again", rename(carol.ID, "carola"))
	refused("kept without a staff name too", create("adm_carol"))
	ok("another staff name", rename(carol.ID, "adm_last"))
	if n := rowCount(t, f.s, `SELECT COUNT(*) FROM retired_mailbox_addresses WHERE length(hash)<>64 OR user_id<>'`+carol.ID+`'`); n != 0 {
		t.Fatalf("%d entries hold something else", n)
	}
	// The account's deletion doesn't free the name.
	ok("delete", f.o.DeleteUserAtOnceForTest(carol.ID, nil))
	refused("after the deletion", create("adm_carol"))
	refused("the name it was deleted with", create("adm_last"))
	ok("an account nobody activated", create("adm_typo"))
	var typo string
	if err := f.s.db.QueryRow(`SELECT id FROM users WHERE username='adm_typo'`).Scan(&typo); err != nil {
		t.Fatal(err)
	}
	ok("its deletion", f.o.DeleteUserAtOnceForTest(typo, nil))
	ok("its name again", create("adm_typo"))
	if err := f.s.db.QueryRow(`SELECT id FROM users WHERE username='adm_typo'`).Scan(&typo); err != nil {
		t.Fatal(err)
	}
	ok("a rename before the activation", rename(typo, "adm_fixed"))
	ok("the name nobody was known by", create("adm_typo"))
	ok("the deletion after it", f.o.DeleteUserAtOnceForTest(typo, nil))
	ok("the second name", create("adm_fixed"))
	before := rowCount(t, f.s, `SELECT COUNT(*) FROM retired_mailbox_addresses`)
	plain := &User{ID: uuid.NewString(), Username: "erin", Email: "erin@outside.example", DisplayName: "Erin", Role: "user", Status: "active"}
	ok("an ordinary staff account", f.o.CreateUser(plain))
	ok("its deletion", f.o.DeleteUserAtOnceForTest(plain.ID, nil))
	entries(before)
	age := func(d time.Duration) {
		t.Helper()
		if _, err := f.s.db.Exec(`UPDATE retired_mailbox_addresses SET retired_at=?`, time.Now().Add(-d).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	age(staffNameKept - time.Hour)
	refused("an hour before the end", create("adm_carol"))
	refused("an hour before the end of the last name", create("adm_last"))
	age(staffNameKept + time.Hour)
	ok("after the end", create("adm_carol"))
	ok("after the end of the last name", create("adm_last"))
	// A customer has no staff names, so nothing is kept for one.
	before = rowCount(t, f.s, `SELECT COUNT(*) FROM retired_mailbox_addresses`)
	c, _, dora := staffRightsFixture(t, customerKind)
	if _, err := c.s.db.Exec(`UPDATE users SET username='adm_old' WHERE id=?`, dora.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.o.EditUser(dora.ID, nil, func(n *User) (bool, error) { n.Username = "dora"; return false, nil }); err != nil {
		t.Fatal(err)
	}
	if n := rowCount(t, c.s, `SELECT COUNT(*) FROM retired_mailbox_addresses`); n != 0 {
		t.Fatalf("a customer's rename left %d entries", n)
	}
	entries(before)
}

// A rename reaches the apps as an ordinary account update and ends nothing, also for the
// last administrator.
func TestStaffRenameEndsNothing(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	org, boss := nameTestOrg(t, s, "staff", "old_boss")
	o := s.Org(org)
	if err := s.CreatePairedSystem(&PairedSystem{ID: "target", Name: "target", SystemType: "scim", CallbackURL: "https://example.com/scim", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE system_id='target'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE orgs SET all_apps=TRUE WHERE id=?`, o.org); err != nil {
		t.Fatal(err)
	}
	if err := o.SetAppAssignment(app, "users", boss.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(deliverAll(t, s)); n != 1 {
		t.Fatalf("%d events for the new account", n)
	}
	if err := s.CreateSession(&Session{ID: "session", UserID: boss.ID, SessionTokenHash: "hash", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM account_sync_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := o.EditUser(boss.ID, nil, func(n *User) (bool, error) { n.Username = "adm_boss"; return false, nil }); err != nil {
		t.Fatalf("the last administrator's rename: %v", err)
	}
	events, err := scanStrings(s.db.Query(`SELECT event_type||' '||payload_json FROM account_sync_events`))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || !strings.HasPrefix(events[0], "user.updated ") || !strings.Contains(events[0], `"userName":"adm_boss"`) || !strings.Contains(events[0], `"active":true`) {
		t.Errorf("events: %q", events)
	}
	for _, table := range []string{"sessions", "logout_deliveries"} {
		want := map[string]int{"sessions": 1}[table]
		if n := rowCount(t, s, `SELECT COUNT(*) FROM `+table); n != want {
			t.Errorf("%s: %d rows, want %d", table, n, want)
		}
	}
}

// Every function that writes a user name is known here, and calls moveStaffNameTx unless a
// reason is given. A new one fails until it does too.
func TestEveryPathThatNamesAnAccountIsKnown(t *testing.T) {
	t.Parallel()
	known := map[string]string{
		"createUserWithSyncEvents": "",
		"updateUserTx":             "",
		"CreateUpstreamUser":       "",
		"FinishHR":                 "",
		"CreateUser":               "test fixtures only",
		"addPendingMember":         "customers only",
		"ApplyInstallerSetup":      "single-tenant only",
		"addPerson":                "puts closed accounts back after a restore: a name somebody has or had is never taken",
	}
	// The last form is a list of columns behind an optional one; its first character is the quote.
	names := regexp.MustCompile(`(?is)INSERT\s+INTO\s+users\b|\bUPDATE\s+users\s+SET\b.*\busername\s*=\s*\?|^.\s*username\s*=\s*\?\s*,`)
	files, err := filepath.Glob("../../*/*/*.go")
	if err != nil || len(files) < 100 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue // insertUserSQL: its users are found by its name
			}
			calls, writes := false, false
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					calls = calls || n.Name == "moveStaffNameTx"
					writes = writes || n.Name == "insertUserSQL"
				case *ast.BasicLit:
					writes = writes || n.Kind == token.STRING && names.MatchString(n.Value)
				}
				return true
			})
			if !writes {
				continue
			}
			found[fn.Name.Name] = true
			if reason, ok := known[fn.Name.Name]; !ok || reason == "" && !calls {
				t.Errorf("%s (%s) names an account without moveStaffNameTx", fn.Name.Name, name)
			}
		}
	}
	for fn := range known {
		if !found[fn] {
			t.Errorf("%s no longer names an account: remove it from the list", fn)
		}
	}
}
