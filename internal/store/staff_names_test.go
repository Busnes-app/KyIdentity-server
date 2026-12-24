package store

import (
	"context"
	"errors"
	"slices"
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
		"ádm_sam", "adm＿sam", "adm﹍sam", "adm‿sam", "admˍsam", "adm\u0332sam", "adm\u200b\u0332sam", "𝐚𝐝𝐦_sam"}
	// Another separator: refused where the value is an address or a user name.
	separated := []string{"adm-sam", "adm.sam", "adm–sam", "adm−sam", "ADM-Bau", "Adm.Smith", "adm۔sam"}
	// No separator after the letters, or other letters.
	free := []string{"admiral", "adm", "admin-free", "administration", "adm1", "adam_smith", "ad_sam", "badm_sam", "adn_sam", "madm_x"}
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
	for _, value := range append(separated, "ADM GmbH", "adm sam") {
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
		if got, _ := hit(customer, nameSendAs, value+"@shared.example"); !got {
			t.Errorf("send-as %+q passed", value)
		}
	}
	for _, value := range free {
		for _, field := range []string{nameOrg, nameDisplay, nameSender, nameGuest, nameUsername} {
			if got, _ := hit(customer, field, value); got {
				t.Errorf("%s %+q refused", field, value)
			}
		}
	}
	// On another domain it counts for signing in only.
	for field, want := range map[string]bool{nameLogin: true, nameSendAs: false} {
		if got, _ := hit(customer, field, "adm_sam@example.net"); got != want {
			t.Errorf("%s on another domain: matched=%v", field, got)
		}
	}
	if got, _ := hit(staff, nameLogin, "adm_sam@example.net"); got {
		t.Error("staff sign-in address refused")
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
	org, boss := nameTestOrg(t, s, kind, "old_boss")
	o := s.Org(org)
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
