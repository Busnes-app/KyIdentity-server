package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// An app that is turned off and on again keeps its groups' members. Whoever leaves the group,
// is disabled or loses their own access meanwhile leaves the list, and nobody may open the app.
func TestGroupsKeepTheirMembersWhileTheAppIsOff(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, off, on string
		org           bool
		// other is what the second organisation's people may still do meanwhile.
		other bool
	}{
		{"off for the organisation", `UPDATE org_apps SET enabled=FALSE WHERE org_id=?`, `UPDATE org_apps SET enabled=TRUE WHERE org_id=?`, true, true},
		{"off for the installation", `UPDATE app_registry SET enabled=FALSE WHERE client_id='kycalendar'`, `UPDATE app_registry SET enabled=TRUE WHERE client_id='kycalendar'`, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			f := newSuiteRevFixture(t, s)
			other, err := CreateOrgForTest(s, customerKind)
			if err != nil {
				t.Fatal(err)
			}
			if err := EnableOrgAppForTest(s, other, f.app, `{}`); err != nil {
				t.Fatal(err)
			}
			x := &User{ID: "other-x", Username: "other-x", DisplayName: "x", Email: "other-x@example.test", PasswordHash: "x", Role: "user", Status: "active"}
			o2 := s.Org(other)
			if err := o2.CreateUser(x); err != nil {
				t.Fatal(err)
			}
			if err := o2.CreateGroup(&Group{ID: "other-g", Name: "other-g"}, nil); err != nil {
				t.Fatal(err)
			}
			if err := o2.SetGroupMembership("other-g", x.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := o2.SetSuiteGroup("other-g", true, nil, nil); err != nil {
				t.Fatal(err)
			}
			o, g1 := s.Org(f.org), f.group("g1")
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := s.db.Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			flip := func(q string) {
				t.Helper()
				if c.org {
					exec(q, f.org.String())
				} else {
					exec(q)
				}
			}
			// The bulk feed and the per-organisation list agree.
			want := func(step string, members ...string) {
				t.Helper()
				if got := suiteChanges(t, s, "kycalendar", 0)[g1].Members; !slices.Equal(got, members) {
					t.Fatalf("%s: feed %v, want %v", step, got, members)
				}
				groups, err := o.SuiteGroupsFor("kycalendar")
				if err != nil {
					t.Fatal(err)
				}
				i := slices.IndexFunc(groups, func(g SuiteGroup) bool { return g.ID == g1 })
				if i < 0 || !slices.Equal(groups[i].Members, members) {
					t.Fatalf("%s: list %v, want %v", step, groups, members)
				}
				if got := suiteChanges(t, s, "kycalendar", 0)["other-g"].Members; !slices.Equal(got, []string{x.ID}) {
					t.Fatalf("%s: the other organisation's group %v", step, got)
				}
			}
			mayOpen := func(id string) bool {
				return rowCount(t, s, `SELECT COUNT(*) FROM effective_app_access WHERE app_id=? AND user_id=?`, f.app, id) > 0
			}

			if err := o.SetGroupMembership(g1, f.c.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			want("on", f.a.ID, f.b.ID, f.c.ID)
			flip(c.off)
			want("off", f.a.ID, f.b.ID, f.c.ID)
			if mayOpen(f.a.ID) || mayOpen(x.ID) != c.other {
				t.Fatal("the group list must not change who may open the app")
			}
			if err := o.SetGroupMembership(g1, f.c.ID, false, nil); err != nil {
				t.Fatal(err)
			}
			want("left the group while off", f.a.ID, f.b.ID)
			exec(`UPDATE users SET status='disabled' WHERE id=?`, f.b.ID)
			want("disabled while off", f.a.ID)
			exec(`UPDATE org_apps SET access_mode='assigned_only' WHERE org_id=?`, f.org.String())
			want("own access lost while off")
			exec(`INSERT INTO app_user_assignments(app_id,user_id) VALUES(?,?)`, f.app, f.a.ID)
			want("assigned while off", f.a.ID)
			exec(`UPDATE oauth_clients SET enabled=FALSE WHERE id='kycalendar'`)
			if got := suiteChanges(t, s, "kycalendar", 0)[g1].Members; len(got) != 0 {
				t.Fatalf("client off: %v", got)
			}
			exec(`UPDATE oauth_clients SET enabled=TRUE WHERE id='kycalendar'`)
			flip(c.on)
			want("on again", f.a.ID)
			if !mayOpen(f.a.ID) || mayOpen(f.b.ID) || mayOpen(f.c.ID) {
				t.Fatal("access after the app is on again")
			}
		})
	}
}

// An organisation that is not active has no group members, whether the app is on or off.
func TestGroupsOfASuspendedOrgAreEmptyWhileTheAppIsOff(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newSuiteRevFixture(t, s)
	g1 := f.group("g1")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	want := func(step string, members ...string) {
		t.Helper()
		if got := suiteChanges(t, s, "kycalendar", 0)[g1].Members; !slices.Equal(got, members) {
			t.Fatalf("%s: feed %v, want %v", step, got, members)
		}
		groups, err := s.Org(f.org).SuiteGroupsFor("kycalendar")
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(groups, func(g SuiteGroup) bool { return g.ID == g1 })
		if i < 0 || !slices.Equal(groups[i].Members, members) {
			t.Fatalf("%s: list %v, want %v", step, groups, members)
		}
	}
	id := f.org.String()
	for _, off := range []string{`UPDATE org_apps SET enabled=FALSE WHERE org_id='` + id + `'`, `UPDATE app_registry SET enabled=FALSE WHERE client_id='kycalendar'`} {
		exec(off)
		want("off", f.a.ID, f.b.ID)
		exec(`UPDATE orgs SET status='suspended' WHERE id=?`, id)
		want("suspended")
		exec(`UPDATE orgs SET restore_hold='x' WHERE id=?`, id)
		want("held after a restore")
		exec(`UPDATE orgs SET restore_hold='' WHERE id=?`, id)
		exec(`UPDATE orgs SET status='active' WHERE id=?`, id)
		want("active again", f.a.ID, f.b.ID)
		exec(`UPDATE org_apps SET enabled=TRUE WHERE org_id=?`, id)
		exec(`UPDATE app_registry SET enabled=TRUE WHERE client_id='kycalendar'`)
	}
}

// The group feed has no mark for an UPDATE of app_group_assignments: a row is only ever added
// or deleted. Code that changes one in place needs a mark first (suiteMarks, a migration).
func TestGroupAssignmentsAreNeverUpdatedInPlace(t *testing.T) {
	t.Parallel()
	update := regexp.MustCompile(`(?i)UPDATE\s+app_group_assignments|INTO\s+app_group_assignments[^` + "`" + `]*DO\s+UPDATE`)
	files := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			files++
			b, err := os.ReadFile(path)
			if err == nil && update.Match(b) {
				t.Errorf("%s updates app_group_assignments in place", path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("read only %d files", files)
	}
}
