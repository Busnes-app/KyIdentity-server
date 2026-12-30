package store

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// suiteRevFixture is an org with kycalendar on for all its active users, three everyday
// users and two suite groups: g1 holds a and b, g2 holds b.
type suiteRevFixture struct {
	s       *Store
	org     OrgID
	app     string
	a, b, c *User
}

func newSuiteRevFixture(t *testing.T, s *Store) *suiteRevFixture {
	t.Helper()
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kycalendar", ClientName: "Calendar", ClientType: "confidential", RedirectURIsJSON: `["https://cal.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	f := &suiteRevFixture{s: s}
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='kycalendar'`).Scan(&f.app); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE app_registry SET access_mode='all_active_users',enabled=TRUE WHERE id=?`, f.app); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.org, err = CreateOrgForTest(s, customerKind); err != nil {
		t.Fatal(err)
	}
	if err := EnableOrgAppForTest(s, f.org, f.app, `{}`); err != nil {
		t.Fatal(err)
	}
	o := s.Org(f.org)
	mk := func(name string) *User {
		u := &User{ID: f.org.String()[:8] + "-" + name, Username: f.org.String()[:8] + "-" + name, DisplayName: name, Email: f.org.String()[:8] + "-" + name + "@example.test", PasswordHash: "x", Role: "user", Status: "active"}
		if err := o.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	f.a, f.b, f.c = mk("a"), mk("b"), mk("c")
	for g, members := range map[string][]*User{"g1": {f.a, f.b}, "g2": {f.b}} {
		id := f.org.String()[:8] + "-" + g
		if err := o.CreateGroup(&Group{ID: id, Name: id}, nil); err != nil {
			t.Fatal(err)
		}
		for _, u := range members {
			if err := o.SetGroupMembership(id, u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := o.SetSuiteGroup(id, true, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *suiteRevFixture) group(name string) string { return f.org.String()[:8] + "-" + name }

// changes is every entry after since, by group ID, read to the end.
func suiteChanges(t *testing.T, s *Store, client string, since int64) map[string]SuiteGroupChange {
	t.Helper()
	out := map[string]SuiteGroupChange{}
	after, afterID := since, ""
	for {
		page, err := s.Platform().SuiteGroupChanges(client, after, afterID, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range page {
			out[c.ID] = c
		}
		if len(page) < 2 {
			return out
		}
		after, afterID = page[len(page)-1].Revision, page[len(page)-1].ID
	}
}

func lastSuiteRevision(t *testing.T, s *Store) int64 {
	t.Helper()
	if err := s.stampSuiteGroups(); err != nil {
		t.Fatal(err)
	}
	var n int64
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(revision),0) FROM suite_groups`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Every change that alters an entry's name, state, app switches or members raises the
// revision of that entry's group, so the bulk feed lists it again.
func TestSuiteGroupRevisionRisesOnEveryEntryChange(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newSuiteRevFixture(t, s)
	o := s.Org(f.org)
	exec := func(q string, args ...any) func(t *testing.T) {
		return func(t *testing.T) {
			if _, err := s.db.Exec(q, args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	g1, g2 := f.group("g1"), f.group("g2")
	g3 := f.group("g3")
	if err := o.CreateGroup(&Group{ID: g3, Name: g3}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := o.SetSuiteGroup(g3, true, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		group  string
		change func(t *testing.T)
		// members is g1's entry afterwards, when it is still listed.
		members []string
	}{
		{"membership added", g1, func(t *testing.T) {
			if err := o.SetGroupMembership(g1, f.c.ID, true, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{f.a.ID, f.b.ID, f.c.ID}},
		{"membership removed", g1, func(t *testing.T) {
			if err := o.SetGroupMembership(g1, f.c.ID, false, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{f.a.ID, f.b.ID}},
		{"membership expiry set", g1, exec(`UPDATE group_memberships SET expires_at=? WHERE group_id=? AND user_id=?`, time.Now().Add(time.Hour).Unix(), g1, f.a.ID), []string{f.a.ID, f.b.ID}},
		{"membership lapsed", g1, exec(`UPDATE group_memberships SET expires_at=? WHERE group_id=? AND user_id=?`, time.Now().Add(-time.Minute).Unix(), g1, f.a.ID), []string{f.b.ID}},
		{"membership removed by the expiry sweep", g1, func(t *testing.T) {
			if _, err := s.Platform().RunDueExpiries(time.Now()); err != nil {
				t.Fatal(err)
			}
		}, []string{f.b.ID}},
		{"rejoined", g1, func(t *testing.T) {
			if err := o.SetGroupMembership(g1, f.a.ID, true, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{f.a.ID, f.b.ID}},
		// Administrators live in the staff org only, so a customer org's role write is a
		// no-op; it still names the column.
		{"role", g1, exec(`UPDATE users SET role='user' WHERE id=?`, f.a.ID), []string{f.a.ID, f.b.ID}},
		{"status", g1, exec(`UPDATE users SET status='disabled' WHERE id=?`, f.a.ID), []string{f.b.ID}},
		{"status back", g1, exec(`UPDATE users SET status='active' WHERE id=?`, f.a.ID), []string{f.a.ID, f.b.ID}},
		{"pending", g1, exec(`UPDATE users SET pending=TRUE WHERE id=?`, f.a.ID), []string{f.b.ID}},
		{"pending back", g1, exec(`UPDATE users SET pending=FALSE WHERE id=?`, f.a.ID), []string{f.a.ID, f.b.ID}},
		{"account end", g1, exec(`UPDATE users SET ends_at=? WHERE id=?`, time.Now().Add(time.Hour).Unix(), f.a.ID), []string{f.a.ID, f.b.ID}},
		{"app access mode", g1, exec(`UPDATE app_registry SET access_mode='assigned_only' WHERE id=?`, f.app), []string{}},
		{"direct assignment", g1, exec(`INSERT INTO app_user_assignments(app_id,user_id) VALUES(?,?)`, f.app, f.a.ID), []string{f.a.ID}},
		{"direct assignment expiry", g1, exec(`UPDATE app_user_assignments SET expires_at=? WHERE app_id=? AND user_id=?`, time.Now().Add(time.Hour).Unix(), f.app, f.a.ID), []string{f.a.ID}},
		{"direct assignment removed", g1, exec(`DELETE FROM app_user_assignments WHERE app_id=? AND user_id=?`, f.app, f.a.ID), []string{}},
		// b holds g2 only through its own membership: assigning the app to g2 changes g1.
		{"group assignment", g1, exec(`INSERT INTO app_group_assignments(app_id,group_id) VALUES(?,?)`, f.app, g2), []string{f.b.ID}},
		{"group assignment removed", g1, exec(`DELETE FROM app_group_assignments WHERE app_id=? AND group_id=?`, f.app, g2), []string{}},
		{"app enabled", g1, exec(`UPDATE app_registry SET access_mode='all_active_users',enabled=FALSE WHERE id=?`, f.app), []string{f.a.ID, f.b.ID}},
		{"app enabled back", g1, exec(`UPDATE app_registry SET enabled=TRUE WHERE id=?`, f.app), []string{f.a.ID, f.b.ID}},
		{"client disabled", g1, exec(`UPDATE oauth_clients SET enabled=FALSE WHERE id='kycalendar'`), []string{}},
		{"client enabled", g1, exec(`UPDATE oauth_clients SET enabled=TRUE WHERE id='kycalendar'`), []string{f.a.ID, f.b.ID}},
		{"org app access mode", g1, exec(`UPDATE org_apps SET access_mode='assigned_only' WHERE org_id=?`, f.org.String()), []string{}},
		{"org app access mode back", g1, exec(`UPDATE org_apps SET access_mode=NULL WHERE org_id=?`, f.org.String()), []string{f.a.ID, f.b.ID}},
		{"org app off", g1, exec(`UPDATE org_apps SET enabled=FALSE WHERE org_id=?`, f.org.String()), []string{f.a.ID, f.b.ID}},
		{"org app on", g1, exec(`UPDATE org_apps SET enabled=TRUE WHERE org_id=?`, f.org.String()), []string{f.a.ID, f.b.ID}},
		// Without its org_apps row the org is not the app's: the entry is gone, its revision rose.
		{"org app removed", g1, exec(`DELETE FROM org_apps WHERE org_id=?`, f.org.String()), nil},
		{"org app added", g1, func(t *testing.T) {
			if err := EnableOrgAppForTest(s, f.org, f.app, `{}`); err != nil {
				t.Fatal(err)
			}
		}, []string{f.a.ID, f.b.ID}},
		{"org all apps", g1, exec(`UPDATE orgs SET all_apps=TRUE WHERE id=?`, f.org.String()), []string{f.a.ID, f.b.ID}},
		{"group renamed", g1, func(t *testing.T) {
			if err := o.UpdateGroup(&Group{ID: g1, Name: g1 + " renamed"}, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{f.a.ID, f.b.ID}},
		{"app switch", g1, func(t *testing.T) {
			if _, err := o.SetSuiteGroup(g1, true, map[string]bool{"kycalendar": false}, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{}},
		{"app switch back", g1, func(t *testing.T) {
			if _, err := o.SetSuiteGroup(g1, true, map[string]bool{"kycalendar": true}, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{f.a.ID, f.b.ID}},
		{"suite off", g2, func(t *testing.T) {
			if _, err := o.SetSuiteGroup(g2, false, nil, nil); err != nil {
				t.Fatal(err)
			}
		}, nil},
		// Deleted first (its org_apps rows go with it; the org has all apps by now), then
		// re-created as its own change.
		{"client re-created", g1, func(t *testing.T) {
			if err := s.CreateOAuthClient(&OAuthClient{ID: "kycalendar", ClientName: "Calendar", ClientType: "confidential", RedirectURIsJSON: `["https://cal.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{}},
		{"re-created app open to all", g1, exec(`UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='kycalendar'`), []string{f.a.ID, f.b.ID}},
		{"erased", g1, func(t *testing.T) {
			if _, err := erase(t, s, f.org.String(), f.a.ID, "totp"); err != nil {
				t.Fatal(err)
			}
		}, []string{f.b.ID}},
		// No memberships go with it, so only its tombstone marks it.
		{"empty group deleted", g3, func(t *testing.T) {
			if err := o.DeleteGroup(g3, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{}},
		{"group deleted", g1, func(t *testing.T) {
			if err := o.DeleteGroup(g1, nil); err != nil {
				t.Fatal(err)
			}
		}, []string{}},
	} {
		if c.name == "client re-created" {
			if _, err := s.DeleteOAuthClient("kycalendar", nil); err != nil {
				t.Fatal(err)
			}
		}
		since := lastSuiteRevision(t, s)
		c.change(t)
		if c.name == "org app removed" {
			lastSuiteRevision(t, s)
			var rev int64
			if err := s.db.QueryRow(`SELECT revision FROM suite_groups WHERE group_id=?`, c.group).Scan(&rev); err != nil || rev <= since {
				t.Fatalf("%s: revision %d after %d (%v)", c.name, rev, since, err)
			}
			if _, listed := suiteChanges(t, s, "kycalendar", 0)[c.group]; listed {
				t.Fatalf("%s: still listed", c.name)
			}
			continue
		}
		got, ok := suiteChanges(t, s, "kycalendar", since)[c.group]
		if !ok || got.Revision <= since {
			t.Fatalf("%s: %s not listed after revision %d", c.name, c.group, since)
		}
		if c.members != nil && !slices.Equal(got.Members, c.members) {
			t.Fatalf("%s: members %v, want %v", c.name, got.Members, c.members)
		}
		// The bulk entry is the per-org entry.
		if c.members != nil {
			groups, err := o.SuiteGroupsFor("kycalendar")
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(groups, func(g SuiteGroup) bool { return g.ID == c.group })
			if i < 0 || fmt.Sprint(groups[i]) != fmt.Sprint(got.SuiteGroup) {
				t.Fatalf("%s: bulk %v, per-org %v", c.name, got.SuiteGroup, groups)
			}
		}
	}
}

// The feed lists only the caller's apps and the orgs it is told about: never another
// client's view, an org without the app, or the single-tenant default org.
func TestSuiteGroupChangesAreScoped(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newSuiteRevFixture(t, s)
	other, err := CreateOrgForTest(s, customerKind) // kycalendar off
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []*OrgStore{s.Org(other), s.DefaultOrg()} {
		id := o.ID().String()[:8] + "-hidden"
		if err := o.CreateGroup(&Group{ID: id, Name: id}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := o.SetSuiteGroup(id, true, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	got := suiteChanges(t, s, "kycalendar", 0)
	if len(got) != 2 || got[f.group("g1")].OrgID != f.org.String() || got[f.group("g2")].OrgID != f.org.String() {
		t.Fatalf("listed %v", got)
	}
	// A client outside the suite group apps, or unknown, gets nothing.
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kychat", ClientName: "c", ClientType: "confidential", RedirectURIsJSON: `["https://chat.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"kychat", "nope"} {
		if got := suiteChanges(t, s, client, 0); len(got) != 0 {
			t.Fatalf("%s listed %v", client, got)
		}
	}
	// Another suite app sees its own state: kypost is off by default.
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kypost", ClientName: "p", ClientType: "confidential", RedirectURIsJSON: `["https://post.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	var post string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='kypost'`).Scan(&post); err != nil {
		t.Fatal(err)
	}
	if err := EnableOrgAppForTest(s, f.org, post, `{}`); err != nil {
		t.Fatal(err)
	}
	for id, c := range suiteChanges(t, s, "kypost", 0) {
		if c.State != "archived" || len(c.Members) != 0 || c.OrgID != f.org.String() {
			t.Fatalf("kypost %s: %+v", id, c)
		}
	}
}

// Writers commit while readers page and stamp concurrently: every reader that pages to the
// end after the last write holds each group's final entry, and revisions never repeat.
func TestSuiteGroupChangesOrderingUnderConcurrentWrites(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		// The feed is multi-tenant, which runs on Postgres. SQLite has one writer, so stamps
		// cannot interleave, and six goroutines on it starve each other past the busy timeout.
		t.Skip("Postgres only: concurrent stamping")
	}
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newSuiteRevFixture(t, s)
	o := s.Org(f.org)
	groups := []string{f.group("g1"), f.group("g2")}
	for i := 3; i <= 8; i++ {
		id := f.group(fmt.Sprintf("g%d", i))
		if err := o.CreateGroup(&Group{ID: id, Name: id}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := o.SetSuiteGroup(id, true, nil, nil); err != nil {
			t.Fatal(err)
		}
		groups = append(groups, id)
	}
	users := []*User{f.a, f.b, f.c}
	type reader struct {
		state         map[string]SuiteGroupChange
		after         int64
		afterID       string
		lastRev       int64
		lastID        string
		outOfOrder    error
		seenRevisions map[int64]string
	}
	page := func(r *reader) error {
		for {
			got, err := onceUnlocked(func() ([]SuiteGroupChange, error) {
				return s.Platform().SuiteGroupChanges("kycalendar", r.after, r.afterID, 3)
			})
			if err != nil {
				return err
			}
			for _, c := range got {
				if c.Revision < r.lastRev || c.Revision == r.lastRev && c.ID <= r.lastID {
					r.outOfOrder = fmt.Errorf("%d.%s after %d.%s", c.Revision, c.ID, r.lastRev, r.lastID)
				}
				if id, ok := r.seenRevisions[c.Revision]; ok && id != c.ID {
					r.outOfOrder = fmt.Errorf("revision %d on %s and %s", c.Revision, id, c.ID)
				}
				r.seenRevisions[c.Revision] = c.ID
				r.lastRev, r.lastID = c.Revision, c.ID
				r.state[c.ID] = c
				// The cursor moves past each entry held, as an app's does.
				r.after, r.afterID = c.Revision, c.ID
			}
			if len(got) < 3 {
				return nil
			}
		}
	}
	readers := make([]*reader, 3)
	for i := range readers {
		readers[i] = &reader{state: map[string]SuiteGroupChange{}, seenRevisions: map[int64]string{}}
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan error, 16)
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				g, u := groups[(w*7+i)%len(groups)], users[(w+i)%len(users)]
				if _, err := onceUnlocked(func() (struct{}, error) {
					return struct{}{}, o.SetGroupMembership(g, u.ID, (i+w)%3 != 0, nil)
				}); err != nil {
					errs <- fmt.Errorf("writer %d: %w", w, err)
					return
				}
			}
		}(w)
	}
	var rg sync.WaitGroup
	for _, r := range readers {
		rg.Add(1)
		go func(r *reader) {
			defer rg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := page(r); err != nil {
					errs <- fmt.Errorf("reader: %w", err)
					return
				}
			}
		}(r)
	}
	wg.Wait()
	close(stop)
	rg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	want, err := o.SuiteGroupsFor("kycalendar")
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range readers {
		if err := page(r); err != nil { // the pass after the writes
			t.Fatal(err)
		}
		if r.outOfOrder != nil {
			t.Fatalf("reader %d: %v", i, r.outOfOrder)
		}
		for _, g := range want {
			if fmt.Sprint(r.state[g.ID].SuiteGroup) != fmt.Sprint(g) {
				t.Fatalf("reader %d holds %v for %s, want %v", i, r.state[g.ID].SuiteGroup, g.ID, g)
			}
		}
	}
}

// Hosted KyDrive has no group folders: the form doesn't offer them, a request for them is
// refused, and both feeds say archived, also for a switch stored earlier. Self-hosted keeps them.
func TestHostedGroupsHaveNoDriveFolders(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newSuiteRevFixture(t, s)
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kydrive", ClientName: "Drive", ClientType: "confidential", RedirectURIsJSON: `["https://drive.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='kydrive'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE app_registry SET access_mode='all_active_users',enabled=TRUE WHERE id=?`, app)
	if err := EnableOrgAppForTest(s, f.org, app, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().CreateGroup(&Group{ID: "own", Name: "Own"}, nil); err != nil {
		t.Fatal(err)
	}
	ids := func(settings SuiteGroupSettings) (out []string) {
		for _, a := range settings.Apps {
			out = append(out, a.ID)
		}
		return out
	}
	for _, tc := range []struct {
		org   OrgID
		group string
		want  string
		apps  []string
	}{
		{f.org, f.group("g1"), "archived", []string{"kycalendar", "kymessage", "kypost"}},
		{OrgID{s.DefaultOrg().org}, "own", "active", []string{"kycalendar", "kydrive", "kymessage", "kypost"}},
	} {
		o := s.Org(tc.org)
		set, err := o.SetSuiteGroup(tc.group, true, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := o.GetSuiteGroup(tc.group)
		if err != nil || !slices.Equal(ids(set), tc.apps) || !slices.Equal(ids(got), tc.apps) {
			t.Errorf("%s: apps %v and %v, %v, want %v", tc.want, ids(set), ids(got), err, tc.apps)
		}
		if _, err = o.SetSuiteGroup(tc.group, true, map[string]bool{"kydrive": true}, nil); (err == nil) != (tc.want == "active") {
			t.Errorf("%s: switching the folders on: %v", tc.want, err)
		}
		mustExec(t, s, `INSERT INTO suite_group_apps(group_id,client_id,enabled) VALUES(?,'kydrive',TRUE) ON CONFLICT(group_id,client_id) DO UPDATE SET enabled=TRUE`, tc.group)
		for client, want := range map[string]string{"kydrive": tc.want, "kycalendar": "active"} {
			groups, err := o.SuiteGroupsFor(client)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(groups, func(g SuiteGroup) bool { return g.ID == tc.group })
			if i < 0 || groups[i].State != want || want == "archived" && len(groups[i].Members) != 0 {
				t.Errorf("%s in %s: %+v, want %s", tc.group, client, groups, want)
			}
		}
	}
	for client, want := range map[string]string{"kydrive": "archived", "kycalendar": "active"} {
		if g := suiteChanges(t, s, client, 0)[f.group("g1")]; g.State != want || (len(g.Members) == 0) != (want == "archived") {
			t.Errorf("bulk feed for %s: %+v, want %s", client, g, want)
		}
	}
}
