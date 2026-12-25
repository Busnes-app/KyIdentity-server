package store

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
)

// namesFor asks for the username that apps know each of ids by.
func namesFor(t *testing.T, s *Store, ids ...string) map[string]string {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	names, err := appUsernamesTx(tx, ids)
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// A customer organisation's member is known in the apps by the mailbox address, or by a part of
// the ID until there is one, never by the username, which is the sign-in address. Everybody
// outside a customer organisation keeps the username.
func TestAppUsernames(t *testing.T) {
	t.Parallel()
	s, org, with := mailboxFixture(t, "example.com")
	if _, _, err := org.SetMailboxAddress(with.ID, "alex@example.com", false, nil); err != nil {
		t.Fatal(err)
	}
	without := testOrgUser(t, org, "user")
	staff := testOrgUser(t, testOrg(t, s, "staff"), "user")
	own := testOrgUser(t, s.DefaultOrg(), "user")
	ids := []string{with.ID, without.ID, staff.ID, own.ID, "nobody"}
	got := namesFor(t, s, ids...)
	if want := map[string]string{with.ID: "alex@example.com", without.ID: "member-" + without.ID[:8], staff.ID: staff.Username, own.ID: own.Username}; !maps.Equal(got, want) {
		t.Errorf("an app is told %v, want %v", got, want)
	}
	if c, err := s.UserAppClaims(with.ID, "kydrive"); err != nil || c.Username != "alex@example.com" {
		t.Errorf("the claims say %q: %v", c.Username, err)
	}
}

// Two members whose IDs begin with the same 8 characters never have the same username in an app,
// wherever they are and whichever is asked about first: the older account has the short one.
func TestAppUsernamesOfIDsThatBeginAlike(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	ids := []string{"0a1b2c3d-3333-4000-8000-000000000000", "0a1b2c3d-1111-4000-8000-000000000000", "0a1b2c3d-2222-4000-8000-000000000000"}
	for i, id := range ids {
		u := &User{ID: id, Username: id + "@post.example", DisplayName: "A", Email: id + "@post.example", PasswordHash: "x", Role: "user", Status: "active"}
		if err := testOrg(t, s, customerKind).CreateUser(u); err != nil {
			t.Fatal(err)
		}
		at := created // the first is the oldest, the others are of the same moment
		if i > 0 {
			at = at.Add(time.Minute)
		}
		mustExec(t, s, `UPDATE users SET created_at=? WHERE id=?`, at, id)
	}
	want := map[string]string{ids[0]: "member-0a1b2c3d", ids[1]: "member-" + ids[1], ids[2]: "member-" + ids[2]}
	if got := namesFor(t, s, ids...); !maps.Equal(got, want) {
		t.Errorf("together %v, want %v", got, want)
	}
	for _, id := range ids {
		if got := namesFor(t, s, id); got[id] != want[id] {
			t.Errorf("%s alone %q, want %q", id, got[id], want[id])
		}
	}
	// The next one has the short name to itself once nobody before it is left.
	mustExec(t, s, `DELETE FROM users WHERE id=?`, ids[0])
	if got := namesFor(t, s, ids[1:]...); got[ids[1]] != "member-0a1b2c3d" || got[ids[2]] != "member-"+ids[2] {
		t.Errorf("after the oldest is gone: %v", got)
	}
}

// The feed tells a connector the username that apps know, a mailbox address given later brings a
// new one, and a comparison with what a target lists expects exactly that.
func TestFeedTellsTheAppUsername(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "example.com")
	app := provisioningFixture(t, s, "target")
	mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) VALUES(?,?,TRUE)`, org.ID().String(), app)
	if err := org.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	told := func(want string) {
		t.Helper()
		events := deliverAll(t, s)
		if len(events) != 1 {
			t.Fatalf("%d updates", len(events))
		}
		var p scim.User
		if err := json.Unmarshal([]byte(events[0].PayloadJSON), &p); err != nil || p.UserName != want {
			t.Errorf("told %q, want %q: %v", p.UserName, want, err)
		}
	}
	told("member-" + u.ID[:8])
	if _, _, err := org.SetMailboxAddress(u.ID, "alex@example.com", false, nil); err != nil {
		t.Fatal(err)
	}
	told("alex@example.com")
	for name, stale := range map[string]int{"alex@example.com": 0, u.Username: 1} {
		report, err := s.ReconcileDrift("target", RemoteListing{Supported: true, Complete: true, Users: []RemoteAccount{
			{ID: "r", ExternalID: u.ID, UserName: name, DisplayName: u.DisplayName, Email: u.Email, Active: true}}}, false)
		if err != nil || report.StaleCount != stale {
			t.Errorf("a target that has %q: %d stale, want %d: %v", name, report.StaleCount, stale, err)
		}
	}
}
