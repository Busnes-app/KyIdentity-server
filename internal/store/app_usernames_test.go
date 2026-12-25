package store

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
)

// namesFor asks for the username of each of ids at the client.
func namesFor(t *testing.T, s *Store, clientID string, ids ...string) map[string]string {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	names, err := appUsernamesTx(tx, clientID, ids)
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// A customer organisation's member is known in the apps by the mailbox address, or by a part of
// the ID until there is one, never by the username, which is the sign-in address. The vault and
// everybody outside a customer organisation keep the username.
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
	got := namesFor(t, s, "kydrive", ids...)
	if want := map[string]string{with.ID: "alex@example.com", without.ID: "member-" + without.ID[:8], staff.ID: staff.Username, own.ID: own.Username}; !maps.Equal(got, want) {
		t.Errorf("an app is told %v, want %v", got, want)
	}
	got = namesFor(t, s, "kyvault", ids...)
	if want := map[string]string{with.ID: with.Username, without.ID: without.Username, staff.ID: staff.Username, own.ID: own.Username}; !maps.Equal(got, want) {
		t.Errorf("the vault is told %v, want %v", got, want)
	}
	for client, want := range map[string]string{"kydrive": "alex@example.com", "kyvault": with.Username} {
		if c, err := s.UserAppClaims(with.ID, client); err != nil || c.Username != want {
			t.Errorf("claims for %s: %q %v, want %q", client, c.Username, err, want)
		}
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
	if got := namesFor(t, s, "kydrive", ids...); !maps.Equal(got, want) {
		t.Errorf("together %v, want %v", got, want)
	}
	for _, id := range ids {
		if got := namesFor(t, s, "kydrive", id); got[id] != want[id] {
			t.Errorf("%s alone %q, want %q", id, got[id], want[id])
		}
	}
	// The next one has the short name to itself once nobody before it is left.
	mustExec(t, s, `DELETE FROM users WHERE id=?`, ids[0])
	if got := namesFor(t, s, "kydrive", ids[1:]...); got[ids[1]] != "member-0a1b2c3d" || got[ids[2]] != "member-"+ids[2] {
		t.Errorf("after the oldest is gone: %v", got)
	}
}

// The feed tells each connector the username its app knows, a mailbox address given later brings
// a new one, and a comparison with what a target lists expects exactly that.
func TestFeedTellsTheAppUsername(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "example.com")
	for _, client := range []string{"kydrive", hostedVault} {
		seedLogoutClient(t, s, client, "")
		app := provisioningFixture(t, s, client)
		mustExec(t, s, `UPDATE app_registry SET client_id=NULL WHERE client_id=?`, client)
		mustExec(t, s, `UPDATE app_registry SET client_id=? WHERE id=?`, client, app)
		mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) VALUES(?,?,TRUE)`, org.ID().String(), app)
		if err := org.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	told := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, e := range deliverAll(t, s) {
			var p scim.User
			if err := json.Unmarshal([]byte(e.PayloadJSON), &p); err != nil {
				t.Fatal(err)
			}
			out[e.SystemID] = p.UserName
		}
		return out
	}
	if got, want := told(), map[string]string{"kydrive": "member-" + u.ID[:8], hostedVault: u.Username}; !maps.Equal(got, want) {
		t.Errorf("without a mailbox address: %v, want %v", got, want)
	}
	if _, _, err := org.SetMailboxAddress(u.ID, "alex@example.com", false, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := told(), map[string]string{"kydrive": "alex@example.com", hostedVault: u.Username}; !maps.Equal(got, want) {
		t.Errorf("with one: %v, want %v", got, want)
	}
	for name, stale := range map[string]int{"alex@example.com": 0, u.Username: 1} {
		report, err := s.ReconcileDrift("kydrive", RemoteListing{Supported: true, Complete: true, Users: []RemoteAccount{
			{ID: "r", ExternalID: u.ID, UserName: name, DisplayName: u.DisplayName, Email: u.Email, Active: true}}}, false)
		if err != nil || report.StaleCount != stale {
			t.Errorf("a target that has %q: %d stale, want %d: %v", name, report.StaleCount, stale, err)
		}
	}
	if report, err := s.ReconcileDrift(hostedVault, RemoteListing{Supported: true, Complete: true, Users: []RemoteAccount{
		{ID: "r", ExternalID: u.ID, UserName: u.Username, DisplayName: u.DisplayName, Email: u.Email, Active: true}}}, false); err != nil || report.StaleCount != 0 {
		t.Errorf("the vault's listing: %+v %v", report, err)
	}
}
