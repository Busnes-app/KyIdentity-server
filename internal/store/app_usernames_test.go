package store

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
	"github.com/google/uuid"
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

// An update that waits in the queue since before the username changed goes out with the present
// one, whether or not its connector has an app. One without a username stays without, and one that
// a receiver may already have applied under its version isn't changed.
func TestQueuedUpdatesTellTheAppUsername(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "example.com")
	if _, _, err := org.SetMailboxAddress(u.ID, "alex@example.com", false, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"reset", "update", "sent"} {
		provisioningFixture(t, s, id)
	}
	provisioningFixture(t, s, "bare")
	mustExec(t, s, `DELETE FROM app_registry WHERE system_id='update'`)
	mustExec(t, s, `UPDATE paired_systems SET system_type='kypost' WHERE id='sent'`)
	mustExec(t, s, `DELETE FROM account_sync_events`)
	old := `{"active":false,"userName":"` + u.Username + `","roles":[]}`
	for _, ev := range []AccountSyncEvent{
		{SystemID: "reset", EventType: "user.mfa_reset", PayloadJSON: old},
		{SystemID: "update", EventType: "user.updated", PayloadJSON: old},
		{SystemID: "sent", EventType: "user.updated", PayloadJSON: old},
		{SystemID: "bare", EventType: "user.updated", PayloadJSON: `{"active":false,"roles":[]}`},
	} {
		ev.ID, ev.UserID, ev.Status = ev.SystemID, u.ID, "pending"
		if err := s.CreateAccountSyncEvent(&ev); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, s, `UPDATE account_sync_events SET delivery_revision=5 WHERE id='sent'`)
	got, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(got) != 4 {
		t.Fatalf("%d updates: %v", len(got), err)
	}
	want := map[string]string{"reset": "alex@example.com", "update": "alex@example.com", "sent": u.Username, "bare": ""}
	for _, ev := range got {
		var p map[string]any
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &p); err != nil {
			t.Fatal(err)
		}
		if name, _ := p["userName"].(string); name != want[ev.ID] {
			t.Errorf("%s: told %q, want %q", ev.ID, name, want[ev.ID])
		}
	}
}

// A proxied app is told the same username as every other app.
func TestForwardSessionsHaveTheAppUsername(t *testing.T) {
	t.Parallel()
	s, org, member := mailboxFixture(t, "example.com")
	staff := testOrgUser(t, testOrg(t, s, "staff"), "user")
	card := &Application{ID: uuid.NewString(), Name: "Grafana", URL: "https://grafana.test/", IconName: "favicon", Enabled: true}
	if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: 3600, SecretHash: "h"}, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE app_registry SET access_mode='all_active_users',auth_factor='password' WHERE launcher_id=?`, card.ID)
	mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT o.id,r.id,TRUE FROM orgs o,app_registry r WHERE r.launcher_id=? AND o.id IN (?,?) ON CONFLICT DO NOTHING`, card.ID, org.ID().String(), staff.Org().String())
	for _, u := range []*User{member, staff} {
		sess := mustSession(t, s, u.ID)
		if err := s.CreateForwardCode(&ForwardCode{Hash: "c" + u.ID, AppID: card.ID, Host: "grafana.test", SessionID: sess.ID, UserID: u.ID, NonceHash: "n", Path: "/"}, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.RedeemForwardCode("c"+u.ID, "grafana.test", "n", "s"+u.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	told := func(u *User, want string) {
		t.Helper()
		if fs, err := s.ForwardSessionFor("s"+u.ID, "grafana.test"); err != nil || fs == nil || fs.Username != want || fs.Email != u.Email {
			t.Errorf("told %+v, want %q: %v", fs, want, err)
		}
	}
	told(member, "member-"+member.ID[:8])
	told(staff, staff.Username)
	if _, _, err := org.SetMailboxAddress(member.ID, "alex@example.com", false, nil); err != nil {
		t.Fatal(err)
	}
	told(member, "alex@example.com")
}
