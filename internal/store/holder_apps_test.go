package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func holderAppsFixture(t *testing.T, s *Store) map[string]string {
	t.Helper()
	apps := map[string]string{}
	for _, id := range []string{"included", "also-included", "disabled", "not-requested", "globally-disabled"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", ClientSecretHash: "fixture", RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.db.Query(`SELECT client_id,id FROM app_registry WHERE client_id IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var client, app string
		if err := rows.Scan(&client, &app); err != nil {
			t.Fatal(err)
		}
		apps[client] = app
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE app_registry SET enabled=FALSE WHERE id=?`, apps["globally-disabled"]); err != nil {
		t.Fatal(err)
	}
	return apps
}

func holderRequestedApps() map[string]OrgApp {
	on, off := true, false
	return map[string]OrgApp{"included": {Enabled: &on}, "also-included": {Enabled: &on}, "disabled": {Enabled: &off}, "globally-disabled": {Enabled: &on}}
}

func assertHolderAccess(t *testing.T, s *Store, user string, apps map[string]string, active bool) {
	t.Helper()
	for client := range apps {
		want := active && (client == "included" || client == "also-included")
		got, err := s.ClientAccessAllowed(user, client)
		if err != nil || got != want {
			t.Fatalf("holder access to %s = %v (%v), want %v", client, got, err, want)
		}
	}
}

func TestHostedHolderAppsCreateRetries(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	apps := holderAppsFixture(t, s)
	staff, staffAdmin := nameTestOrg(t, s, "staff", "staff-admin")
	if err := EnableOrgAppForTest(s, staff, apps["included"], `{}`); err != nil {
		t.Fatal(err)
	}
	dbExec(t, s, `UPDATE org_apps SET access_mode='all_active_users' WHERE org_id=?`, staff.String())
	if err := s.Org(staff).SetAppAssignment(apps["included"], "users", staffAdmin.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	req := NewOrg{Name: "Holder grants", HomeRegion: "us-east-2", Plan: "family", MaxSeats: 5, StorageBytes: 10 << 30, HolderEmail: "holder@example.test", HolderName: "Holder", BillingRef: "holder-grants", Revision: 1, Apps: holderRequestedApps()}
	create := func(key string) (*PlatformAnswer, bool, error) {
		return s.Platform().PlatformWrite(context.Background(), "tok", key, "same-hash", func(tx *sql.Tx, now time.Time) (int, any, error) {
			status, org, _, err := s.Platform().CreateOrg(tx, now, testCaller, req, "same-hash")
			return status, org, err
		})
	}
	if _, err := s.db.Exec(dialect(s, `CREATE TRIGGER refuse_create_holder_audit BEFORE INSERT ON audit_events WHEN NEW.action='platform.holder_apps_assigned' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := create("first"); err == nil {
		t.Fatal("create ignored assignment audit failure")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM orgs WHERE billing_ref=?`, req.BillingRef); n != 0 {
		t.Fatal("failed create leaked org")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE email=?`, req.HolderEmail); n != 0 {
		t.Fatal("failed create leaked holder")
	}
	if _, err := s.db.Exec(dialect(s, `DROP TRIGGER refuse_create_holder_audit`)); err != nil {
		t.Fatal(err)
	}
	first, replay, err := create("first")
	if err != nil || replay || first.Status != 201 {
		t.Fatalf("create: %+v %v %v", first, replay, err)
	}
	holder, err := s.GetUserByEmail(req.HolderEmail)
	if err != nil || holder == nil {
		t.Fatal(err)
	}
	assertHolderAccess(t, s, holder.ID, apps, false)
	if _, err := newSessionFor(s, holder.ID); err == nil {
		t.Fatal("pending holder obtained session")
	}
	// Both the request-key replay and billing-ref replay must leave audits and revisions alone.
	before := count(t, s, `SELECT SUM(revision) FROM app_registry`)
	second, replay, err := create("first")
	if err != nil || !replay || string(first.Body) != string(second.Body) {
		t.Fatalf("request replay: %v %v", replay, err)
	}
	third, replay, err := create("another-key")
	if err != nil || replay || third.Status != 200 {
		t.Fatalf("billing ref replay: %+v %v %v", third, replay, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_user_assignments WHERE user_id=?`, holder.ID); n != 2 {
		t.Fatalf("assignments=%d", n)
	}
	if n := count(t, s, `SELECT SUM(revision) FROM app_registry`); n != before {
		t.Fatal("retry changed revisions")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='platform.holder_apps_assigned'`, holder.Org().String()); n != 1 {
		t.Fatalf("assignment audits=%d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_role_user_assignments WHERE user_id=?`, holder.ID); n != 0 {
		t.Fatal("holder given app roles")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND all_apps`, holder.Org().String()); n != 0 {
		t.Fatal("all_apps changed")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND access_mode IS NOT NULL`, holder.Org().String()); n != 0 {
		t.Fatal("org modes changed")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_user_assignments WHERE user_id=?`, staffAdmin.ID); n != 1 {
		t.Fatal("staff assignments changed")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND access_mode='all_active_users'`, staff.String()); n != 1 {
		t.Fatal("staff access_mode changed")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_registry WHERE access_mode<>'assigned_only'`); n != 0 {
		t.Fatal("global modes changed")
	}
}

func TestBackfillHostedHolderApps(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	apps := holderAppsFixture(t, s)
	org, holder := platformOrg(t, s, "backfill")
	if _, err := lifecycle(s, "entitlements", func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		_, err := setOrgAppsTx(tx, org.ID, holderRequestedApps())
		return org, err
	}); err != nil {
		t.Fatal(err)
	}
	caller := PlatformCaller{TokenID: "kyidentity-cli"}
	if _, err := s.Platform().BackfillHostedHolderApps(org.ID, caller); !errors.Is(err, ErrOrgState) {
		t.Fatalf("pending holder: %v", err)
	}
	dbExec(t, s, `UPDATE users SET status='active',pending=FALSE WHERE id=?`, holder.ID)
	member := &User{ID: uuid.NewString(), Username: "member@example.test", Email: "member@example.test", Role: "user", Status: "active"}
	if err := s.Org(holder.Org()).CreateUser(member); err != nil {
		t.Fatal(err)
	}
	// An unavailable audit sink forces the grant transaction to roll back.
	if _, err := s.db.Exec(dialect(s, `CREATE TRIGGER refuse_holder_audit BEFORE INSERT ON audit_events WHEN NEW.action='platform.holder_apps_backfilled' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Platform().BackfillHostedHolderApps(org.ID, caller); err == nil {
		t.Fatal("repair ignored failed audit")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_user_assignments WHERE user_id=?`, holder.ID); n != 0 {
		t.Fatal("failed audit leaked grants")
	}
	if _, err := s.db.Exec(dialect(s, `DROP TRIGGER refuse_holder_audit`)); err != nil {
		t.Fatal(err)
	}
	n, err := s.Platform().BackfillHostedHolderApps(org.ID, caller)
	if err != nil || n != 2 {
		t.Fatalf("repair=%d %v", n, err)
	}
	assertHolderAccess(t, s, holder.ID, apps, true)
	before := count(t, s, `SELECT SUM(revision) FROM app_registry`)
	n, err = s.Platform().BackfillHostedHolderApps(org.ID, caller)
	if err != nil || n != 0 {
		t.Fatalf("repeat=%d %v", n, err)
	}
	if count(t, s, `SELECT SUM(revision) FROM app_registry`) != before {
		t.Fatal("no-op changed revisions")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='platform.holder_apps_backfilled'`, org.ID); n != 1 {
		t.Fatalf("audits=%d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_user_assignments WHERE user_id=?`, member.ID); n != 0 {
		t.Fatal("repair granted another member")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM app_role_user_assignments WHERE user_id=?`, holder.ID); n != 0 {
		t.Fatal("repair granted roles")
	}
	// An existing bounded grant must keep its expiry, even when no longer live.
	dbExec(t, s, `UPDATE app_user_assignments SET expires_at=1 WHERE user_id=? AND app_id=?`, holder.ID, apps["included"])
	n, err = s.Platform().BackfillHostedHolderApps(org.ID, caller)
	if err != nil || n != 0 {
		t.Fatalf("existing expired grant overwritten: %d %v", n, err)
	}
	if count(t, s, `SELECT expires_at FROM app_user_assignments WHERE user_id=? AND app_id=?`, holder.ID, apps["included"]) != 1 {
		t.Fatal("expiry changed")
	}
	for _, id := range []string{DefaultOrgID, "missing"} {
		if _, err := s.Platform().BackfillHostedHolderApps(id, caller); !errors.Is(err, ErrOrgState) {
			t.Fatalf("noncustomer %s: %v", id, err)
		}
	}
	staff, _ := nameTestOrg(t, s, "staff", "staff-user")
	if _, err := s.Platform().BackfillHostedHolderApps(staff.String(), caller); !errors.Is(err, ErrOrgState) {
		t.Fatalf("staff repair: %v", err)
	}
	dbExec(t, s, `UPDATE orgs SET status='suspended',status_reason='operator' WHERE id=?`, org.ID)
	if _, err := s.Platform().BackfillHostedHolderApps(org.ID, caller); !errors.Is(err, ErrOrgState) {
		t.Fatalf("suspended repair: %v", err)
	}
}
