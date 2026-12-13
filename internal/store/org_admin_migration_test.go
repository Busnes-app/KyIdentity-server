package store

import (
	"path/filepath"
	"testing"
)

func TestOrgAdminMigrationBackfillAndReopen(t *testing.T) {
	// Exercise the forward upgrade, not a current-schema fixture with rows added
	// afterwards. Serial because the shipped migration list is process-global.
	saved := migrations
	for i, m := range migrations {
		if m.version == 45 {
			migrations = migrations[:i]
			break
		}
	}
	t.Cleanup(func() { migrations = saved })
	path := filepath.Join(t.TempDir(), "upgrade.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	newTestOrg(t, s, "shared", "active")
	newOrgUser(t, s, "holder", "shared", "active", false)
	newOrgUser(t, s, "member", "shared", "active", false)
	oaExec(t, s, `UPDATE orgs SET plan='family',account_holder_user_id='holder' WHERE id='shared'`)
	newTestOrg(t, s, "unowned", "active")
	oaExec(t, s, `UPDATE orgs SET plan='business' WHERE id='unowned'`)
	newTestOrg(t, s, "personal", "active")
	newOrgUser(t, s, "personal-holder", "personal", "active", false)
	oaExec(t, s, `UPDATE orgs SET plan='personal',account_holder_user_id='personal-holder' WHERE id='personal'`)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	s, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id='shared' AND user_id='holder' AND state='pending' AND accepted_at IS NULL AND accepted_admin_revision IS NULL`); got != 1 {
		t.Fatalf("holder reservation=%d", got)
	}
	if got := count(t, s, `SELECT COUNT(*) FROM org_member_roles`); got != 1 {
		t.Fatalf("fabricated %d grants", got)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments`) > 0 {
		t.Fatal("backfill admitted authority")
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id IN ('shared','unowned') AND org_admin_admission='legacy_pending' AND status='active'`) != 2 {
		t.Fatal("migration changed current plan behavior")
	}
	other, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if count(t, other, `SELECT COUNT(*) FROM audit_events WHERE action='org_admin.reserved'`) != 1 {
		t.Fatal("backfill repeated")
	}
}
