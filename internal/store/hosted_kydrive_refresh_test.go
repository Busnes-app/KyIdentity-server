package store

import "testing"

func kydriveRefreshClient(t *testing.T, s *Store, id, kind string) {
	t.Helper()
	c := &OAuthClient{ID: id, ClientName: id, ClientType: kind, RedirectURIsJSON: `["https://` + id + `.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}
	if kind == "confidential" {
		c.ClientSecretHash = "h"
	}
	if err := s.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
}

func refreshPolicyOf(t *testing.T, s *Store, clientID string) (idle, lifetime int64, authRevision int) {
	t.Helper()
	p, b, err := s.ClientAuthenticationPolicyBinding(clientID)
	if err != nil {
		t.Fatal(err)
	}
	return p.RefreshIdle, p.RefreshLifetime, b.AuthRevision
}

// Schema version 54 gives an existing hosted install's confidential kydrive client the
// hosted refresh policy, as version 44 did for kyvault, and touches nothing else.
func TestHostedKyDriveRefreshMigration(t *testing.T) {
	t.Parallel()

	t.Run("enables an existing hosted kydrive, once", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		// Registered before the install was multi-tenant, so refresh is off, as on a
		// hosted install from before this change.
		kydriveRefreshClient(t, s, "kydrive", "confidential")
		kydriveRefreshClient(t, s, "kypost", "confidential")
		if idle, life, _ := refreshPolicyOf(t, s, "kydrive"); idle != 0 || life != 0 {
			t.Fatalf("kydrive before the migration: %d/%d", idle, life)
		}
		_, _, before := refreshPolicyOf(t, s, "kydrive")
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := s.inTx(migrateHostedKyDriveRefresh); err != nil {
				t.Fatal(err)
			}
		}
		idle, life, rev := refreshPolicyOf(t, s, "kydrive")
		if idle != HostedMaxRefreshIdle || life != HostedMaxRefreshLifetime {
			t.Fatalf("kydrive after the migration: %d/%d, want %d/%d", idle, life, HostedMaxRefreshIdle, HostedMaxRefreshLifetime)
		}
		if rev != before+1 {
			t.Fatalf("kydrive auth_revision %d -> %d, want one bump", before, rev)
		}
		if idle, life, _ := refreshPolicyOf(t, s, "kypost"); idle != 0 || life != 0 {
			t.Fatalf("kypost touched: %d/%d", idle, life)
		}
	})

	t.Run("keeps an administrator's policy", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		kydriveRefreshClient(t, s, "kydrive", "confidential")
		if _, err := s.db.Exec(`UPDATE app_registry SET auth_refresh_idle=3600, auth_refresh_lifetime=7200 WHERE client_id='kydrive'`); err != nil {
			t.Fatal(err)
		}
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		if err := s.inTx(migrateHostedKyDriveRefresh); err != nil {
			t.Fatal(err)
		}
		if idle, life, _ := refreshPolicyOf(t, s, "kydrive"); idle != 3600 || life != 7200 {
			t.Fatalf("administrator's kydrive policy changed: %d/%d", idle, life)
		}
	})

	t.Run("leaves a public kydrive alone", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		kydriveRefreshClient(t, s, "kydrive", "public")
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		if err := s.inTx(migrateHostedKyDriveRefresh); err != nil {
			t.Fatal(err)
		}
		if idle, life, _ := refreshPolicyOf(t, s, "kydrive"); idle != 0 || life != 0 {
			t.Fatalf("public kydrive given refresh: %d/%d", idle, life)
		}
	})

	t.Run("single tenant untouched", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		kydriveRefreshClient(t, s, "kydrive", "confidential")
		if err := s.inTx(migrateHostedKyDriveRefresh); err != nil {
			t.Fatal(err)
		}
		if idle, life, _ := refreshPolicyOf(t, s, "kydrive"); idle != 0 || life != 0 {
			t.Fatalf("single-tenant kydrive touched: %d/%d", idle, life)
		}
	})

	t.Run("a new hosted kydrive client starts with refresh", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		kydriveRefreshClient(t, s, "kydrive", "confidential")
		kydriveRefreshClient(t, s, "kypost", "confidential")
		if idle, life, _ := refreshPolicyOf(t, s, "kydrive"); idle != HostedMaxRefreshIdle || life != HostedMaxRefreshLifetime {
			t.Fatalf("new hosted kydrive: %d/%d", idle, life)
		}
		if idle, life, _ := refreshPolicyOf(t, s, "kypost"); idle != 0 || life != 0 {
			t.Fatalf("new hosted kypost given refresh: %d/%d", idle, life)
		}
	})
}
