package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A start on SQLite has the database to itself, so its restore marks the logouts. On PostgreSQL an
// older server may still run beside it.
func TestStartAfterARestoreMarksLogoutsOnlyOnSQLite(t *testing.T) {
	dir, s := restoredDataDir(t)
	c := &store.OAuthClient{ID: "app", ClientName: "App", ClientType: "public", RedirectURIsJSON: `["https://app.example/cb"]`, AllowedScopesJSON: `["openid"]`, BackchannelLogoutURI: "https://app.example/bc", Enabled: true}
	if err := s.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := s.ListAppRecords("", 10, 0)
	if err != nil || len(apps) != 1 {
		t.Fatalf("%d apps, %v", len(apps), err)
	}
	if err := s.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureClientSession("app", "s1", "u1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, restoreMarkerName), []byte(`{"capsule":"x.kycap"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyRestoreMarker(dir, s, audit.NewLogger(s)); err != nil {
		t.Fatal(err)
	}
	rows, err := s.DefaultOrg().ListLogoutDeliveries("u1", 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d logouts, %v", len(rows), err)
	}
	if d := rows[0]; d.Reason != store.LogoutSignInAgain || d.Restored == s.Postgres() {
		t.Fatalf("PostgreSQL %v: %s, restored %v", s.Postgres(), d.Reason, d.Restored)
	}
}

// Between the first look and the end of the update an older server can start, or a pooler keeps a
// session. The fence still ends everything, and says that the apps aren't told about the restore.
func TestFenceSaysWhenItsLogoutsAreUnmarked(t *testing.T) {
	replicaEnv(t)
	t.Setenv("KYIDENTITY_REPLICATED", "false")
	store.WithOlderSchemaForTest(func() {
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		s, err := openStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	})
	looks := 0
	otherSessions = func(*store.Store, string) (int, error) { looks++; return looks - 1, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	out, err := fence(t, "--confirm", "localhost", "--reason", "restore ticket 1")
	if err != nil || looks != 2 || !strings.Contains(out, "Done.") || !strings.Contains(out, plainLogouts(1)) {
		t.Fatalf("%d looks, %v:\n%s", looks, err, out)
	}
}
