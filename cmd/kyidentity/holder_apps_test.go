package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func TestBackfillHolderAppsCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kyidentity.db")
	cfg := &config.Config{Tenancy: "multi", DBPath: path}
	s, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	org, err := store.CreateOrgForTest(s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	holder := &store.User{ID: uuid.NewString(), Username: "holder@example.test", Email: "holder@example.test", Role: "user", Status: "active"}
	if err := s.Org(org).CreateUser(holder); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOAuthClient(&store.OAuthClient{ID: "included", ClientName: "Included", ClientType: "confidential", ClientSecretHash: "fixture", RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE orgs SET account_holder_user_id=? WHERE id=?`, holder.ID, org.String()); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := raw.QueryRow(`SELECT id FROM app_registry WHERE client_id='included'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	if err := store.EnableOrgAppForTest(s, org, app, `{}`); err != nil {
		t.Fatal(err)
	}
	if store.OnPostgresTest() {
		cfg.DatabaseURL, err = store.PostgresURLForTest(path)
		if err != nil {
			t.Fatal(err)
		}
		// Use the configured production backend, without the test override masking
		// a missing SQLite file or selecting PostgreSQL on the command's behalf.
		t.Setenv("KYIDENTITY_TEST_DATABASE_URL", "")
		t.Setenv("KYIDENTITY_DATABASE_URL", "")
		t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("PostgreSQL fixture has a local database file: %v", err)
		}
	}
	for _, want := range []int{1, 0} {
		var out bytes.Buffer
		if err := backfillHolderApps(cfg, org.String(), &out); err != nil {
			t.Fatal(err)
		}
		var result struct {
			Schema, OrgID    string
			AssignmentsAdded int
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Schema != "kyidentity.backfill-holder-apps/1" || result.OrgID != org.String() || result.AssignmentsAdded != want {
			t.Fatalf("output: %s (%v)", out.String(), err)
		}
	}
	var audits int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='platform.holder_apps_backfilled' AND actor_id='kyidentity-cli'`, org.String()).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit count=%d %v", audits, err)
	}
	for _, args := range [][]string{nil, {"--org", "bad"}, {"--org", org.String(), "extra"}, {"--unknown"}} {
		var out bytes.Buffer
		if err := runBackfillHolderApps(args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("arguments %q accepted or wrote output", args)
		}
	}
	var out bytes.Buffer
	if err := backfillHolderApps(&config.Config{Tenancy: "single", DBPath: path}, org.String(), &out); err == nil || out.Len() != 0 {
		t.Fatal("single-tenant accepted or wrote output")
	}
	if err := backfillHolderApps(cfg, uuid.NewString(), &out); err == nil || out.Len() != 0 {
		t.Fatal("missing org accepted or wrote output")
	}
}

func TestBackfillHolderAppsRefusesMissingSQLite(t *testing.T) {
	t.Setenv("KYIDENTITY_TEST_DATABASE_URL", "")
	t.Setenv("KYIDENTITY_DATABASE_URL", "")
	t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
	path := filepath.Join(t.TempDir(), "absent.db")
	var out bytes.Buffer
	err := backfillHolderApps(&config.Config{Tenancy: "multi", DBPath: path}, uuid.NewString(), &out)
	if err == nil || err.Error() != "backfill-holder-apps requires an initialized KyIdentity database" || out.Len() != 0 {
		t.Fatalf("missing SQLite database: err=%v output=%q", err, out.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("repair created a SQLite database: %v", err)
	}
}
