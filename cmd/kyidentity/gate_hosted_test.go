//go:build kyhosted

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A hosted build runs the server and the subcommands that load the multi-tenant
// configuration; every other subcommand would open a single-tenant install.
func TestHostedCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"backfill-holder-apps"}, {"platform-token"}, {"purge-key"}, {"put-back-records"}, {"bootstrap-admin"}, {"accept-replica-config", "x"}, {"resync-system"}, {"healthcheck"}} {
		if err := checkHostedCommand(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, cmd := range []string{"apply-setup", "migrate-to-postgres", "restore", "disable-user",
		"proxy-app", "backup-drill", "export-capsule", "deposit", "unknown", ""} {
		if err := checkHostedCommand([]string{cmd}); err == nil || !strings.Contains(err.Error(), "this is a hosted build") {
			t.Errorf("%q: err = %v, want the hosted refusal", cmd, err)
		}
	}
}

// resync-system in a hosted build: removals only, on the PostgreSQL database of the server's own
// configuration. scripts/check-test-gate.sh postgres runs it on one.
func TestHostedCommandsResyncSystem(t *testing.T) {
	dir := commandEnv(t)
	t.Setenv("KYIDENTITY_DATABASE_URL", "")
	t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
	t.Setenv("KYIDENTITY_TENANCY", "")
	refused := func(want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := runResyncSystem(append([]string{"--client", "kyq-app"}, args...), &out); !refusedWith(err, want) || out.Len() != 0 {
			t.Fatalf("%q: err %v, output %q; want a refusal with %q", args, err, out.String(), want)
		}
	}
	refused("only with --removed-only")
	refused("takes no --db", "--removed-only", "--db", filepath.Join(dir, "other.db"))
	for _, mode := range []string{"", "single"} {
		t.Setenv("KYIDENTITY_TENANCY", mode)
		refused("KYIDENTITY_TENANCY=multi is required", "--removed-only")
	}
	noFile := func(dir string) {
		t.Helper()
		if files, err := filepath.Glob(filepath.Join(dir, "*.db*")); err != nil || len(files) != 0 {
			t.Fatalf("a SQLite file was made: %q %v", files, err)
		}
	}
	noFile(dir)

	replicaEnv(t) // skips without PostgreSQL
	path := filepath.Join(t.TempDir(), "hosted")
	u, err := store.PostgresURLForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"KYIDENTITY_DATABASE_URL": u, "KYIDENTITY_TENANCY": "multi", "KYIDENTITY_ISSUER_URL": "https://id.krotri.app",
		"TRUSTED_PROXY_CIDRS": "10.0.0.6", "KYIDENTITY_MLDSA_KEY_PATH": ""} {
		t.Setenv(k, v)
	}
	for env, v := range map[string]string{config.EmailKeySIDFileEnv: "SK00000000000000000000000000000000",
		config.EmailKeySecretFileEnv: "email-secret-value-0123456789abcdef", config.EmailFromFileEnv: "Krotri <system@example.test>"} {
		p := filepath.Join(t.TempDir(), env)
		if err := os.WriteFile(p, []byte(v), 0o400); err != nil {
			t.Fatal(err)
		}
		t.Setenv(env, p)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	hostedResync(t, cfg, path, runResyncSystem)
	noFile(cfg.DataDir)
}
