//go:build kyhosted

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

	cfg, path := hostedEnv(t)
	hostedResync(t, cfg, path, runResyncSystem)
	noFile(cfg.DataDir)
}

// hostedEnv sets the environment of a hosted server on a new PostgreSQL database.
func hostedEnv(t *testing.T) (*config.Config, string) {
	t.Helper()
	replicaEnv(t) // skips without PostgreSQL
	path := filepath.Join(t.TempDir(), "hosted")
	u, err := store.PostgresURLForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"KYIDENTITY_DATABASE_URL": u, "KYIDENTITY_TENANCY": "multi", "KYIDENTITY_ISSUER_URL": "https://id.krotri.app",
		"TRUSTED_PROXY_CIDRS": "10.0.0.6", "KYIDENTITY_MLDSA_KEY_PATH": "", config.EULAVersionEnv: "2026-12-20", config.PrivacyVersionEnv: "2026-12-21"} {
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
	return cfg, path
}

// put-back-records in a hosted build, with the configuration it really loads: a trial run, and a
// run that adds an organisation.
func TestHostedCommandsPutBackRecords(t *testing.T) {
	_, path := hostedEnv(t)
	otherSessions = func(*store.Store, string) (int, error) { return 0, nil } // the tests share one role
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)
	t.Setenv(carryFromVariable, "")
	t.Setenv(carryFromVariable+"_FILE", "")
	if _, err := startCheck(t); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	confirm := []string{"--confirm", "id.krotri.app", "--reason", "restore-31-Dec"}
	if out, err := fence(t, confirm...); err != nil {
		t.Fatal(out, err)
	}
	list := filepath.Join(t.TempDir(), "billing")
	text := `{"format":"` + store.AppPeopleFormat + `","issuer":"https://id.krotri.app","client":"` + store.BillingList + `","at":"` + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `"}
{"org":"0b9d3c1e-63ab-4b6c-9d4b-0f6f3e0a7c11","active":true,"billing_ref":"b1","home_region":"eu","plan":"team","max_seats":3}
{"end":1}
`
	if err := os.WriteFile(list, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	orgs := func() (n int) {
		t.Helper()
		if err := raw.QueryRow(`SELECT COUNT(*) FROM orgs WHERE id='0b9d3c1e-63ab-4b6c-9d4b-0f6f3e0a7c11'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var out bytes.Buffer
	if err := runPutBackRecords([]string{"--list", list}, &out, &out); !errors.Is(err, errCarryTrial) || !strings.Contains(out.String(), "To add: 0 people and 1 organisations") || orgs() != 0 {
		t.Fatalf("trial run: %v, %q", err, out.String())
	}
	out.Reset()
	if err := runPutBackRecords(append([]string{"--list", list}, confirm...), &out, &out); err != nil || orgs() != 1 {
		t.Fatalf("%v, %q", err, out.String())
	}
}

// The fence ends the notices of the backup where system mail goes through the SMTP server, and
// keeps them beside Twilio Email.
func TestHostedCommandsFenceEndsNotices(t *testing.T) {
	_, path := hostedEnv(t)
	otherSessions = func(*store.Store, string) (int, error) { return 0, nil } // the tests share one role
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)
	s, err := startCheck(t)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	now := time.Now().UTC()
	if _, err := raw.Exec(`INSERT INTO users(id,org_id,username,display_name,email,password_hash,role,status,created_at,updated_at)
 SELECT 'u1',id,'ada','Ada','ada@example.test','x','user','active',?,? FROM orgs WHERE kind='default'`, now, now); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldNotice("u1", "s", "b", now); err != nil {
		t.Fatal(err)
	}
	held := func() (n int) {
		t.Helper()
		if err := raw.QueryRow(`SELECT COUNT(*) FROM held_notices`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	confirm := []string{"--confirm", "id.krotri.app", "--reason", "restore-31-Dec"}
	if out, err := fence(t, confirm...); err != nil || held() != 1 || strings.Contains(out, "won't be sent") {
		t.Fatalf("beside Twilio Email: %v, %d held, %q", err, held(), out)
	}
	for _, env := range []string{config.EmailKeySIDFileEnv, config.EmailKeySecretFileEnv, config.EmailFromFileEnv} {
		t.Setenv(env, "")
	}
	for _, env := range []string{config.HostedSMTPFileEnv, config.HostedSMTPDKIMFileEnv} {
		p := filepath.Join(t.TempDir(), env)
		if err := os.WriteFile(p, []byte("{}"), 0o400); err != nil {
			t.Fatal(err)
		}
		t.Setenv(env, p)
	}
	if out, err := fence(t, "--again"); !refusedWith(err, "trial run") || held() != 1 || !strings.Contains(out, "1 notice(s)") {
		t.Fatalf("trial run: %v, %d held, %q", err, held(), out)
	}
	if out, err := fence(t, append(confirm, "--again")...); err != nil || held() != 0 || !strings.Contains(out, "1 notice(s)") {
		t.Fatalf("through the SMTP server: %v, %d held, %q", err, held(), out)
	}
}
