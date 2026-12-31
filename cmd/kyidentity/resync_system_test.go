package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// removedPerson links the client kyq-app to the connector target, whose app was told of one
// person and then of their removal. The answer stands in for a delivery round of the server.
func removedPerson(t *testing.T, s *store.Store, raw *sql.DB) (deliver func()) {
	t.Helper()
	if err := s.CreateOAuthClient(&store.OAuthClient{ID: "kyq-app", ClientName: "App", ClientType: "confidential", ClientSecretHash: "x", RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePairedSystem(&store.PairedSystem{ID: "target", Name: "target", SystemType: "scim", CallbackURL: "https://app.test/scim", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	var appID, clientApp string
	if err := raw.QueryRow(`SELECT (SELECT id FROM app_registry WHERE system_id='target'),(SELECT id FROM app_registry WHERE client_id='kyq-app')`).Scan(&appID, &clientApp); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkAppRecords(appID, clientApp, 1, 1, nil); err != nil {
		t.Fatal(err)
	}
	u := &store.User{ID: uuid.NewString(), Username: "leaver", DisplayName: "Leaver", Email: "leaver@example.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	deliver = func() {
		t.Helper()
		events, err := s.ClaimDueSyncEvents(50, time.Minute)
		if err != nil {
			t.Error(err)
			return
		}
		for _, ev := range events {
			ok, err := s.BeginSyncDelivery(ev, time.Minute)
			if err != nil {
				t.Error("begin", err)
				return
			}
			if !ok {
				continue // superseded by a resync between claim and begin; the dispatcher skips it too
			}
			if err := s.FinishSyncDelivery(ev, "delivered", "", ev.Attempts+1, nil); err != nil {
				t.Error(err)
			}
		}
	}
	for _, on := range []bool{true, false} {
		if err := s.DefaultOrg().SetAppAssignment(appID, "users", u.ID, on, nil); err != nil {
			t.Fatal(err)
		}
		deliver()
	}
	return deliver
}

// A restored downstream app needs the installer to replay removals without an admin session.
func TestResyncSystem(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KYIDENTITY_DATA_DIR", dir)
	t.Setenv("KYIDENTITY_DB_PATH", "")
	resyncPoll = 5 * time.Millisecond
	dbPath := filepath.Join(dir, "kyidentity.db")
	s, err := store.NewTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw, err := store.OpenRawForTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	deliver := removedPerson(t, s, raw)
	run := func(args ...string) (resyncResult, error) {
		t.Helper()
		var out bytes.Buffer
		err := runResyncSystem(args, &out)
		var r resyncResult
		if out.Len() > 0 {
			d := json.NewDecoder(&out)
			if d.Decode(&r) != nil || d.More() || r.Schema != "kyidentity.resync-system/1" {
				t.Fatalf("stdout is not exactly one result: %q", out.String())
			}
		}
		return r, err
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := raw.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	audits := `SELECT COUNT(*) FROM audit_events WHERE actor_id='kyidentity-cli' AND action='admin.system_resynced' AND target_id='target' AND details_json LIKE '%"via":"cli"%'`
	replays := `SELECT COUNT(*) FROM account_sync_events WHERE system_id='target' AND event_type='user.updated' AND status='delivered' AND payload_json LIKE '%"active":false%'`

	for _, args := range [][]string{{}, {"--client", "nope"}, {"--client", "kyq-app", "--wait", "-1s"}, {"--client", "kyq-app", "--wait", "25h"}} {
		if r, err := run(args...); err == nil || r.Schema != "" {
			t.Fatal("refusal", args, r, err)
		}
	}
	if n := count(audits); n != 0 {
		t.Fatal("refusal audited", n)
	}

	// Without --wait it only queues, and a repeat queues nothing extra.
	for range 2 {
		r, err := run("--client", "kyq-app")
		if err != nil || r.Status != "queued" || r.SystemID != "target" || r.ClientID != "kyq-app" || r.Pending != 1 || r.Accounts != (store.ResyncCounts{Inactive: 1}) {
			t.Fatal("queue", r, err)
		}
	}
	// Nobody delivers: the wait times out and reports what is left.
	if r, err := run("--client", "kyq-app", "--wait", "30ms"); err == nil || r.Status != "timeout" || r.Pending != 1 {
		t.Fatal("timeout", r, err)
	}

	deliver()
	before := count(replays)
	// Stands in for the running server's worker. It only reads until the command has queued its
	// work: a claim takes the write lock, and on a slow machine a loop of claims kept the command
	// waiting for it beyond busy_timeout.
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				if b, err := s.SyncBacklog("target"); err != nil {
					t.Error(err)
					return
				} else if b.Pending > 0 {
					deliver()
				}
			}
		}
	}()
	r, err := run("--client", "kyq-app", "--wait", "5s")
	close(stop)
	<-done
	if err != nil || r.Status != "delivered" || r.Pending != 0 || r.Failed != 0 {
		t.Fatal("wait", r, err)
	}
	if got := count(replays); got <= before {
		t.Fatal("removal not replayed and delivered", before, got)
	}
	if n := count(audits); n != 4 {
		t.Fatal("each resync audits once", n)
	}

	// For a timer: only removals confirmed a day ago, once, and exit 0 while they are on their way.
	if r, err := run("--client", "kyq-app", "--removed-only"); err != nil || r.Status != "queued" || r.Accounts != (store.ResyncCounts{}) || r.Pending != 0 {
		t.Fatal("nothing due", r, err)
	}
	if _, err := raw.Exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE system_id='target'`, time.Now().UTC().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, err := run("--client", "kyq-app", "--removed-only"); err != nil || r.Status != "queued" || r.Accounts != (store.ResyncCounts{Inactive: 1}) || r.Pending != 1 {
		t.Fatal("removals only", r, err)
	}
	if r, err := run("--client", "kyq-app", "--removed-only", "--wait", "5s"); err != nil || r.Status != "skipped" || r.Accounts != (store.ResyncCounts{}) || r.Pending != 1 {
		t.Fatal("still on its way", r, err)
	}
	if n := count(audits + ` AND details_json LIKE '%"removedOnly":"true"%'`); n != 1 {
		t.Fatal("one run queued something", n)
	}
	deliver()

	// A remote write whose outcome is unknown needs an operator: fail now, not at the deadline.
	if _, err := run("--client", "kyq-app"); err != nil {
		t.Fatal(err)
	}
	events, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := s.MarkSyncDeliveryUncertain(events[0]); err != nil {
		t.Fatal(err)
	}
	if r, err := run("--client", "kyq-app", "--wait", "5s"); err == nil || r.Status != "failed" || r.Failed != 1 || !strings.Contains(err.Error(), "failed") {
		t.Fatal("failure", r, err)
	}
	if err := s.FinishSyncDelivery(events[0], "delivered", "", 1, nil); err != nil {
		t.Fatal(err)
	}
	deliver()
	if _, err := raw.Exec(`UPDATE paired_systems SET provisioning_hold=TRUE WHERE id='target'`); err != nil {
		t.Fatal(err)
	}
	if r, err := run("--client", "kyq-app", "--wait", "5s"); err == nil || r.Status != "blocked" || r.Blocked != "held" {
		t.Fatal("held", r, err)
	}
	if r, err := run("--client", "kyq-app", "--removed-only"); err == nil || r.Status != "blocked" || r.Blocked != "held" {
		t.Fatal("removals only, held", r, err)
	}
}

// A KyIdentity that stopped mid-delivery leaves a fence with no outcome. Once its
// recovery time passes, resync reports the held work as failed (operator recovery under
// the connector's Deliveries) instead of timing out on plain pending.
func TestResyncSystemReportsAbandonedAttempt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KYIDENTITY_DATA_DIR", dir)
	t.Setenv("KYIDENTITY_DB_PATH", "")
	resyncPoll = 5 * time.Millisecond
	dbPath := filepath.Join(dir, "kyidentity.db")
	s, _, systemID, appID := syncTarget(t, dbPath, "another-app", "https://d.test/scim")
	assignUser(t, s, appID, "fenced")
	// The stopped process: delivery begun, no outcome recorded.
	events, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var out bytes.Buffer
	if err := runResyncSystem([]string{"--client", "another-app"}, &out); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE sync_delivery_attempts SET recover_after=? WHERE system_id=?`, time.Now().UTC().Add(-time.Second), systemID); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = runResyncSystem([]string{"--client", "another-app", "--wait", "300ms"}, &out)
	var r resyncResult
	if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil || err == nil || r.Status != "failed" || r.Failed == 0 {
		t.Fatalf("resync = %+v, %v; want failed", r, err)
	}
}

// hostedResync runs the timer's command of a hosted server on the new multi-tenant database cfg
// names, whose schema store.PostgresURLForTest(path) made.
func hostedResync(t *testing.T, cfg *config.Config, path string, command func(args []string, out io.Writer) error) {
	t.Helper()
	s, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	removedPerson(t, s, raw)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := raw.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE system_id='target'`, time.Now().UTC().Add(-24*time.Hour))
	refused := func(want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := command(args, &out); !refusedWith(err, want) || out.Len() != 0 {
			t.Fatalf("%q: err %v, output %q; want a refusal with %q", args, err, out.String(), want)
		}
	}
	timer := []string{"--client", "kyq-app", "--removed-only"}

	refused("only with --removed-only", "--client", "kyq-app")
	refused("only with --removed-only", "--client", "kyq-app", "--removed-only=false", "--wait", "1s")
	refused("takes no --db", append(timer, "--db", filepath.Join(t.TempDir(), "other.db"))...)
	refused("takes no --db", append(timer, "--db=")...)

	// Not the servers' schema yet: the timer leaves the migration to them.
	top := count(`SELECT MAX(version) FROM schema_migrations`)
	all := count(`SELECT COUNT(*) FROM schema_migrations`)
	exec(`CREATE TABLE kept_migration AS SELECT * FROM schema_migrations WHERE version=?`, top)
	exec(`DELETE FROM schema_migrations WHERE version=?`, top)
	refused("older schema version", timer...)
	if n := count(`SELECT COUNT(*) FROM schema_migrations`); n != all-1 {
		t.Fatalf("the timer migrated the database: %d versions, want %d", n, all-1)
	}
	exec(`INSERT INTO schema_migrations SELECT * FROM kept_migration`)
	exec(`UPDATE schema_migrations SET version=? WHERE version=?`, top+1000, top)
	refused("schema version", timer...)
	exec(`UPDATE schema_migrations SET version=? WHERE version=?`, top, top+1000)

	set := func(key, value string) {
		t.Helper()
		if err := s.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	set(store.TenancySetting, "single")
	refused("single-tenant", timer...)
	set(store.TenancySetting, "multi")

	// The database is told from another installation's by the servers' recorded settings and keys,
	// which only a start records.
	refused("no server has started", timer...)
	if _, err := s.GetSetting(config.ReplicaConfigSetting); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the timer recorded its own settings", err)
	}
	keys, err := loadReplicaKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	other := *cfg
	other.IssuerURL = "https://other.example.test"
	if err := checkReplicaConfig(&other, s, keys); err != nil {
		t.Fatal(err)
	}
	refused("KYIDENTITY_ISSUER_URL. Is it the right database?", timer...)
	other = *cfg
	other.EncryptionKey = bytes.Repeat([]byte{7}, 32)
	exec(`DELETE FROM system_settings WHERE key=?`, config.ReplicaConfigSetting)
	if err := checkReplicaConfig(&other, s, keys); err != nil {
		t.Fatal(err)
	}
	refused("KYIDENTITY_ENCRYPTION_KEY. Is it the right database?", timer...)
	exec(`DELETE FROM system_settings WHERE key=?`, config.ReplicaConfigSetting)
	if n := count(`SELECT COUNT(*) FROM system_settings WHERE key='` + store.DatabaseMarkSetting + `'`); n != 0 {
		t.Fatal("a refused run marked the database")
	}
	if err := checkReplicaConfig(cfg, s, keys); err != nil {
		t.Fatal(err)
	}

	// Restored and not fenced yet: the servers would refuse to start.
	set(store.DatabaseMarkSetting, `{"timeline":999999,"at":1}`)
	refused("fence-restored-database", timer...)
	exec(`DELETE FROM system_settings WHERE key=?`, store.DatabaseMarkSetting)

	queued := `SELECT COUNT(*) FROM account_sync_events WHERE system_id='target' AND status='pending' AND event_type='user.updated' AND payload_json LIKE '%"active":false%'`
	audits := `SELECT COUNT(*) FROM audit_events WHERE actor_id='kyidentity-cli' AND action='admin.system_resynced'`
	if count(queued) != 0 || count(audits) != 0 {
		t.Fatal("a refused run queued something")
	}
	for _, want := range []resyncResult{{Status: "queued", Accounts: store.ResyncCounts{Inactive: 1}}, {Status: "skipped"}} {
		var out bytes.Buffer
		if err := command(timer, &out); err != nil {
			t.Fatal(err)
		}
		var got resyncResult
		want.Schema, want.ClientID, want.SystemID, want.Pending = "kyidentity.resync-system/1", "kyq-app", "target", 1
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got != want {
			t.Fatalf("output %q (%v), want %+v", out.String(), err, want)
		}
		if count(queued) != 1 || count(audits) != 1 {
			t.Fatal("not exactly one removal queued")
		}
	}
}

// The same in every build, with the hosted configuration handed in.
func TestResyncSystemHosted(t *testing.T) {
	for _, cfg := range []config.Config{{Tenancy: "single", DatabaseURL: "postgres://ky@db/ky"}, {Tenancy: "multi", DBPath: filepath.Join(t.TempDir(), "absent.db")}} {
		var out bytes.Buffer
		err := resyncSystem([]string{"--client", "kyq-app", "--removed-only"}, &out, func() (*config.Config, error) { return &cfg, nil })
		if !refusedWith(err, "requires KYIDENTITY_TENANCY=multi and PostgreSQL") || out.Len() != 0 {
			t.Fatalf("%+v: err %v, output %q", cfg, err, out.String())
		}
	}
	if !store.OnPostgresTest() {
		t.Skip("needs KYIDENTITY_TEST_DATABASE_URL")
	}
	path := filepath.Join(t.TempDir(), "hosted")
	u, err := store.PostgresURLForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	newKeys(t, keyDir)
	cfg := &config.Config{Tenancy: "multi", DatabaseURL: u, IssuerURL: "https://id.example.test", EncryptionKey: bytes.Repeat([]byte{1}, 32),
		RSAKeyPath: filepath.Join(keyDir, "rsa.key"), VAPIDKeyPath: filepath.Join(keyDir, "vapid.key")}
	hostedResync(t, cfg, path, func(args []string, out io.Writer) error {
		return resyncSystem(args, out, func() (*config.Config, error) { return cfg, nil })
	})
}
