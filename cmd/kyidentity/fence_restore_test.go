package main

import (
	"bytes"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func fence(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runFenceRestoredDatabase(args, &out, &errOut)
	return out.String(), err
}

func refusedWith(err error, text string) bool {
	return err != nil && strings.Contains(err.Error(), text)
}

// The whole way on PostgreSQL: a start on a restored database is refused, a trial run changes
// nothing, the fence lets the servers start, and it is done once.
func TestFenceRestoredDatabaseCommand(t *testing.T) {
	replicaEnv(t)
	s, err := startCheck(t)
	if err != nil {
		t.Fatal(err)
	}
	quiet := func(string, ...any) {}
	if err := checkDatabaseMark(s, quiet); err != nil {
		t.Fatal(err)
	}
	restored := func() {
		t.Helper()
		// Another timeline, noted before this database server started.
		if err := s.SetSetting(store.DatabaseMarkSetting, `{"timeline":999999,"at":1}`); err != nil {
			t.Fatal(err)
		}
	}
	start := func() error {
		t.Helper()
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := openStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer fresh.Close()
		return checkDatabaseMark(fresh, quiet)
	}
	// Tests share one database, so other sessions are always there.
	sessions := 1
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }
	anySessions = strangers(&sessions)
	t.Cleanup(func() {
		otherSessions, anySessions = (*store.Store).OtherSessions, (*store.Store).AnyOtherSessions
	})

	restored()
	err = start()
	if line, code := startRefusal(err); code != 1 || !errors.Is(err, store.ErrDatabaseRewound) || !strings.Contains(line, "fence-restored-database") {
		t.Fatalf("start on a restored database: %d %q", code, line)
	}
	confirm := []string{"--confirm", "localhost", "--reason", "restore of 24 Dec"}
	if _, err := fence(t, confirm...); !refusedWith(err, "1 other sessions") {
		t.Fatal(err)
	}
	sessions = 0
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"another host":             {[]string{"--confirm", "id.example.test", "--reason", "restore"}, "this is localhost"},
		"no reason":                {[]string{"--confirm", "localhost"}, "needs --reason"},
		"an address in the reason": {[]string{"--confirm", "localhost", "--reason", "asked by a@example.test"}, "needs --reason"},
		"an argument":              {[]string{"now"}, "check the options"},
		"others and not a restore": {[]string{"--allow-other-sessions", "--not-a-restore"}, "check the options"},
		"again and not a restore":  {[]string{"--again", "--not-a-restore"}, "check the options"},
		"a trial run":              {nil, "nothing was changed"},
		"a trial run of accepting": {[]string{"--not-a-restore"}, "nothing was changed"},
	} {
		if _, err := fence(t, c.args...); !refusedWith(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if err := start(); !errors.Is(err, store.ErrDatabaseRewound) {
			t.Fatalf("%s let a server start: %v", name, err)
		}
	}
	t.Setenv("RATE_LIMIT_EXEMPT_CIDRS", "192.0.2.0/24")
	if _, err := fence(t, confirm...); !refusedWith(err, "RATE_LIMIT_EXEMPT_CIDRS") || strings.Contains(err.Error(), "192.0.2.0") {
		t.Fatal("another install's database:", err)
	}
	t.Setenv("RATE_LIMIT_EXEMPT_CIDRS", "")
	t.Setenv("KYIDENTITY_TENANCY", "")
	if err := s.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	if _, err := fence(t, confirm...); !refusedWith(err, "multi-tenant") {
		t.Fatal("another tenancy mode:", err)
	}
	if err := s.SetSetting(store.TenancySetting, "single"); err != nil {
		t.Fatal(err)
	}
	if out, err := fence(t, confirm...); err != nil || !strings.Contains(out, "Done.") {
		t.Fatal(out, err)
	}
	if err := start(); err != nil {
		t.Fatal("start after the fence:", err)
	}
	if _, err := fence(t, confirm...); !errors.Is(err, store.ErrAlreadyFenced) || !refusedWith(err, "--again") {
		t.Fatal("second fence:", err)
	}
	if out, err := fence(t, append(confirm, "--again")...); err != nil || !strings.Contains(out, "Done.") {
		t.Fatal(out, err)
	}
	restored()
	if out, err := fence(t, append(confirm, "--not-a-restore")...); err != nil || !strings.Contains(out, "Not a restore") {
		t.Fatal(out, err)
	}
	if err := start(); err != nil {
		t.Fatal("start after accepting:", err)
	}

	// A server that ran through it keeps running, opens one alert and leaves the note.
	restored()
	watchDatabaseMark(s, time.Now().UTC(), quiet)
	watchDatabaseMark(s, time.Now().UTC(), quiet)
	alerts, _, err := s.DefaultOrg().ListAlerts("open", 100, 0)
	if err != nil || len(alerts) != 1 || alerts[0].Rule != "database_rewound" {
		t.Fatalf("%v %+v", err, alerts)
	}
	if err := start(); !errors.Is(err, store.ErrDatabaseRewound) {
		t.Fatal("the running server hid the restore from the next start:", err)
	}
}

// A copy from an older release, without a note: the command alone updates its schema and fences
// it. No server start is needed in between, and none is let through when the fence fails.
func testFenceOlderSchema(t *testing.T, raw *sql.DB) {
	t.Helper()
	defer raw.Close()
	open := func() *store.Store {
		t.Helper()
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		s, err := openStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	store.WithOlderSchemaForTest(func() { _ = open().Close() })
	count := func(q string) (n int) {
		t.Helper()
		if err := raw.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	versions := func() int { return count(`SELECT COUNT(*) FROM schema_migrations`) }
	sessions := func() int { return count(`SELECT COUNT(*) FROM sessions`) }
	now := time.Now().UTC()
	exec(`INSERT INTO users(id,org_id,username,display_name,email,password_hash,role,status,created_at,updated_at)
 SELECT 'u1',id,'copied','Copied','copied@example.test','x','user','active',?,? FROM orgs WHERE kind='default'`, now, now)
	exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at) VALUES('s1','u1','h1','','',?,?,?)`, now.Add(time.Hour), now, now)
	before := versions()

	if _, err := fence(t); !refusedWith(err, "schema of an older release") || !refusedWith(err, "nothing was changed in the database") {
		t.Fatal("trial run:", err)
	}
	if versions() != before || sessions() != 1 || count(`SELECT COUNT(*) FROM system_settings WHERE key='`+store.DatabaseMarkSetting+`'`) != 0 {
		t.Fatal("the trial run changed the database")
	}
	if !store.OnPostgresTest() {
		_, err := fence(t, "--not-a-restore", "--confirm", "localhost", "--reason", "copied file")
		if !refusedWith(err, "PostgreSQL only") || versions() != before {
			t.Fatal("a flag SQLite doesn't have:", err)
		}
	}
	// The fence fails after the migration: its audit row can't be written.
	exec(`INSERT INTO audit_events(id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at) VALUES('a1','','','system.restored','','','','','success','{}',?)`, now)
	exec(`CREATE UNIQUE INDEX one_restore ON audit_events(action) WHERE action='system.restored'`)
	confirm := []string{"--confirm", "localhost", "--reason", "restore ticket 1"}
	if _, err := fence(t, confirm...); !refusedWith(err, "run the command again") {
		t.Fatal("failed fence:", err)
	}
	if versions() != before+1 || sessions() != 1 {
		t.Fatalf("after a failed fence: %d of %d versions, %d sessions", versions(), before+1, sessions())
	}
	s := open()
	err := checkDatabaseMark(s, t.Logf)
	_ = s.Close()
	if !errors.Is(err, store.ErrFencePending) || !refusedWith(err, "fence-restored-database has not finished on it. Keep every server stopped and run it to the end") {
		t.Fatal("a server starts on a migrated copy that isn't fenced:", err)
	}
	exec(`DROP INDEX one_restore`)
	if out, err := fence(t, confirm...); err != nil || !strings.Contains(out, "Done.") || sessions() != 0 {
		t.Fatalf("%s %v, %d sessions", out, err, sessions())
	}
	s = open()
	defer s.Close()
	if err := checkDatabaseMark(s, t.Logf); err != nil {
		t.Fatal("start after the fence:", err)
	}
}

// strangers answers for anySessions: n sessions of a login of their own.
func strangers(n *int) func(*store.Store, string) ([]store.DatabaseSession, error) {
	return func(*store.Store, string) (found []store.DatabaseSession, _ error) {
		for i := range *n {
			found = append(found, store.DatabaseSession{PID: int64(4000 + i), Login: "monitor", App: "grafana\n"})
		}
		return found, nil
	}
}

// noStrangers leaves out the sessions of the tests that share the database.
func noStrangers(t *testing.T) {
	t.Helper()
	anySessions = strangers(new(int))
	t.Cleanup(func() { anySessions = (*store.Store).AnyOtherSessions })
}

func TestFenceRestoredDatabaseOfAnOlderRelease(t *testing.T) {
	dbURL, _ := replicaEnv(t)
	t.Setenv("KYIDENTITY_REPLICATED", "false")
	otherSessions = func(*store.Store, string) (int, error) { return 0, nil }
	anySessions = strangers(new(int))
	t.Cleanup(func() {
		otherSessions, anySessions = (*store.Store).OtherSessions, (*store.Store).AnyOtherSessions
	})
	raw, err := sql.Open("kypg", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	testFenceOlderSchema(t, raw)
}

// A session that is there once the schema is updated stops the command before the fence, whoever's it
// is: a pooler keeps the command's own, and a server's look the same. In a database of its own, so
// that the real counts are used. Through a pooler (scripts/test-pgbouncer.sh) they are the command's own.
func TestFenceStopsAtSessionsAfterTheSchemaUpdate(t *testing.T) {
	replicaEnv(t)
	t.Setenv("KYIDENTITY_REPLICATED", "false")
	base := os.Getenv("KYIDENTITY_TEST_DATABASE_URL")
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := "kt_fence_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	if _, err := admin.Exec(`CREATE DATABASE ` + name + ` TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C'`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) }()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("the test database address is not a URL")
	}
	u.Path = "/" + name
	t.Setenv("KYIDENTITY_DATABASE_URL", u.String())
	// A closed connection's session ends a moment later.
	alone := func() {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			var n int
			if err := admin.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE datname=$1`, name).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%d sessions are still open", n)
			}
		}
	}
	open := func() *store.Store {
		t.Helper()
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		s, err := openStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	store.WithOlderSchemaForTest(func() {
		s := open()
		raw, err := sql.Open("kypg", u.String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		// Plain SQL, as this release's own code may need the version that is missing here.
		now := time.Now().UTC()
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO users(id,org_id,username,display_name,email,password_hash,role,status,created_at,updated_at)
 SELECT 'u1',id,'copied','Copied','copied@example.test','x','user','active',?,? FROM orgs WHERE kind='default'`, []any{now, now}},
			{`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at) VALUES('s1','u1','h1','','',?,?,?)`, []any{now.Add(time.Hour), now, now}},
			{`INSERT INTO oauth_clients(id,client_name,client_type,redirect_uris_json,allowed_scopes_json,backchannel_logout_uri,had_logout_receiver,enabled,created_at)
 VALUES('app','App','public','["https://app.example/cb"]','["openid"]','https://app.example/bc',TRUE,TRUE,?)`, []any{now}},
			{`UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='app'`, nil},
			{`INSERT INTO oidc_client_sessions(sid,client_id,session_id,user_id,created_at) VALUES('sid1','app','s1','u1',?)`, []any{now}},
		} {
			if res, err := raw.Exec(q.sql, q.args...); err != nil {
				t.Fatal(err)
			} else if n, err := res.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("%d rows, %v: %s", n, err, q.sql)
			}
		}
		_ = s.Close()
	})
	alone()

	// The session comes after the first look, as a pooler's does.
	pooled := os.Getenv("KYIDENTITY_TEST_POOLED") != ""
	var kept *sql.DB
	anySessions = func(s *store.Store, app string) ([]store.DatabaseSession, error) {
		found, err := s.AnyOtherSessions(app)
		if err == nil && len(found) == 0 && kept == nil && !pooled {
			if kept, err = sql.Open("pgx", u.String()); err == nil {
				err = kept.Ping()
			}
		}
		return found, err
	}
	t.Cleanup(func() { anySessions = (*store.Store).AnyOtherSessions })
	fences := func() (n int) {
		t.Helper()
		db, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='system.restored'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	confirm := []string{"--confirm", "localhost", "--reason", "restore ticket 1"}
	out, err := fence(t, confirm...)
	if !refusedWith(err, "nothing is fenced yet") || !refusedWith(err, "wait 70 seconds") || !pooled && !refusedWith(err, ". 1 other sessions use this database") || strings.Contains(out, "Done.") || fences() != 0 {
		t.Fatalf("%v:\n%s", err, out)
	}
	s := open()
	err = checkDatabaseMark(s, t.Logf)
	_ = s.Close()
	if !errors.Is(err, store.ErrFencePending) {
		t.Fatal("a server starts before the fence:", err)
	}
	if _, err := fence(t, confirm...); !refusedWith(err, "refusing: ") || fences() != 0 {
		t.Fatal("with the session still open:", err)
	}
	if kept != nil {
		_ = kept.Close()
	}
	alone()
	if out, err := fence(t, confirm...); err != nil || !strings.Contains(out, "Done.") || strings.Contains(out, "other sessions") {
		t.Fatalf("after closing it: %v:\n%s", err, out)
	}
	s = open()
	defer func() { _ = s.Close() }()
	for _, d := range bothLogouts(t, s) {
		if d.Reason != store.LogoutSignInAgain || !d.Restored {
			t.Fatalf("the app isn't told about the restore: %+v", d)
		}
	}
}

func TestFenceRestoredDatabaseOfAnOlderReleaseOnSQLite(t *testing.T) {
	if store.OnPostgresTest() {
		t.Skip("SQLite only")
	}
	commandEnv(t)
	path := filepath.Join(t.TempDir(), "kyidentity.db")
	for k, v := range map[string]string{"KYIDENTITY_DATABASE_URL": "", "KYIDENTITY_DATABASE_URL_FILE": "", "KYIDENTITY_DB_PATH": path,
		"KYIDENTITY_ISSUER_URL": "http://localhost:5867"} {
		t.Setenv(k, v)
	}
	raw, err := sql.Open("sqlite", path+"?_timezone=UTC&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	testFenceOlderSchema(t, raw)
}

func TestFenceRestoredDatabaseOnSQLite(t *testing.T) {
	commandEnv(t)
	path := filepath.Join(t.TempDir(), "kyidentity.db")
	for k, v := range map[string]string{"KYIDENTITY_DATABASE_URL": "", "KYIDENTITY_DATABASE_URL_FILE": "", "KYIDENTITY_DB_PATH": path,
		"KYIDENTITY_ISSUER_URL": "http://localhost:5867"} {
		t.Setenv(k, v)
	}
	if store.OnPostgresTest() {
		t.Skip("SQLite only")
	}
	confirm := []string{"--confirm", "localhost", "--reason", "copied file"}
	if _, err := fence(t, confirm...); !refusedWith(err, "initialized") || !sqliteFileMissing(path) {
		t.Fatal("no database:", err)
	}
	s, err := store.New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := fence(t); !refusedWith(err, "nothing was changed") {
		t.Fatal(err)
	}
	if out, err := fence(t, confirm...); err != nil || !strings.Contains(out, "Done.") {
		t.Fatal(out, err)
	}
	if _, err := fence(t, confirm...); !errors.Is(err, store.ErrAlreadyFenced) {
		t.Fatal(err)
	}
	if _, err := fence(t, append(confirm, "--not-a-restore")...); !refusedWith(err, "PostgreSQL") {
		t.Fatal(err)
	}
	if err := checkDatabaseMark(s, t.Logf); err != nil {
		t.Fatal(err)
	}
}
