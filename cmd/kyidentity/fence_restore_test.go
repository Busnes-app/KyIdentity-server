package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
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
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })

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
