package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// putBack runs the command with the configuration only the hosted build loads.
func putBack(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := putBackRecords(func() (*config.Config, error) {
		cfg, err := config.Load()
		if err == nil {
			cfg.Tenancy = "multi"
		}
		return cfg, err
	}, args, &out, &errOut)
	return out.String(), err
}

// The whole command on PostgreSQL: what it refuses, a trial run, a run without the old database,
// a second one with it, and the check afterwards.
func TestPutBackRecordsCommand(t *testing.T) {
	restoredURL, _ := replicaEnv(t)
	oldURL, err := store.PostgresURLForTest(filepath.Join(t.TempDir(), "old"))
	if err != nil {
		t.Fatal(err)
	}
	sessions := 0
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)
	t.Setenv(carryFromVariable, "")
	t.Setenv(carryFromVariable+"_FILE", "")
	raw := map[string]*sql.DB{}
	for _, url := range []string{restoredURL, oldURL} { // the old database is used last
		t.Setenv("KYIDENTITY_DATABASE_URL", url)
		if _, err := startCheck(t); err != nil {
			t.Fatal(err)
		}
		if raw[url], err = sql.Open("kypg", url); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw[url].Close() })
	}
	t.Setenv("KYIDENTITY_DATABASE_URL", restoredURL)
	confirm := []string{"--confirm", "localhost", "--reason", "restore-31-Dec"}
	if out, err := fence(t, confirm...); err != nil || strings.Contains(out, "put-back-records") {
		t.Fatal(out, err)
	}
	for _, db := range raw {
		if _, err := db.Exec(`UPDATE system_settings SET value='multi' WHERE key=?`, store.TenancySetting); err != nil {
			t.Fatal(err)
		}
	}
	// What the fence notes on a multi-tenant server.
	if _, err := raw[restoredURL].Exec(`INSERT INTO system_settings(key,value) VALUES(?,'restore-1')`, store.RestoreGenerationSetting); err != nil {
		t.Fatal(err)
	}
	people := func() (n int) {
		t.Helper()
		if err := raw[restoredURL].QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	const org, user = "0b9d3c1e-63ab-4b6c-9d4b-0f6f3e0a7c11", "3f0f9f6e-1f7a-4d0e-9d55-0d5c1f1b7a11"
	dir := t.TempDir()
	made := time.Now().Add(time.Minute) // after all that this test does
	list := func(issuer, client string, rows ...string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), client)
		text := fmt.Sprintf(`{"format":%q,"issuer":%q,"client":%q,"at":%q}`+"\n", store.AppPeopleFormat, issuer, client, made.UTC().Format(time.RFC3339))
		for _, r := range rows {
			text += r + "\n"
		}
		if err := os.WriteFile(path, fmt.Appendf(nil, "%s{\"end\":%d}\n", text, len(rows)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const here = "http://localhost:5867"
	account := `{"org":"` + org + `","active":true,"billing_ref":"b1","home_region":"eu","plan":"team","max_seats":3,"holder_email":"late@x.test"}`
	billing := list(here, store.BillingList, account)
	s, err := startStoreOnly(t)
	if err != nil {
		t.Fatal(err)
	}
	addClient(t, s, "notes")
	notes := list(here, "notes", `{"org":"`+org+`","active":true}`, `{"user":"`+user+`","org":"`+org+`","active":true,"name":"Late Person","email":"late@x.test"}`)
	lists := []string{"--list", billing, "--list", notes}
	with := func(args ...string) []string { return append(append([]string{}, lists...), args...) }
	before := people()
	refused := func(name, want string, args ...string) {
		t.Helper()
		out, err := putBack(t, args...)
		if !refusedWith(err, want) || strings.Contains(out+err.Error(), user) || strings.Contains(out+err.Error(), "late") || people() != before {
			t.Fatalf("%s: %q, %v", name, out, err)
		}
	}
	refused("no list", "check the options", confirm...)
	refused("no reason", "check the options", with("--confirm", "localhost")...)
	refused("a check that also does it", "check the options", with(append(confirm, "--check")...)...)
	refused("another host", "this is localhost", with("--confirm", "id.example.test", "--reason", "restore")...)
	refused("no such list", "--list", "--list", filepath.Join(dir, "none"))
	refused("another server's list", "another server", "--list", list("http://localhost:5868", "notes"))
	refused("an app left out unsaid", "lists of notes are missing", append([]string{"--list", billing}, confirm...)...)
	refused("the same in a check", "lists of notes are missing", "--list", billing, "--check")
	refused("billing left out unsaid", "lists of billing are missing", append([]string{"--list", notes}, confirm...)...)
	made = made.Add(-time.Hour)
	old := []string{"--list", billing, "--list", list(here, "notes")}
	made = made.Add(time.Hour)
	refused("a list from before the restore", "not newer than the fence", append(old, confirm...)...)
	refused("a check with one", "not newer than the fence", append(old, "--check")...)
	sessions = 1
	refused("a server still runs", "1 other sessions", with(confirm...)...)
	sessions = 0
	strange := 1 // fence-restored-database can have gone on beside it
	anySessions = strangers(&strange)
	stranger := `pid 4000, login "monitor", application "grafana\n"`
	refused("a session of another role", stranger, with(confirm...)...)
	refused("the same in a trial run", stranger, with()...)
	anySessions = func(*store.Store, string) ([]store.DatabaseSession, error) { return nil, errors.New("no count") }
	refused("sessions that can't be counted", "no count", with(confirm...)...)
	asked := 0
	anySessions = func(*store.Store, string) ([]store.DatabaseSession, error) {
		asked++
		strange = asked - 1 // it comes after the first look
		return strangers(&strange)(nil, "")
	}
	refused("one that comes in between", stranger, with(confirm...)...)
	// A real one, asked for while the run holds its transaction. Other tests use the same database.
	monitorURL, err := store.WithApplicationName(restoredURL, "put-back-monitor")
	if err != nil {
		t.Fatal(err)
	}
	monitor, err := sql.Open("kypg", monitorURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := monitor.Ping(); err != nil {
		t.Fatal(err)
	}
	looks := 0
	anySessions = func(s *store.Store, app string) ([]store.DatabaseSession, error) {
		if looks++; looks == 1 {
			return nil, nil
		}
		all, err := s.AnyOtherSessions(app)
		return slices.DeleteFunc(all, func(d store.DatabaseSession) bool { return d.App != "put-back-monitor" }), err
	}
	refused("a real session", `application "put-back-monitor"`, with(confirm...)...)
	if err := monitor.Close(); err != nil || looks != 2 {
		t.Fatalf("%d looks, %v", looks, err)
	}
	strange = 0
	anySessions = strangers(&strange)
	two := list(here, store.BillingList, account, strings.Replace(account, org, "0b9d3c1e-63ab-4b6c-9d4b-0f6f3e0a7c12", 1))
	report := filepath.Join(dir, "refusal")
	twice := list(here, "notes", `{"user":"`+user+`","org":"`+org+`","active":true}`, `{"user":"`+user+`","org":"0b9d3c1e-63ab-4b6c-9d4b-0f6f3e0a7c12","active":true}`)
	refused("somebody in two organisations", report+".refused names them", append([]string{"--list", two, "--list", twice, "--report", report}, confirm...)...)
	if names, err := os.ReadFile(report + ".refused"); err != nil || !strings.Contains(string(names), user) {
		t.Fatalf("the names: %q, %v", names, err)
	}
	if _, err := os.Stat(report); !os.IsNotExist(err) {
		t.Fatalf("a refusal left a report: %v", err)
	}

	trial := filepath.Join(dir, "trial")
	if out, err := putBack(t, with("--report", trial)...); !errors.Is(err, errCarryTrial) || !strings.Contains(out, "To add: 1 people and 1 organisations") || people() != before {
		t.Fatalf("trial run: %q, %v", out, err)
	}
	if out, err := putBack(t, with("--check")...); !refusedWith(err, "still open") || !strings.Contains(out, "unknown here: 2\n") {
		t.Fatalf("check before: %q, %v", out, err)
	}
	done := filepath.Join(dir, "done")
	out, err := putBack(t, with(append(confirm, "--report", done)...)...)
	if err != nil || !strings.Contains(out, "Added: 1 people and 1 organisations") || !strings.HasSuffix(out, "Done. Continue in docs/RESTORE.md.\n") || people() != before+1 {
		t.Fatalf("run: %q, %v", out, err)
	}
	for _, path := range []string{trial, done} {
		text, err := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if err != nil || statErr != nil || info.Mode().Perm() != 0o600 || !strings.HasPrefix(string(text), "kind\torg_id\tuser_id\tnotes\n") ||
			!strings.Contains(string(text), "\nperson\t"+org+"\t"+user+"\t") || strings.Contains(string(text), "late") {
			t.Fatalf("%s: %q, %v, %v", path, text, err, info)
		}
	}
	var audits int
	if err := raw[restoredURL].QueryRow(`SELECT count(*) FROM audit_events WHERE action='system.restored_records_added' AND details_json LIKE '%restore-31-Dec%' AND details_json NOT LIKE '%late%'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("%d audit rows, %v", audits, err)
	}
	before++
	refused("a report that is there already", "exists", with("--report", done)...)

	// Again, with the old database: nothing is left to do.
	t.Setenv(carryFromVariable, oldURL)
	if out, err := putBack(t, with(confirm...)...); err != nil || !strings.Contains(out, "Added: 0 people and 0 organisations") || !strings.Contains(out, "who are here: 1\n") || !strings.Contains(out, "carry-keyrings") || people() != before {
		t.Fatalf("second run: %q, %v", out, err)
	}
	if out, err := putBack(t, with("--check")...); !refusedWith(err, "still open") || !strings.Contains(out, "unknown here: 0\n") || !strings.Contains(out, "without that app: 1\n") {
		t.Fatalf("check: %q, %v", out, err)
	}
	lists = []string{"--list", billing, "--list", list(here, "notes", `{"org":"`+org+`"}`, `{"user":"`+user+`","org":"`+org+`"}`)}
	if out, err := putBack(t, with("--check")...); err != nil || !strings.HasSuffix(out, "Nothing is open.\n") {
		t.Fatalf("check at the end: %q, %v", out, err)
	}

	// The Staff organisation, which nothing names to the app: shown, and the check ends well.
	const staff = "0b9d3c1e-63ab-4b6c-9d4b-0f6f3e0a7c21"
	if _, err := raw[restoredURL].Exec(`INSERT INTO orgs(id,name,kind,status,home_region,created_at,updated_at) VALUES($1,'Staff','staff','active','local',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, staff); err != nil {
		t.Fatal(err)
	}
	const line = "Staff organisation, active in the app but not told to this app, so not counted: \"notes\"\n"
	lists = []string{"--list", billing, "--list", list(here, "notes", `{"org":"`+org+`"}`, `{"user":"`+user+`","org":"`+org+`"}`, `{"org":"`+staff+`","active":true}`)}
	if out, err := putBack(t, with("--check")...); err != nil || !strings.Contains(out, "have that app off: 0\n") || !strings.HasSuffix(out, line+"Nothing is open.\n") {
		t.Fatalf("check with Staff: %q, %v", out, err)
	}
	if _, err := raw[restoredURL].Exec(`INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) SELECT $1,id,FALSE,'{}' FROM app_registry WHERE client_id='notes'`, staff); err != nil {
		t.Fatal(err)
	}
	if out, err := putBack(t, with("--check")...); !refusedWith(err, "still open") || !strings.Contains(out, "have that app off: 1\n") || strings.Contains(out, "not told") {
		t.Fatalf("check with Staff and the app off: %q, %v", out, err)
	}
}

// startStoreOnly opens the configured database without a server's start checks.
func startStoreOnly(t *testing.T) (*store.Store, error) {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	s, err := openStore(cfg)
	if err == nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

// Whatever a client ID holds, a line of the report stays one line with four fields.
func TestPutBackReportKeepsItsFields(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "report"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := writePutBack(f, []store.PutBackLine{{Kind: store.PutBackPerson, OrgID: "o", UserID: "u",
		Notes: []string{store.PutBackNoName, store.PutBackActiveIn + "kynotes", store.PutBackActiveIn + "a\tb\r\nperson\to\tx\t,no_holder"}}}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.Name())
	want := "kind\torg_id\tuser_id\tnotes\nperson\to\tu\tplaceholder_name,active_in:kynotes,active_in:a%09b%0D%0Aperson%09o%09x%09%2Cno_holder\n"
	if err != nil || string(got) != want {
		t.Errorf("%q, %v, want %q", got, err, want)
	}
}

func TestPutBackRecordsIsForTheHostedServer(t *testing.T) {
	commandEnv(t)
	t.Setenv("KYIDENTITY_DATABASE_URL", "")
	if _, err := putBack(t, "--list", "unused"); !refusedWith(err, "on PostgreSQL") {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runPutBackRecords([]string{"--list", "unused"}, &out, &out); !refusedWith(err, "customer organisations") {
		t.Fatal(err)
	}
}
