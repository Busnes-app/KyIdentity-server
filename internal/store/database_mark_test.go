package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// setMark makes the noted mark one of another timeline, at a time relative to now.
func setMark(t *testing.T, s *Store, timelines int64, ago time.Duration) databaseMark {
	t.Helper()
	m, _, ok, err := s.databaseNow()
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	m.Timeline += timelines
	m.At -= ago.Microseconds()
	if err := s.SetSetting(DatabaseMarkSetting, m.String()); err != nil {
		t.Fatal(err)
	}
	return m
}

func notedMark(t *testing.T, s *Store) databaseMark {
	t.Helper()
	_, m, err := readMark(s.db, DatabaseMarkSetting)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const longAgo = 100 * 365 * 24 * time.Hour // before the database server started

// A database on a new timeline, on a server started after the last note, is taken for a
// restored one; every other change of timeline or restart is not.
func TestRestoredDatabaseIsNoticed(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	requirePostgres(t)
	if ok, err := s.MarkDatabase(); err != nil || !ok {
		t.Fatal("the first note:", ok, err)
	}
	if m := notedMark(t, s); m.Timeline < 1 || time.Since(time.UnixMicro(m.At)).Abs() > time.Minute {
		t.Fatalf("noted %+v", m)
	}
	for _, c := range []struct {
		name      string
		timelines int64
		ago       time.Duration
		own       bool // this process noted the time that is stored
		rewound   bool
	}{
		{"restart", 0, longAgo, false, false},
		{"failover to a running standby", -1, 0, false, false},
		{"restore", -1, longAgo, false, true},
		{"restore from a server with more timelines", 3, longAgo, false, true},
		{"new timeline after a restart that lost nothing", -1, longAgo, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := setMark(t, s, c.timelines, c.ago)
			s.lastMark.Store(0)
			if c.own {
				s.lastMark.Store(m.At)
			}
			_, err := s.MarkDatabase()
			if errors.Is(err, ErrDatabaseRewound) != c.rewound || !c.rewound && err != nil {
				t.Fatalf("got %v", err)
			}
			if now := notedMark(t, s); (now == m) != c.rewound {
				t.Fatalf("noted %+v over %+v", now, m)
			}
		})
	}
	// A server that ran through the restore knows a later note than the one that is there.
	m := setMark(t, s, -1, longAgo)
	s.lastMark.Store(m.At + 1)
	if _, err := s.MarkDatabase(); !errors.Is(err, ErrDatabaseRewound) || notedMark(t, s) != m {
		t.Fatalf("got %v, noted %+v", err, notedMark(t, s))
	}
}

func TestSQLiteNotesNoTimeline(t *testing.T) {
	SkipOnPostgres(t, "SQLite only")
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if ok, err := s.MarkDatabase(); ok || err != nil || countRows(t, s, `SELECT COUNT(*) FROM system_settings WHERE key='`+DatabaseMarkSetting+`'`) != 0 {
		t.Fatal(ok, err)
	}
	if err := s.AcceptDatabaseTimeline(nil, false); err == nil {
		t.Fatal("SQLite accepted a timeline")
	}
}

func TestDatabaseRewoundAlert(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	admin := alertAdmin(t, s, "root")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 3, LoginFailureWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	mails := func() int { return countRows(t, s, `SELECT COUNT(*) FROM alert_deliveries`) }
	raise := func() {
		t.Helper()
		if err := s.AlertDatabaseRewound(time.Now().UTC(), "timeline", "title", "summary"); err != nil {
			t.Fatal(err)
		}
	}
	// Every minute of every server: one alert and one mail, also once it is acknowledged.
	raise()
	raise()
	a := openAlerts(t, s)["database_rewound/timeline"]
	if a.Severity != "critical" || a.Count != 1 || mails() != 1 {
		t.Fatalf("%+v, %d mails", a, mails())
	}
	if err := s.DefaultOrg().AcknowledgeAlert(a.ID, admin.ID, nil); err != nil {
		t.Fatal(err)
	}
	raise()
	if mails() != 1 || openAlerts(t, s)["database_rewound/timeline"].Status != "acknowledged" {
		t.Fatal("an acknowledged alert was raised again")
	}
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, true, true); err != nil || len(openAlerts(t, s)) != 1 {
		t.Fatal("a trial run closed the alert:", err)
	}
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil || len(openAlerts(t, s)) != 0 {
		t.Fatal("the fence left the alert open:", err)
	}
}

func fenceAudit() *AuditEvent {
	return &AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.restored", TargetType: "system", Outcome: "success",
		DetailsJSON: `{"reason":"test","source":"` + FenceSource + `","restoredAt":"` + time.Now().UTC().Format(time.RFC3339Nano) + `"}`, CreatedAt: time.Now().UTC()}
}

// The fence is what a start does after `kyidentity restore`, once per restore, with its audit
// row, all or nothing.
func TestFenceRestoredDatabase(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	user := createTestUser(t, s)
	now := time.Now().UTC()
	seedSession(t, s, user.ID, now.Add(time.Hour), now)
	sessions := func() int { return countRows(t, s, `SELECT COUNT(*) FROM sessions`) }
	audits := func() int {
		return countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='system.restored'`)
	}
	report, err := s.FenceRestoredDatabase(fenceAudit(), false, true, true)
	if err != nil || report.Credentials == 0 || sessions() != 1 || audits() != 0 {
		t.Fatalf("trial run: %v %+v, %d sessions, %d audits", err, report, sessions(), audits())
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX one_restore ON audit_events(action) WHERE action='system.restored'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil || sessions() != 0 || audits() != 1 {
		t.Fatalf("fence: %v, %d sessions, %d audits", err, sessions(), audits())
	}
	seedSession(t, s, user.ID, now.Add(time.Hour), now)
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); !errors.Is(err, ErrAlreadyFenced) || sessions() != 1 {
		t.Fatalf("second fence: %v, %d sessions", err, sessions())
	}
	// Its audit row can't be written: nothing of it stays.
	if _, err := s.FenceRestoredDatabase(fenceAudit(), true, false, true); err == nil || errors.Is(err, ErrAlreadyFenced) || sessions() != 1 {
		t.Fatalf("fence without its audit row: %v, %d sessions", err, sessions())
	}
	mustExec(t, s, `DROP INDEX one_restore`)
	if _, err := s.FenceRestoredDatabase(fenceAudit(), true, false, true); err != nil || sessions() != 0 || audits() != 2 {
		t.Fatalf("fence again: %v, %d sessions, %d audits", err, sessions(), audits())
	}
	if !OnPostgresTest() {
		return
	}
	// The next timeline is another restore, and the fence lets the servers start.
	m := setMark(t, s, -1, longAgo)
	if err := s.SetSetting(RestoreFenceSetting, m.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkDatabase(); !errors.Is(err, ErrDatabaseRewound) {
		t.Fatal(err)
	}
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkDatabase(); err != nil {
		t.Fatal("after the fence:", err)
	}
	// Accepting the timeline lets them start too, and changes nothing else.
	setMark(t, s, -1, longAgo)
	seedSession(t, s, user.ID, now.Add(time.Hour), now)
	accept := fenceAudit()
	accept.Action = "system.database_timeline_accepted"
	if err := s.AcceptDatabaseTimeline(accept, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkDatabase(); !errors.Is(err, ErrDatabaseRewound) {
		t.Fatal("a trial run accepted the timeline:", err)
	}
	if err := s.AcceptDatabaseTimeline(accept, false); err != nil || sessions() != 1 ||
		countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='system.database_timeline_accepted'`) != 1 {
		t.Fatalf("%v, %d sessions", err, sessions())
	}
	if _, err := s.MarkDatabase(); err != nil {
		t.Fatal("after accepting:", err)
	}
}

// A restored capsule must not bring the notes of the database it was made from.
func TestRestoreForgetsTheDatabaseMark(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, key := range []string{DatabaseMarkSetting, RestoreFenceSetting} {
		if err := s.SetSetting(key, `{"timeline":7,"at":1}`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM system_settings WHERE key IN ('`+DatabaseMarkSetting+`','`+RestoreFenceSetting+`')`); n != 0 {
		t.Fatal(n, "notes left")
	}
}

func TestSchemaIsOlder(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if older, err := s.SchemaIsOlder(); err != nil || older {
		t.Fatal(older, err)
	}
	last := migrations[len(migrations)-1].version
	mustExec(t, s, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,'newer',?)`, last+1, time.Now().UTC())
	if _, err := s.SchemaIsOlder(); err == nil || !strings.Contains(err.Error(), "knows only up to") {
		t.Fatal(err)
	}
	mustExec(t, s, `DELETE FROM schema_migrations WHERE version>=?`, last)
	if older, err := s.SchemaIsOlder(); err != nil || !older {
		t.Fatal(older, err)
	}
	if OnPostgresTest() {
		return
	}
	mustExec(t, s, `DROP TABLE schema_migrations`)
	if older, err := s.SchemaIsOlder(); err != nil || !older {
		t.Fatal("a file from before schema versions:", older, err)
	}
}

// From BeginFence until the fence or the acceptance has finished, no server starts.
func TestAnUnfinishedFenceRefusesEveryStart(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pending := func(want bool) {
		t.Helper()
		if _, err := s.MarkDatabase(); errors.Is(err, ErrFencePending) != want || (err != nil) != want {
			t.Fatalf("pending %v: %v", want, err)
		}
	}
	pending(false)
	if err := s.BeginFence(false); err != nil {
		t.Fatal(err)
	}
	pending(true)
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, true, true); err != nil {
		t.Fatal(err)
	}
	pending(true) // that was a trial run
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
		t.Fatal(err)
	}
	pending(false)
	if err := s.BeginFence(false); !errors.Is(err, ErrAlreadyFenced) {
		t.Fatal(err)
	}
	pending(false)
	if err := s.BeginFence(true); err != nil {
		t.Fatal(err)
	}
	pending(true)
	if !OnPostgresTest() {
		return
	}
	accept := fenceAudit()
	accept.Action = "system.database_timeline_accepted"
	if err := s.AcceptDatabaseTimeline(accept, false); err != nil {
		t.Fatal(err)
	}
	pending(false)
}

// The statement docs/RESTORE.md gives for a dump loaded on the same timeline does what BeginFence
// does, with and without an earlier note.
func TestTheDocumentedMarkRefusesEveryStart(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("../../docs/RESTORE.md")
	if err != nil {
		t.Fatal(err)
	}
	_, mark, found := strings.Cut(string(doc), "```sql\nINSERT INTO system_settings")
	mark, _, closed := strings.Cut(mark, "```")
	if !found || !closed {
		t.Fatal("docs/RESTORE.md has no statement for the mark")
	}
	mark = "INSERT INTO system_settings" + mark
	for _, noted := range []bool{false, true} {
		s, cleanup := setupTestStore(t)
		defer cleanup()
		mustExec(t, s, `DELETE FROM system_settings WHERE key=?`, DatabaseMarkSetting)
		if noted {
			mustExec(t, s, `INSERT INTO system_settings(key,value) VALUES(?,'{"timeline":1,"at":5}')`, DatabaseMarkSetting)
		}
		mustExec(t, s, mark)
		if _, err := s.MarkDatabase(); !errors.Is(err, ErrFencePending) {
			t.Fatalf("noted %v: %v", noted, err)
		}
		if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
			t.Fatal(err)
		}
		if _, err := s.MarkDatabase(); err != nil {
			t.Fatalf("noted %v, fenced: %v", noted, err)
		}
	}
}

// A managed PostgreSQL may refuse the question for its timeline.
func TestFenceWithoutATimeline(t *testing.T) {
	requirePostgres(t)
	raw, err := PostgresURLForTest(filepath.Join(t.TempDir(), "hidden"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewPostgres(strings.Replace(raw, "%2Cpublic", "%2Cpg_catalog%2Cpublic", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`CREATE FUNCTION pg_walfile_name(pg_lsn) RETURNS text LANGUAGE plpgsql AS 'BEGIN RAISE insufficient_privilege; END'`); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.databaseNow(); ok || err != nil {
		t.Fatal("the timeline isn't hidden:", ok, err)
	}
	if err := s.BeginFence(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkDatabase(); !errors.Is(err, ErrFencePending) {
		t.Fatal(err)
	}
	if _, err := s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
		t.Fatal(err)
	}
	if watched, err := s.MarkDatabase(); watched || err != nil {
		t.Fatal(watched, err)
	}
}

func TestOtherSessionsAreCounted(t *testing.T) {
	requirePostgres(t)
	raw, err := PostgresURLForTest(filepath.Join(t.TempDir(), "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	if first, err := NewPostgres(raw); err != nil {
		t.Fatal(err)
	} else {
		first.Close()
	}
	s, err := OpenMaintenanceStore(raw, "", "fence-test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var name string
	if err := s.db.QueryRow(`SELECT current_setting('application_name')`).Scan(&name); err != nil || name != "fence-test" {
		t.Fatal(name, err)
	}
	other, err := OpenMaintenanceStore(raw, "", "a-server")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if n, err := s.OtherSessions("fence-test"); err != nil || n < 1 {
		t.Fatal(n, err)
	}
}
