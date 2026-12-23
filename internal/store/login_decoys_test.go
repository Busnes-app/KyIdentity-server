package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The decoy reservation is the member's statement with only the names changed, so a start
// for a name that may not sign in runs the same SQL as a member's.
func TestDecoyReservationIsTheMembersStatement(t *testing.T) {
	t.Parallel()
	swap := strings.NewReplacer("login_decoys", "login_failures", "decoy_id", "user_id")
	for _, pair := range [][2]string{
		{failureCounters.reserveSQL, decoyCounters.reserveSQL},
		{failureCounters.accountWideSQL, decoyCounters.accountWideSQL},
		{failureCounters.reserveCTE, decoyCounters.reserveCTE},
		{failureCounters.accountCTE, decoyCounters.accountCTE},
	} {
		if got := swap.Replace(pair[1]); got != pair[0] {
			t.Fatalf("decoy statement differs from the member's:\n%s\n---\n%s", got, pair[0])
		}
		if !strings.Contains(pair[1], "login_decoys") || strings.Contains(pair[1], "login_failures") {
			t.Fatalf("decoy statement does not write login_decoys alone:\n%s", pair[1])
		}
	}
}

// A decoy reservation counts in login_decoys and nowhere else, and the sweep drops it on
// the lockout window; it never locks an account.
func TestDecoyReservationTouchesOnlyDecoys(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for range MaxFailedLogins + 2 {
		if err := s.ReserveDecoyAttempt(Rates{}, "decoy-key", "iph_0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM login_failures`); n != 0 {
		t.Fatalf("%d login_failures rows, want none", n)
	}
	if n := count(t, s, `SELECT failures FROM login_decoys WHERE decoy_id='decoy-key' AND source='iph_0123456789abcdef'`); n != MaxFailedLogins {
		t.Fatalf("decoy counter %d, want it to stop at %d as a member's does", n, MaxFailedLogins)
	}
	if n := count(t, s, `SELECT failures FROM login_decoys WHERE decoy_id='decoy-key' AND source='*'`); n != MaxFailedLogins {
		t.Fatalf("decoy account-wide count %d, want %d (only reserved attempts count)", n, MaxFailedLogins)
	}
	if _, err := s.db.Exec(`UPDATE login_decoys SET last_failure_at=?`, time.Now().UTC().Add(-2*LockoutDuration)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExpiredLoginFailures(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM login_decoys`); n != 0 {
		t.Fatalf("%d decoy rows after the sweep, want none", n)
	}
}

// deferredRow is a refused start's audit row as login/start encodes it into the handle.
func deferredRow(t *testing.T, s *Store, reason string) string {
	t.Helper()
	// audit.Logger.Prepare hashes the address before login/start encodes the row.
	d, err := EncodeDeferredAudit(&AuditEvent{ID: uuid.NewString(), Action: "auth.login", TargetType: "user", IPAddress: s.IPHasher().Hash("192.0.2.9"), Outcome: "failure", DetailsJSON: `{"reason":"` + reason + `"}`, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func putRefusedStart(t *testing.T, s *Store, reason string, expires time.Time) {
	t.Helper()
	if err := s.PutOpaqueLogin(uuid.NewString(), "", "nobody", "login", 0, "sealed", expires, OpaquePressure{}, deferredRow(t, s, reason), ""); err != nil {
		t.Fatal(err)
	}
}

func refusedRows(t *testing.T, s *Store, reason string) int {
	t.Helper()
	return count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='auth.login' AND details_json LIKE ?`, `%"`+reason+`"%`)
}

// A refused start's row rides on its handle, so a process that stops before any sweep loses
// nothing: the next process's sweep writes it.
func TestRefusedStartAuditSurvivesARestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "restart.db")
	s, err := NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	putRefusedStart(t, s, "restart_reason", time.Now().Add(time.Minute))
	if err := s.Close(); err != nil { // no sweep before the stop
		t.Fatal(err)
	}
	s, err = NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := refusedRows(t, s, "restart_reason"); n != 0 {
		t.Fatalf("%d rows before the reopened sweep", n)
	}
	recorded, done, err := s.SweepOpaqueLogins(t.Context(), time.Now().Add(2*time.Minute), time.Now().Add(-time.Hour))
	if err != nil || !done || len(recorded) != 1 {
		t.Fatalf("sweep after the restart: %d rows, done %v, %v", len(recorded), done, err)
	}
	if n := refusedRows(t, s, "restart_reason"); n != 1 {
		t.Fatalf("%d rows after the sweep, want 1", n)
	}
	var ip string
	if err := s.db.QueryRow(`SELECT ip_address FROM audit_events WHERE details_json LIKE '%restart_reason%'`).Scan(&ip); err != nil || !IsIPHashToken(ip) {
		t.Fatalf("stored address %q (%v), want a keyed hash", ip, err)
	}
}

// A sweep that fails rolls back whole: the handles and the rows they carry stay, and the next
// sweep writes each row once.
func TestRefusedStartAuditSurvivesAFailedSweep(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for range 3 {
		putRefusedStart(t, s, "failed_sweep_reason", time.Now().Add(time.Minute))
	}
	failAuditInserts(t, s, true)
	later := time.Now().Add(2 * time.Minute)
	recorded, done, err := s.SweepOpaqueLogins(t.Context(), later, time.Now().Add(-time.Hour))
	if err == nil || done || len(recorded) != 0 {
		t.Fatalf("sweep with audit writes failing: %d rows, done %v, %v", len(recorded), done, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_logins`); n != 3 {
		t.Fatalf("%d handles after the failed sweep, want all 3 kept", n)
	}
	failAuditInserts(t, s, false)
	recorded, done, err = s.SweepOpaqueLogins(t.Context(), later, time.Now().Add(-time.Hour))
	if err != nil || !done || len(recorded) != 3 {
		t.Fatalf("recovered sweep: %d rows, done %v, %v", len(recorded), done, err)
	}
	if _, _, err := s.SweepOpaqueLogins(t.Context(), later, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := refusedRows(t, s, "failed_sweep_reason"); n != 3 {
		t.Fatalf("%d rows, want each of the 3 once", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_logins`); n != 0 {
		t.Fatalf("%d handles left", n)
	}
}

// failAuditInserts makes every audit_events insert fail, or stops it.
func failAuditInserts(t *testing.T, s *Store, on bool) {
	t.Helper()
	var stmts []string
	switch {
	case s.postgres && on:
		stmts = []string{`CREATE OR REPLACE FUNCTION test_fail_insert() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$ LANGUAGE plpgsql`,
			`CREATE TRIGGER test_fail_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_fail_insert()`}
	case s.postgres:
		stmts = []string{`DROP TRIGGER test_fail_audit ON audit_events`}
	case on:
		stmts = []string{`CREATE TRIGGER test_fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected failure'); END`}
	default:
		stmts = []string{`DROP TRIGGER test_fail_audit`}
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
}

// A backlog larger than one batch is worked off in several commits within one sweep; a sweep
// whose context ends between batches reports that it is not done, and the next one finishes.
func TestOpaqueSweepWorksOffABacklogInBatches(t *testing.T) {
	saved := opaqueSweepBatch
	opaqueSweepBatch = 2
	t.Cleanup(func() { opaqueSweepBatch = saved })
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for range 5 {
		putRefusedStart(t, s, "batch_reason", time.Now().Add(time.Minute))
	}
	later := time.Now().Add(2 * time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if recorded, done, err := s.SweepOpaqueLogins(ctx, later, time.Now().Add(-time.Hour)); err == nil || done || len(recorded) != 0 {
		t.Fatalf("sweep with an ended context: %d rows, done %v, %v", len(recorded), done, err)
	}
	recorded, done, err := s.SweepOpaqueLogins(t.Context(), later, time.Now().Add(-time.Hour))
	if err != nil || !done || len(recorded) != 5 {
		t.Fatalf("batched sweep: %d rows, done %v, %v", len(recorded), done, err)
	}
	if n := refusedRows(t, s, "batch_reason"); n != 5 {
		t.Fatalf("%d rows, want 5", n)
	}
}

// Upgrading from the schema before version 55 (through 55 and 56 in one start) and from
// the one before 56 keeps handles a running older replica wrote: they carry no row, sweep as
// before, and a decoy reservation works at once.
func TestLoginStartWorkUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	for _, cut := range []int{55, 56} {
		t.Run(fmt.Sprintf("from before %d", cut), func(t *testing.T) {
			upgradeLoginStartWork(t, saved, cut)
		})
	}
}

func upgradeLoginStartWork(t *testing.T, saved []migration, cut int) {
	var before []migration
	for _, m := range saved {
		if m.version < cut {
			before = append(before, m)
		}
	}
	has56 := false
	for _, m := range saved {
		has56 = has56 || m.version == 56
	}
	if !has56 || len(before) == len(saved) {
		t.Fatal("expected migration 56 in migrations, with later steps to run")
	}
	migrations = before
	path := filepath.Join(t.TempDir(), "login-start-upgrade.db")
	old, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	top := before[len(before)-1].version
	if n := count(t, old, `SELECT MAX(version) FROM schema_migrations`); n != top {
		t.Fatalf("schema version %d, want %d", n, top)
	}
	if _, err := old.db.Exec(`INSERT INTO opaque_logins(handle_hash, user_id, account, purpose, credential_version, state, expires_at) VALUES('old-handle','','old','login',0,'sealed',?)`, time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	for range 2 { // and again: an applied version is not run twice
		s, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range saved {
			if m.version >= top && count(t, s, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, m.version) != 1 {
				t.Fatalf("version %d is not recorded once", m.version)
			}
		}
		if n := count(t, s, `SELECT COUNT(*) FROM opaque_logins WHERE handle_hash='old-handle' AND deferred_audit=''`); n != 1 {
			t.Fatal("the older replica's handle did not survive with an empty deferred row")
		}
		if err := s.ReserveDecoyAttempt(Rates{}, "upgrade-decoy", "iph_0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	recorded, done, err := s.SweepOpaqueLogins(t.Context(), time.Now().Add(2*time.Minute), time.Now().Add(-time.Hour))
	if err != nil || !done || len(recorded) != 0 || count(t, s, `SELECT COUNT(*) FROM opaque_logins`) != 0 {
		t.Fatalf("sweeping the older handle: %d rows, done %v, %v", len(recorded), done, err)
	}
}

// An older replica in a rolling update knows nothing of deferred_audit: its TakeOpaqueLogin
// deletes a finished handle and its sweep deletes expired ones, by plain SQL. The trigger
// keeps the row each carries, and the next sweep here writes it exactly once.
func TestRefusedStartAuditSurvivesAnOlderReplicasDelete(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := time.Now()
	put := func(handle, reason string, expires time.Time) {
		t.Helper()
		if err := s.PutOpaqueLogin(handle, "", "nobody", "login", 0, "sealed", expires, OpaquePressure{NameHash: "pending-" + handle, Domain: "old.test"}, deferredRow(t, s, reason), ""); err != nil {
			t.Fatal(err)
		}
	}
	put("taken-handle", "old_take_reason", now.Add(time.Minute))
	put("expired-handle", "old_sweep_reason", now.Add(-time.Second))
	put("new-handle", "new_sweep_reason", now.Add(-time.Second))
	if err := s.PutOpaqueLogin("plain-handle", "", "nobody", "login", 0, "sealed", now.Add(-time.Second), OpaquePressure{}, "", ""); err != nil {
		t.Fatal(err)
	}

	// The previous binary's TakeOpaqueLogin (SQLite form; on Postgres the same DELETE runs
	// inside its rate CTE).
	var account string
	if err := s.db.QueryRow(`DELETE FROM opaque_logins WHERE handle_hash=? AND purpose=? AND expires_at>? RETURNING account`, "taken-handle", "login", now.Unix()).Scan(&account); err != nil {
		t.Fatal("older take:", err)
	}
	// The previous binary's sweep, on this backend.
	if s.postgres {
		if _, err := s.db.Exec(`WITH expired AS (
			DELETE FROM opaque_logins WHERE expires_at<=? AND handle_hash<>'new-handle' RETURNING pow_name, pow_domain, pow_source, expires_at
		) INSERT INTO opaque_login_failures(name_hash, domain, source, seen_at)
		SELECT pow_name, pow_domain, pow_source, expires_at FROM expired WHERE pow_name<>'' AND expires_at>?`, now.Unix(), now.Add(-time.Hour).Unix()); err != nil {
			t.Fatal("older sweep:", err)
		}
	} else if _, err := s.db.Exec(`DELETE FROM opaque_logins WHERE expires_at<=? AND handle_hash<>'new-handle'`, now.Unix()); err != nil {
		t.Fatal("older sweep:", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_logins`); n != 1 {
		t.Fatalf("%d handles left, want only new-handle", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_deferred_audits`); n != 2 {
		t.Fatalf("%d kept rows, want the 2 the older replica's deletes carried (none for the plain handle)", n)
	}

	recorded, done, err := s.SweepOpaqueLogins(t.Context(), now.Add(time.Minute), now.Add(-time.Hour))
	if err != nil || !done || len(recorded) != 3 {
		t.Fatalf("sweep: %d rows, done %v, %v", len(recorded), done, err)
	}
	if _, _, err := s.SweepOpaqueLogins(t.Context(), now.Add(time.Minute), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"old_take_reason", "old_sweep_reason", "new_sweep_reason"} {
		if n := refusedRows(t, s, reason); n != 1 {
			t.Fatalf("%s: %d audit rows, want exactly 1", reason, n)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_deferred_audits`); n != 0 {
		t.Fatalf("%d kept rows left after the sweep", n)
	}
	var ip, user, agent string
	if err := s.db.QueryRow(`SELECT ip_address, actor_username, user_agent FROM audit_events WHERE details_json LIKE '%old_take_reason%'`).Scan(&ip, &user, &agent); err != nil || !IsIPHashToken(ip) || user != "" || agent != "" {
		t.Fatalf("stored row ip %q user %q agent %q (%v), want a keyed hash and no name", ip, user, agent, err)
	}
}

// This binary's own paths still write each row once: a finish spends the handle (no
// delete), and the sweep that deletes it moves and writes the row in one transaction.
func TestRefusedStartAuditIsWrittenOnceByThisBinary(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := time.Now()
	if err := s.PutOpaqueLogin("spent-handle", "", "nobody", "login", 0, "sealed", now.Add(time.Minute), OpaquePressure{}, deferredRow(t, s, "spent_reason"), ""); err != nil {
		t.Fatal(err)
	}
	putRefusedStart(t, s, "expired_reason", now.Add(time.Minute))
	if _, err := s.TakeOpaqueLogin(Rates{}, "spent-handle", "login", now); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_deferred_audits`); n != 0 {
		t.Fatalf("a spend moved %d rows; only a delete should", n)
	}
	for range 2 {
		if _, _, err := s.SweepOpaqueLogins(t.Context(), now.Add(2*time.Minute), now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	for _, reason := range []string{"spent_reason", "expired_reason"} {
		if n := refusedRows(t, s, reason); n != 1 {
			t.Fatalf("%s: %d audit rows, want exactly 1", reason, n)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_deferred_audits`) + count(t, s, `SELECT COUNT(*) FROM opaque_logins`); n != 0 {
		t.Fatalf("%d rows left", n)
	}
}

// Two sweepers racing over handles and kept rows write each row once.
func TestRacingSweepsWriteEachDeferredRowOnce(t *testing.T) {
	saved := opaqueSweepBatch
	opaqueSweepBatch = 3
	t.Cleanup(func() { opaqueSweepBatch = saved })
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := time.Now()
	for range 10 {
		putRefusedStart(t, s, "race_reason", now.Add(time.Minute))
	}
	// Some rows an older replica's delete already moved.
	if _, err := s.db.Exec(`DELETE FROM opaque_logins WHERE handle_hash IN (SELECT handle_hash FROM opaque_logins ORDER BY handle_hash LIMIT 4)`); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, _, err := s.SweepOpaqueLogins(t.Context(), now.Add(2*time.Minute), now.Add(-time.Hour))
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.SweepOpaqueLogins(t.Context(), now.Add(2*time.Minute), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := refusedRows(t, s, "race_reason"); n != 10 {
		t.Fatalf("%d rows, want each of the 10 once", n)
	}
}
