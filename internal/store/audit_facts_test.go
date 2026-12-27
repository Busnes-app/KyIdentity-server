package store

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

func (f *reasonFixture) auditRow(org any, action, target, outcome, details string, at time.Time) {
	f.t.Helper()
	mustExec(f.t, f.s, `INSERT INTO audit_events(org_id,id,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at) VALUES(?,?,?,?,'user','','',?,?,?)`,
		org, uuid.NewString(), action, target, outcome, details, at)
}

func resetAt(t *testing.T, s *Store, user string) time.Time {
	t.Helper()
	var at time.Time
	if err := s.db.QueryRow(`SELECT reset_at FROM password_resets WHERE user_id=?`, user).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at.UTC()
}

// The upgrade to schema version 75 takes both facts out of the audit rows of earlier releases,
// and pages go on showing them once those rows are gone.
func TestUpgradeCopiesAuditFacts(t *testing.T) {
	f := newReasonFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	org, home := f.holder.orgID, f.member.ID
	mustExec(t, f.s, `DROP TABLE password_resets`)
	mustExec(t, f.s, `DROP TABLE logouts_given_up`)
	if f.s.postgres {
		mustExec(t, f.s, `DROP FUNCTION IF EXISTS logouts_given_up_org_exists()`)
		mustExec(t, f.s, `DROP FUNCTION IF EXISTS logouts_given_up_org_immutable()`)
	}
	mustExec(t, f.s, `DELETE FROM schema_migrations WHERE version=?`, auditFactsVersion)

	last := now.Add(-48 * time.Hour)
	f.auditRow(org, "auth.password_reset", home, "success", "{}", now.Add(-72*time.Hour))
	f.auditRow(org, "auth.password_reset", home, "success", "{}", last)
	f.auditRow(org, "auth.password_reset", home, "failure", "{}", now.Add(-time.Hour))
	f.auditRow(DefaultOrgID, "auth.password_reset", home, "success", "{}", now.Add(-time.Hour)) // another organisation's row
	f.auditRow(org, "auth.password_reset", "gone", "success", "{}", last)
	f.auditRow(org, "auth.password_reset", f.holder.ID, "success", "{}", now.Add(-auditFactsKept-time.Hour))
	f.auditRow(org, logoutGivenUpAction, home, "failure", `{"clientId":"app","app":"First","count":2,"reason":"r"}`, now.Add(-3*time.Hour))
	f.auditRow(org, logoutGivenUpAction, "gone", "failure", `{"clientId":"app","app":"Second","count":1,"reason":"r"}`, now.Add(-2*time.Hour))
	f.auditRow(org, logoutGivenUpAction, "unread", "failure", `not json`, now)
	f.auditRow(nil, logoutGivenUpAction, home, "failure", `{"clientId":"app","app":"Platform","count":1,"reason":"r"}`, now)

	f.ok(f.s.migrate()) // the first start after the upgrade copies them
	if n := count(t, f.s, `SELECT (SELECT COUNT(*) FROM password_resets)*10+(SELECT COUNT(*) FROM logouts_given_up)`); n != 13 {
		t.Fatalf("the upgrade itself left %d, want 1 reset and 3 given-up sign-outs", n)
	}
	f.ok(f.s.migrate()) // every later start changes nothing
	mustExec(t, f.s, `DELETE FROM audit_events`)

	if got := resetAt(t, f.s, home); !got.Equal(last) {
		t.Fatalf("reset at %v, want %v", got, last)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM password_resets`); n != 1 {
		t.Fatalf("%d resets, want 1", n)
	}
	notice, err := f.o.RecoveryNotice(home)
	f.ok(err)
	if notice != "" {
		t.Fatalf("an account that isn't guided has the notice %q", notice)
	}
	mustExec(t, f.s, `UPDATE users SET hosted_guided=TRUE WHERE id=?`, home)
	notice, err = f.o.RecoveryNotice(home)
	f.ok(err)
	if !strings.Contains(notice, last.Format("2 Jan 2006 at 15:04 UTC")) {
		t.Fatalf("notice %q", notice)
	}
	if notice, err = f.s.DefaultOrg().RecoveryNotice(home); err != nil || notice != "" {
		t.Fatalf("another organisation reads %q, %v", notice, err)
	}
	for user, want := range map[string]LogoutGivenUp{home: {"First", 2, now.Add(-3 * time.Hour)}, "gone": {"Second", 1, now.Add(-2 * time.Hour)}, "unread": {"unknown app", 1, now}} {
		got, err := f.o.logoutsGivenUp(user)
		f.ok(err)
		if len(got) != 1 || got[0].App != want.App || got[0].Count != want.Count || !got[0].At.Equal(want.At) {
			t.Fatalf("%s: %+v, want %+v", user, got, want)
		}
	}
}

// Both ways to reset a password keep its time, an activation doesn't, and neither fact needs
// the audit trail.
func TestResetsKeepTheirTime(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := time.Now().UTC()
	guided, raw := guidedHolder(t, s, now).AccountHolderUserID, strings.Repeat("b", 64)
	if err := s.IssuePasskeyTicket(guided, RecoveryProof{ID: "ticket", Proof: crypto.HashSHA256(raw), Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemRecoveryTicket(raw, 1, 0, []byte("record"), nil, func([]RecoveryContact) ([]RecoveryMessage, error) { return nil, nil }, nil); err != nil {
		t.Fatal(err)
	}
	linked := &User{ID: "linked", Username: "linked", DisplayName: "L", Email: "linked@example.test", Role: "user", Status: "disabled", Pending: true}
	if err := s.DefaultOrg().CreateUserWithSyncEvents(linked, nil); err != nil {
		t.Fatal(err)
	}
	redeem := func(kind string) {
		t.Helper()
		link, err := s.DefaultOrg().IssueAccountToken(linked.ID, kind, "email", time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.RedeemAccountToken(link, kind, 1, 0, []byte("record"), nil); err != nil {
			t.Fatal(err)
		}
	}
	redeem("activation")
	if n := count(t, s, `SELECT COUNT(*) FROM password_resets WHERE user_id='linked'`); n != 0 {
		t.Fatal("an activation counts as a reset")
	}
	redeem("reset")
	for _, user := range []string{guided, linked.ID} {
		if at := resetAt(t, s, user); at.Before(now.Add(-time.Second)) || at.After(time.Now().Add(time.Second)) {
			t.Fatalf("%s reset at %v", user, at)
		}
	}
	// A replica whose clock is behind doesn't take the time back.
	before := resetAt(t, s, guided)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := recordPasswordResetTx(tx, guided, before.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if at := resetAt(t, s, guided); !at.Equal(before) {
		t.Fatalf("reset moved from %v to %v", before, at)
	}
}

// Given-up sign-outs go with the person who is erased, and nobody else's do; a later start
// doesn't bring them back.
func TestErasureTakesAuditFacts(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	now := time.Now().UTC()
	for _, user := range []string{f.member.ID, f.holder.ID} {
		f.auditRow(f.holder.orgID, logoutGivenUpAction, user, "failure", `{"app":"App","count":1}`, now)
		f.auditRow(f.holder.orgID, "auth.password_reset", user, "success", `{}`, now)
	}
	f.ok(f.s.copyAuditFacts(now))
	_, err := f.o.DeleteUser(f.member.ID, nil)
	f.ok(err)
	f.ok(f.o.EraseDeletedUser(f.member.ID, f.member.Username, nil))
	f.ok(f.s.copyAuditFacts(now))
	for _, table := range []string{"password_resets", "logouts_given_up"} {
		left, err := scanStrings(f.s.db.Query(`SELECT user_id FROM ` + table))
		f.ok(err)
		if !slices.Equal(left, []string{f.holder.ID}) {
			t.Fatalf("%s holds %v, want the holder only", table, left)
		}
	}
}

func TestAuditFactsEndAfterTheirPeriod(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	now := time.Now().UTC()
	old, live := now.Add(-auditFactsKept-time.Minute), now.Add(-auditFactsKept+time.Minute)
	mustExec(t, f.s, `INSERT INTO password_resets(user_id,reset_at) VALUES(?,?),(?,?)`, f.member.ID, old, f.holder.ID, live)
	mustExec(t, f.s, `INSERT INTO logouts_given_up(id,org_id,user_id,app,deliveries,given_up_at) VALUES('old',?,?,'a',1,?),('live',?,?,'a',1,?)`,
		f.holder.orgID, f.member.ID, old, f.holder.orgID, f.holder.ID, live)
	f.ok(f.s.DeleteOldAuditFacts(now))
	for _, table := range []string{"password_resets", "logouts_given_up"} {
		left, err := scanStrings(f.s.db.Query(`SELECT user_id FROM ` + table))
		f.ok(err)
		if !slices.Equal(left, []string{f.holder.ID}) {
			t.Fatalf("%s holds %v, want the live row", table, left)
		}
	}
}

// A replica on an earlier release writes audit rows alone, also after this one has started:
// housekeeping keeps their facts before it deletes the rows. A row without details, which
// older databases may hold, stops neither.
func TestAuditRowsEndOnlyOnceTheirFactsAreKept(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	at := time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour)
	org, user := f.holder.orgID, f.member.ID
	f.auditRow(org, "auth.password_reset", user, "success", "{}", at)
	f.auditRow(org, logoutGivenUpAction, user, "failure", `{"app":"App","count":3}`, at)
	mustExec(t, f.s, `INSERT INTO audit_events(org_id,id,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at) VALUES(?,'bare',?,?,'user','','','failure',NULL,?)`,
		org, logoutGivenUpAction, user, at)
	f.ok(f.s.EvaluateAlerts(time.Now().UTC()))
	f.ok(f.s.DeleteAuditEventsOlderThan(at.Add(time.Hour)))
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE target_id=? AND action IN ('auth.password_reset',?)`, user, logoutGivenUpAction); n != 0 {
		t.Fatalf("%d old rows left", n)
	}
	if got := resetAt(t, f.s, user); !got.Equal(at) {
		t.Fatalf("reset at %v, want %v", got, at)
	}
	got, err := f.o.logoutsGivenUp(user)
	f.ok(err)
	slices.SortFunc(got, func(a, b LogoutGivenUp) int { return strings.Compare(a.App, b.App) })
	if len(got) != 2 || got[0].App != "App" || got[0].Count != 3 || !got[0].At.Equal(at) || got[1].App != "unknown app" || got[1].Count != 1 {
		t.Fatalf("given up: %+v", got)
	}

	// While the facts can't be kept, the rows stay.
	f.auditRow(org, logoutGivenUpAction, user, "failure", `{"app":"Later","count":1}`, at)
	f.ok(f.s.EvaluateAlerts(time.Now().UTC()))
	mustExec(t, f.s, `ALTER TABLE logouts_given_up RENAME TO away`)
	if err := f.s.DeleteAuditEventsOlderThan(at.Add(time.Hour)); err == nil {
		t.Fatal("rows were deleted without their facts")
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE target_id=? AND action=?`, user, logoutGivenUpAction); n != 1 {
		t.Fatalf("%d rows, want the one not copied", n)
	}
}

// More rows than one transaction takes are all copied, resets too, and nothing is left to do.
func TestAuditFactsAreCopiedInBatches(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	now := time.Now().UTC()
	const people = 2*auditFactsBatch + 1
	mustExec(t, f.s, `UPDATE orgs SET max_seats=? WHERE id=?`, people+10, f.holder.orgID)
	mustExec(t, f.s, `INSERT INTO users(id,org_id,username,display_name,email,password_hash,role,status,created_at,updated_at)
 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
 SELECT 'many-'||i,?,'many-'||i,'M','many-'||i||'@example.test','','user','active',?,? FROM n`, people, f.holder.orgID, now, now)
	for action, outcome := range map[string]string{"auth.password_reset": "success", logoutGivenUpAction: "failure"} {
		mustExec(t, f.s, `INSERT INTO audit_events(org_id,id,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 SELECT org_id,?||id,?,id,'user','','',?,CASE WHEN id<'many-5' THEN 'not json' ELSE '{"app":"App","count":1}' END,? FROM users WHERE id LIKE 'many-%'`, action, action, outcome, now)
	}
	f.ok(f.s.copyAuditFacts(now))
	for _, table := range []string{"password_resets", "logouts_given_up"} {
		if n := count(t, f.s, `SELECT COUNT(*) FROM `+table); n != people {
			t.Fatalf("%d rows in %s, want %d", n, table, people)
		}
	}
	for _, from := range []string{resetFactsSQL, givenUpFactsSQL, givenUpErasedSQL} {
		if work, err := f.s.hasWork(`SELECT EXISTS(SELECT 1`+from+`)`, now.Add(-auditFactsKept)); err != nil || work {
			t.Fatalf("work left: %v, %v", work, err)
		}
	}
}

// An app that is still not told 90 days after an erasure brings the person back nowhere, also
// when a replica on an earlier release wrote the audit row.
func TestLogoutGivenUpAfterErasureNamesNobody(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.disable()
	_, err := f.o.DeleteUser(f.member.ID, nil)
	f.ok(err)
	f.ok(f.o.EraseDeletedUser(f.member.ID, f.member.Username, nil))
	now := time.Now().UTC()
	mustExec(t, f.s, `UPDATE logout_deliveries SET created_at=?`, now.Add(-logoutWaitLimit-time.Hour))
	f.ok(f.s.Platform().GiveUpOldLogouts(now))
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action=? AND COALESCE(target_id,'')='' AND org_id=?`, logoutGivenUpAction, f.holder.orgID); n == 0 {
		t.Fatal("the given-up sign-outs are not audited")
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action=? AND target_id=?`, logoutGivenUpAction, f.member.ID); n != 0 {
		t.Fatalf("%d audit rows name the erased person", n)
	}
	f.auditRow(f.holder.orgID, logoutGivenUpAction, f.member.ID, "failure", `{"app":"App","count":1}`, now)
	f.ok(f.s.copyAuditFacts(now))
	if n := count(t, f.s, `SELECT COUNT(*) FROM logouts_given_up`); n != 0 {
		t.Fatalf("%d facts name the erased person", n)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action=? AND target_id=?`, logoutGivenUpAction, f.member.ID); n != 0 {
		t.Fatalf("%d audit rows of an earlier release name the erased person", n)
	}
}
