package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// mailQueueTest has a person with links, and makes waiting messages due.
type mailQueueTest struct {
	t *testing.T
	s *Store
	u *User
}

func newMailQueueTest(t *testing.T) *mailQueueTest {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	return &mailQueueTest{t, s, createTestUserNamed(t, s, "ada")}
}

// link issues a password reset link and returns its hash.
func (q *mailQueueTest) link(ttl time.Duration) string {
	q.t.Helper()
	raw, err := q.s.DefaultOrg().IssueAccountToken(q.u.ID, "reset", "email", ttl, nil)
	if err != nil {
		q.t.Fatal(err)
	}
	return crypto.HashSHA256(raw)
}

func (q *mailQueueTest) queue(id, proof string) {
	q.t.Helper()
	m := QueuedMail{ID: id, Proof: proof, Sealed: "sealed"}
	if proof == "" {
		m.User = q.u.ID
	}
	if err := q.s.QueueMail(m); err != nil {
		q.t.Fatal(err)
	}
}

func (q *mailQueueTest) finish(id, outcome string) {
	q.t.Helper()
	if err := q.s.FinishMail(id, outcome); err != nil {
		q.t.Fatal(err)
	}
}

// due returns what a pass hands out once every wait is over.
func (q *mailQueueTest) due() []string {
	q.t.Helper()
	mustExec(q.t, q.s, `UPDATE recovery_outbox SET next_at=0`)
	ids := []string{}
	for { // one by one, as the server does
		msgs, err := q.s.DueRecoveryMessages("email", 1)
		if err != nil {
			q.t.Fatal(err)
		}
		if len(msgs) == 0 {
			return ids
		}
		ids = append(ids, msgs[0].ID)
	}
}

func (q *mailQueueTest) wants(what string, got []string, want ...string) {
	q.t.Helper()
	if !slices.Equal(got, want) && len(got)+len(want) > 0 {
		q.t.Fatalf("%s: %q, want %q", what, got, want)
	}
}

func (q *mailQueueTest) rows() int {
	return rowCount(q.t, q.s, `SELECT COUNT(*) FROM recovery_outbox`)
}

// A message is handed out again only after an attempt that certainly didn't send it.
func TestQueuedMailOutcomes(t *testing.T) {
	t.Parallel()
	for _, link := range []bool{true, false} {
		q := newMailQueueTest(t)
		proof := ""
		if link {
			proof = q.link(time.Hour)
		}
		for _, outcome := range []string{MailAccepted, MailRefused, MailUnknown} {
			q.queue("m", proof)
			q.wants("under way, or this server stopped during the attempt", q.due())
			q.finish("m", outcome)
			if n := q.rows(); n != 0 {
				t.Fatalf("%s: %d left", outcome, n)
			}
		}
		q.queue("m", proof)
		q.finish("m", MailLater)
		if msgs, err := q.s.DueRecoveryMessages("email", 50); err != nil || len(msgs) != 0 {
			t.Fatalf("tried again at once: %v, %v", msgs, err)
		}
		q.wants("later", q.due(), "m")
		// The second attempt is fenced like the first.
		if err := q.s.BeginEmailAttempt("m"); err != nil {
			t.Fatal(err)
		}
		if err := q.s.BeginEmailAttempt("m"); err == nil {
			t.Fatal("two servers send it")
		}
		q.wants("second attempt under way", q.due())
		q.finish("m", MailUnknown)
		if n := q.rows(); n != 0 {
			t.Fatalf("%d left after an unknown second attempt", n)
		}
	}
}

// Two servers never get the same message.
func TestQueuedMailGoesToOneServer(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	for range 6 {
		id := crypto.HashSHA256(time.Now().String())
		q.queue(id, "")
		q.finish(id, MailLater)
	}
	mustExec(t, q.s, `UPDATE recovery_outbox SET next_at=0`)
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 6 {
				msgs, err := q.s.DueRecoveryMessages("email", 1)
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				for _, m := range msgs {
					seen[m.ID]++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(seen) != 6 {
		t.Errorf("%d of 6 handed out", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%s handed out %d times", id, n)
		}
	}
}

// A waiting link goes as soon as it is of no use, and nothing else goes with it.
func TestQueuedLinkEnds(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*mailQueueTest, string){
		"used": func(q *mailQueueTest, proof string) {
			mustExec(q.t, q.s, `UPDATE account_tokens SET used_at=? WHERE token_hash=?`, rowTime(), proof)
		},
		"about to expire": func(q *mailQueueTest, proof string) {
			mustExec(q.t, q.s, `UPDATE account_tokens SET expires_at=? WHERE token_hash=?`, rowTime().Add(2*time.Minute), proof)
		},
		"replaced": func(q *mailQueueTest, _ string) { q.link(time.Hour) },
		"access revoked": func(q *mailQueueTest, _ string) {
			if err := q.s.inTx(func(tx *sql.Tx) error { return revokeUserAccessTx(tx, q.u.ID, logoutPasswordReset, rowTime()) }); err != nil {
				q.t.Fatal(err)
			}
		},
		"an hour old": func(q *mailQueueTest, proof string) {
			mustExec(q.t, q.s, `UPDATE recovery_outbox SET expires_at=? WHERE id='link'`, rowTime().Unix())
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := newMailQueueTest(t)
			proof := q.link(24 * time.Hour)
			q.queue("link", proof)
			q.finish("link", MailLater)
			q.queue("notice", "")
			q.finish("notice", MailLater)
			q.wants("before", q.due(), "link", "notice") // links first
			end(q, proof)
			q.wants("after", q.due(), "notice")
			if n := q.rows(); n != 1 {
				t.Errorf("%d rows, want only the notice", n)
			}
		})
	}
}

// Asking again leaves one message, the newest.
func TestNewerLinkReplacesTheQueuedOne(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	q.queue("old", q.link(time.Hour))
	q.finish("old", MailLater)
	q.queue("new", q.link(time.Hour))
	if n := q.rows(); n != 1 {
		t.Errorf("%d rows while the new one is under way", n)
	}
	q.finish("new", MailLater)
	q.wants("queue", q.due(), "new")
	if err := q.s.QueueMail(QueuedMail{ID: "x", Proof: "unknown", Sealed: "sealed"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a link nobody has: %v", err)
	}
}

// A recovery ends its own older messages, not a link an administrator sent.
func TestRecoveryLeavesQueuedLinksAlone(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	q.queue("link", q.link(time.Hour))
	q.finish("link", MailLater)
	recovery := func(id string) {
		t.Helper()
		if err := q.s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
			p := RecoveryProof{ID: "p-" + id, Org: DefaultOrgID, User: q.u.ID, Purpose: "verify", Kind: "email", Proof: "hash-" + id, Expires: now.Add(15 * time.Minute)}
			if err := endRecoveryTx(tx, []string{q.u.ID}); err != nil {
				return err
			}
			if err := insertRecoveryProofTx(tx, now, p); err != nil {
				return err
			}
			return queueRecoveryMessageTx(tx, now, RecoveryMessage{ID: id, Channel: "email", User: q.u.ID, Dest: "d", Sealed: "s", ProofID: p.ID, Expires: p.Expires})
		}); err != nil {
			t.Fatal(err)
		}
	}
	recovery("r1")
	recovery("r2")
	got := q.due()
	slices.Sort(got)
	q.wants("queue", got, "link", "r2")
}

// A notice is tried less and less often, at least every quarter of an hour, for a day.
func TestQueuedNoticeWaitsADay(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	q.queue("n", "")
	var waits []int
	for range 20 {
		q.finish("n", MailLater)
		waits = append(waits, rowCount(t, q.s, `SELECT CAST((next_at-unixepoch()+30)/60 AS INTEGER) FROM recovery_outbox`))
		q.wants("waiting", q.due(), "n")
		if err := q.s.BeginEmailAttempt("n"); err != nil {
			t.Fatal(err)
		}
	}
	if waits[0] != 1 || waits[1] != 2 || waits[19] != 15 || slices.Max(waits) != 15 {
		t.Errorf("waits in minutes: %v", waits)
	}
	if left := rowCount(t, q.s, `SELECT CAST(expires_at-unixepoch() AS INTEGER) FROM recovery_outbox`); left < 86340 || left > 86400 {
		t.Errorf("ends in %d s", left)
	}
	q.finish("n", MailLater)
	mustExec(t, q.s, `UPDATE recovery_outbox SET expires_at=unixepoch()-1`)
	q.wants("a day later", q.due())
}

func TestDirectCodeResult(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	is := func(when, want string) {
		t.Helper()
		if got, err := q.s.DirectCodeResult(q.u.ID); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", when, got, err, want)
		}
	}
	is("no code", "")
	start := func() {
		mustExec(t, q.s, `DELETE FROM recovery_outbox`)
		mustExec(t, q.s, `DELETE FROM recovery_sends`)
		mustExec(t, q.s, `DELETE FROM recovery_proofs`)
		if err := q.s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
			p := RecoveryProof{ID: "p", Org: DefaultOrgID, User: q.u.ID, Purpose: "verify", Kind: "email", Proof: "hash", Expires: now.Add(15 * time.Minute)}
			if err := insertRecoveryProofTx(tx, now, p); err != nil {
				return err
			}
			if err := q.s.reserveRecoverySendTx(tx, now, RecoverySend{ID: "m", Channel: "email", User: q.u.ID, Dest: "d", ProofID: "p"}); err != nil {
				return err
			}
			return queueRecoveryMessageTx(tx, now, RecoveryMessage{ID: "m", Channel: "email", User: q.u.ID, Dest: "d", Sealed: "s", ProofID: "p", Expires: p.Expires})
		}); err != nil {
			t.Fatal(err)
		}
		is("queued", "")
		q.wants("queue", q.due(), "m")
		if err := q.s.BeginEmailAttempt("m"); err != nil {
			t.Fatal(err)
		}
		is("under way", "")
	}
	start()
	q.finish("m", MailAccepted)
	is("accepted, which is not delivered", "")
	start()
	q.finish("m", MailLater)
	is("not sent yet", MailWaiting)
	start()
	q.finish("m", MailRefused)
	is("refused", MailUndelivered)
	q.wants("refused", q.due())
	start()
	q.finish("m", MailUnknown)
	is("nobody knows", MailUnknown)
	q.wants("nobody knows", q.due())
	start()
	mustExec(t, q.s, `UPDATE recovery_outbox SET next_at=0`)
	is("the server stopped during the attempt", MailUnknown)
}

func TestOldestWaitingMail(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	mustExec(t, q.s, `UPDATE users SET email='ada@example.test',email_unsettled=FALSE WHERE id=?`, q.u.ID)
	is := func(when string, want time.Duration) {
		t.Helper()
		at, err := q.s.OldestWaitingMail(now)
		if err != nil {
			t.Fatal(err)
		}
		age := time.Duration(0)
		if !at.IsZero() {
			age = now.Sub(at).Round(time.Minute)
		}
		if age != want {
			t.Errorf("%s: %s, want %s", when, age, want)
		}
	}
	is("nothing", 0)
	q.queue("m", "")
	mustExec(t, q.s, `UPDATE recovery_outbox SET queued_at=?`, now.Add(-10*time.Minute).Unix())
	is("under way", 0)
	q.finish("m", MailLater)
	is("a notice", 10*time.Minute)

	mustExec(t, q.s, `INSERT INTO held_notices(id,user_id,subject,body,held_at,next_attempt_at,attempts) VALUES('h',?,'s','b',?,?,0)`, q.u.ID, now.Add(-48*time.Hour).Unix(), now.Add(-48*time.Hour).Unix())
	mustExec(t, q.s, `UPDATE users SET updated_at=?`, now.Add(-20*time.Minute))
	is("a held notice nobody tried since the address was settled", 20*time.Minute)
	mustExec(t, q.s, `UPDATE users SET updated_at=?`, now.Add(-72*time.Hour))
	is("a held notice nobody tried", 48*time.Hour)
	mustExec(t, q.s, `UPDATE held_notices SET attempts=2,next_attempt_at=?`, now.Add(heldMailWait-time.Hour).Unix())
	is("a held notice", time.Hour+heldMailWait)
	mustExec(t, q.s, `UPDATE users SET email_unsettled=TRUE`)
	is("held back for the address", 10*time.Minute)
	mustExec(t, q.s, `UPDATE users SET email_unsettled=FALSE`)

	mustExec(t, q.s, `INSERT INTO alerts(id,org_id,rule,key,severity,status,title,summary,count,first_seen,last_seen) VALUES('77',?,'r','k','warning','open','t','s',1,?,?)`, DefaultOrgID, now, now)
	mustExec(t, q.s, `INSERT INTO alert_deliveries(alert_id,user_id,kind,status,attempts,last_error,next_attempt_at,created_at,updated_at) VALUES('77',?,'opened','pending',1,'smtp_452',?,?,?)`, q.u.ID, now, now.Add(-5*time.Hour), now)
	is("an alert", 5*time.Hour)
	mustExec(t, q.s, `UPDATE alert_deliveries SET status='failed'`)
	is("an alert given up", time.Hour+heldMailWait)
}

// What Twilio Email would still have said is unknown for good, and no kept message stays.
func TestCloseMailResults(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	if err := q.s.RecordMailResult("password_reset", "op-1", &SecondMail{Proof: "proof", Sealed: "sealed"}); err != nil {
		t.Fatal(err)
	}
	if n := rowCount(t, q.s, `SELECT COUNT(*) FROM mail_second_tries WHERE sealed<>''`); n != 1 {
		t.Fatalf("fixture: %d kept", n)
	}
	for range 2 {
		if err := q.s.CloseMailResults(); err != nil {
			t.Fatal(err)
		}
	}
	if n := rowCount(t, q.s, `SELECT COUNT(*) FROM mail_results WHERE result=?`, MailUnknown); n != 1 {
		t.Errorf("%d unknown results", n)
	}
	if n := rowCount(t, q.s, `SELECT COUNT(*) FROM mail_second_tries WHERE sealed<>'' OR proof<>'' OR state=''`); n != 0 {
		t.Errorf("%d kept messages", n)
	}
}

// A restore ends what waited in the backup.
func TestRestoreEndsQueuedMail(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	if err := q.s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	q.queue("link", q.link(24*time.Hour))
	q.finish("link", MailLater)
	q.queue("notice", "")
	q.finish("notice", MailLater)
	q.queue("under way", "")
	if _, err := q.s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if n := q.rows(); n != 0 {
		t.Errorf("%d messages from the backup would go out", n)
	}
}

// Where mail is never repeated, a restore also ends the notices whose queues are their own: the server
// that made the backup may have sent them since. Elsewhere they wait on.
func TestRestoreEndsNoticesOfTheBackup(t *testing.T) {
	t.Parallel()
	for _, ends := range []bool{true, false} {
		s, cleanup := setupTestStore(t)
		t.Cleanup(cleanup)
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		u := createTestUserNamed(t, s, "ada")
		now := time.Now().UTC().Truncate(time.Second)
		mustExec(t, s, `UPDATE users SET role='admin',email='ada@example.test' WHERE id=?`, u.ID)
		mustExec(t, s, `INSERT INTO alerts(id,org_id,rule,key,severity,status,title,summary,count,first_seen,last_seen) VALUES('a',?,'r','a','warning','open','t','s',1,?,?)`, DefaultOrgID, now, now)
		mustExec(t, s, `INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES('a',?,'opened','pending',?,?,?)`, u.ID, now, now, now)
		if err := s.HoldNotice(u.ID, "s", "b", now); err != nil {
			t.Fatal(err)
		}
		queueKeyringNotice(t, s, u.ID)
		// Deletions: just announced, reminder still to come, reminder due, first notice too late for one.
		dates := map[string]time.Time{"new": now.Add(30 * 24 * time.Hour), "told": now.Add(20 * 24 * time.Hour), "due": now.Add(6 * 24 * time.Hour), "late": now.Add(5 * 24 * time.Hour)}
		for org, date := range dates {
			erasureOrg(t, s, org, map[string]string{"ann": "active"})
			mustExec(t, s, `UPDATE orgs SET status='deletion_scheduled',delete_after=? WHERE id=?`, date.Unix(), org)
			at, reminder := now, org == "told" || org == "due"
			if reminder {
				at = date.Add(-exportReminder)
			}
			mustExec(t, s, `INSERT INTO erase_notices(org_id,user_id,next_attempt_at,reminder) VALUES(?,?,?,?)`, org, org+"-ann", at, reminder)
		}
		if ends {
			s.EndRestoredNotices()
		}
		event := &AuditEvent{ID: "restored", Action: "system.restored", Outcome: "success", CreatedAt: now}
		report, err := s.ApplyRestoredState(now.Add(time.Second), event)
		if err != nil {
			t.Fatal(err)
		}
		if (report.NoticesEnded > 0) != ends || strings.Contains(event.DetailsJSON, "noticesEnded") != ends {
			t.Errorf("report %+v", report)
		}
		// The holds would keep all deletion notices back.
		mustExec(t, s, `UPDATE orgs SET restore_hold=''`)
		pass := func(at time.Time) (sent map[string]int) {
			t.Helper()
			sent = map[string]int{}
			count := func(what string) func(string, string, string) error {
				return func(string, string, string) error { sent[what]++; return nil }
			}
			if _, err := s.DeliverAlerts(t.Context(), at, count("alert")); err != nil {
				t.Fatal(err)
			}
			if err := s.DeliverHeldNotices(t.Context(), at, count("held")); err != nil {
				t.Fatal(err)
			}
			if err := s.DeliverKeyringNotices(t.Context(), at, func(KeyringNotice) error { sent["device"]++; return nil }); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Platform().SendEraseNotices(t.Context(), at, func(n EraseNotice) error {
				for org, date := range dates {
					if n.DeleteAfter.Equal(date) {
						sent[fmt.Sprintf("%s %t", org, n.Reminder)]++
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return sent
		}
		first := pass(now.Add(time.Minute))
		if ends && len(first) != 0 {
			t.Errorf("sent after the restore: %v", first)
		}
		if !ends {
			for _, what := range []string{"alert", "held", "device", "new false", "due true", "late false"} {
				if first[what] == 0 {
					t.Errorf("%s no longer goes out: %v", what, first)
				}
			}
		}
		for org, after := range map[string]time.Duration{"new": 23, "told": 13} {
			date := dates[org].Add(-exportReminder)
			if got := pass(date.Add(-time.Hour)); got[org+" true"] != 0 {
				t.Errorf("%s: reminder before day %d: %v", org, after, got)
			}
			if got := pass(date.Add(time.Minute)); got[org+" true"] != 1 {
				t.Errorf("ends %t, %s: no reminder on day %d: %v", ends, org, after, got)
			}
		}
		if n := countRows(t, s, `SELECT COUNT(*) FROM alert_deliveries WHERE status='skipped'`); (n == 1) != ends {
			t.Errorf("%d alert mails marked as not sent", n)
		}
	}
}

// While the mail server is away an alert waits up to a day, and then an error counts as before.
// One the server refuses ends at once, and doesn't stop the next.
func TestAlertWaitsForTheMailServer(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	mustExec(t, q.s, `UPDATE users SET role='admin',email='ada@example.test' WHERE id=?`, q.u.ID)
	add := func(ids ...string) {
		mustExec(t, q.s, `DELETE FROM alert_deliveries`)
		for _, id := range ids {
			mustExec(t, q.s, `DELETE FROM alerts WHERE id=?`, id)
			mustExec(t, q.s, `INSERT INTO alerts(id,org_id,rule,key,severity,status,title,summary,count,first_seen,last_seen) VALUES(?,?,'r',?,'warning','open','t','s',1,?,?)`, id, DefaultOrgID, id, now, now)
			mustExec(t, q.s, `INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES(?,?,'opened','pending',?,?,?)`, id, q.u.ID, now, now, now)
		}
	}
	pass := func(at time.Time, errs ...error) (tried int) {
		t.Helper()
		if _, err := q.s.DeliverAlerts(context.Background(), at, func(string, string, string) error {
			tried++
			return errs[min(tried, len(errs))-1]
		}); err != nil {
			t.Fatal(err)
		}
		return tried
	}
	add("a1", "a2")
	if n := pass(now, errors.Join(ErrMailLater, ErrMailRouteDown)); n != 1 {
		t.Fatalf("%d tried on a way that is down", n)
	}
	add("a1", "a2")
	if n := pass(now, ErrMailLater); n != 2 {
		t.Fatalf("%d tried, want both: the refusal was only about the first", n)
	}
	add("a1", "a2")
	if n := pass(now, ErrMailRefused, nil); n != 2 {
		t.Fatalf("%d tried, want both", n)
	}
	if n := rowCount(t, q.s, `SELECT COUNT(*) FROM alert_deliveries WHERE status IN ('failed','delivered')`); n != 2 {
		t.Fatalf("%d ended", n)
	}
	add("a1")
	for at := now; at.Before(now.Add(24 * time.Hour)); at = at.Add(queuedNoticeRetryMax) {
		if n := pass(at, ErrMailLater); n != 1 {
			t.Fatalf("not tried after %s", at.Sub(now))
		}
	}
	if n := pass(now.Add(24*time.Hour), ErrMailLater); n != 1 || rowCount(t, q.s, `SELECT COUNT(*) FROM alert_deliveries WHERE status='failed'`) != 1 {
		t.Fatal("it never ends")
	}
}

func TestHeldNoticeWaitsForTheMailServer(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	mustExec(t, q.s, `UPDATE users SET email='ada@example.test',email_unsettled=FALSE WHERE id=?`, q.u.ID)
	hold := func(n int) {
		mustExec(t, q.s, `DELETE FROM held_notices`)
		for range n {
			if err := q.s.HoldNotice(q.u.ID, "s", "b", now); err != nil {
				t.Fatal(err)
			}
		}
	}
	pass := func(at time.Time, err error) (tried int) {
		t.Helper()
		if err := q.s.DeliverHeldNotices(context.Background(), at, func(string, string, string) error { tried++; return err }); err != nil {
			t.Fatal(err)
		}
		return tried
	}
	left := func() int { return rowCount(t, q.s, `SELECT COUNT(*) FROM held_notices`) }
	hold(2)
	if n := pass(now, errors.Join(ErrMailLater, ErrMailRouteDown)); n != 1 || left() != 2 {
		t.Fatalf("down: %d tried, %d left", n, left())
	}
	hold(2)
	if n := pass(now, ErrMailRefused); n != 2 || left() != 0 {
		t.Fatalf("refused: %d tried, %d left", n, left())
	}
	hold(1)
	tries := 0
	for at := now; left() == 1 && tries < 100; at = at.Add(heldMailWait) {
		tries += pass(at, ErrMailLater)
	}
	if lasted := time.Duration(tries) * heldMailWait; lasted < queuedNoticeLife || lasted > queuedNoticeLife+2*heldMailWait {
		t.Errorf("tried for %s", lasted)
	}
}

// Erasure notices: one the server never takes ends and is audited as refused, and a server that is
// away stops the pass; what it didn't try stays due.
func TestEraseNoticesAndTheMailServer(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"ann": "active", "bob": "active"})
	if out, err := erase(t, s, "home", "home-holder", "totp"); err != nil || out.Notices != 2 {
		t.Fatalf("%+v, %v", out, err)
	}
	now := time.Now().UTC()
	sources := map[NoticeSource]int{}
	pass := func(at time.Time, answer error) (tried int) {
		t.Helper()
		if _, err := s.Platform().SendEraseNotices(t.Context(), at, func(EraseNotice) error { tried++; return answer }, func(n NoticeSource) { sources[n]++ }); err != nil {
			t.Fatal(err)
		}
		return tried
	}
	if n := pass(now, errors.Join(ErrMailLater, ErrMailRouteDown)); n != 1 {
		t.Fatalf("%d tried while the server is away, want 1", n)
	}
	if at, err := s.OldestWaitingMail(now.Add(time.Minute)); err != nil || at.IsZero() {
		t.Fatalf("no notice counts as waiting: %v", err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM erase_notices WHERE attempts=0`); n != 1 {
		t.Fatalf("%d untouched, want 1", n)
	}
	if n := pass(now.Add(time.Hour), ErrMailRefused); n != 2 {
		t.Fatalf("%d tried, want both", n)
	}
	if n := countRows(t, s, `SELECT count(*) FROM erase_notices`); n != 0 {
		t.Fatalf("%d refused notices are still owed", n)
	}
	if n := countRows(t, s, `SELECT count(*) FROM audit_events WHERE action='account.erase_notice' AND details_json LIKE '%"reason":"refused"%'`); n != 2 {
		t.Fatalf("%d audit rows for a refusal, want 2", n)
	}
	// The one tried twice has one name, the other its own.
	if len(sources) != 2 {
		t.Fatalf("sources %v", sources)
	}
}

func TestKeyringNoticesAndTheMailServer(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	mustExec(t, s, `UPDATE users SET email='ada@krotri.app'`)
	mustExec(t, s, noticeContact, DefaultOrgID, u.ID)
	now := queueKeyringNotice(t, s, u.ID)
	pass := func(at time.Time, answer error) (tried int) {
		t.Helper()
		if err := s.DeliverKeyringNotices(t.Context(), at, func(KeyringNotice) error { tried++; return answer }); err != nil {
			t.Fatal(err)
		}
		return tried
	}
	if n := pass(now, errors.Join(ErrMailLater, ErrMailRouteDown)); n != 1 {
		t.Fatalf("%d tried while the server is away, want 1", n)
	}
	if at, err := s.OldestWaitingMail(now.Add(time.Minute)); err != nil || at.IsZero() {
		t.Fatalf("no notice counts as waiting: %v", err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM keyring_notices`); n != 2 {
		t.Fatalf("%d left, want 2", n)
	}
	if n := pass(now.Add(time.Hour), ErrMailRefused); n != 2 {
		t.Fatalf("%d tried, want 2", n)
	}
	if n := countRows(t, s, `SELECT count(*) FROM keyring_notices`); n != 0 {
		t.Fatalf("%d refused notices left", n)
	}
}

// The attempt with a notice is on record from before it until well after it, also when the account's
// password changes in between. It raises no alert and doesn't count as waiting.
func TestNoticeAttemptIsRemembered(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	begin := func(want error) {
		t.Helper()
		if err := q.s.BeginNotice("n1", q.u.ID); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	begin(nil)
	begin(ErrMailUnknown)
	if err := q.s.NoticeNotSent("n1"); err != nil {
		t.Fatal(err)
	}
	begin(nil)
	mustExec(t, q.s, `UPDATE users SET password_hash='changed' WHERE id=?`, q.u.ID)
	mustExec(t, q.s, endProofsSQL(`TRUE`))
	q.wants("handed out", q.due())
	if at, err := q.s.OldestWaitingMail(time.Now()); err != nil || !at.IsZero() {
		t.Fatalf("waiting since %s, %v", at, err)
	}
	age := func(d time.Duration) {
		mustExec(t, q.s, `UPDATE recovery_outbox SET next_at=?,expires_at=?`, time.Now().Add(-d).Unix(), time.Now().Add(2*noticeAttemptLife-d).Unix())
		if err := q.s.DeleteExpiredRecoveryRows(); err != nil {
			t.Fatal(err)
		}
	}
	age(noticeAttemptLife - time.Hour)
	begin(ErrMailUnknown)
	age(noticeAttemptLife + time.Hour)
	if q.rows() != 0 {
		t.Fatal("kept for good")
	}
}

// Nothing keeps the text of a message that nobody sends again.
func TestEndedMailLosesItsText(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	sealed := func(id string) int {
		return rowCount(t, q.s, `SELECT COUNT(*) FROM recovery_outbox WHERE id='`+id+`' AND sealed<>''`)
	}
	add := func(id string, attempted bool, next, expires time.Duration) {
		mustExec(t, q.s, `INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,proof_id,attempted) VALUES(?,'email',?,'',TRUE,'text',?,?,'p',?)`,
			id, q.u.ID, time.Now().Add(expires).Unix(), time.Now().Add(next).Unix(), attempted)
	}
	add("unknown", true, 0, time.Hour)
	q.finish("unknown", MailUnknown)
	if sealed("unknown") != 0 || q.rows() != 1 {
		t.Error("an unknown outcome keeps the text, or loses the row the page and the alert read")
	}
	add("stopped", true, -time.Hour, time.Hour)
	add("expired", false, 0, -time.Minute)
	add("under way", true, 0, time.Hour)
	add("waits", false, -time.Hour, time.Hour)
	if err := q.s.WipeEndedMail(time.Now()); err != nil {
		t.Fatal(err)
	}
	if sealed("stopped") != 0 || sealed("expired") != 0 || sealed("under way") != 1 || sealed("waits") != 1 || q.rows() != 5 {
		t.Error("wrong texts deleted")
	}
}

func TestLinkWorks(t *testing.T) {
	t.Parallel()
	q := newMailQueueTest(t)
	works := func(proof string, want bool) {
		t.Helper()
		if got, err := q.s.LinkWorks(proof); err != nil || got != want {
			t.Fatalf("%v, %v; want %v", got, err, want)
		}
	}
	first := q.link(time.Hour)
	works(first, true)
	second := q.link(time.Hour)
	works(first, false)
	works(second, true)
	works("no such link", false)
}

// Whoever sends its own notices never repeats one whose outcome nobody knows, and names every attempt
// with one notice alike.
func TestUnknownNoticesEnd(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "admin")
	mustExec(t, s, `UPDATE users SET email='ada@example.test',email_unsettled=FALSE`)
	now := time.Now().UTC().Truncate(time.Second)
	var ids []string
	each := func(n NoticeSource) {
		if n.User != u.ID {
			t.Errorf("source %+v", n)
		}
		ids = append(ids, n.ID)
	}
	answers := []error{errors.New("no answer"), ErrMailUnknown}
	next := func(string, string, string) error { return answers[len(ids)-1] }
	twice := func(what string, pass func(at time.Time) error) {
		t.Helper()
		ids = nil
		for i := range 4 { // no more than two of them have anything to send
			if err := pass(now.Add(time.Duration(i) * 2 * time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		if len(ids) != 2 || ids[0] != ids[1] {
			t.Errorf("%s: attempts %q", what, ids)
		}
	}
	mustExec(t, s, `INSERT INTO alerts(id,org_id,rule,key,severity,status,title,summary,count,first_seen,last_seen) VALUES('a',?,'r','a','warning','open','t','s',1,?,?)`, DefaultOrgID, now, now)
	mustExec(t, s, `INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES('a',?,'opened','pending',?,?,?)`, u.ID, now, now, now)
	twice("alert", func(at time.Time) error {
		_, err := s.DeliverAlerts(t.Context(), at, next, each)
		return err
	})
	if err := s.HoldNotice(u.ID, "s", "b", now); err != nil {
		t.Fatal(err)
	}
	twice("held notice", func(at time.Time) error { return s.DeliverHeldNotices(t.Context(), at, next, each) })
	now = queueKeyringNotice(t, s, u.ID)
	mustExec(t, s, `DELETE FROM keyring_notices WHERE to_recovery`)
	twice("keyring notice", func(at time.Time) error {
		return s.DeliverKeyringNotices(t.Context(), at, func(n KeyringNotice) error { each(n.Source); return next("", "", "") })
	})
}
