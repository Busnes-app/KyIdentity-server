package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

func queuedVerify(t *testing.T, s *Store, id string, voice bool) RecoveryMessage {
	t.Helper()
	u := createTestUser(t, s)
	m := RecoveryMessage{ID: id, Channel: "sms", User: u.ID, Dest: "dest-" + id, Sealed: "sealed", Expires: time.Now().Add(5 * time.Minute), Voice: voice}
	p := RecoveryProof{ID: "proof-" + id, Org: u.Org().String(), User: u.ID, Purpose: "verify", Kind: "sms", Sealed: "sealed", Proof: "mac-" + id, Expires: m.Expires}
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		return s.putRecoveryProofTx(tx, now, p, RecoverySend{Channel: "sms", Dest: m.Dest, Source: "source-" + id}, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestVerifyAttemptsAreFencedAcrossReplicas(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := queuedVerify(t, s, "uncertain", false)
	wins := 0
	for _, err := range race(replicasOf(t, s, 3), 8, func(_ int, h *Store) error { _, err := h.BeginVerifyAttempt(m.ID); return err }) {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d sends admitted", wins)
	}
	if err := s.FinishVerifyAttempt(m.ID, m.ID, "", false); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE recovery_outbox SET next_at=0`)
	msgs, err := s.DueRecoveryMessages("sms", 20)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("uncertain send was leased again: %v %v", msgs, err)
	}
	if _, err := replicasOf(t, s, 1)[0].BeginVerifyAttempt(m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restart lost fence: %v", err)
	}
	if got := count(t, s, `SELECT COUNT(*) FROM recovery_sends WHERE outcome='uncertain'`); got != 1 {
		t.Fatalf("lost uncertain ledger: %d", got)
	}
}

func TestVerifyDefiniteRetrySpendsAgainAndLateResultsCannotReleaseIt(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := queuedVerify(t, s, "retry", false)
	first, err := s.BeginVerifyAttempt(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.FinishVerifyAttempt(m.ID, first, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.BeginVerifyAttempt(m.ID); !errors.Is(err, ErrRecoveryBudget) {
		t.Fatalf("retry bypassed cooldown: %v", err)
	}
	mustExec(t, s, `UPDATE recovery_sends SET at=at-120`)
	second, err := s.BeginVerifyAttempt(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if second == first || count(t, s, `SELECT COUNT(*) FROM recovery_sends`) != 2 {
		t.Fatal("retry reused a reservation")
	}
	for range 2 {
		if err = s.FinishVerifyAttempt(m.ID, first, "", true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.BeginVerifyAttempt(m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("late refusal released current attempt")
	}
	if err = s.FinishVerifyAttempt(m.ID, second, "VE11111111111111111111111111111111", false); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM recovery_outbox`) != 0 {
		t.Fatal("accepted message stayed queued")
	}
	if sid, err := s.VerifyReceipt("proof-" + m.ID); err != nil || sid == "" {
		t.Fatalf("lost bound receipt: %q %v", sid, err)
	}
	if sid, err := s.VerifyReceipt("other-proof"); err != nil || sid != "" {
		t.Fatal("receipt crossed proof boundary")
	}
}

func TestVerifyRefusesRetiredExpiredAndSpentProofs(t *testing.T) {
	t.Parallel()
	for _, q := range []string{`DELETE FROM recovery_proofs`, `UPDATE recovery_proofs SET expires_at=0`, `UPDATE recovery_proofs SET attempts=5`} {
		t.Run(q, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			m := queuedVerify(t, s, "stale", false)
			mustExec(t, s, q)
			if _, err := s.BeginVerifyAttempt(m.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("stale proof sent: %v", err)
			}
		})
	}
}

func TestRecoveryDeliveryProblemsRaiseAnOperatorAlert(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := queuedVerify(t, s, "alert", false)
	if _, err := s.BeginVerifyAttempt(m.ID); err != nil {
		t.Fatal(err)
	}
	evaluate(t, s)
	if _, ok := openAlerts(t, s)["recovery_outage/install"]; ok {
		t.Fatal("a send still in flight raised the alert")
	}
	mustExec(t, s, `UPDATE recovery_sends SET at=at-331`)
	evaluate(t, s)
	if _, ok := openAlerts(t, s)["recovery_outage/install"]; !ok {
		t.Fatal("unknown provider outcome was invisible")
	}
	mustExec(t, s, `UPDATE recovery_sends SET outcome='accepted'`)
	evaluate(t, s)
	if _, ok := openAlerts(t, s)["recovery_outage/install"]; ok {
		t.Fatal("reconciled outage stayed open")
	}
	mustExec(t, s, `UPDATE recovery_outbox SET queued_at=?,expires_at=?`, time.Now().Add(-10*time.Minute).Unix(), time.Now().Add(time.Hour).Unix())
	evaluate(t, s)
	if _, ok := openAlerts(t, s)["recovery_outage/install"]; !ok {
		t.Fatal("delivery backlog was invisible")
	}
	mustExec(t, s, `DELETE FROM recovery_outbox`)
	evaluate(t, s)
	// Nine tenths of the day's texts and calls are used, whatever the limit is.
	s.SetRecoveryTextLimit(12)
	fill := func(from, to int) bool {
		t.Helper()
		for i := from; i <= to; i++ {
			mustExec(t, s, `INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,outcome) VALUES(?,'sms','u','d','s','',FALSE,?,'accepted')`, fmt.Sprint("day-", i), time.Now().Unix())
		}
		evaluate(t, s)
		_, open := openAlerts(t, s)["recovery_outage/install"]
		return open
	}
	mustExec(t, s, `DELETE FROM recovery_sends`)
	if fill(1, 10) {
		t.Fatal("10 of 12 raised the alert")
	}
	if !fill(11, 11) {
		t.Fatal("11 of 12 were invisible")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='recovery_outage' AND status<>'resolved' AND summary LIKE '%11 of today''s 12 SMS/Voice%'`); n != 1 {
		t.Fatal("the alert doesn't name the numbers")
	}
	s.SetRecoveryTextLimit(500)
	if fill(12, 449) {
		t.Fatal("449 of 500 raised the alert")
	}
	if !fill(450, 450) {
		t.Fatal("450 of 500 were invisible")
	}
}

func TestVoiceHasOwnNumberAndAccountCeilings(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	at := time.Now().UTC()
	send := func(user, dest string, voice bool) error {
		return s.recoveryWrite(func(tx *sql.Tx, _ time.Time) error {
			return s.reserveRecoverySendTx(tx, at, RecoverySend{Channel: "sms", User: user, Dest: dest, Source: fmt.Sprintf("%s/%s", user, dest), Voice: voice})
		})
	}
	if err := send("acct", "number", true); err != nil {
		t.Fatal(err)
	}
	at = at.Add(2 * time.Minute)
	for _, v := range [][2]string{{"other", "number"}, {"acct", "other"}} {
		if err := send(v[0], v[1], true); !errors.Is(err, ErrRecoveryBudget) {
			t.Fatalf("voice cap bypassed: %v", err)
		}
	}
	if err := send("acct", "number", false); err != nil {
		t.Fatalf("voice stole all SMS capacity: %v", err)
	}
}

func TestVoiceQueuedBeforeUTCMidnightIsNotBlockedByItsOwnReservation(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := queuedVerify(t, s, "midnight", true)
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Unix()
	mustExec(t, s, `UPDATE recovery_sends SET at=?`, midnight-2)
	attempt, err := s.BeginVerifyAttempt(m.ID)
	if err != nil {
		t.Fatalf("rollover blocked its own call: %v", err)
	}
	if attempt == m.ID || count(t, s, `SELECT COUNT(*) FROM recovery_sends WHERE voice`) != 2 {
		t.Fatal("rollover did not reserve the new UTC day")
	}
	// Leave only the new call on the number, outside the minute cooldown and per-number cap.
	mustExec(t, s, `DELETE FROM recovery_sends WHERE id=?`, m.ID)
	mustExec(t, s, `UPDATE recovery_sends SET at=at-120 WHERE id=?`, attempt)
	other := queuedVerify(t, s, "second-call", true)
	mustExec(t, s, `UPDATE recovery_outbox SET dest=? WHERE id=?`, m.Dest, other.ID)
	mustExec(t, s, `UPDATE recovery_sends SET dest=?,at=? WHERE id=?`, m.Dest, midnight-2, other.ID)
	if _, err := s.BeginVerifyAttempt(other.ID); !errors.Is(err, ErrRecoveryBudget) {
		t.Fatalf("another proof's call to the same number bypassed the voice cap: %v", err)
	}
}

// An undelivered notice past its deadline alerts for seven days, then the purge removes it
// and the alert resolves.
func TestHeldNoticeAlertsThenClears(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := queuedVerify(t, s, "held", false)
	mustExec(t, s, `UPDATE recovery_sends SET outcome='accepted'`)
	hold := func(expired time.Duration) {
		t.Helper()
		mustExec(t, s, `UPDATE recovery_outbox SET notice=TRUE,queued_at=0,expires_at=? WHERE id=?`, time.Now().Add(-expired).Unix(), m.ID)
		if err := s.DeleteExpiredRecoveryRows(); err != nil {
			t.Fatal(err)
		}
		evaluate(t, s)
	}
	hold(time.Hour)
	if _, ok := openAlerts(t, s)["recovery_outage/install"]; !ok {
		t.Fatal("an expired notice was invisible")
	}
	if count(t, s, `SELECT COUNT(*) FROM recovery_outbox`) != 1 {
		t.Fatal("a held notice was purged inside its alert window")
	}
	hold(8 * 24 * time.Hour)
	if count(t, s, `SELECT COUNT(*) FROM recovery_outbox`) != 0 {
		t.Fatal("a held notice outlived its alert window")
	}
	if _, ok := openAlerts(t, s)["recovery_outage/install"]; ok {
		t.Fatal("the alert stayed open after the purge")
	}
}

// An attempt fenced before midnight and sent after it counts for the new day. With that day
// full, nothing is sent, the fence is released and no outage is reported for it.
func TestVerifyAttemptMovesToTheNewUTCDay(t *testing.T) {
	t.Parallel()
	for _, room := range []bool{true, false} {
		t.Run(fmt.Sprint("room ", room), func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			m := queuedVerify(t, s, "late", false)
			attempt, err := s.BeginVerifyAttempt(m.ID)
			if err != nil {
				t.Fatal(err)
			}
			midnight := time.Now().UTC().Truncate(24 * time.Hour).Unix()
			mustExec(t, s, `UPDATE recovery_sends SET at=?`, midnight-1)
			queuedVerify(t, s, "today", false)
			s.SetRecoveryTextLimit(1)
			if room {
				s.SetRecoveryTextLimit(2)
			}
			today := func() int {
				return count(t, s, fmt.Sprintf(`SELECT COUNT(*) FROM recovery_sends WHERE at>=%d`, midnight))
			}
			err = s.MoveVerifyAttempt(m.ID, attempt)
			held := count(t, s, `SELECT COUNT(*) FROM recovery_outbox WHERE id='late' AND attempted`)
			uncertain := count(t, s, `SELECT COUNT(*) FROM recovery_sends WHERE outcome='uncertain'`)
			if room && (err != nil || today() != 2 || held != 1 || uncertain != 1) {
				t.Fatalf("moved: %v, today %d, held %d, uncertain %d", err, today(), held, uncertain)
			}
			if !room && (!errors.Is(err, ErrRecoveryBudget) || today() != 1 || held != 0 || uncertain != 0) {
				t.Fatalf("a full day: %v, today %d, held %d, uncertain %d", err, today(), held, uncertain)
			}
			// Once the outcome is known, there is nothing left to move.
			if room {
				if err := s.FinishVerifyAttempt(m.ID, attempt, "VE1", false); err != nil {
					t.Fatal(err)
				}
				if err := s.MoveVerifyAttempt(m.ID, attempt); !errors.Is(err, ErrNotFound) {
					t.Fatalf("moved a finished attempt: %v", err)
				}
			}
		})
	}
}
