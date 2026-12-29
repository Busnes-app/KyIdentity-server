package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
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
			mustExec(t, s, `INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,outcome,country) VALUES(?,'sms','u','d','s','',FALSE,?,'accepted','US')`, fmt.Sprint("day-", i), time.Now().Unix())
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

// atMidnight runs fn with a store on a simulated clock and the UTC midnight ahead of it.
func atMidnight(t *testing.T, fn func(t *testing.T, s *Store, midnight time.Time)) {
	t.Helper()
	// Made once for all tests, so with the real time.
	_, cleanup := setupTestStore(t)
	cleanup()
	synctest.Test(t, func(t *testing.T) {
		s, cleanup := setupTestStore(t)
		defer cleanup()
		time.Sleep(time.Hour)
		fn(t, s, time.Now().UTC().Truncate(24*time.Hour).Add(24*time.Hour))
	})
}

func sleepUntil(at time.Time) { time.Sleep(time.Until(at)) }

// queueFor queues one more text or call for this account and number.
func queueFor(s *Store, u *User, id, dest string, voice bool) error {
	m := RecoveryMessage{ID: id, Channel: "sms", User: u.ID, Dest: dest, Sealed: "sealed", Expires: time.Now().Add(5 * time.Minute), Voice: voice}
	p := RecoveryProof{ID: "proof-" + id, Org: u.Org().String(), User: u.ID, Purpose: "verify", Kind: "sms", Sealed: "sealed", Proof: "mac-" + id, Expires: m.Expires}
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		return s.putRecoveryProofTx(tx, now, p, RecoverySend{Channel: "sms", Dest: dest, Source: "source"}, m)
	})
}

func reservedAt(t *testing.T, s *Store, id string) time.Time {
	t.Helper()
	return time.Unix(int64(count(t, s, fmt.Sprintf(`SELECT at FROM recovery_sends WHERE id='%s'`, id))), 0).UTC()
}

// A text or call queued just before midnight UTC goes at once after it, on the one reservation
// it has: a second one would count against the first.
func TestVerifyQueuedBeforeMidnightIsSentAtOnce(t *testing.T) {
	for _, voice := range []bool{false, true} {
		for earlier := range 3 {
			t.Run(fmt.Sprintf("voice %v, send %d", voice, earlier+1), func(t *testing.T) {
				atMidnight(t, func(t *testing.T, s *Store, midnight time.Time) {
					u := createTestUser(t, s)
					sleepUntil(midnight.Add(-time.Hour))
					for i := range earlier {
						if err := queueFor(s, u, fmt.Sprint("earlier-", i), "number", false); err != nil {
							t.Fatal(err)
						}
						time.Sleep(10 * time.Minute)
					}
					sleepUntil(midnight.Add(-time.Second))
					if err := queueFor(s, u, "late", "number", voice); err != nil {
						t.Fatal(err)
					}
					sleepUntil(midnight.Add(time.Second))
					attempt, err := s.BeginVerifyAttempt("late")
					if err != nil || attempt != "late" {
						t.Fatalf("attempt %q: %v", attempt, err)
					}
					if n := count(t, s, `SELECT COUNT(*) FROM recovery_sends`); n != earlier+1 {
						t.Fatalf("%d reservations, want %d", n, earlier+1)
					}
					if at := reservedAt(t, s, "late"); at.Before(midnight) {
						t.Fatalf("the reservation counts for %v", at)
					}
					// Still one send for the limits.
					sleepUntil(midnight.Add(2 * time.Minute))
					err = queueFor(s, u, "next", "number", voice)
					if refused := earlier == 2 || voice; refused != errors.Is(err, ErrRecoveryBudget) || !refused && err != nil {
						t.Fatalf("the next one: %v", err)
					}
				})
			})
		}
	}
}

// What was handed to the provider, or may have been, stays where it was counted.
func TestVerifyAttemptedBeforeMidnightIsNotMoved(t *testing.T) {
	for _, voice := range []bool{false, true} {
		for _, refused := range []bool{false, true} {
			t.Run(fmt.Sprintf("voice %v, refused %v", voice, refused), func(t *testing.T) {
				atMidnight(t, func(t *testing.T, s *Store, midnight time.Time) {
					sleepUntil(midnight.Add(-2 * time.Minute))
					m := queuedVerify(t, s, "tried", voice)
					reserved := time.Now()
					if _, err := s.BeginVerifyAttempt(m.ID); err != nil {
						t.Fatal(err)
					}
					if refused {
						if err := s.FinishVerifyAttempt(m.ID, m.ID, "", true); err != nil {
							t.Fatal(err)
						}
					}
					sleepUntil(midnight.Add(time.Second))
					attempt, err := s.BeginVerifyAttempt(m.ID)
					want := 1
					if refused {
						want = 2
						if err != nil || attempt == m.ID {
							t.Fatalf("after a refusal: %q, %v", attempt, err)
						}
					} else if !errors.Is(err, ErrNotFound) {
						t.Fatalf("an unknown outcome was sent again: %v", err)
					}
					if n := count(t, s, `SELECT COUNT(*) FROM recovery_sends`); n != want {
						t.Fatalf("%d reservations, want %d", n, want)
					}
					if at := reservedAt(t, s, m.ID); at.Unix() != reserved.Unix() {
						t.Fatalf("the first reservation moved to %v", at)
					}
				})
			})
		}
	}
}

// A new day without room sends nothing and leaves the reservation as it was.
func TestVerifyQueuedBeforeAFullDayKeepsItsReservation(t *testing.T) {
	for _, limit := range []string{"day", "country"} {
		t.Run(limit, func(t *testing.T) {
			atMidnight(t, func(t *testing.T, s *Store, midnight time.Time) {
				sleepUntil(midnight.Add(-time.Second))
				u := createTestUser(t, s)
				if err := queueFor(s, u, "late", "number", true); err != nil {
					t.Fatal(err)
				}
				reserved := time.Now()
				mustExec(t, s, `UPDATE recovery_sends SET country='GL'`)
				sleepUntil(midnight.Add(time.Second))
				queuedVerify(t, s, "today", false)
				mustExec(t, s, `UPDATE recovery_sends SET country='GL'`)
				set := map[string]func(int){"day": s.SetRecoveryTextLimit, "country": s.SetRecoveryCountryLimit}[limit]
				set(1)
				if _, err := s.BeginVerifyAttempt("late"); !errors.Is(err, ErrRecoveryBudget) {
					t.Fatalf("a full day: %v", err)
				}
				if at := reservedAt(t, s, "late"); at.Unix() != reserved.Unix() {
					t.Fatalf("the reservation moved to %v", at)
				}
				if n := count(t, s, `SELECT COUNT(*) FROM recovery_sends s JOIN recovery_outbox o ON o.id=s.id WHERE s.id='late' AND s.outcome='' AND NOT o.attempted AND o.attempts=0`); n != 1 {
					t.Fatal("the message or its reservation changed")
				}
				set(3)
				sleepUntil(midnight.Add(2 * time.Minute))
				// It still counts for the number and the account, and nowhere twice.
				if err := queueFor(s, u, "second", "number", true); !errors.Is(err, ErrRecoveryBudget) {
					t.Fatalf("a second call: %v", err)
				}
				if attempt, err := s.BeginVerifyAttempt("late"); err != nil || attempt != "late" {
					t.Fatalf("with room again: %q, %v", attempt, err)
				}
				if n := count(t, s, `SELECT COUNT(*) FROM recovery_sends`); n != 2 {
					t.Fatalf("%d reservations", n)
				}
			})
		})
	}
}

// A server whose clock is behind picks up what another one queued after its midnight: the limits
// of its own day hold, and the reservation keeps counting for the next one.
func TestVerifyQueuedByAServerWhoseClockIsAhead(t *testing.T) {
	for _, limit := range []string{"day", "country"} {
		t.Run(limit, func(t *testing.T) {
			atMidnight(t, func(t *testing.T, s *Store, midnight time.Time) {
				sleepUntil(midnight.Add(-5 * time.Minute))
				queuedVerify(t, s, "today", false)
				sleepUntil(midnight.Add(-time.Second))
				m := queuedVerify(t, s, "ahead", false)
				mustExec(t, s, `UPDATE recovery_sends SET country='GL'`)
				tomorrow := midnight.Add(time.Second)
				mustExec(t, s, `UPDATE recovery_sends SET at=? WHERE id=?`, tomorrow.Unix(), m.ID)
				set := map[string]func(int){"day": s.SetRecoveryTextLimit, "country": s.SetRecoveryCountryLimit}[limit]
				set(1)
				if _, err := s.BeginVerifyAttempt(m.ID); !errors.Is(err, ErrRecoveryBudget) {
					t.Fatalf("a full day: %v", err)
				}
				set(2)
				if attempt, err := s.BeginVerifyAttempt(m.ID); err != nil || attempt != m.ID {
					t.Fatalf("with room: %q, %v", attempt, err)
				}
				if err := s.MoveVerifyAttempt(m.ID, m.ID); err != nil {
					t.Fatal(err)
				}
				if at := reservedAt(t, s, m.ID); at.Unix() != tomorrow.Unix() || count(t, s, `SELECT COUNT(*) FROM recovery_sends`) != 2 {
					t.Fatalf("the reservation counts for %v", at)
				}
			})
		})
	}
}

func TestVerifyMidnightMoveIsOneSendAcrossReplicas(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := queuedVerify(t, s, "raced", true)
	mustExec(t, s, `UPDATE recovery_sends SET at=?`, time.Now().Add(-24*time.Hour).Unix())
	before := time.Now().Truncate(time.Second)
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
	if n := count(t, s, `SELECT COUNT(*) FROM recovery_sends`); n != 1 {
		t.Fatalf("%d reservations", n)
	}
	if at := reservedAt(t, s, m.ID); at.Before(before) {
		t.Fatalf("the reservation still counts for %v", at)
	}
}

func TestVoiceQueuedBeforeUTCMidnightIsNotBlockedByItsOwnReservation(t *testing.T) {
	atMidnight(t, func(t *testing.T, s *Store, midnight time.Time) {
		sleepUntil(midnight.Add(-2 * time.Second))
		m := queuedVerify(t, s, "midnight", true)
		sleepUntil(midnight.Add(time.Second))
		if attempt, err := s.BeginVerifyAttempt(m.ID); err != nil || attempt != m.ID {
			t.Fatalf("rollover blocked its own call: %q, %v", attempt, err)
		}
		// Outside the minute, and with room for more texts to the number.
		sleepUntil(midnight.Add(3 * time.Minute))
		if err := queueFor(s, createTestUser(t, s), "second-call", m.Dest, true); !errors.Is(err, ErrRecoveryBudget) {
			t.Fatalf("another proof's call to the same number bypassed the voice cap: %v", err)
		}
	})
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

// One country can't use up the day for everybody: each but the US has a limit of its own, also
// for a second attempt and for a send that slips past midnight.
func TestRecoveryCountryLimit(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	at := time.Now().UTC()
	n := 0
	send := func(country string) error {
		n++
		id := fmt.Sprint("c", n)
		return s.recoveryWrite(func(tx *sql.Tx, _ time.Time) error {
			return s.reserveRecoverySendTx(tx, at, RecoverySend{Channel: "sms", User: id, Dest: id, Source: id, Country: country})
		})
	}
	fill := func(country string, times int) {
		t.Helper()
		for i := range times {
			if err := send(country); err != nil {
				t.Fatalf("%s %d: %v", country, i+1, err)
			}
		}
	}
	fill("GL", 100)
	if err := send("GL"); !errors.Is(err, ErrRecoveryBudget) {
		t.Fatalf("101st to one country: %v", err)
	}
	fill("DE", 1)
	fill("US", 101)
	s.SetRecoveryCountryLimit(1)
	if err := send("DE"); !errors.Is(err, ErrRecoveryBudget) {
		t.Fatalf("a lowered limit: %v", err)
	}
	fill("US", 1)
	at = at.Add(24 * time.Hour)
	fill("GL", 1)
	// An older server's sends name no country. They count for each that has a limit.
	at = at.Add(24 * time.Hour)
	s.SetRecoveryCountryLimit(3)
	fill("", 2)
	fill("GL", 1)
	if err := send("GL"); !errors.Is(err, ErrRecoveryBudget) {
		t.Fatalf("two without a country and one of its own, of three: %v", err)
	}
	fill("DE", 1)
	fill("US", 4)
}

func TestRecoveryCountryLimitHoldsForLaterAttempts(t *testing.T) {
	t.Parallel()
	for _, room := range []bool{true, false} {
		t.Run(fmt.Sprint("room ", room), func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			moved, again := queuedVerify(t, s, "moved", false), queuedVerify(t, s, "again", false)
			attempt, err := s.BeginVerifyAttempt(moved.ID)
			if err != nil {
				t.Fatal(err)
			}
			midnight := time.Now().UTC().Truncate(24 * time.Hour).Unix()
			mustExec(t, s, `UPDATE recovery_sends SET country='GL',at=?`, midnight-61)
			s.SetRecoveryCountryLimit(3)
			if !room {
				queuedVerify(t, s, "today", false)
				mustExec(t, s, `UPDATE recovery_sends SET country='GL' WHERE at>=?`, midnight)
				s.SetRecoveryCountryLimit(1)
			}
			err = s.MoveVerifyAttempt(moved.ID, attempt)
			_, again2 := s.BeginVerifyAttempt(again.ID)
			if room && (err != nil || again2 != nil) {
				t.Fatalf("with room: %v, %v", err, again2)
			}
			if !room && (!errors.Is(err, ErrRecoveryBudget) || !errors.Is(again2, ErrRecoveryBudget)) {
				t.Fatalf("a full country: %v, %v", err, again2)
			}
			if got := count(t, s, fmt.Sprintf(`SELECT COUNT(*) FROM recovery_sends WHERE country='GL' AND at>=%d`, midnight)); got != map[bool]int{true: 2, false: 1}[room] {
				t.Fatalf("%d of the new day name the country", got)
			}
			// An attempt that is in the new day already doesn't stand in its own way.
			if s.SetRecoveryCountryLimit(2); room {
				if err := s.MoveVerifyAttempt(moved.ID, attempt); err != nil {
					t.Fatalf("a full country refused its own attempt: %v", err)
				}
			}
		})
	}
}

// Operators hear when one country has used nine tenths of its share.
func TestRecoveryCountryLimitAlerts(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	s.SetRecoveryCountryLimit(10)
	open := func(country string, times int) bool {
		t.Helper()
		for range times {
			mustExec(t, s, `INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,outcome,country) VALUES(?,'sms','u','d','s','',FALSE,?,'accepted',?)`, fmt.Sprint(country, count(t, s, `SELECT COUNT(*) FROM recovery_sends`)), time.Now().Unix(), country)
		}
		evaluate(t, s)
		_, ok := openAlerts(t, s)["recovery_outage/install"]
		return ok
	}
	if open("US", 20) || open("GL", 7) || open("DE", 7) || open("", 1) {
		t.Fatal("alerted below nine tenths of one country's share")
	}
	if !open("GL", 1) {
		t.Fatal("nine of ten to one country, one of them without its name, were invisible")
	}
}
