package store

import (
	"database/sql"
	"errors"
	"log"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

var verifyDeliveryColumns = [][3]string{
	{"recovery_outbox", "queued_at", "BIGINT NOT NULL DEFAULT 0"},
	{"recovery_outbox", "proof_id", "TEXT NOT NULL DEFAULT ''"},
	{"recovery_outbox", "voice", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"recovery_outbox", "attempted", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"recovery_outbox", "attempts", "BIGINT NOT NULL DEFAULT 0"},
	{"recovery_outbox", "attempt_id", "TEXT NOT NULL DEFAULT ''"},
	{"recovery_sends", "voice", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"recovery_sends", "proof_id", "TEXT NOT NULL DEFAULT ''"},
	{"recovery_sends", "provider_sid", "TEXT NOT NULL DEFAULT ''"},
	{"recovery_sends", "outcome", "TEXT NOT NULL DEFAULT ''"},
}

// migrateVerifyDelivery is idempotent: a replayed upgrade finds the columns already there.
func migrateVerifyDelivery(tx *sql.Tx) error {
	for _, c := range verifyDeliveryColumns {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)`, c[0], c[1]).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(`CREATE INDEX IF NOT EXISTS recovery_sends_proof ON recovery_sends(proof_id)`)
	return err
}

func migrateVerifyDeliveryPostgres(tx *sql.Tx) error {
	for _, c := range verifyDeliveryColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`CREATE INDEX IF NOT EXISTS recovery_sends_proof ON recovery_sends(proof_id)`)
	return err
}

// migrateRecoverySendCountry adds the column the limit per country counts by. A send of a
// replica from before it has none and counts only for the limit for everyone together.
func migrateRecoverySendCountry(tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('recovery_sends') WHERE name='country')`).Scan(&exists); err != nil || exists {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE recovery_sends ADD COLUMN country TEXT NOT NULL DEFAULT ''`)
	return err
}

func migrateRecoverySendCountryPostgres(tx *sql.Tx) error {
	// Wait briefly for the lock: sends queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE recovery_sends ADD COLUMN IF NOT EXISTS country TEXT NOT NULL DEFAULT ''`)
	return err
}

// BeginVerifyAttempt fences the row before network I/O. A crash or unknown result never
// releases the fence; only an explicit provider refusal permits another budgeted attempt.
func (s *Store) BeginVerifyAttempt(id string) (string, error) {
	var attempt string
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		var m RecoveryMessage
		var attempts int
		var reservedAt int64
		var source, prefix, country, outcome string
		err := tx.QueryRow(`SELECT o.user_id,o.dest,o.proof_id,o.voice,o.attempts,s.source,s.prefix,s.country,s.at,s.outcome FROM recovery_outbox o
   JOIN recovery_sends s ON s.id=o.id WHERE o.id=? AND o.channel='sms' AND NOT o.notice AND NOT o.attempted AND o.expires_at>?
   AND EXISTS(SELECT 1 FROM recovery_proofs p WHERE p.id=o.proof_id AND p.user_id=o.user_id AND p.org_id=(SELECT org_id FROM users WHERE id=o.user_id) AND p.kind='sms' AND p.expires_at>?
   AND p.attempts<? AND (p.purpose='verify' OR EXISTS(SELECT 1 FROM recovery_contacts c WHERE c.id=p.contact_id AND c.user_id=p.user_id)))`, id, now.Unix(), now.Unix(), RecoveryMaxAttempts).
			Scan(&m.User, &m.Dest, &m.ProofID, &m.Voice, &attempts, &source, &prefix, &country, &reservedAt, &outcome)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		attempt = id
		if attempts > 0 || outcome != "" {
			send := RecoverySend{Channel: "sms", User: m.User, Dest: m.Dest, Source: source, Prefix: prefix, Country: country, Voice: m.Voice, ProofID: m.ProofID}
			var err error
			send.ID, err = crypto.GenerateRandomHex(16)
			if err != nil {
				return err
			}
			if err = s.reserveRecoverySendTx(tx, now, send); err != nil {
				return err
			}
			attempt = send.ID
		} else if now.Unix()/86400 != reservedAt/86400 {
			// Never tried: its own reservation moves to the new day. A second one would count
			// against the first, and the message could expire unsent. A server whose clock is
			// ahead may have dated it tomorrow; today's limits hold for it too.
			if full, err := s.moveReservationTx(tx, now, id, ""); err != nil {
				return err
			} else if full {
				return ErrRecoveryBudget
			}
		}
		if _, err := tx.Exec(`UPDATE recovery_sends SET outcome='uncertain' WHERE id=?`, attempt); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE recovery_outbox SET attempted=TRUE,attempts=attempts+1,attempt_id=? WHERE id=?`, attempt, id)
		return err
	})
	return attempt, err
}

// moveReservationTx makes a reservation that still has this outcome count for the current UTC day.
// It changes nothing and reports full when that day has no room. A later date stays, so that a
// server whose clock is behind takes nothing off the next day's count. The limits per number, account
// and source look back a full day, so the reservation counts there before and after.
func (s *Store) moveReservationTx(tx *sql.Tx, now time.Time, id, outcome string) (full bool, err error) {
	var sent int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM recovery_sends WHERE channel='sms' AND at>=? AND id<>?`, now.Truncate(recoveryDay).Unix(), id).Scan(&sent); err != nil {
		return false, err
	}
	var country string
	if err := tx.QueryRow(`SELECT country FROM recovery_sends WHERE id=?`, id).Scan(&country); err != nil {
		return false, err
	}
	if limit, _ := s.recoveryTextLimit(); sent >= limit {
		return true, nil
	}
	if full, err := s.recoveryCountryFullTx(tx, now, country, id); err != nil || full {
		return full, err
	}
	res, err := tx.Exec(`UPDATE recovery_sends SET at=CASE WHEN at>? THEN at ELSE ? END WHERE id=? AND outcome=?`, now.Unix(), now.Unix(), id, outcome)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, errors.Join(err, ErrNotFound)
	}
	return false, nil
}

// MoveVerifyAttempt makes an attempt that is fenced but not sent yet count for the current UTC
// day, when midnight passed since BeginVerifyAttempt. If that day has no room it releases the
// fence, since nothing was sent, and returns ErrRecoveryBudget.
func (s *Store) MoveVerifyAttempt(message, attempt string) error {
	full := false
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		var err error
		if full, err = s.moveReservationTx(tx, now, attempt, "uncertain"); err != nil {
			return err
		}
		if full {
			if _, err := tx.Exec(`UPDATE recovery_sends SET outcome='' WHERE id=? AND outcome='uncertain'`, attempt); err != nil {
				return err
			}
			_, err := tx.Exec(`UPDATE recovery_outbox SET attempted=FALSE,next_at=? WHERE id=? AND attempted AND attempt_id=?`, now.Add(time.Minute).Unix(), message, attempt)
			return err
		}
		return nil
	})
	if err == nil && full {
		return ErrRecoveryBudget
	}
	return err
}

// FinishVerifyAttempt retains attribution even after proof revocation or a late response.
func (s *Store) FinishVerifyAttempt(message, attempt, sid string, refused bool) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		outcome := "uncertain"
		if refused {
			outcome = "refused"
		} else if sid != "" {
			outcome = "accepted"
		}
		res, err := tx.Exec(`UPDATE recovery_sends SET provider_sid=?,outcome=? WHERE id=? AND outcome='uncertain'`, sid, outcome, attempt)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		if sid != "" {
			_, err := tx.Exec(`DELETE FROM recovery_outbox WHERE id=? AND attempted AND attempt_id=?`, message, attempt)
			return err
		}
		if refused {
			_, err := tx.Exec(`UPDATE recovery_outbox SET attempted=FALSE,next_at=? WHERE id=? AND attempted AND attempt_id=?`, now.Add(time.Minute).Unix(), message, attempt)
			return err
		}
		return nil
	})
}

// VerifyReceipt is the last accepted send bound to this exact local proof. It conveys no authority.
func (s *Store) VerifyReceipt(proofID string) (string, error) {
	var sid string
	err := s.rdb.QueryRow(`SELECT provider_sid FROM recovery_sends WHERE proof_id=? AND outcome='accepted' ORDER BY at DESC,id DESC LIMIT 1`, proofID).Scan(&sid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return sid, err
}

// BeginEmailAttempt fences a leased email before its one submission: once attempted, no
// lease returns it. Its send reservation, when it has one, reads uncertain until finished.
func (s *Store) BeginEmailAttempt(id string) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		res, err := tx.Exec(`UPDATE recovery_outbox SET attempted=TRUE,attempts=attempts+1,attempt_id=id WHERE id=? AND channel='email' AND NOT attempted AND expires_at>?`, id, now.Unix())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrNotFound)
		}
		_, err = tx.Exec(`UPDATE recovery_sends SET outcome='uncertain' WHERE id=?`, id)
		return err
	})
}

// tryMailResultTx is recordMailResult, but when only that fails the rest of tx stays: the message is
// out, whether or not its result can be looked up.
func tryMailResultTx(tx *sql.Tx, kind, operation string, second *SecondMail) error {
	if _, err := tx.Exec(`SAVEPOINT mail_result`); err != nil {
		return err
	}
	if err := recordMailResult(tx, kind, operation, second); err != nil {
		log.Print("email results: cannot record an accepted message")
		if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT mail_result`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`RELEASE SAVEPOINT mail_result`)
	return err
}

// FinishEmailAttempt records the outcome: an operation ID clears the message and is kept
// to look its result up, a refusal requeues it, and anything else leaves it held. second is as for
// RecordMailResult.
func (s *Store) FinishEmailAttempt(id, operation, kind string, refused bool, second *SecondMail) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		outcome := "uncertain"
		if refused {
			outcome = "refused"
		} else if operation != "" {
			outcome = "accepted"
		}
		if _, err := tx.Exec(`UPDATE recovery_sends SET provider_sid=?,outcome=? WHERE id=? AND outcome='uncertain'`, operation, outcome, id); err != nil {
			return err
		}
		var err error
		switch outcome {
		case "accepted":
			if _, err = tx.Exec(`DELETE FROM recovery_outbox WHERE id=? AND attempted`, id); err == nil {
				err = tryMailResultTx(tx, kind, operation, second)
			}
		case "refused":
			_, err = tx.Exec(`UPDATE recovery_outbox SET attempted=FALSE,next_at=? WHERE id=? AND attempted`, now.Add(time.Minute).Unix(), id)
		}
		return err
	})
}
