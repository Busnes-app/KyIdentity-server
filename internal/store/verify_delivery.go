package store

import (
	"database/sql"
	"errors"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"time"
)

func migrateVerifyDelivery(tx *sql.Tx) error {
	for _, q := range []string{
		`ALTER TABLE recovery_outbox ADD COLUMN queued_at BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE recovery_outbox ADD COLUMN proof_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE recovery_outbox ADD COLUMN voice BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE recovery_outbox ADD COLUMN attempted BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE recovery_outbox ADD COLUMN attempts BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE recovery_outbox ADD COLUMN attempt_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE recovery_sends ADD COLUMN voice BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE recovery_sends ADD COLUMN proof_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE recovery_sends ADD COLUMN provider_sid TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE recovery_sends ADD COLUMN outcome TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX recovery_sends_proof ON recovery_sends(proof_id)`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// BeginVerifyAttempt fences the row before network I/O. A crash or unknown result never
// releases the fence; only an explicit provider refusal permits another budgeted attempt.
func (s *Store) BeginVerifyAttempt(id string) (string, error) {
	var attempt string
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		var m RecoveryMessage
		var attempts int
		var reservedAt int64
		var source, prefix string
		err := tx.QueryRow(`SELECT o.user_id,o.dest,o.proof_id,o.voice,o.attempts,s.source,s.prefix,s.at FROM recovery_outbox o
   JOIN recovery_sends s ON s.id=o.id WHERE o.id=? AND o.channel='sms' AND NOT o.notice AND NOT o.attempted AND o.expires_at>?
   AND EXISTS(SELECT 1 FROM recovery_proofs p WHERE p.id=o.proof_id AND p.user_id=o.user_id AND p.org_id=(SELECT org_id FROM users WHERE id=o.user_id) AND p.kind='sms' AND p.expires_at>?
   AND p.attempts<? AND (p.purpose='verify' OR EXISTS(SELECT 1 FROM recovery_contacts c WHERE c.id=p.contact_id AND c.user_id=p.user_id)))`, id, now.Unix(), now.Unix(), RecoveryMaxAttempts).
			Scan(&m.User, &m.Dest, &m.ProofID, &m.Voice, &attempts, &source, &prefix, &reservedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		attempt = id
		if attempts > 0 || reservedAt/86400 != now.Unix()/86400 {
			send := RecoverySend{Channel: "sms", User: m.User, Dest: m.Dest, Source: source, Prefix: prefix, Voice: m.Voice, ProofID: m.ProofID}
			var err error
			send.ID, err = crypto.GenerateRandomHex(16)
			if err != nil {
				return err
			}
			if err = reserveRecoverySendTx(tx, now, send); err != nil {
				return err
			}
			attempt = send.ID
		}
		if _, err := tx.Exec(`UPDATE recovery_sends SET outcome='uncertain' WHERE id=?`, attempt); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE recovery_outbox SET attempted=TRUE,attempts=attempts+1,attempt_id=? WHERE id=?`, attempt, id)
		return err
	})
	return attempt, err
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
