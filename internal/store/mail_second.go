package store

import (
	"database/sql"
	"errors"
	"time"
)

// What became of the second try of a message that did not arrive. "" waits for Twilio's result.
const (
	SecondTrying = "trying"
	SecondSent   = "sent"
	SecondFailed = "failed"
	// SecondSkipped: the result came, but the code or link was used, replaced or about to expire,
	// or the day's mail is used up.
	SecondSkipped = "skipped"
)

// mailSecondLeft is how long a code or link must still work for a second try to be worth it.
const mailSecondLeft = 3 * time.Minute

// SecondMail is a message with a code or link, kept until it is known whether it arrived. Proof
// is the hash the database holds for that code or link, Sealed the message under SealSecondMail.
type SecondMail struct{ Proof, Sealed string }

// migrateMailSecondTries: the message is only there while its code or link works and nobody knows
// whether it arrived. Who it went to is inside the sealed text, nowhere else.
func migrateMailSecondTries(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS mail_second_tries (
 operation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, stored_at BIGINT NOT NULL,
 proof TEXT NOT NULL, sealed TEXT NOT NULL, state TEXT NOT NULL DEFAULT '');
 CREATE INDEX IF NOT EXISTS mail_second_tries_held ON mail_second_tries(operation_id) WHERE sealed<>'';`)
	return err
}

// secondUsableSQL: the code or link in the message works past the given time. Its arguments are
// secondUsableArgs. A deletion code has to pass what consumeTerminationGrantTx asks, except for the
// address: only its hash is stored, so expireTerminationGrantTx ends the code when that changes.
var secondUsableSQL = `(EXISTS(SELECT 1 FROM account_tokens t WHERE t.token_hash=mail_second_tries.proof AND t.used_at IS NULL AND t.expires_at>?)
 OR EXISTS(SELECT 1 FROM recovery_proofs p WHERE p.proof=mail_second_tries.proof AND p.attempts<? AND p.expires_at>?
  AND (p.purpose='verify' OR EXISTS(SELECT 1 FROM recovery_contacts c WHERE c.id=p.contact_id AND c.user_id=p.user_id)))
 OR EXISTS(SELECT 1` + terminationHolderSQL + liveHolder("u") + ` AND EXISTS(SELECT 1 FROM termination_grants g WHERE g.org_id=o.id AND g.holder_id=u.id AND g.revision=o.revision
  AND g.token_hash=mail_second_tries.proof AND NOT g.consumed AND g.expires_at>?)))`

func secondUsableArgs(until time.Time) []any {
	return []any{until, RecoveryMaxAttempts, until.Unix(), until.Unix()}
}

func keepSecondMail(q execer, kind, operation string, m *SecondMail) error {
	if m == nil {
		return nil
	}
	_, err := q.Exec(`INSERT INTO mail_second_tries(operation_id,kind,stored_at,proof,sealed) VALUES(?,?,unixepoch(),?,?) ON CONFLICT(operation_id) DO NOTHING`,
		operation, kind, m.Proof, m.Sealed)
	return err
}

// takeSecondTx hands out the sealed message of an operation that did not arrive, once and for good:
// whatever happens to the caller, nobody gets it again. "" when there is nothing to send.
func takeSecondTx(tx *sql.Tx, now time.Time, operation string) (string, error) {
	var sealed string
	var usable bool
	err := tx.QueryRow(`SELECT `+secondUsableSQL+`,sealed FROM mail_second_tries WHERE operation_id=? AND state=''`,
		append(secondUsableArgs(now.Add(mailSecondLeft)), operation)...).Scan(&usable, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var today int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM recovery_sends WHERE channel='email' AND at>=?`, now.Truncate(recoveryDay).Unix()).Scan(&today); err != nil {
		return "", err
	}
	state := SecondTrying
	if sealed == "" || !usable || today >= emailDailyCap {
		state, sealed = SecondSkipped, ""
	}
	if _, err := tx.Exec(`UPDATE mail_second_tries SET state=?, proof='', sealed='' WHERE operation_id=?`, state, operation); err != nil {
		return "", err
	}
	if sealed != "" {
		// It counts for the day like every other mail, and for nobody's own limit.
		if _, err := tx.Exec(`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at) VALUES(?,'email','','','','',TRUE,?)`, "second:"+operation, now.Unix()); err != nil {
			return "", err
		}
	}
	return sealed, nil
}

// FinishSecondTry records how the second try that FinishMailResult handed out went.
func (s *Store) FinishSecondTry(operation string, sent bool) error {
	state := SecondFailed
	if sent {
		state = SecondSent
	}
	_, err := s.atomicDB().Exec(`UPDATE mail_second_tries SET state=? WHERE operation_id=? AND state=?`, state, operation, SecondTrying)
	return err
}

// ForgetUsedSecondMail deletes the text of every message whose code or link no longer works.
func (s *Store) ForgetUsedSecondMail() error {
	where := `sealed<>'' AND NOT ` + secondUsableSQL
	args := secondUsableArgs(time.Now().UTC())
	if work, err := s.hasWork(`SELECT EXISTS(SELECT 1 FROM mail_second_tries WHERE `+where+`)`, args...); err != nil || !work {
		return err
	}
	_, err := s.atomicDB().Exec(`UPDATE mail_second_tries SET proof='', sealed='' WHERE `+where, args...)
	return err
}

// SecondTryCounts counts the second tries of the last 24 hours by kind and state.
func (s *Store) SecondTryCounts() (map[[2]string]int, error) {
	return s.mailCounts(`SELECT kind, state, COUNT(*) FROM mail_second_tries WHERE stored_at>unixepoch()-86400 AND state<>'' GROUP BY kind, state`)
}
