package store

import (
	"database/sql"
	"errors"
	"time"
)

// What became of a message Twilio accepted. "" is not known yet.
const (
	MailDelivered   = "delivered"
	MailUndelivered = "undelivered"
	// MailUnknown: no answer within MailResultWait, or a restore came in between.
	MailUnknown = "unknown"
)

// MailResultWait is how long a message's result is asked for.
const MailResultWait = 24 * time.Hour

// Twilio keeps its operations as long.
const mailResultKept = 7 * 24 * time.Hour

// migrateMailResults: who a message went to, and which account it was about, are left out on
// purpose. Add neither.
func migrateMailResults(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS mail_results (
 operation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, sent_at BIGINT NOT NULL, next_check BIGINT NOT NULL, result TEXT NOT NULL DEFAULT '', result_at BIGINT, wait_until BIGINT);
 CREATE INDEX IF NOT EXISTS mail_results_due ON mail_results(next_check) WHERE result='';
 CREATE INDEX IF NOT EXISTS mail_results_wait ON mail_results(wait_until) WHERE wait_until IS NOT NULL;
 CREATE INDEX IF NOT EXISTS mail_results_sent ON mail_results(sent_at);`)
	return err
}

func recordMailResult(q execer, kind, operation string, second *SecondMail) error {
	if err := keepSecondMail(q, kind, operation, second); err != nil {
		return err
	}
	_, err := q.Exec(`INSERT INTO mail_results(operation_id,kind,sent_at,next_check) VALUES(?,?,unixepoch(),unixepoch()+20) ON CONFLICT(operation_id) DO NOTHING`, operation, kind)
	return err
}

// RecordMailResult notes a message Twilio accepted, to look up what became of it. second is the
// message itself, for a second try if it doesn't arrive; nil when there will be none.
func (s *Store) RecordMailResult(kind, operation string, second *SecondMail) error {
	if second == nil {
		return recordMailResult(s.atomicDB(), kind, operation, nil)
	}
	return s.inTx(func(tx *sql.Tx) error { return recordMailResult(tx, kind, operation, second) })
}

// ClaimMailResult is the next message to ask about and how long ago it was sent; "" when none is
// due. Claiming sets the next time first, so no other server asks for the same one, and one whose
// server stops comes up again: 20 and 40 seconds after sending, 1, 2, 5 and 15 minutes, then
// hourly, and last after 24 hours. While PauseMailResults holds, none is due for any server.
func (s *Store) ClaimMailResult() (operation string, age time.Duration, err error) {
	var seconds int64
	err = s.atomicDB().QueryRow(`UPDATE mail_results SET next_check=CASE
 WHEN unixepoch()-sent_at<25 THEN sent_at+40 WHEN unixepoch()-sent_at<45 THEN sent_at+60
 WHEN unixepoch()-sent_at<105 THEN sent_at+120 WHEN unixepoch()-sent_at<285 THEN sent_at+300
 WHEN unixepoch()-sent_at<885 THEN sent_at+900
 WHEN unixepoch()-sent_at BETWEEN 82800 AND 86399 THEN sent_at+86400 ELSE unixepoch()+3600 END
 WHERE operation_id=(SELECT operation_id FROM mail_results WHERE result='' AND next_check<=unixepoch()
  AND NOT EXISTS(SELECT 1 FROM mail_results w WHERE w.wait_until>unixepoch()) ORDER BY next_check LIMIT 1`+s.skipLockedSQL()+`)
 RETURNING operation_id, unixepoch()-sent_at`).Scan(&operation, &seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return operation, time.Duration(seconds) * time.Second, err
}

// PauseMailResults keeps every server from asking for wait, as Twilio's answer about operation
// told one of them. It is kept with that message, so a restart doesn't end it.
func (s *Store) PauseMailResults(operation string, wait time.Duration) error {
	_, err := s.atomicDB().Exec(`UPDATE mail_results SET wait_until=unixepoch()+? WHERE operation_id=?`, int64((wait+time.Second-1)/time.Second), operation)
	return err
}

// FinishMailResult keeps the first final result; a restore's stays. For the caller that records
// MailUndelivered it returns the sealed message to send once more, if there is one and again allows
// it. Every other result deletes that message.
func (s *Store) FinishMailResult(operation, result string, again bool) (sealed string, err error) {
	err = s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		res, err := tx.Exec(`UPDATE mail_results SET result=?, result_at=unixepoch() WHERE operation_id=? AND result=''`, result, operation)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if result == MailUndelivered && again {
			sealed, err = takeSecondTx(tx, now, operation)
			return err
		}
		_, err = tx.Exec(`DELETE FROM mail_second_tries WHERE operation_id=?`, operation)
		return err
	})
	if err != nil {
		return "", err
	}
	return sealed, nil
}

// MailResultCounts counts the messages of the last 24 hours by kind and result.
func (s *Store) MailResultCounts() (map[[2]string]int, error) {
	return s.mailCounts(`SELECT kind, result, COUNT(*) FROM mail_results WHERE sent_at>unixepoch()-86400 GROUP BY kind, result`)
}

func (s *Store) mailCounts(query string) (map[[2]string]int, error) {
	rows, err := s.rdb.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[[2]string]int{}
	for rows.Next() {
		var key [2]string
		var n int
		if err := rows.Scan(&key[0], &key[1], &n); err != nil {
			return nil, err
		}
		counts[key] = n
	}
	return counts, rows.Err()
}

// MailResultSeconds are the limits MailResultTimes counts within.
var MailResultSeconds = []int64{60, 120, 300, 900, 3600}

// MailResultTimes counts, for the messages of the last 24 hours with a definite result, how many
// had it within each of MailResultSeconds after sending.
func (s *Store) MailResultTimes() (map[[2]string][]int, error) {
	rows, err := s.rdb.Query(`SELECT kind, result, result_at-sent_at, COUNT(*) FROM mail_results
 WHERE sent_at>unixepoch()-86400 AND result IN (?,?) AND result_at IS NOT NULL GROUP BY kind, result, result_at-sent_at`, MailDelivered, MailUndelivered)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	times := map[[2]string][]int{}
	for rows.Next() {
		var key [2]string
		var took int64
		var n int
		if err := rows.Scan(&key[0], &key[1], &took, &n); err != nil {
			return nil, err
		}
		if times[key] == nil {
			times[key] = make([]int, len(MailResultSeconds))
		}
		for i, limit := range MailResultSeconds {
			if took <= limit {
				times[key][i] += n
			}
		}
	}
	return times, rows.Err()
}

// MailSentAgain is SignupCodeResult for a code whose second try went out.
const MailSentAgain = "sent_again"

// SignupCodeResult is what became of the mail with user's current sign-up code; "" when that
// isn't known, a second try is on its way, or no such code is out.
func (s *Store) SignupCodeResult(user string) (string, error) {
	var result string
	err := s.rdb.QueryRow(`SELECT CASE COALESCE(a.state,'') WHEN '`+SecondTrying+`' THEN '' WHEN '`+SecondSent+`' THEN '`+MailSentAgain+`' ELSE m.result END
 FROM recovery_proofs p JOIN recovery_sends r ON r.proof_id=p.id JOIN mail_results m ON m.operation_id=r.provider_sid LEFT JOIN mail_second_tries a ON a.operation_id=m.operation_id
 WHERE p.user_id=? AND p.purpose='verify' AND p.kind='email' AND p.expires_at>unixepoch() LIMIT 1`, user).Scan(&result)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return result, err
}

// DeleteOldMailResults forgets messages Twilio has forgotten too, and what is left of their second
// tries.
func (s *Store) DeleteOldMailResults() error {
	if err := s.ForgetUsedSecondMail(); err != nil {
		return err
	}
	if _, err := s.atomicDB().Exec(`DELETE FROM mail_second_tries WHERE stored_at<unixepoch()-?`, int64(mailResultKept.Seconds())); err != nil {
		return err
	}
	_, err := s.atomicDB().Exec(`DELETE FROM mail_results WHERE sent_at<unixepoch()-?`, int64(mailResultKept.Seconds()))
	return err
}
