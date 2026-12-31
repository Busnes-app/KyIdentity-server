package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// What the error of an attempt through the deployment's own SMTP server means for the message. No
// other way marks its errors.
var (
	// ErrMailLater: not sent, and worth another attempt.
	ErrMailLater = errors.New("the message was not sent; try again later")
	// ErrMailRouteDown comes with ErrMailLater when no other message would get through now either.
	ErrMailRouteDown = errors.New("the mail server is not available")
	// ErrMailRefused: the server will never take this message.
	ErrMailRefused = errors.New("the mail server refused the message")
	// ErrMailUnknown: the message may have been taken, so it is never sent again.
	ErrMailUnknown = errors.New("it is not known whether the message was sent")
)

// How an attempt to hand a message to the deployment's own SMTP server ended. MailUnknown is the
// fourth: the message may have been taken, so it is never tried again.
const (
	MailAccepted = "accepted"
	MailLater    = "later"
	MailRefused  = "refused"
)

const (
	// queuedLinkLife is how long a message with a code or link waits at most. It ends sooner when
	// the code or link is used, replaced or about to expire.
	queuedLinkLife = time.Hour
	// queuedNoticeLife is how long a notice waits.
	queuedNoticeLife = 24 * time.Hour
	// queuedNoticeRetryMax is the longest wait between two attempts for a notice.
	queuedNoticeRetryMax = 15 * time.Minute
	// noticeAttemptLife is how long BeginNotice remembers an attempt: longer than the queue it comes
	// from waits before the next one, and than a server is away.
	noticeAttemptLife = 14 * 24 * time.Hour
	// endedMailWait is well past the longest attempt, which takes less than a minute.
	endedMailWait = 5 * time.Minute
)

// noticeAttempt is the proof_id of a row of BeginNotice.
const noticeAttempt = "once"

// queuedMailPrefix begins the proof_id of what QueueMail puts in recovery_outbox; the hash of the
// code or link follows. A recovery message has the id of its proof there, without a colon.
const queuedMailPrefix = "mail:"

// recoveryMessageSQL picks the messages of a recovery in recovery_outbox, which a newer recovery
// replaces. QueueMail's messages end with their own code or link instead.
const recoveryMessageSQL = `NOT notice AND proof_id NOT LIKE '` + queuedMailPrefix + `%'`

// queuedProofSQL is the hash of the code or link in a message of QueueMail.
const queuedProofSQL = `substr(recovery_outbox.proof_id,6)`

// QueuedMail is a message for QueueMail. Proof is the hash the database holds for the code or link
// in it; without one it is a notice to the account User.
type QueuedMail struct{ ID, User, Proof, Sealed string }

// QueueMail stores a message whose first attempt starts now. No pass hands it out before
// FinishMail asks for another attempt, so a server that stops in between never sends it twice.
// An older message whose code or link this one replaced goes.
func (s *Store) QueueMail(m QueuedMail) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		expires := now.Add(queuedNoticeLife)
		if m.Proof != "" {
			expires = now.Add(queuedLinkLife)
			err := tx.QueryRow(`SELECT user_id FROM account_tokens WHERE token_hash=? UNION ALL SELECT holder_id FROM termination_grants WHERE token_hash=?`, m.Proof, m.Proof).Scan(&m.User)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if err := dropUselessMailTx(tx, now); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,proof_id,queued_at,attempted,attempts,attempt_id) VALUES(?,'email',?,'',?,?,?,?,?,?,TRUE,1,?)`,
			m.ID, m.User, m.Proof == "", m.Sealed, expires.Unix(), now.Unix(), queuedMailPrefix+m.Proof, now.Unix(), m.ID)
		return err
	})
}

// dropUselessMailTx deletes the waiting messages whose code or link was used, replaced, or has less
// than mailSecondLeft to go.
func dropUselessMailTx(tx *sql.Tx, now time.Time) error {
	_, err := tx.Exec(`DELETE FROM recovery_outbox WHERE channel='email' AND NOT notice AND NOT attempted AND proof_id LIKE '`+queuedMailPrefix+`%' AND NOT `+usableProofSQL(queuedProofSQL),
		secondUsableArgs(now.Add(mailSecondLeft))...)
	return err
}

// FinishMail records how the attempt with a queued message ended. MailLater queues it again, and
// anything else deletes it. A message of a recovery also gets its outcome in recovery_sends, and
// stays held without its text when nobody knows whether it was taken: the recovery alert shows it.
func (s *Store) FinishMail(id, outcome string) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		sent := map[string]string{MailAccepted: "accepted", MailLater: "refused", MailRefused: "refused"}[outcome]
		if sent != "" {
			if _, err := tx.Exec(`UPDATE recovery_sends SET outcome=? WHERE id=? AND outcome='uncertain'`, sent, id); err != nil {
				return err
			}
		}
		var err error
		switch outcome {
		case MailLater:
			// A code is worth a try every minute. A notice waits a minute longer after each.
			_, err = tx.Exec(`UPDATE recovery_outbox SET attempted=FALSE,next_at=?+CASE WHEN NOT notice THEN 60 WHEN attempts<? THEN attempts*60 ELSE ? END WHERE id=? AND attempted`,
				now.Unix(), int64(queuedNoticeRetryMax/time.Minute), int64(queuedNoticeRetryMax/time.Second), id)
		case MailUnknown:
			if _, err = tx.Exec(`DELETE FROM recovery_outbox WHERE id=? AND attempted AND proof_id LIKE '`+queuedMailPrefix+`%'`, id); err == nil {
				_, err = tx.Exec(`UPDATE recovery_outbox SET sealed='' WHERE id=? AND attempted`, id)
			}
		default:
			_, err = tx.Exec(`DELETE FROM recovery_outbox WHERE id=? AND attempted`, id)
		}
		return err
	})
}

// NoticeAddressHolds reports whether a queued message may still go to the address it was written for.
// A notice QueueMail took may not once the account has another address or none that is settled. A
// message of a recovery goes to its recovery contact, whatever the account's address is.
func (s *Store) NoticeAddressHolds(m RecoveryMessage, to string) (bool, error) {
	if !m.Notice || !strings.HasPrefix(m.ProofID, queuedMailPrefix) {
		return true, nil
	}
	var email string
	err := s.db.QueryRow(`SELECT email FROM users WHERE id=? AND NOT email_unsettled`, m.User).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && email == to, err
}

// WipeEndedMail deletes the text of messages nobody sends again: one that expired, and one whose
// server stopped during the attempt. Their rows stay for the recovery alert.
func (s *Store) WipeEndedMail(now time.Time) error {
	const ended = ` FROM recovery_outbox WHERE channel='email' AND sealed<>'' AND (expires_at<=? OR attempted AND next_at<=?)`
	args := []any{now.Unix(), now.Add(-endedMailWait).Unix()}
	if some, err := s.hasWork(`SELECT EXISTS(SELECT 1`+ended+`)`, args...); err != nil || !some {
		return err
	}
	_, err := s.db.Exec(`UPDATE recovery_outbox SET sealed='' WHERE id IN (SELECT id`+ended+`)`, args...)
	return err
}

// NoticeSource names one message of a queue that sends its own notices: alerts, held notices, and
// the notices of a new keyring device and of an erasure. ID is the same at every attempt.
type NoticeSource struct{ User, ID string }

// BeginNotice records that the attempt with a notice starts, before it does. If an earlier one is on
// record, that one went out or its outcome was lost with its server: ErrMailUnknown, and nothing
// may be sent. The row has no text and no pass hands it out; id says nothing about user. It goes
// after noticeAttemptLife (DeleteExpiredRecoveryRows), before it would expire and raise an alert.
func (s *Store) BeginNotice(id, user string) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		res, err := tx.Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,proof_id,attempted,attempts,attempt_id) VALUES(?,'email',?,'',TRUE,'',?,?,'`+noticeAttempt+`',TRUE,1,?) ON CONFLICT(id) DO NOTHING`,
			id, user, now.Add(2*noticeAttemptLife).Unix(), now.Unix(), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrMailUnknown)
		}
		return nil
	})
}

// NoticeNotSent takes back BeginNotice after an attempt that sent nothing.
func (s *Store) NoticeNotSent(id string) error {
	_, err := s.db.Exec(`DELETE FROM recovery_outbox WHERE id=? AND proof_id='`+noticeAttempt+`'`, id)
	return err
}

// LinkWorks reports whether the code or link with this hash can still be used: nobody replaced it.
func (s *Store) LinkWorks(proof string) (bool, error) {
	a := secondUsableArgs(rowTime())
	return s.hasWork(`SELECT `+usableProofSQL("?"), proof, a[0], proof, a[1], a[2], proof, a[3])
}

// usableProofSQL: the code or link with the hash that proof reads works past the given time. Its
// arguments are secondUsableArgs.
func usableProofSQL(proof string) string {
	return strings.ReplaceAll(secondUsableSQL, `mail_second_tries.proof`, proof)
}

// CloseMailResults ends what a server without Twilio Email can't finish: results it would still
// look up count as unknown, and messages kept for a second try go.
func (s *Store) CloseMailResults() error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		if _, err := tx.Exec(`UPDATE mail_results SET result=?,result_at=? WHERE result=''`, MailUnknown, now.Unix()); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE mail_second_tries SET proof='',sealed='',state=? WHERE state=''`, SecondSkipped)
		return err
	})
}

// OldestWaitingMail says since when the oldest message waits that was not handed to the deployment's
// own SMTP server yet; the zero time when none waits. One nobody may send again doesn't count, nor
// one held back for a settled address.
func (s *Store) OldestWaitingMail(now time.Time) (time.Time, error) {
	var oldest time.Time
	older := func(at time.Time) {
		if !at.IsZero() && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`SELECT COALESCE(MIN(queued_at),0) FROM recovery_outbox WHERE channel='email' AND NOT attempted AND queued_at>0 AND expires_at>?`, []any{now.Unix()}},
		{`SELECT COALESCE(MIN(n.next_attempt_at-n.attempts*?),0) FROM held_notices n JOIN users u ON u.id=n.user_id WHERE n.attempts>0 AND u.email<>'' AND NOT u.email_unsettled`, []any{int64(heldMailWait / time.Second)}},
		{`SELECT COALESCE(MIN(n.added_at),0) FROM keyring_notices n JOIN users u ON u.id=n.user_id WHERE n.added_at>? AND (n.to_recovery OR n.email<>'' OR (u.email<>'' AND NOT u.email_unsettled))`, []any{now.Add(-KeyringNoticeLife).Unix()}},
	} {
		var at int64
		if err := s.rdb.QueryRow(q.sql, q.args...).Scan(&at); err != nil {
			return time.Time{}, err
		}
		if at > 0 {
			older(time.Unix(at, 0))
		}
	}
	var at time.Time
	err := s.rdb.QueryRow(`SELECT created_at FROM alert_deliveries WHERE status='pending' AND last_error<>? ORDER BY created_at LIMIT 1`, alertHeldBack).Scan(&at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, err
	}
	older(at)
	// A held notice nobody tried waits since its address was settled, which changed the account.
	held, err := s.rdb.Query(`SELECT n.held_at,u.updated_at FROM held_notices n JOIN users u ON u.id=n.user_id WHERE n.attempts=0 AND n.next_attempt_at<=? AND u.email<>'' AND NOT u.email_unsettled`, now.Unix())
	if err != nil {
		return time.Time{}, err
	}
	defer held.Close()
	for held.Next() {
		var since int64
		if err := held.Scan(&since, &at); err != nil {
			return time.Time{}, err
		}
		if from := time.Unix(since, 0); at.Before(from) {
			at = from
		}
		older(at)
	}
	if err := errors.Join(held.Err(), held.Close()); err != nil {
		return time.Time{}, err
	}
	// An erasure notice keeps no time of its own: its attempts and the next one's time give it.
	rows, err := s.rdb.Query(`SELECT n.attempts,n.next_attempt_at`+eraseNoticesOwedSQL()+` AND (n.attempts>0 OR n.next_attempt_at<=?)`, now.Unix(), now.Unix(), now)
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var attempts int
		if err := rows.Scan(&attempts, &at); err != nil {
			return time.Time{}, err
		}
		for i := range attempts {
			at = at.Add(-eraseNoticeBackoff(i))
		}
		older(at)
	}
	return oldest, rows.Err()
}

// DirectCodeResult is SignupCodeResult for the deployment's own SMTP server, which tells nothing
// about what arrived: MailWaiting while the mail with user's current sign-up code is tried again,
// MailUnknown when it may or may not be out, MailUndelivered when the server will not take it, and
// otherwise "". FinishMail takes the text of a mail whose outcome is unknown; next_at is for one whose
// server stopped before that.
func (s *Store) DirectCodeResult(user string) (string, error) {
	var result string
	err := s.rdb.QueryRow(`SELECT CASE WHEN o.id IS NULL AND r.outcome='refused' THEN '`+MailUndelivered+`'
  WHEN NOT o.attempted AND o.attempts>0 THEN '`+MailWaiting+`'
  WHEN o.attempted AND (o.sealed='' OR o.next_at<=unixepoch()) THEN '`+MailUnknown+`' ELSE '' END
 FROM recovery_proofs p JOIN recovery_sends r ON r.proof_id=p.id LEFT JOIN recovery_outbox o ON o.id=r.id
 WHERE p.user_id=? AND p.purpose='verify' AND p.kind='email' AND p.expires_at>unixepoch() LIMIT 1`, user).Scan(&result)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return result, err
}

// MailWaiting is DirectCodeResult for a mail that is not sent yet.
const MailWaiting = "waiting"
