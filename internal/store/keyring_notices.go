package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// KeyringNoticeLife is how long a notice of a new trusted browser or keyring passkey is tried.
// After it the row goes, sent or not.
const KeyringNoticeLife = 30 * 24 * time.Hour

const keyringNoticeRetryMax = 24 * time.Hour

// KeyringNoticeIDLength is how much of the wrapper's ID a notice names: enough to find the
// entry in Settings, where nothing else tells two trusted browsers apart.
const KeyringNoticeIDLength = 8

// keyring_notices owes a person the mail that something new can open their keyring: one row for
// the sign-in email and one for the verified recovery email, so that neither waits for the other.
// A trigger writes them with the wrapper, so every path does, an older replica included. Both
// addresses are the ones of that moment: whoever added the wrapper may change them next. email is
// the sign-in email, or empty while there is no settled one. Where the wrapper was added from is
// left out on purpose. Add no network or browser.
const keyringNoticesTableSQL = `CREATE TABLE IF NOT EXISTS keyring_notices (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, wrapper TEXT NOT NULL,
 to_recovery BOOLEAN NOT NULL, email TEXT NOT NULL, contact_id TEXT NOT NULL DEFAULT '', contact TEXT NOT NULL DEFAULT '',
 added_at BIGINT NOT NULL, next_attempt_at BIGINT NOT NULL, attempts BIGINT NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS keyring_notices_user ON keyring_notices(user_id);
CREATE INDEX IF NOT EXISTS keyring_notices_due ON keyring_notices(next_attempt_at);
CREATE INDEX IF NOT EXISTS keyring_notices_added ON keyring_notices(added_at);
`

// keyringNoticeSQL is the trigger's work, with the database's own random ID and time. The first
// wrapper of a keyring and a recovery kit are no news.
func keyringNoticeSQL(id, now string) string {
	return fmt.Sprintf(`INSERT INTO keyring_notices(id,user_id,kind,wrapper,to_recovery,email,contact_id,contact,added_at,next_attempt_at)
 SELECT %[1]s,u.id,NEW.kind,substr(NEW.id,1,%[3]d),r.yes,CASE WHEN u.email_unsettled THEN '' ELSE u.email END,COALESCE(c.id,''),COALESCE(c.sealed,''),%[2]s,%[2]s
 FROM users u CROSS JOIN (SELECT FALSE AS yes UNION ALL SELECT TRUE) r
 LEFT JOIN recovery_contacts c ON r.yes AND c.org_id=u.org_id AND c.user_id=u.id AND c.kind='email'
 WHERE u.org_id=NEW.org_id AND u.id=NEW.user_id AND (NOT r.yes OR c.id IS NOT NULL) AND NEW.kind<>'recovery'
 AND EXISTS(SELECT 1 FROM keyring_wrappers w WHERE w.org_id=NEW.org_id AND w.user_id=NEW.user_id AND w.id<>NEW.id);`, id, now, KeyringNoticeIDLength)
}

func migrateKeyringNotices(tx *sql.Tx) error {
	_, err := tx.Exec(keyringNoticesTableSQL + `CREATE TRIGGER IF NOT EXISTS keyring_wrapper_notice AFTER INSERT ON keyring_wrappers FOR EACH ROW
 BEGIN ` + keyringNoticeSQL(`lower(hex(randomblob(16)))`, `CAST(strftime('%s','now') AS INTEGER)`) + ` END;`)
	return err
}

// Its clock is rounded down: a plain cast rounds, and could put a notice a second ahead.
func migrateKeyringNoticesPostgres(tx *sql.Tx) error {
	// Wait briefly for each lock: sign-ins queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	_, err := tx.Exec(keyringNoticesTableSQL + `CREATE OR REPLACE FUNCTION keyring_wrapper_notice() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 ` + keyringNoticeSQL(`replace(gen_random_uuid()::text,'-','')`, `floor(extract(epoch from now()))::bigint`) + `
 RETURN NULL; END $$;
CREATE TRIGGER keyring_wrapper_notice AFTER INSERT ON keyring_wrappers FOR EACH ROW EXECUTE FUNCTION keyring_wrapper_notice();`)
	return err
}

// KeyringNotice is one mail owed. Exactly one of Email and RecoveryID says where it goes.
type KeyringNotice struct {
	Kind, WrapperStart         string
	AddedAt                    time.Time
	Email                      string
	RecoveryID, RecoverySealed string
	HasPassword                bool // the account has one to change
	Source                     NoticeSource
}

// DeliverKeyringNotices sends what is due. A row without a sign-in email waits until the account
// has a settled one. The recovery email gets its notice only if the sign-in email was unsettled
// then or is a mailbox here, which whoever added the wrapper may be able to read and empty;
// else that row is dropped. A failure is tried again after a minute, doubling up to a day, for
// KeyringNoticeLife. Each address of an account gets one mail per pass, and its other due rows
// line up behind everybody else's: a long queue of one account must not hold up the others.
func (s *Store) DeliverKeyringNotices(ctx context.Context, now time.Time, send func(KeyringNotice) error) error {
	const due = ` FROM keyring_notices n JOIN users u ON u.id=n.user_id
 WHERE n.next_attempt_at<=? AND n.added_at>? AND (n.to_recovery OR n.email<>'' OR (u.email<>'' AND NOT u.email_unsettled))`
	at, oldest := now.Unix(), now.Add(-KeyringNoticeLife).Unix()
	if ready, err := s.hasWork(`SELECT EXISTS(SELECT 1`+due+`)`, at, oldest); err != nil || !ready {
		return err
	}
	for ctx.Err() == nil {
		// One at a time and claimed first, so that no other replica sends it too.
		var id, user string
		var n KeyringNotice
		var recovery bool
		var added int64
		err := s.atomicDB().QueryRow(`UPDATE keyring_notices SET attempts=attempts+1,
 next_attempt_at=?+CASE WHEN attempts<11 THEN 60*(1<<CAST(attempts AS INTEGER)) ELSE ? END
 WHERE next_attempt_at<=? AND id=(SELECT n.id`+due+` ORDER BY n.next_attempt_at, n.added_at, n.id LIMIT 1)
 RETURNING id, user_id, kind, wrapper, to_recovery, email, contact_id, contact, added_at`, at, int64(keyringNoticeRetryMax/time.Second), at, at, oldest).
			Scan(&id, &user, &n.Kind, &n.WrapperStart, &recovery, &n.Email, &n.RecoveryID, &n.RecoverySealed, &added)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		n.AddedAt, n.Source = time.Unix(added, 0).UTC(), NoticeSource{User: user, ID: "keyring:" + id}
		owed, err := s.addressKeyringNotice(&n, user, recovery)
		if err != nil {
			return err
		}
		if owed {
			// A second later is after this pass, yet before what is added later: oldest first.
			if _, err := s.atomicDB().Exec(`UPDATE keyring_notices SET next_attempt_at=? WHERE user_id=? AND to_recovery=? AND next_attempt_at<=?`,
				at+1, user, recovery, at); err != nil {
				return err
			}
			err := send(n)
			if errors.Is(err, ErrMailRouteDown) {
				return nil
			}
			if err != nil && !errors.Is(err, ErrMailRefused) && !errors.Is(err, ErrMailUnknown) {
				continue
			}
		}
		if _, err := s.atomicDB().Exec(`DELETE FROM keyring_notices WHERE id=?`, id); err != nil {
			return err
		}
	}
	return nil
}

// addressKeyringNotice completes a claimed notice. False: drop it.
func (s *Store) addressKeyringNotice(n *KeyringNotice, user string, recovery bool) (bool, error) {
	var settled string
	err := s.db.QueryRow(`SELECT CASE WHEN u.email_unsettled THEN '' ELSE u.email END,
 u.password_hash<>'' OR EXISTS(SELECT 1 FROM opaque_records r WHERE r.org_id=u.org_id AND r.user_id=u.id) FROM users u WHERE u.id=?`, user).
		Scan(&settled, &n.HasPassword)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // the account went, and the row with it
	} else if err != nil {
		return false, err
	}
	if recovery {
		then := n.Email
		n.Email = ""
		return recoveryEmailBlocked(s.rdb, then) // no settled address counts as blocked
	}
	n.Email = cmp.Or(n.Email, settled)
	if n.Email == "" {
		return false, errors.New("the sign-in email became unsettled again")
	}
	return true, nil
}

// DeleteKeyringNoticesOlderThan drops the notices that could not be sent.
func (s *Store) DeleteKeyringNoticesOlderThan(cutoff time.Time) error {
	return s.deleteExpiredBatched(`DELETE FROM keyring_notices WHERE added_at<=?`,
		`DELETE FROM keyring_notices WHERE ctid IN (SELECT ctid FROM keyring_notices WHERE added_at<=? LIMIT 1000)`, cutoff.Unix())
}
