package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Mail (KyPost) makes a person's mailbox at the address it is first told, and cannot move it
// to another one yet: after a change the person gets no mail and cannot open Mail until the
// first address is back. So the address stays while Mail has the person. That address is the
// mailbox address of a hosted member (setMailboxAddressTx) and the sign-in email in a
// single-tenant install (updateUserTx). Once Mail carries a change out, remove its part here.
// The rule for the other apps (addressKeepers) is separate and stays.
var (
	// ErrMailAddressInUse refuses the change.
	ErrMailAddressInUse = errors.New("Mail already uses the account's address")
	// ErrCalendarAddressInUse refuses moving a mailbox address Calendar's encryption is tied to.
	ErrCalendarAddressInUse = errors.New("Calendar's encryption uses the account's address")
	// ErrVaultAddressInUse refuses moving a mailbox address Vault keeps for good.
	ErrVaultAddressInUse = errors.New("Vault keeps the account's address")
	// ErrEmailUnsettled refuses mailing a link to an address the account may have left.
	ErrEmailUnsettled = errors.New("the account's email is not settled")
	// ErrMailDoesNotUseEmail refuses a confirmed change of an upstream directory's settled email when
	// Mail has no record of the account: the email then stays the upstream's.
	ErrMailDoesNotUseEmail = errors.New("the email is the upstream directory's and Mail does not use it")
)

// mail_users keeps who Mail was told of once the connector that says so is deleted or no
// longer belongs to Mail: the mailboxes stay, and a connector paired later knows nobody at
// first. Triggers write it, so every path does, an older replica included. A row goes with its
// account.
const (
	mailUsersTableSQL = `CREATE TABLE IF NOT EXISTS mail_users (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS held_notices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 subject TEXT NOT NULL, body TEXT NOT NULL, held_at BIGINT NOT NULL, next_attempt_at BIGINT NOT NULL, attempts BIGINT NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS held_notices_user ON held_notices(user_id);
`
	mailUsersOfSQL = `INSERT INTO mail_users(user_id) SELECT u.id FROM sync_resource_state st JOIN users u ON u.org_id=st.org_id AND u.id=st.resource_id
 WHERE st.kind='user' AND st.system_id=`
	mailSystemSQL = `OLD.system_type='kypost' OR EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=OLD.id AND a.client_id='kypost')`
	mailTypeSQL   = `OLD.system_type='kypost' AND NEW.system_type<>'kypost'`
	mailAppSQL    = `OLD.client_id='kypost' AND OLD.system_id IS NOT NULL`
)

// Schema version 66 also adds users.email_unsettled and email_named (User.EmailUnsettled). An
// unsettled email is never verified, whoever writes the row. held_notices is HoldNotice's.
func migrateMailUsers(tx *sql.Tx) error {
	for _, column := range []struct{ name, kind string }{{"email_unsettled", "BOOLEAN NOT NULL DEFAULT FALSE"}, {"email_named", "TEXT NOT NULL DEFAULT ''"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name=?`, column.name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN ` + column.name + ` ` + column.kind); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(mailUsersTableSQL + `CREATE TRIGGER IF NOT EXISTS mail_users_system BEFORE DELETE ON paired_systems FOR EACH ROW WHEN ` + mailSystemSQL + `
 BEGIN ` + mailUsersOfSQL + `OLD.id ON CONFLICT DO NOTHING; END;
CREATE TRIGGER IF NOT EXISTS mail_users_type BEFORE UPDATE OF system_type ON paired_systems FOR EACH ROW WHEN ` + mailTypeSQL + `
 BEGIN ` + mailUsersOfSQL + `OLD.id ON CONFLICT DO NOTHING; END;
CREATE TRIGGER IF NOT EXISTS users_unsettled_email AFTER UPDATE OF email_unsettled, email_verified_at ON users FOR EACH ROW
 WHEN NEW.email_unsettled AND NEW.email_verified_at IS NOT NULL
 BEGIN UPDATE users SET email_verified_at=NULL, email_verified_source='' WHERE org_id=NEW.org_id AND id=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS mail_users_app AFTER UPDATE OF client_id, system_id ON app_registry FOR EACH ROW
 WHEN ` + mailAppSQL + ` AND (NEW.client_id IS NOT OLD.client_id OR NEW.system_id IS NOT OLD.system_id)
 BEGIN ` + mailUsersOfSQL + `OLD.system_id ON CONFLICT DO NOTHING; END;`)
	return err
}

func migrateMailUsersPostgres(tx *sql.Tx) error {
	// Wait briefly for each lock: sign-ins queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	_, err := tx.Exec(mailUsersTableSQL + `ALTER TABLE users ADD COLUMN IF NOT EXISTS email_unsettled BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS email_named TEXT NOT NULL DEFAULT '';
CREATE OR REPLACE FUNCTION mail_users_system() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF ` + mailSystemSQL + ` THEN ` + mailUsersOfSQL + `OLD.id ON CONFLICT DO NOTHING; END IF;
 RETURN OLD; END $$;
CREATE TRIGGER mail_users_system BEFORE DELETE ON paired_systems FOR EACH ROW EXECUTE FUNCTION mail_users_system();
CREATE OR REPLACE FUNCTION mail_users_type() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF ` + mailTypeSQL + ` THEN ` + mailUsersOfSQL + `OLD.id ON CONFLICT DO NOTHING; END IF;
 RETURN NEW; END $$;
CREATE TRIGGER mail_users_type BEFORE UPDATE OF system_type ON paired_systems FOR EACH ROW EXECUTE FUNCTION mail_users_type();
CREATE OR REPLACE FUNCTION users_unsettled_email() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.email_unsettled THEN NEW.email_verified_at := NULL; NEW.email_verified_source := ''; END IF;
 RETURN NEW; END $$;
CREATE TRIGGER users_unsettled_email BEFORE UPDATE OF email_unsettled, email_verified_at ON users FOR EACH ROW EXECUTE FUNCTION users_unsettled_email();
CREATE OR REPLACE FUNCTION mail_users_app() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF ` + mailAppSQL + ` AND (NEW.client_id IS DISTINCT FROM OLD.client_id OR NEW.system_id IS DISTINCT FROM OLD.system_id) THEN
  ` + mailUsersOfSQL + `OLD.system_id ON CONFLICT DO NOTHING; END IF;
 RETURN NULL; END $$;
CREATE TRIGGER mail_users_app AFTER UPDATE OF client_id, system_id ON app_registry FOR EACH ROW EXECUTE FUNCTION mail_users_app();`)
	return err
}

// mailHasUserTx reports whether Mail was ever told of the account: the connector keeps its
// record when the account loses the app or is disabled, as Mail keeps the mailbox, and
// mail_users keeps it when the connector goes.
func mailHasUserTx(tx *sql.Tx, org, userID string) (has bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM mail_users WHERE user_id=?) OR EXISTS(SELECT 1 FROM sync_resource_state st JOIN paired_systems p ON p.id=st.system_id
 WHERE st.org_id=? AND st.resource_id=? AND st.kind='user' AND (p.system_type='kypost' OR EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=p.id AND a.client_id='kypost')))`, userID, org, userID).Scan(&has)
	return has, err
}

// addressKeepers are the apps besides Mail, by client ID, that tie something to a person's
// first mailbox address for good: Calendar signs the person's keys for it, and Vault never
// rewrites it, because it can be part of how the vault is unlocked.
var addressKeepers = map[string]error{"kycalendar": ErrCalendarAddressInUse, "kyvault": ErrVaultAddressInUse}

// checkMailboxMoveTx refuses moving a hosted member's mailbox address while Mail was told of
// them, or while one of addressKeepers was or could be. Whoever is granted such an app counts,
// used or not, also when the grant ran out and while the account, the app or its client is off:
// a token, UserInfo or the people list tells the app the address and leaves no record, but only
// of somebody who may open it. Without the grant, the records of the connector and of sign-ins
// decide. A connector keeps its record when the account loses the app or is disabled; except for
// Mail, one that is deleted or unlinked from the app takes the record with it. A sign-in is on
// record while its login lives, and for AppSessionLinkRetention after it if the client had a
// logout receiver. An address changed before this rule is settled by hand (docs/RUNBOOKS.md,
// "Mailbox addresses that stay unavailable"): nothing here says which one Mail was told first.
func checkMailboxMoveTx(tx *sql.Tx, org, userID string) error {
	if has, err := mailHasUserTx(tx, org, userID); err != nil {
		return err
	} else if has {
		return ErrMailAddressInUse
	}
	apps, err := scanStrings(tx.Query(`SELECT a.client_id FROM sync_resource_state st JOIN app_registry a ON a.system_id=st.system_id
 WHERE st.org_id=? AND st.resource_id=? AND st.kind='user' AND a.client_id IS NOT NULL
 UNION SELECT a.client_id FROM app_registry a JOIN orgs o ON o.id=? LEFT JOIN org_apps oa ON oa.org_id=o.id AND oa.app_id=a.id
 WHERE a.client_id IS NOT NULL AND (o.all_apps OR oa.app_id IS NOT NULL) AND (COALESCE(oa.access_mode,a.access_mode)='all_active_users'
  OR EXISTS(SELECT 1 FROM app_user_assignments d WHERE d.app_id=a.id AND d.user_id=?)
  OR EXISTS(SELECT 1 FROM app_group_assignments g JOIN group_memberships m ON m.group_id=g.group_id WHERE g.app_id=a.id AND m.user_id=?))
 UNION SELECT client_id FROM oidc_client_sessions WHERE user_id=?
 UNION SELECT client_id FROM app_session_links WHERE user_id=?
 UNION SELECT client_id FROM logout_deliveries WHERE org_id=? AND user_id=? ORDER BY 1`, org, userID, org, userID, userID, userID, userID, org, userID))
	if err != nil {
		return err
	}
	for _, app := range apps {
		if err := addressKeepers[app]; err != nil {
			return err
		}
	}
	return nil
}

// checkMailEmailTx refuses changing the sign-in email of a single-tenant account Mail has. An
// administrator may confirm the change (User.MailAddressConfirmed): this server cannot tell
// whether Mail hosts the mailbox or only reads one elsewhere. The confirmation also passes for
// an email an upstream directory owns, but only here, where it means something.
//
// Taking the account's access away is never held up: the email then stays as it is, or the
// person would be locked out of Mail once the account is enabled again. An upstream sends the
// whole account each time, so its update of a disabled one is not refused either, whether it
// repeats that or enables the account again. An email left out this way leaves the one kept
// unsettled (User.EmailUnsettled), and so does one refused for any other reason, whether or not
// Mail has the account: a password reset would go to the one kept.
func checkMailEmailTx(tx *sql.Tx, org string, audit *AuditEvent, current, next *User) error {
	named, refused := next.Email, next.emailRefused != ""
	if refused {
		named = next.emailRefused
	}
	if mailCase(current.Email) == mailCase(named) {
		return nil
	}
	if refused {
		if current.Email != "" {
			next.keepEmail(current, named)
		}
		return nil
	}
	if org != DefaultOrgID {
		return nil
	}
	upstream := current.SourceConnectorID != ""
	has, err := mailHasUserTx(tx, org, current.ID)
	switch {
	case err != nil:
		return err
	case next.MailAddressConfirmed && (has || current.EmailUnsettled):
		return addAuditDetail(audit, "mailAddressConfirmed")
	case next.MailAddressConfirmed && upstream:
		return ErrMailDoesNotUseEmail
	case !has || current.Email == "":
		return nil
	case current.Status == "active" && next.Status == "disabled", upstream && current.Status == "disabled":
		next.keepEmail(current, named)
		return addAuditDetail(audit, "emailKept")
	}
	return ErrMailAddressInUse
}

// NameEmail takes the email an upstream gives for the account, which settles it.
func (u *User) NameEmail(email string) {
	u.Email, u.EmailUnsettled, u.EmailNamed = email, false, ""
}

// keepEmail keeps current's email although named was given. It is unsettled then, unless an
// upstream only repeats the email an administrator has already decided against.
func (u *User) keepEmail(current *User, named string) {
	named = mailCase(named)
	u.emailRefused = ""
	u.EmailUnsettled = current.EmailUnsettled || current.SourceConnectorID == "" || named != current.EmailNamed
	u.Email, u.EmailNamed = current.Email, named
}

// unsettleRefusedEmailTx records what a refused update says about the email kept, and reports
// whether it had to: an upstream repeats a refused update, and that says nothing new.
func (s *Store) unsettleRefusedEmailTx(tx *sql.Tx, org, id, named string, audit *AuditEvent) (bool, error) {
	if named == "" {
		return false, nil
	}
	nothing := errors.New("nothing to record")
	_, err := s.updateUserTx(tx, org, id, audit, func(_ *sql.Tx, u *User) (bool, error) {
		current := *u
		if current.Email == "" || mailCase(current.Email) == mailCase(named) {
			return false, nothing
		}
		if u.keepEmail(&current, named); u.EmailUnsettled == current.EmailUnsettled && u.EmailNamed == current.EmailNamed {
			return false, nothing
		}
		setAuditDetails(audit, map[string]any{"emailUnsettled": true})
		return false, nil
	})
	if errors.Is(err, nothing) {
		return false, nil
	}
	return err == nil, err
}

// heldMailWait is how long mail held back for an unsettled email waits before the next look.
const heldMailWait = time.Hour

// HoldNotice keeps a notice to an account whose email is unsettled until it is settled
// (DeliverHeldNotices): whoever can unsettle an email must not be able to silence what the
// person is told.
func (s *Store) HoldNotice(userID, subject, body string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO held_notices(id,user_id,subject,body,held_at,next_attempt_at) VALUES(?,?,?,?,?,?)`, uuid.NewString(), userID, subject, body, now.Unix(), now.Unix())
	return err
}

// DeliverHeldNotices sends the notices whose account has a settled email by now. One that can't
// be sent is tried again after heldMailWait, as often as an alert is. each hears before a send which
// message it is.
func (s *Store) DeliverHeldNotices(ctx context.Context, now time.Time, send func(to, subject, body string) error, each ...func(NoticeSource)) error {
	const due = `SELECT n.id FROM held_notices n JOIN users u ON u.id=n.user_id WHERE n.next_attempt_at<=? AND u.email<>'' AND NOT u.email_unsettled`
	if ready, err := s.hasWork(`SELECT EXISTS(`+due+`)`, now.Unix()); err != nil || !ready {
		return err
	}
	for ctx.Err() == nil {
		// One at a time and claimed first, so that no other replica sends it too.
		var id, user, to, subject, body string
		var held int64
		var attempts int
		err := s.db.QueryRow(`UPDATE held_notices SET attempts=attempts+1, next_attempt_at=? WHERE id=(`+due+` ORDER BY n.held_at, n.id LIMIT 1) AND next_attempt_at<=?
 RETURNING id, user_id, (SELECT email FROM users WHERE id=held_notices.user_id), subject, body, held_at, attempts`, now.Add(heldMailWait).Unix(), now.Unix(), now.Unix()).Scan(&id, &user, &to, &subject, &body, &held, &attempts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		body = strings.TrimRight(body, "\r\n") + "\r\n\r\nThis message is from " + time.Unix(held, 0).UTC().Format("2 January 2006") + ". It was held back until your email address was confirmed.\r\n"
		for _, tell := range each {
			tell(NoticeSource{User: user, ID: "held:" + id})
		}
		err = send(to, subject, body)
		if errors.Is(err, ErrMailRouteDown) && time.Duration(attempts)*heldMailWait < queuedNoticeLife {
			return nil
		}
		if err != nil && !errors.Is(err, ErrMailRefused) && !errors.Is(err, ErrMailUnknown) && (attempts < alertDeliveryAttempts || errors.Is(err, ErrMailLater) && time.Duration(attempts)*heldMailWait < queuedNoticeLife) {
			continue
		}
		if _, err := s.db.Exec(`DELETE FROM held_notices WHERE id=?`, id); err != nil {
			return err
		}
	}
	return nil
}

// DeleteHeldNoticesOlderThan drops the notices nobody settled an email for: they hold what an
// approver wrote in plain text.
func (s *Store) DeleteHeldNoticesOlderThan(cutoff time.Time) error {
	return s.deleteExpiredBatched(`DELETE FROM held_notices WHERE held_at<?`,
		`DELETE FROM held_notices WHERE ctid IN (SELECT ctid FROM held_notices WHERE held_at<? LIMIT 1000)`, cutoff.Unix())
}

// mailCase is email with the one difference Mail does not see removed: the case of ASCII
// letters. Unicode folding would also take "ſam" for "sam".
func mailCase(email string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, email)
}

// addAuditDetail sets one flag beside the details the caller wrote.
func addAuditDetail(audit *AuditEvent, flag string) error {
	if audit == nil {
		return nil
	}
	details := map[string]any{}
	if audit.DetailsJSON != "" {
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return err
		}
	}
	details[flag] = true
	setAuditDetails(audit, details)
	return nil
}
