package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// Mail (KyPost) makes a person's mailbox at the address it is first told, and cannot move it
// to another one yet: after a change the person gets no mail and cannot open Mail until the
// first address is back. So the address stays while Mail has the person. That address is the
// mailbox address of a hosted member (setMailboxAddressTx) and the sign-in email in a
// single-tenant install (updateUserTx). Once Mail carries a change out, remove this file and
// its two callers.
var (
	// ErrMailAddressInUse refuses the change.
	ErrMailAddressInUse = errors.New("Mail already uses the account's address")
	// ErrMailAddressMoved refuses it too, but the address was changed before: staff may put
	// back the one Mail has (PutBackMailboxAddress).
	ErrMailAddressMoved = errors.New("Mail already uses an address of this account")
	// ErrMailAddressNotPrevious refuses putting back an address without a record that the
	// account left it.
	ErrMailAddressNotPrevious = errors.New("the account did not have this address before")
	// ErrMailAddressSeveral refuses it when the account left more than one address: which of
	// them Mail has is not recorded here.
	ErrMailAddressSeveral = errors.New("the account had several addresses before")
	// ErrEmailUnsettled refuses mailing a link to an address the account may have left.
	ErrEmailUnsettled = errors.New("the account's email is not settled")
	// ErrMailDoesNotUseEmail refuses a confirmed change of an upstream directory's email when
	// Mail has no record of the account: the email then stays the upstream's.
	ErrMailDoesNotUseEmail = errors.New("the email is the upstream directory's and Mail does not use it")
)

// mail_users keeps who Mail was told of once the connector that says so is deleted or no
// longer belongs to Mail: the mailboxes stay, and a connector paired later knows nobody at
// first. Triggers write it, so every path does, an older replica included. A row goes with its
// account.
const (
	mailUsersTableSQL = `CREATE TABLE IF NOT EXISTS mail_users (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE);
`
	mailUsersOfSQL = `INSERT INTO mail_users(user_id) SELECT u.id FROM sync_resource_state st JOIN users u ON u.org_id=st.org_id AND u.id=st.resource_id
 WHERE st.kind='user' AND st.system_id=`
	mailSystemSQL = `OLD.system_type='kypost' OR EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=OLD.id AND a.client_id='kypost')`
	mailTypeSQL   = `OLD.system_type='kypost' AND NEW.system_type<>'kypost'`
	mailAppSQL    = `OLD.client_id='kypost' AND OLD.system_id IS NOT NULL`
)

// Schema version 66 also adds users.email_unsettled and email_named (User.EmailUnsettled). An
// unsettled email is never verified, whoever writes the row.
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

// checkMailboxMoveTx refuses moving a hosted member's mailbox address while Mail has them.
// With putBack staff say that addr is the one Mail already has: it must then be one this
// account left, which is kept as a hash since schema version 63, and the only one: nothing
// here says which of several Mail was told. Those, and a change from before that version, are
// settled by hand (docs/RUNBOOKS.md, "Mailbox addresses that stay unavailable").
func (s *Store) checkMailboxMoveTx(tx *sql.Tx, org, userID, addr string, putBack bool) error {
	if has, err := mailHasUserTx(tx, org, userID); err != nil || !has {
		return err
	}
	if !putBack {
		var left bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM retired_mailbox_addresses WHERE user_id=?)`, userID).Scan(&left); err != nil {
			return err
		}
		if left {
			return ErrMailAddressMoved
		}
		return ErrMailAddressInUse
	}
	hash, err := s.retiredAddressHash(tx, addr, false)
	if err != nil {
		return err
	}
	var left, theirs int
	if err := tx.QueryRow(`SELECT COUNT(*),COALESCE(SUM(CASE WHEN hash=? THEN 1 ELSE 0 END),0) FROM retired_mailbox_addresses WHERE user_id=?`, hash, userID).Scan(&left, &theirs); err != nil {
		return err
	}
	switch {
	case left > 1:
		return ErrMailAddressSeveral
	case theirs == 0:
		return ErrMailAddressNotPrevious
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
// unsettled (User.EmailUnsettled).
func checkMailEmailTx(tx *sql.Tx, org string, audit *AuditEvent, current, next *User) error {
	named, refused := next.Email, next.emailRefused != ""
	if refused {
		named = next.emailRefused
	}
	if org != DefaultOrgID || mailCase(current.Email) == mailCase(named) {
		return nil
	}
	upstream := current.SourceConnectorID != ""
	has, err := mailHasUserTx(tx, org, current.ID)
	switch {
	case err != nil:
		return err
	case next.MailAddressConfirmed && has:
		return addAuditDetail(audit, "mailAddressConfirmed")
	case next.MailAddressConfirmed && upstream:
		return ErrMailDoesNotUseEmail
	case !has || current.Email == "":
		return nil
	case refused:
		next.keepEmail(current, named)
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
