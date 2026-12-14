package store

import (
	"database/sql"
	"strings"
)

// SQL preserves local bytes and folds only domain case. IDNA spelling edits may
// conservatively revoke proof; only the application normalizer can grant it.
func accountRecipientSQL(column string, postgres bool) string {
	if postgres {
		value := "trim(" + column + `::text)`
		return `(substr(` + value + `,1,strpos(` + value + `,'@')) || lower(substr(` + value + `,strpos(` + value + `,'@')+1) COLLATE "C")) COLLATE "C"`
	}
	value := "trim(" + column + ")"
	return `(substr(` + value + `,1,instr(` + value + `,'@')) || lower(substr(` + value + `,instr(` + value + `,'@')+1))) COLLATE BINARY`
}

func migrateAccountRecipientLocalCase(tx *sql.Tx) error {
	const script = `DROP TRIGGER IF EXISTS users_suite_email_verification;
 CREATE TRIGGER users_suite_email_verification
 AFTER UPDATE OF email,mailbox_address,email_verified_at,email_verified_source ON users
 WHEN (NEW.email_verified_at IS NOT NULL AND (
  old_recipient IS NOT new_recipient
  OR (NEW.email_verified_source='suite_allocation' AND OLD.mailbox_address IS NOT NULL
   AND OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
   AND new_recipient IS NOT NEW.mailbox_address COLLATE BINARY)))
 OR (NEW.email_verified_at IS NULL AND NEW.email_verified_source<>'')
 OR (NEW.email_verified_at IS NOT NULL AND NEW.email_verified_source='')
 BEGIN
  UPDATE users SET email_verified_at=CASE WHEN (
   old_recipient IS NOT new_recipient
   OR (NEW.email_verified_source='suite_allocation' AND OLD.mailbox_address IS NOT NULL
    AND OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
    AND new_recipient IS NOT NEW.mailbox_address COLLATE BINARY)) THEN NULL ELSE NEW.email_verified_at END,
   email_verified_source=CASE WHEN (
    old_recipient IS NOT new_recipient
    OR (NEW.email_verified_source='suite_allocation' AND OLD.mailbox_address IS NOT NULL
     AND OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
     AND new_recipient IS NOT NEW.mailbox_address COLLATE BINARY)) OR NEW.email_verified_at IS NULL THEN ''
    WHEN NEW.email_verified_source='' THEN 'email' ELSE NEW.email_verified_source END
  WHERE org_id=NEW.org_id AND id=NEW.id;
 END;
 DROP TRIGGER IF EXISTS users_account_tokens_expire;
 CREATE TRIGGER users_account_tokens_expire AFTER UPDATE OF email,mailbox_address ON users
 WHEN old_recipient IS NOT new_recipient
 OR OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
 BEGIN
  UPDATE account_tokens SET expires_at=CURRENT_TIMESTAMP
  WHERE user_id=NEW.id AND delivery='email' AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP;
 END;`
	if _, err := tx.Exec(strings.NewReplacer("old_recipient", accountRecipientSQL("OLD.email", false), "new_recipient", accountRecipientSQL("NEW.email", false)).Replace(script)); err != nil {
		return err
	}
	return retireFoldedRecipients(tx, false)
}

func migrateAccountRecipientLocalCasePostgres(tx *sql.Tx) error {
	const script = `CREATE OR REPLACE FUNCTION users_suite_email_verification_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.email_verified_at IS NOT NULL AND (
   old_recipient IS DISTINCT FROM new_recipient
   OR (NEW.email_verified_source='suite_allocation' AND OLD.mailbox_address IS NOT NULL
    AND OLD.mailbox_address::text COLLATE "C" IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C"
    AND new_recipient IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C")
  ) THEN NEW.email_verified_at := NULL; END IF;
  IF NEW.email_verified_at IS NULL THEN NEW.email_verified_source := '';
  ELSIF NEW.email_verified_source='' THEN NEW.email_verified_source := 'email'; END IF;
  RETURN NEW;
 END $$;
 CREATE OR REPLACE FUNCTION users_account_tokens_expire_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF old_recipient IS DISTINCT FROM new_recipient
   OR OLD.mailbox_address::text COLLATE "C" IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C" THEN
   UPDATE account_tokens SET expires_at=CURRENT_TIMESTAMP
   WHERE user_id=NEW.id AND delivery='email' AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP;
  END IF;
  RETURN NEW;
 END $$;`
	if _, err := tx.Exec(strings.NewReplacer("old_recipient", accountRecipientSQL("OLD.email", true), "new_recipient", accountRecipientSQL("NEW.email", true)).Replace(script)); err != nil {
		return err
	}
	return retireFoldedRecipients(tx, true)
}

func retireFoldedRecipients(tx *sql.Tx, postgres bool) error {
	// Existing recipients lost local case at issuance. Retire these links rather
	// than guess their intended destination. Manual hand-over links stay intact.
	if _, err := tx.Exec(`UPDATE account_tokens SET expires_at=CURRENT_TIMESTAMP
 WHERE delivery='email' AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP`); err != nil {
		return err
	}
	// Allocation of a lowercase suite mailbox does not prove a distinct primary.
	mailbox := "mailbox_address COLLATE BINARY"
	if postgres {
		mailbox = `mailbox_address::text COLLATE "C"`
	}
	_, err := tx.Exec(`UPDATE users SET email_verified_at=NULL,email_verified_source=''
 WHERE email_verified_source='suite_allocation' AND mailbox_address IS NOT NULL
 AND ` + accountRecipientSQL("email", postgres) + ` <> ` + mailbox)
	return err
}
