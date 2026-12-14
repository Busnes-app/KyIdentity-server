package store

import "database/sql"

// Legacy timestamps predate allocation proof: retain them as independent email
// proof. An older writer can still redeem emailed links; the trigger labels its
// timestamp when it omits provenance. No migration grants a new timestamp.
func migrateEmailVerificationSource(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('users') WHERE name='email_verified_source'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN email_verified_source TEXT NOT NULL DEFAULT '' CHECK(email_verified_source IN ('','email','installer','suite_allocation'))`); err != nil {
			return err
		}
	}
	if err := backfillEmailVerificationSource(tx); err != nil {
		return err
	}
	const revoke = `NEW.email_verified_at IS NOT NULL AND (
 lower(trim(OLD.email)) COLLATE BINARY <> lower(trim(NEW.email)) COLLATE BINARY
 OR (NEW.email_verified_source='suite_allocation' AND OLD.mailbox_address IS NOT NULL
  AND OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
  AND lower(trim(NEW.email)) COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY))`
	_, err := tx.Exec(`DROP TRIGGER IF EXISTS users_suite_email_verification;
 CREATE TRIGGER users_suite_email_verification
 AFTER UPDATE OF email, mailbox_address, email_verified_at, email_verified_source ON users
 WHEN (` + revoke + `)
 OR (NEW.email_verified_at IS NULL AND NEW.email_verified_source<>'')
 OR (NEW.email_verified_at IS NOT NULL AND NEW.email_verified_source='')
 BEGIN
  UPDATE users SET email_verified_at=CASE WHEN (` + revoke + `) THEN NULL ELSE NEW.email_verified_at END,
   email_verified_source=CASE WHEN (` + revoke + `) OR NEW.email_verified_at IS NULL THEN ''
    WHEN NEW.email_verified_source='' THEN 'email' ELSE NEW.email_verified_source END
  WHERE org_id=NEW.org_id AND id=NEW.id;
 END;`)
	return err
}

func backfillEmailVerificationSource(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE users SET email_verified_source='email'
 WHERE email_verified_at IS NOT NULL AND email_verified_source=''`)
	return err
}

func migrateEmailVerificationSourcePostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_source TEXT NOT NULL DEFAULT '' CHECK(email_verified_source IN ('','email','installer','suite_allocation'))`); err != nil {
		return err
	}
	if err := backfillEmailVerificationSource(tx); err != nil {
		return err
	}
	_, err := tx.Exec(`CREATE OR REPLACE FUNCTION users_suite_email_verification_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.email_verified_at IS NOT NULL AND (
   lower(trim(OLD.email::text) COLLATE "C") IS DISTINCT FROM lower(trim(NEW.email::text) COLLATE "C")
   OR (NEW.email_verified_source='suite_allocation' AND OLD.mailbox_address IS NOT NULL
    AND OLD.mailbox_address::text COLLATE "C" IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C"
    AND lower(trim(NEW.email::text) COLLATE "C") IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C")
  ) THEN NEW.email_verified_at := NULL; END IF;
  IF NEW.email_verified_at IS NULL THEN NEW.email_verified_source := '';
  ELSIF NEW.email_verified_source='' THEN NEW.email_verified_source := 'email'; END IF;
  RETURN NEW;
 END $$;
 DROP TRIGGER IF EXISTS users_suite_email_verification ON users;
 CREATE TRIGGER users_suite_email_verification BEFORE UPDATE OF email, mailbox_address, email_verified_at, email_verified_source ON users
 FOR EACH ROW EXECUTE FUNCTION users_suite_email_verification_check();`)
	return err
}
