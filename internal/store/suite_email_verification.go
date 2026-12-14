package store

import "database/sql"

// Enforce revocation even when an older replica writes the row. Primary edits
// always invalidate proof; a binding move conservatively invalidates proof when
// the primary no longer matches. An unchanged external primary/binding retains proof.
// SQLite lower is ASCII-only. PostgreSQL uses text under C collation rather than
// citext or locale-dependent Unicode folding. SQL conservatively revokes on IDNA
// spelling changes; only the application normalizer may grant proof.
func migrateSuiteEmailVerification(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS users_suite_email_verification
 AFTER UPDATE OF email, mailbox_address ON users
 WHEN NEW.email_verified_at IS NOT NULL AND (
  lower(trim(OLD.email)) COLLATE BINARY <> lower(trim(NEW.email)) COLLATE BINARY
  OR (OLD.mailbox_address IS NOT NULL
   AND OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
   AND lower(trim(NEW.email)) COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY)
 ) BEGIN
  UPDATE users SET email_verified_at=NULL WHERE org_id=NEW.org_id AND id=NEW.id;
 END;`)
	return err
}

func migrateSuiteEmailVerificationPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE OR REPLACE FUNCTION users_suite_email_verification_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.email_verified_at IS NOT NULL AND (
   lower(trim(OLD.email::text) COLLATE "C") IS DISTINCT FROM lower(trim(NEW.email::text) COLLATE "C")
   OR (OLD.mailbox_address IS NOT NULL
    AND OLD.mailbox_address::text COLLATE "C" IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C"
    AND lower(trim(NEW.email::text) COLLATE "C") IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C")
  ) THEN NEW.email_verified_at := NULL; END IF;
  RETURN NEW;
 END $$;
 DROP TRIGGER IF EXISTS users_suite_email_verification ON users;
 CREATE TRIGGER users_suite_email_verification BEFORE UPDATE OF email, mailbox_address ON users
 FOR EACH ROW EXECUTE FUNCTION users_suite_email_verification_check();`)
	return err
}
