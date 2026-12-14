package store

import "database/sql"

// Older installers insert an existing independent timestamp without the new
// source column. Normalize it like an older emailed timestamp UPDATE. A source
// without a timestamp is never evidence and is cleared on either backend.
func migrateEmailVerificationInserts(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS users_email_verification_insert
 AFTER INSERT ON users
 WHEN (NEW.email_verified_at IS NOT NULL AND NEW.email_verified_source='')
 OR (NEW.email_verified_at IS NULL AND NEW.email_verified_source<>'')
 BEGIN
  UPDATE users SET email_verified_source=CASE WHEN email_verified_at IS NULL THEN '' ELSE 'email' END
  WHERE org_id=NEW.org_id AND id=NEW.id;
 END;`)
	return err
}

func migrateEmailVerificationInsertsPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE OR REPLACE FUNCTION users_email_verification_insert_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.email_verified_at IS NULL THEN NEW.email_verified_source := '';
  ELSIF NEW.email_verified_source='' THEN NEW.email_verified_source := 'email'; END IF;
  RETURN NEW;
 END $$;
 DROP TRIGGER IF EXISTS users_email_verification_insert ON users;
 CREATE TRIGGER users_email_verification_insert BEFORE INSERT ON users
 FOR EACH ROW EXECUTE FUNCTION users_email_verification_insert_check();`)
	return err
}
