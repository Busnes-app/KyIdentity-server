package store

import "database/sql"

// A legacy emailed token has no trustworthy recorded destination. Expire it
// rather than guessing from today's primary. During a rolling upgrade, older
// issuers that omit the recipient fail closed; manual hand-over links still work.
func migrateAccountTokenRecipients(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('account_tokens') WHERE name='recipient'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE account_tokens ADD COLUMN recipient TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if err := expireUnboundEmailTokens(tx); err != nil {
		return err
	}
	_, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS account_tokens_recipient_insert
 BEFORE INSERT ON account_tokens WHEN NEW.delivery='email' AND NEW.recipient='' AND NEW.expires_at>CURRENT_TIMESTAMP
 BEGIN SELECT RAISE(ABORT,'emailed account token requires recipient'); END;
 CREATE TRIGGER IF NOT EXISTS account_tokens_recipient_update
 BEFORE UPDATE OF recipient ON account_tokens WHEN OLD.recipient IS NOT NEW.recipient
 BEGIN SELECT RAISE(ABORT,'account token recipient is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS users_account_tokens_expire
 AFTER UPDATE OF email,mailbox_address ON users
 WHEN lower(trim(OLD.email)) COLLATE BINARY <> lower(trim(NEW.email)) COLLATE BINARY
 OR OLD.mailbox_address COLLATE BINARY IS NOT NEW.mailbox_address COLLATE BINARY
 BEGIN
  UPDATE account_tokens SET expires_at=CURRENT_TIMESTAMP
  WHERE user_id=NEW.id AND delivery='email' AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP;
 END;`)
	return err
}

func expireUnboundEmailTokens(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE account_tokens SET expires_at=CURRENT_TIMESTAMP
 WHERE delivery='email' AND recipient='' AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP`)
	return err
}

func migrateAccountTokenRecipientsPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`ALTER TABLE account_tokens ADD COLUMN IF NOT EXISTS recipient TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := expireUnboundEmailTokens(tx); err != nil {
		return err
	}
	_, err := tx.Exec(`CREATE OR REPLACE FUNCTION account_tokens_recipient_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF TG_OP='UPDATE' THEN
   IF OLD.recipient IS DISTINCT FROM NEW.recipient THEN
    RAISE EXCEPTION 'account token recipient is immutable'; END IF;
  ELSIF NEW.delivery='email' AND NEW.recipient='' AND NEW.expires_at>CURRENT_TIMESTAMP THEN
   RAISE EXCEPTION 'emailed account token requires recipient';
  END IF;
  RETURN NEW;
 END $$;
 DROP TRIGGER IF EXISTS account_tokens_recipient_insert ON account_tokens;
 CREATE TRIGGER account_tokens_recipient_insert BEFORE INSERT ON account_tokens
 FOR EACH ROW EXECUTE FUNCTION account_tokens_recipient_check();
 DROP TRIGGER IF EXISTS account_tokens_recipient_update ON account_tokens;
 CREATE TRIGGER account_tokens_recipient_update BEFORE UPDATE OF recipient ON account_tokens
 FOR EACH ROW EXECUTE FUNCTION account_tokens_recipient_check();
 CREATE OR REPLACE FUNCTION users_account_tokens_expire_check() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF lower(trim(OLD.email::text) COLLATE "C") IS DISTINCT FROM lower(trim(NEW.email::text) COLLATE "C")
   OR OLD.mailbox_address::text COLLATE "C" IS DISTINCT FROM NEW.mailbox_address::text COLLATE "C" THEN
   UPDATE account_tokens SET expires_at=CURRENT_TIMESTAMP
   WHERE user_id=NEW.id AND delivery='email' AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP;
  END IF;
  RETURN NEW;
 END $$;
 DROP TRIGGER IF EXISTS users_account_tokens_expire ON users;
 CREATE TRIGGER users_account_tokens_expire AFTER UPDATE OF email,mailbox_address ON users
 FOR EACH ROW EXECUTE FUNCTION users_account_tokens_expire_check();`)
	return err
}
