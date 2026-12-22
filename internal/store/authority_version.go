package store

import (
	"database/sql"
	"errors"
	"strconv"
)

// ErrSignInAgain refuses a session or second-factor step whose sign-in read the account
// before a role, delegation or account-holder change: the person signs in again.
var ErrSignInAgain = errors.New("the account changed during sign-in")

// AuthorityStamp names an authority version, for ProvenAuthority.
func AuthorityStamp(version int64) string { return "a" + strconv.FormatInt(version, 10) }

// authorityMatchSQL compares users.authority_version with a ProvenAuthority argument
// pair; an empty stamp checks nothing.
const authorityMatchSQL = `(?='' OR ('a' || CAST(users.authority_version AS TEXT))=?)`

// signInAgainTx reports whether a refused sign-in write failed only because the account's
// authority moved since the stamp was read.
func signInAgainTx(tx *sql.Tx, userID, stamp string) (bool, error) {
	if stamp == "" {
		return false, nil
	}
	var v int64
	err := tx.QueryRow(`SELECT authority_version FROM users WHERE id=?`, userID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && AuthorityStamp(v) != stamp, err
}

// The triggers raise users.authority_version in the transaction of every change of
// rights read live per request: the KyIdentity role, an administrative delegation, and
// the account holder of an org (old and new holder). They fire on every writer, an older
// replica's included, so no path can change rights without moving the version.
const authorityTriggersSQLite = `
CREATE TRIGGER IF NOT EXISTS users_authority_role AFTER UPDATE OF role ON users
 WHEN OLD.role IS NOT NEW.role BEGIN
 UPDATE users SET authority_version=authority_version+1 WHERE id=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS admin_delegations_authority_insert AFTER INSERT ON admin_delegations BEGIN
 UPDATE users SET authority_version=authority_version+1 WHERE id=NEW.user_id; END;
CREATE TRIGGER IF NOT EXISTS admin_delegations_authority_delete AFTER DELETE ON admin_delegations BEGIN
 UPDATE users SET authority_version=authority_version+1 WHERE id=OLD.user_id; END;
CREATE TRIGGER IF NOT EXISTS orgs_authority_holder AFTER UPDATE OF account_holder_user_id ON orgs
 WHEN OLD.account_holder_user_id IS NOT NEW.account_holder_user_id BEGIN
 UPDATE users SET authority_version=authority_version+1 WHERE id IN (OLD.account_holder_user_id, NEW.account_holder_user_id); END;
`

func migrateAuthorityVersion(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('users') WHERE name='authority_version'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN authority_version BIGINT NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(authorityTriggersSQLite)
	return err
}

func migrateAuthorityVersionPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS authority_version BIGINT NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION users_authority_role() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 NEW.authority_version := OLD.authority_version + 1; RETURN NEW; END $$;
CREATE TRIGGER users_authority_role BEFORE UPDATE OF role ON users
 FOR EACH ROW WHEN (OLD.role IS DISTINCT FROM NEW.role) EXECUTE FUNCTION users_authority_role();
CREATE OR REPLACE FUNCTION admin_delegations_authority() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP = 'DELETE' THEN
  UPDATE users SET authority_version=authority_version+1 WHERE id=OLD.user_id; RETURN OLD;
 END IF;
 UPDATE users SET authority_version=authority_version+1 WHERE id=NEW.user_id; RETURN NEW; END $$;
CREATE TRIGGER admin_delegations_authority_insert AFTER INSERT ON admin_delegations
 FOR EACH ROW EXECUTE FUNCTION admin_delegations_authority();
CREATE TRIGGER admin_delegations_authority_delete AFTER DELETE ON admin_delegations
 FOR EACH ROW EXECUTE FUNCTION admin_delegations_authority();
CREATE OR REPLACE FUNCTION orgs_authority_holder() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 UPDATE users SET authority_version=authority_version+1 WHERE id IN (OLD.account_holder_user_id, NEW.account_holder_user_id);
 RETURN NEW; END $$;
CREATE TRIGGER orgs_authority_holder AFTER UPDATE OF account_holder_user_id ON orgs
 FOR EACH ROW WHEN (OLD.account_holder_user_id IS DISTINCT FROM NEW.account_holder_user_id) EXECUTE FUNCTION orgs_authority_holder();`)
	return err
}
