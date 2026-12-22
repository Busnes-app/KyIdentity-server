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

// authorityVersionSQL is the account's authority version: its user_authority row, or 0.
const authorityVersionSQL = `COALESCE((SELECT a.version FROM user_authority a WHERE a.user_id=users.id), 0)`

// authorityMatchSQL compares the authority version of the users row in scope with a
// ProvenAuthority argument pair; an empty stamp checks nothing.
const authorityMatchSQL = `(?='' OR ('a' || CAST(` + authorityVersionSQL + ` AS TEXT))=?)`

// signInAgainTx reports whether a refused sign-in write failed only because the account's
// authority moved since the stamp was read.
func signInAgainTx(tx *sql.Tx, userID, stamp string) (bool, error) {
	if stamp == "" {
		return false, nil
	}
	var v int64
	if err := tx.QueryRow(`SELECT COALESCE((SELECT version FROM user_authority WHERE user_id=?), 0)`, userID).Scan(&v); err != nil {
		return false, err
	}
	return AuthorityStamp(v) != stamp, nil
}

// user_authority holds each account's authority version (no row is 0). It is its own table,
// not a users column: adding a column takes an exclusive lock on users, which a long
// reader would hold up and every sign-in would then queue behind. The triggers raise it in
// the transaction of every change of rights read live per request: the KyIdentity role,
// an administrative delegation, and the account holder of an org (old and new holder).
// They fire on every writer, an older replica's included. Each raises only accounts that
// still exist, so a delegation removed by its user's deletion writes nothing.
const userAuthorityTableSQL = `CREATE TABLE IF NOT EXISTS user_authority (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, version BIGINT NOT NULL)`

// raiseAuthoritySQL raises the authority of the existing accounts the predicate names.
func raiseAuthoritySQL(where string) string {
	return `INSERT INTO user_authority(user_id, version) SELECT id, 1 FROM users WHERE ` + where +
		` ON CONFLICT(user_id) DO UPDATE SET version=user_authority.version+1`
}

func migrateAuthorityVersion(tx *sql.Tx) error {
	_, err := tx.Exec(userAuthorityTableSQL + `;
CREATE TRIGGER IF NOT EXISTS users_authority_role AFTER UPDATE OF role ON users
 WHEN OLD.role IS NOT NEW.role BEGIN ` + raiseAuthoritySQL(`id=NEW.id`) + `; END;
CREATE TRIGGER IF NOT EXISTS admin_delegations_authority_insert AFTER INSERT ON admin_delegations BEGIN ` + raiseAuthoritySQL(`id=NEW.user_id`) + `; END;
CREATE TRIGGER IF NOT EXISTS admin_delegations_authority_delete AFTER DELETE ON admin_delegations BEGIN ` + raiseAuthoritySQL(`id=OLD.user_id`) + `; END;
CREATE TRIGGER IF NOT EXISTS orgs_authority_holder AFTER UPDATE OF account_holder_user_id ON orgs
 WHEN OLD.account_holder_user_id IS NOT NEW.account_holder_user_id BEGIN ` + raiseAuthoritySQL(`id IN (OLD.account_holder_user_id, NEW.account_holder_user_id)`) + `; END;`)
	return err
}

func migrateAuthorityVersionPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(userAuthorityTableSQL + `;
CREATE OR REPLACE FUNCTION users_authority_role() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 ` + raiseAuthoritySQL(`id=NEW.id`) + `; RETURN NULL; END $$;
CREATE TRIGGER users_authority_role AFTER UPDATE OF role ON users
 FOR EACH ROW WHEN (OLD.role IS DISTINCT FROM NEW.role) EXECUTE FUNCTION users_authority_role();
CREATE OR REPLACE FUNCTION admin_delegations_authority() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP = 'DELETE' THEN ` + raiseAuthoritySQL(`id=OLD.user_id`) + `;
 ELSE ` + raiseAuthoritySQL(`id=NEW.user_id`) + `; END IF;
 RETURN NULL; END $$;
CREATE TRIGGER admin_delegations_authority_insert AFTER INSERT ON admin_delegations
 FOR EACH ROW EXECUTE FUNCTION admin_delegations_authority();
CREATE TRIGGER admin_delegations_authority_delete AFTER DELETE ON admin_delegations
 FOR EACH ROW EXECUTE FUNCTION admin_delegations_authority();
CREATE OR REPLACE FUNCTION orgs_authority_holder() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 ` + raiseAuthoritySQL(`id IN (OLD.account_holder_user_id, NEW.account_holder_user_id)`) + `; RETURN NULL; END $$;
CREATE TRIGGER orgs_authority_holder AFTER UPDATE OF account_holder_user_id ON orgs
 FOR EACH ROW WHEN (OLD.account_holder_user_id IS DISTINCT FROM NEW.account_holder_user_id) EXECUTE FUNCTION orgs_authority_holder();`)
	return err
}
