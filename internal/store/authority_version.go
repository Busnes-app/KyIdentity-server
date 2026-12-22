package store

import (
	"database/sql"
	"errors"
	"log"
	"sort"
	"strconv"
	"time"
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

// user_authority holds each account's authority version (no row is 0) and ended, the
// version up to which the account's sign-ins have been ended. It is its own table, not a
// users column: adding a column takes an exclusive lock on users, which a long reader would
// hold up and every sign-in would then queue behind. The triggers raise version in the
// transaction of every change of rights read live per request: the KyIdentity role, an
// administrative delegation, and the account holder of an org (old and new holder). They
// fire on every writer, an older replica's included, but only this version's code ends the
// sign-ins and sets ended in the same transaction (endRaisedAuthorityTx). Where the two
// differ an older replica made the change; EndRaisedAuthority (start and the minute tick)
// ends those sign-ins. Each trigger raises only accounts that still exist, so a delegation
// removed by its user's deletion writes nothing.
const userAuthorityTableSQL = `CREATE TABLE IF NOT EXISTS user_authority (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, version BIGINT NOT NULL, ended BIGINT NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS user_authority_unended ON user_authority(user_id) WHERE ended<>version;
CREATE TABLE IF NOT EXISTS session_authority (
 session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, version BIGINT NOT NULL)`

// sessionAuthoritySQL: session s was opened under its user's current authority version.
// session_authority records the version with every session this version creates. A session
// without a row (opened before the upgrade, or by an older replica during one) counts as
// version 0, the version every account has when migration 59 adds user_authority: the
// upgrade ends no session, and once an account's rights change, by any replica, its older
// sessions are refused at once instead of carrying the new rights until EndRaisedAuthority.
func sessionAuthoritySQL(s string) string {
	return `COALESCE((SELECT sa.version FROM session_authority sa WHERE sa.session_id=` + s + `.id),0)=COALESCE((SELECT ua.version FROM user_authority ua WHERE ua.user_id=` + s + `.user_id),0)`
}

// recordSessionAuthorityTx records the authority version session id was opened under: the
// account's current one (CreateSessionForInteraction has just checked it against the
// sign-in's stamp), or for a workstation session the version of the browser session that
// approved it (source), so a stale approval yields a session no check accepts.
func recordSessionAuthorityTx(tx *sql.Tx, id, userID, source string) error {
	version := `COALESCE((SELECT version FROM user_authority WHERE user_id=?),0)`
	arg := userID
	if source != "" {
		version, arg = `COALESCE((SELECT version FROM session_authority WHERE session_id=?),0)`, source
	}
	_, err := tx.Exec(`INSERT INTO session_authority(session_id, version) SELECT ?, `+version+`
 ON CONFLICT(session_id) DO UPDATE SET version=excluded.version`, id, arg)
	return err
}

// signInAuthorityPostgresSQL adds the authority stamp a multi-step sign-in reads with its
// first step to the handle each later step finds: the OPAQUE login state, the second-factor
// token and the hosted passkey challenge. An empty stamp (an older replica's handle, or none
// read) checks nothing. migrateAuthorityVersion adds the same columns on SQLite.
const signInAuthorityPostgresSQL = `ALTER TABLE opaque_logins ADD COLUMN IF NOT EXISTS authority TEXT NOT NULL DEFAULT '';
ALTER TABLE mfa_tokens ADD COLUMN IF NOT EXISTS proven_authority TEXT NOT NULL DEFAULT '';
ALTER TABLE webauthn_challenges ADD COLUMN IF NOT EXISTS authority TEXT NOT NULL DEFAULT ''`

// raiseAuthoritySQL raises the authority of the existing accounts the predicate names.
func raiseAuthoritySQL(where string) string {
	return `INSERT INTO user_authority(user_id, version) SELECT id, 1 FROM users WHERE ` + where +
		` ON CONFLICT(user_id) DO UPDATE SET version=user_authority.version+1`
}

func migrateAuthorityVersion(tx *sql.Tx) error {
	// SQLite has no ADD COLUMN IF NOT EXISTS, and tests re-run migrations on a database
	// that already has them.
	for _, c := range [][2]string{{"opaque_logins", "authority"}, {"mfa_tokens", "proven_authority"}, {"webauthn_challenges", "authority"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
	}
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
` + signInAuthorityPostgresSQL + `;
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

// endRaisedAuthorityTx ends what every account whose authority version moved past ended
// was proven under an older version: sessions (back-channel logout, their tokens, codes and
// grants with them) recorded under another version or none (sessionAuthoritySQL), and
// pending second-factor steps stamped with another; then it sets ended. A sign-in completed
// since the change carries the current version and stays. The claim is one UPDATE, so two
// passes at once (replicas, or a pass beside a change) take each account once: the second
// waits on the row and then finds it ended. Every change of rights this version makes ends
// the account's access itself and calls this to mark it; EndRaisedAuthority runs it for the
// changes an older replica made. It reports the accounts it took.
func endRaisedAuthorityTx(tx *sql.Tx, now time.Time) ([]string, error) {
	rows, err := tx.Query(`UPDATE user_authority SET ended=version WHERE ended<>version RETURNING user_id, version`)
	if err != nil {
		return nil, err
	}
	raised := map[string]int64{}
	for rows.Next() {
		var id string
		var v int64
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return nil, err
		}
		raised[id] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(raised))
	for id := range raised {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, err := revokeSessionsTx(tx, now, `user_id=? AND COALESCE((SELECT sa.version FROM session_authority sa WHERE sa.session_id=sessions.id),0)<>?`, id, raised[id]); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE mfa_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL AND proven_authority<>?`, now, id, AuthorityStamp(raised[id])); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// EndRaisedAuthority ends the sign-ins of accounts whose rights an older replica changed
// without ending them (a rolling update): the triggers raised their version, and nothing
// set ended. It runs at start and on the minute tick, on every replica, with no lease
// (endRaisedAuthorityTx claims each account once). It reports how many it ended.
func (p *PlatformStore) EndRaisedAuthority(now time.Time) (int, error) {
	var ended []string
	err := p.s.auditedTx(nil, func(tx *sql.Tx) error {
		var err error
		ended, err = endRaisedAuthorityTx(tx, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	for _, id := range ended {
		log.Printf(`{"level":"INFO","component":"authority","event":"sign_ins_ended","userId":%q}`, id)
	}
	return len(ended), nil
}
