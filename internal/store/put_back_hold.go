package store

import (
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/Busnes-app/ky-primitives/scim"
)

// users.restore_hold marks a closed account that PutBackRecords added after a restore, with the
// restore it came from (RestoreGenerationSetting). Until staff let the person in again, delete the
// account or it is erased, the apps hear that the restore closed it (LogoutOrgNotActive), never
// that the person's own access ended, so no device erases what it holds. The mark gives no access.

const putBackHoldEndsSQL = `NEW.restore_hold<>'' AND (NEW.status='active' OR NEW.deleted_at IS NOT NULL)`

// putBackOwnAccessViewSQL is heldOwnAppAccessViewSQL, with every app for a marked account.
func putBackOwnAccessViewSQL() string {
	return heldOwnAppAccessViewSQL() + ` OR EXISTS(SELECT 1 FROM users h WHERE h.id=f.user_id AND h.restore_hold<>'')`
}

func migratePutBackHold(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='restore_hold'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN restore_hold TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`DROP VIEW IF EXISTS own_app_access; ` + putBackOwnAccessViewSQL() + `;
CREATE TRIGGER IF NOT EXISTS users_restore_hold_ends AFTER UPDATE ON users FOR EACH ROW WHEN ` + putBackHoldEndsSQL + `
 BEGIN UPDATE users SET restore_hold='' WHERE org_id=NEW.org_id AND id=NEW.id; END;`)
	return err
}

func migratePutBackHoldPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS restore_hold TEXT NOT NULL DEFAULT '';
DROP VIEW IF EXISTS own_app_access; ` + putBackOwnAccessViewSQL() + `;
CREATE OR REPLACE FUNCTION users_restore_hold_ends() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF ` + putBackHoldEndsSQL + ` THEN NEW.restore_hold := ''; END IF;
 RETURN NEW; END $$;
DROP TRIGGER IF EXISTS users_restore_hold_ends ON users;
CREATE TRIGGER users_restore_hold_ends BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION users_restore_hold_ends();`)
	return err
}

// putBackTx returns which of users carry the mark.
func putBackTx(tx *sql.Tx, users []string) (map[string]bool, error) {
	theirs, ids := inListSQL(`id`, users)
	return idSet(tx.Query(`SELECT id FROM users WHERE restore_hold<>'' AND `+theirs, ids))
}

// putBackPayload closes an account in an app and says nothing else about it. A user name, even an
// empty one, would replace the app's own.
func putBackPayload(id string) ([]byte, error) {
	return json.Marshal(map[string]any{"schemas": []string{scim.UserSchema}, "id": id, "externalId": id, "active": false})
}

// saysOnlyClosed is whether profile is a putBackPayload, with or without the ky_ fields added on
// the way. Anything else in it, such as the role of an old queued profile, may be out of date.
func saysOnlyClosed(profile map[string]json.RawMessage) bool {
	for name := range profile {
		switch name {
		case "schemas", "id", "externalId", "active":
		default:
			if !strings.HasPrefix(name, "ky_") {
				return false
			}
		}
	}
	return string(profile["active"]) == "false"
}
