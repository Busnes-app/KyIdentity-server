package store

import (
	"database/sql"
	"time"
)

// endEveryoneTx queues, for each user that where names (u is the user), one logout at every app
// that ever took logouts. It names no login (personLogoutSQL), so an app ends whatever that person
// has there: also a sign-in made after the backup, which nothing here knows of. The reason is
// always LogoutSignInAgain: a restore takes nobody's access away, and what this server doesn't
// know may not cost anybody what a phone holds. mark is true only when no other server can be
// using the database (restoredLogout).
//
// An app ends what began before it is told, not before the restore. So traffic should wait until
// these are delivered: who signed in again before that has to do it once more.
func endEveryoneTx(tx *sql.Tx, now time.Time, mark bool, where string, args ...any) (int64, error) {
	session := ""
	if mark {
		session = restoredLogout
	}
	res, err := tx.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, reason, session_id, status, attempts, next_attempt_at, created_at, updated_at)
 SELECT u.org_id, lower(hex(randomblob(16))), c.id, u.id, '', '`+LogoutSignInAgain+`', '`+session+`', 'queued', 0, ?, ?, ?
 FROM users u CROSS JOIN oauth_clients c WHERE c.had_logout_receiver AND `+where, append([]any{now, now, now}, args...)...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// restoreLogoutsTx is endEveryoneTx for everybody, in place of what an earlier restore queued.
func restoreLogoutsTx(tx *sql.Tx, now time.Time, mark bool) (int64, error) {
	if _, err := tx.Exec(`DELETE FROM logout_deliveries WHERE ` + personLogoutSQL); err != nil {
		return 0, err
	}
	return endEveryoneTx(tx, now, mark, `1=1`)
}
