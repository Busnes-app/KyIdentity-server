package store

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
)

const (
	// logoutRepeatFirst and logoutRepeatSecond are how old a delivered logout is when it is
	// repeated, and logoutRepeatUntil when it no longer is.
	logoutRepeatFirst  = 12 * time.Hour
	logoutRepeatSecond = 36 * time.Hour
	logoutRepeatUntil  = 48 * time.Hour
	// logoutRepeatRetry is how long a repeat that wasn't confirmed waits: less than the hour
	// between two runs. Within it no other server sends the same one.
	logoutRepeatRetry = 50 * time.Minute
)

// logoutLeasedIndex finds the clients that have a request under way or a paused queue.
const logoutLeasedIndex = `idx_logout_deliveries_leased ON logout_deliveries(client_id) WHERE lease_until IS NOT NULL`

// migrateLogoutRepeats adds how many repeats of a logout were confirmed, and when the last one was
// tried. Both stay NULL until the first; see logoutRepeatsSQL for what they count.
func migrateLogoutRepeats(tx *sql.Tx) error {
	for _, c := range [][2]string{{"repeats", "INTEGER"}, {"repeat_tried_at", "DATETIME"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('logout_deliveries') WHERE name=?`, c[0]).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE logout_deliveries ADD COLUMN ` + c[0] + ` ` + c[1]); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`CREATE INDEX IF NOT EXISTS ` + logoutLeasedIndex)
	return err
}

// migrateLogoutRepeatsPostgres leaves the index to pgOnlineIndexes.
func migrateLogoutRepeatsPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE logout_deliveries ADD COLUMN IF NOT EXISTS repeats BIGINT, ADD COLUMN IF NOT EXISTS repeat_tried_at TIMESTAMPTZ`)
	return err
}

// logoutRepeatsSQL is how many repeats of this logout were confirmed. One that got another cause
// (settleLogoutReasonSQL) is a new logout with a new created_at, so what was counted before
// doesn't count.
const logoutRepeatsSQL = `(CASE WHEN repeat_tried_at>created_at THEN COALESCE(repeats,0) ELSE 0 END)`

// logoutRepeatTrueSQL holds for a delivered logout that is still true as it was sent: it names
// one login, which is over here too, nothing stronger or newer is known of it, and the person
// still has access of their own (else the reason would be wrong).
var logoutRepeatTrueSQL = `status='delivered' AND reason='` + LogoutSignInAgain + `' AND sid<>'' AND ` + loginSIDSQL + ` AND ` + logoutClientOnSQL + `
 AND NOT EXISTS(SELECT 1 FROM oidc_client_sessions l WHERE l.sid=logout_deliveries.sid)
 AND NOT EXISTS(SELECT 1 FROM app_session_links l WHERE l.sid=logout_deliveries.sid)
 AND NOT EXISTS(SELECT 1 FROM logout_deliveries o WHERE o.client_id=logout_deliveries.client_id AND o.sid=logout_deliveries.sid AND o.id<>logout_deliveries.id
  AND (o.reason IN ('','` + LogoutAccessRevoked + `') OR o.created_at>logout_deliveries.created_at))
 AND ` + ownAppAccessSQL("logout_deliveries.user_id", "logout_deliveries.client_id")

// logoutRepeatDueSQL holds for one to send again now, in case the app lost it. Arguments:
// logoutRepeatArgs.
var logoutRepeatDueSQL = `client_id=? AND next_attempt_at>? AND created_at>?
 AND ((` + logoutRepeatsSQL + `=0 AND created_at<=?) OR (` + logoutRepeatsSQL + `=1 AND created_at<=?))
 AND (repeat_tried_at IS NULL OR repeat_tried_at<=?) AND (lease_until IS NULL OR lease_until<=?) AND ` + logoutRepeatTrueSQL

func logoutRepeatArgs(clientID string, now time.Time) []any {
	oldest := now.Add(-logoutRepeatUntil)
	return []any{clientID, oldest, oldest, now.Add(-logoutRepeatFirst), now.Add(-logoutRepeatSecond), now.Add(-logoutRepeatRetry), now}
}

// logoutClientBusySQL holds while the client has a request under way, a paused queue or an ordinary
// logout that is due: a repeat waits for all of them. Arguments: client, now, client, now, now-logoutUpdateWait.
const logoutClientBusySQL = `(EXISTS(SELECT 1 FROM logout_deliveries WHERE client_id=? AND lease_until>?)
 OR EXISTS(SELECT 1 FROM logout_deliveries WHERE client_id=? AND status='queued' AND next_attempt_at<=? AND ` + logoutClientOnSQL + ` AND NOT ` + logoutWaitsSQL + `))`

// ClaimLogoutRepeat leases a logout that clientID confirmed and that is sent once more, at most
// twice in logoutRepeatUntil: a receiver restored from a backup has forgotten it. nil and busy say
// to ask again a little later, nil alone that there is none. The row stays delivered, with its
// reason and times, so nothing that reads the queue sees a repeat. It takes the client's one
// place, and any number of servers may ask at once.
func (p *PlatformStore) ClaimLogoutRepeat(clientID string, lease time.Duration) (d *LogoutDelivery, busy bool, err error) {
	s := p.s
	now, err := s.logoutClock()
	if err != nil {
		return nil, false, err
	}
	due := logoutRepeatArgs(clientID, now)
	taken := []any{clientID, now, clientID, now, now.Add(-logoutUpdateWait)}
	if work, err := s.hasWork(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE `+logoutRepeatDueSQL+`)`, due...); err != nil || !work {
		return nil, false, err
	}
	if busy, err := s.hasWork(`SELECT `+logoutClientBusySQL, taken...); err != nil || busy {
		return nil, busy, err
	}
	tx, err := s.db.BeginTx(logoutScope, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	token := uuid.NewString()
	args := append([]any{token, now.Add(lease), now}, due...)
	args = append(append(args, due...), taken...)
	res, err := tx.Exec(`UPDATE logout_deliveries SET claim_token=?, lease_until=?, repeats=`+logoutRepeatsSQL+`, repeat_tried_at=?
 WHERE id=(SELECT id FROM logout_deliveries WHERE `+logoutRepeatDueSQL+` ORDER BY next_attempt_at LIMIT 1`+s.skipLockedSQL()+`)
 AND `+logoutRepeatDueSQL+` AND NOT `+logoutClientBusySQL, args...)
	if err != nil {
		return nil, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return nil, true, err // somebody else took it, or is changing it
	}
	d, err = scanLogoutDelivery(tx.QueryRow(`SELECT `+logoutDeliveryColumns+` FROM logout_deliveries d LEFT JOIN oauth_clients c ON c.id=d.client_id WHERE d.claim_token=?`, token))
	if err != nil {
		return nil, false, err
	}
	return d, false, tx.Commit()
}

// LogoutRepeatHolds says whether a claimed repeat may still go out, asked directly before it is
// sent: not if a stronger cause was recorded since, or if it isn't true any more. A cause recorded
// later than this can't overtake it: the repeat holds the app's one place, so that logout is sent
// after it.
func (p *PlatformStore) LogoutRepeatHolds(d *LogoutDelivery) (bool, error) {
	now, err := p.s.logoutClock() // the lease's own: this server's may be ahead by more than the lease
	if err != nil {
		return false, err
	}
	return p.s.hasWork(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE id=? AND claim_token=? AND claim_token<>'' AND lease_until>? AND `+logoutRepeatTrueSQL+`)`,
		d.ID, d.ClaimToken, now)
}

// FinishLogoutRepeat records a repeat's outcome. One that the app didn't confirm is due again after
// logoutRepeatRetry. A logout that got a stronger cause meanwhile is due as that left it, and
// starts its count anew (logoutRepeatsSQL).
func (p *PlatformStore) FinishLogoutRepeat(d *LogoutDelivery, confirmed bool) error {
	count := ``
	if confirmed {
		count = `repeats=COALESCE(repeats,0)+1, `
	}
	_, err := p.s.db.ExecContext(logoutScope, `UPDATE logout_deliveries SET `+count+`claim_token='', lease_until=NULL WHERE id=? AND claim_token=? AND claim_token<>''`, d.ID, d.ClaimToken)
	return err
}
