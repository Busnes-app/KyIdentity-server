package store

import (
	"database/sql"
	"net/http"
	"time"
)

// An app that answers 503 is there and asks for time, so its creates and updates wait without
// spending an attempt, and the connector gets them more slowly for a while. Removals and MFA resets
// keep their own schedule and are never held back, and neither is a create or update that a reset
// waits behind.
const (
	// busyLimit is how long a create or update may wait for a busy app. From then on, its 503
	// answers count like every other failure.
	busyLimit = 30 * time.Minute
	// busySilence is how long a connector may only answer busy, without one delivery, before that
	// is an outage. evaluateOutages then waits outageOpensAfter, so it is mailed in about five minutes.
	busySilence = 2 * time.Minute
	// busySlowFor is how long after the end of its last hold a connector gets one create or update at a time.
	busySlowFor     = 5 * time.Minute
	busyHoldDefault = 10 * time.Second
	busyHoldMin     = 5 * time.Second
	busyHoldMax     = time.Minute
	// busyEventMax bounds the growing wait of one event, unless the app asks for more.
	busyEventMax = 5 * time.Minute
)

// busyColumns: busy_since is when the app first answered busy to the event or to one it replaced, busy_until when the
// connector's hold ends. failing_since and failing_seen are the start and the last sight of an
// outage, for evaluateOutages.
var busyColumns = [][3]string{
	{"account_sync_events", "busy_since", "DATETIME"},
	{"paired_systems", "busy_until", "DATETIME"},
	{"paired_systems", "failing_since", "DATETIME"},
	{"paired_systems", "failing_seen", "DATETIME"},
}

func migrateBusyReceivers(tx *sql.Tx) error {
	for _, c := range busyColumns {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('`+c[0]+`') WHERE name=?`, c[1]).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
	}
	return nil
}

func migrateBusyReceiversPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	for _, c := range busyColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` TIMESTAMPTZ`); err != nil {
			return err
		}
	}
	return nil
}

// busyAnswer reports whether the receiver answered that it is busy and takes the event later.
func busyAnswer(ans DeliveryAnswer) bool {
	return ans.HTTPStatus == http.StatusServiceUnavailable && !PermanentRefusal(ans.HTTPStatus, ans.ErrorCode, ans.Body)
}

func busyHold(retryAfter time.Duration) time.Duration {
	if retryAfter <= 0 {
		return busyHoldDefault
	}
	return min(max(retryAfter, busyHoldMin), busyHoldMax)
}

// resetBehindSQL is true of an account_sync_events row that an MFA reset of the same person waits behind.
const resetBehindSQL = `EXISTS(SELECT 1 FROM account_sync_events z WHERE z.system_id=account_sync_events.system_id AND z.user_id=account_sync_events.user_id AND z.event_type='user.mfa_reset' AND z.status='pending' AND z.rowid>account_sync_events.rowid)`

// createOrUpdateSQL is true of an account_sync_events row that is neither a removal nor a reset.
func (s *Store) createOrUpdateSQL() string {
	return `(event_type IN ('user.created','user.updated','group.updated') AND NOT ` + s.removalSQL() + `)`
}

// mayWaitSQL is true of an account_sync_events row that a busy app holds back.
func (s *Store) mayWaitSQL() string {
	return `(` + s.createOrUpdateSQL() + ` AND NOT ` + resetBehindSQL + `)`
}

// slowedSQL is true of an account_sync_events row that waits for its turn in slowTurnSQL.
// Argument: now-busySlowFor.
func (s *Store) slowedSQL() string {
	return `(EXISTS(SELECT 1 FROM paired_systems b WHERE b.id=account_sync_events.system_id AND b.busy_until>?) AND ` + s.mayWaitSQL() + `)`
}

// slowTurnSQL is true of the creates and updates of a connector that was busy lately, once its
// hold has ended and none of them is under way. A claim takes one per connector.
// Arguments: now-busySlowFor, now, now.
func (s *Store) slowTurnSQL() string {
	return `(system_id IN (SELECT b.id FROM paired_systems b WHERE b.busy_until>? AND b.busy_until<=?) AND ` + s.mayWaitSQL() + `
 AND NOT EXISTS(SELECT 1 FROM (SELECT system_id AS busy_system FROM account_sync_events WHERE lease_until>? AND ` + s.createOrUpdateSQL() + `) o WHERE o.busy_system=account_sync_events.system_id))`
}

// waitForBusyTx decides, under the write lock, whether an event the app was too busy for waits
// without spending the attempt, and until when.
func (s *Store) waitForBusyTx(tx *sql.Tx, eventID string, retryAfter time.Duration, now time.Time) (bool, time.Time, error) {
	var may bool
	var since sql.NullTime
	err := tx.QueryRow(`SELECT `+s.mayWaitSQL()+`,busy_since FROM account_sync_events WHERE id=?`, eventID).Scan(&may, &since)
	if err != nil || !may {
		return false, now, err
	}
	var waited time.Duration
	if since.Valid {
		waited = now.Sub(since.Time)
	}
	if waited >= busyLimit {
		return false, now, nil
	}
	wait := max(busyHold(retryAfter), min(waited, busyEventMax), retryAfter)
	return true, now.Add(min(wait, busyLimit-waited)), nil
}

// soonForResetTx is when a create or update is sent again that the app was too busy for: next, but
// within busyHoldMax if an MFA reset queued during the attempt waits behind it.
func (s *Store) soonForResetTx(tx *sql.Tx, eventID string, next *time.Time, now time.Time) (*time.Time, error) {
	soon := now.Add(busyHoldMax)
	if next == nil || !next.After(soon) {
		return next, nil
	}
	var holds bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_sync_events WHERE id=? AND `+s.createOrUpdateSQL()+` AND `+resetBehindSQL+`)`, eventID).Scan(&holds); err != nil || !holds {
		return next, err
	}
	return &soon, nil
}

// busySinceTx returns, by person or group, since when a busy app has kept their unsent creates and
// updates waiting. where and arg select them by user_id.
func busySinceTx(tx *sql.Tx, system, where string, arg any) (map[string]time.Time, error) {
	rows, err := tx.Query(`SELECT user_id,busy_since FROM account_sync_events WHERE system_id=? AND `+where+` AND busy_since IS NOT NULL AND `+unsentSQL, system, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var since time.Time
		if err := rows.Scan(&id, &since); err != nil {
			return nil, err
		}
		if first, ok := out[id]; !ok || since.Before(first) {
			out[id] = since
		}
	}
	return out, rows.Err()
}

// keepBusySinceTx gives a create or update the waiting time of the ones it replaced, so that
// frequent changes neither renew the wait nor hide an app that accepts nothing. A removal has a
// schedule of its own. One by one: only what a busy app has refused has a time.
func keepBusySinceTx(tx *sql.Tx, since map[string]time.Time, queued []queuedState) error {
	for _, q := range queued {
		at, ok := since[q.Resource]
		if !ok || !q.Active {
			continue
		}
		if _, err := tx.Exec(`UPDATE account_sync_events SET busy_since=? WHERE id=?`, at, q.Event); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseIfBusy hands a claimed event back unsent, without spending an attempt, when its connector
// has just answered busy and the event is one that waits for that.
func (s *Store) ReleaseIfBusy(ev AccountSyncEvent) (bool, error) {
	now := time.Now().UTC()
	r, err := s.db.Exec(`UPDATE account_sync_events SET lease_until=NULL,claim_token='',updated_at=? WHERE id=? AND claim_token=? AND claim_token<>'' AND status='pending'
 AND NOT EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=account_sync_events.id)
 AND EXISTS(SELECT 1 FROM paired_systems b WHERE b.id=account_sync_events.system_id AND b.busy_until>?) AND `+s.mayWaitSQL(), now, ev.ID, ev.ClaimToken, now)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}
