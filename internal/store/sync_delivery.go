package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// No event/user foreign key: deleting a user replaces its outbox rows, but must
// not discard the fence protecting the subsequent remote deactivation. Events left by
// connectors deleted before DeletePairedSystem removed them are dropped on every start.
func (s *Store) migrateSyncDelivery() error {
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('account_sync_events') WHERE name='claim_token'`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err := s.db.Exec(`ALTER TABLE account_sync_events ADD COLUMN claim_token TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS sync_delivery_attempts (
 system_id TEXT NOT NULL, user_id TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
 event_id TEXT NOT NULL, event_type TEXT NOT NULL, started_at DATETIME NOT NULL,
 recover_after DATETIME NOT NULL, PRIMARY KEY(system_id,user_id));
 CREATE INDEX IF NOT EXISTS sync_resource_queue ON account_sync_events(system_id,user_id,status);
 CREATE TRIGGER IF NOT EXISTS delete_sync_delivery_system AFTER DELETE ON paired_systems
 BEGIN DELETE FROM sync_delivery_attempts WHERE system_id=OLD.id; END;`)
	if err != nil {
		return err
	}
	return s.reconcileSyncEvents(false)
}

// RefusedDeliveryReconciledSetting marks that legacy refused_at markers left by older
// catch-all 4xx builds have been reclassified once under PermanentRefusal.
const RefusedDeliveryReconciledSetting = "refused_delivery_reconciled"

// reconcileSyncEvents runs on every start (reconcileOnStart): it drops events whose
// connector is gone, runs the one-time reclassification of legacy refused_at markers
// under PermanentRefusal, and fails exhausted legacy pending rows.
func (s *Store) reconcileSyncEvents(withRefused bool) error {
	if _, err := s.db.Exec(`DELETE FROM account_sync_events WHERE NOT EXISTS(SELECT 1 FROM paired_systems p WHERE p.id=account_sync_events.system_id)`); err != nil {
		return err
	}
	if withRefused {
		// Reclassify legacy refused_at rows from older catch-all 4xx builds once per
		// database (also re-runs on a pre-upgrade backup restore, whose system_settings
		// lacks the marker). Subsequent restarts trust the permanent classification
		// recorded by FinishSyncDeliveryAnswer, so SCIM 409 uniqueness / 401 revoked_token
		// refusals (whose bodies are never persisted) survive restarts at any attempt count.
		var done bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=?)`, RefusedDeliveryReconciledSetting).Scan(&done); err != nil {
			return err
		}
		if !done {
			tx, err := s.db.Begin()
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=?)`, RefusedDeliveryReconciledSetting).Scan(&done); err != nil {
				return err
			}
			if done {
				_ = tx.Rollback()
			} else {
				rows, err := tx.Query(`SELECT id, status, COALESCE(last_http_status,0), last_error_body FROM account_sync_events WHERE status IN ('pending','failed') AND refused_at IS NOT NULL AND attempts>0`)
				if err != nil {
					return err
				}
				var failIDs, clearIDs []string
				for rows.Next() {
					var id, status, body string
					var httpStatus int
					if err := rows.Scan(&id, &status, &httpStatus, &body); err != nil {
						rows.Close()
						return err
					}
					if PermanentRefusal(httpStatus, "", body) {
						if status == "pending" {
							failIDs = append(failIDs, id)
						}
					} else {
						clearIDs = append(clearIDs, id)
					}
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					return err
				}
				for _, id := range failIDs {
					if _, err := tx.Exec(`UPDATE account_sync_events SET status='failed', next_attempt_at=NULL WHERE id=?`, id); err != nil {
						return err
					}
				}
				for _, id := range clearIDs {
					if _, err := tx.Exec(`UPDATE account_sync_events SET refused_at=NULL WHERE id=?`, id); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(`INSERT INTO system_settings(key, value, updated_at) VALUES(?, '1', CURRENT_TIMESTAMP) ON CONFLICT(key) DO NOTHING`, RefusedDeliveryReconciledSetting); err != nil {
					return err
				}
				if err := tx.Commit(); err != nil {
					return err
				}
			}
		}
	}
	// Older versions left some exhausted work pending; pending now always means deliverable.
	_, err := s.db.Exec(`UPDATE account_sync_events SET status='failed' WHERE status='pending' AND attempts>=? AND event_type<>'user.mfa_reset' AND NOT `+s.removalSQL(), SyncAttemptBudget)
	return err
}

// removalSQL is AccountSyncEvent.Removal for an account_sync_events row: a deletion, or
// an update whose payload says "active": false (or 0). It is never NULL, so it can be negated.
func (s *Store) removalSQL() string {
	if s.postgres {
		return `(event_type IN ('user.deleted','user.erased','group.deleted') OR (event_type='user.updated'
 AND COALESCE(CASE WHEN payload_json IS JSON THEN payload_json::jsonb->'active' END IN ('false'::jsonb,'0'::jsonb),FALSE)))`
	}
	return `(event_type IN ('user.deleted','user.erased','group.deleted') OR (event_type='user.updated'
 AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.active') END IS 0))`
}

// firstOfItsPersonSQL is true of an event of account_sync_events, as alias, that waits behind nothing
// of its own person: no attempt is under way and nothing older is undelivered.
func firstOfItsPersonSQL(alias string) string {
	return strings.ReplaceAll(`NOT EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.system_id=@.system_id AND a.user_id=@.user_id)
 AND NOT EXISTS(SELECT 1 FROM account_sync_events older WHERE older.system_id=@.system_id AND older.user_id=@.user_id
  AND (older.status='pending' OR (older.status='failed' AND older.event_type='user.mfa_reset' AND older.refused_at IS NULL)) AND older.rowid<@.rowid)`, "@", alias)
}

// waitingRemovalsSQL is a WITH clause: per connector and organisation, the oldest removal of a
// person the receiver hasn't answered for the first time, or whose attempt is under way. An
// attempt without an answer counts as one, so an app that is down doesn't hold
// others back for long. A removal that itself waits for something else of its person holds nobody
// back, nor does a replay: its person is long gone there. Read once per claim: a check per
// event would compare every update with every removal. Arguments: now, now.
func (s *Store) waitingRemovalsSQL() string {
	return `WITH waiting_removals AS MATERIALIZED (SELECT r.org_id,r.system_id,MIN(r.rowid) AS first FROM account_sync_events r
 WHERE r.status='pending' AND NOT r.replay AND r.event_type IN ('user.deleted','user.erased','user.updated')
 AND ` + s.removalSQL() + `
 AND (r.lease_until>? OR EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=r.id)
  OR (r.attempts=0 AND (r.next_attempt_at IS NULL OR r.next_attempt_at<=?)
   AND ` + firstOfItsPersonSQL("r") + `))
 GROUP BY r.org_id,r.system_id) `
}

// behindRemovalSQL is true of a create or update that waits for a removal in waitingRemovalsSQL
// queued before it. The removal may free the username or address the update brings.
func (s *Store) behindRemovalSQL() string {
	return `(event_type IN ('user.created','user.updated','group.updated') AND NOT ` + s.removalSQL() + `
 AND EXISTS(SELECT 1 FROM waiting_removals w WHERE w.org_id=account_sync_events.org_id AND w.system_id=account_sync_events.system_id AND w.first<account_sync_events.rowid))`
}

// NameMayBeFreed reports whether a conflict the receiver answered to a create or update may end by
// itself: it hasn't taken a removal in the organisation, of somebody who may hold the name there.
func (s *Store) NameMayBeFreed(ev AccountSyncEvent) (bool, error) {
	var may bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_sync_events WHERE org_id=? AND system_id=? AND status IN ('pending','failed')
 AND event_type LIKE 'user.%' AND `+s.removalSQL()+`)`, ev.OrgID, ev.SystemID).Scan(&may)
	return may, err
}

// BeginSyncDelivery turns a valid unsent claim into a durable resource fence.
// Expiration is a diagnostic/recovery threshold, never permission to send again, except for a
// removal and for a receiver that applies by version.
// On Postgres it takes the exclusive writer lock, so whatever renews or removes unsent
// events under a writer lock (a resync, a retry, a restore) sees every attempt that began.
func (s *Store) BeginSyncDelivery(ev AccountSyncEvent, duration time.Duration) (bool, error) {
	now := time.Now().UTC()
	r, err := s.db.Exec(`INSERT INTO sync_delivery_attempts(org_id,system_id,user_id,token,event_id,event_type,started_at,recover_after)
 SELECT org_id,system_id,user_id,claim_token,id,event_type,?,? FROM account_sync_events
 WHERE id=? AND claim_token=? AND claim_token<>'' AND lease_until>? AND status='pending'
 ON CONFLICT(system_id,user_id) DO NOTHING`, now, now.Add(duration), ev.ID, ev.ClaimToken, now)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// SyncAttemptBudget is how many attempts a create or update gets before it is failed and
// left to the reconcile pass. Removals and MFA resets retry past it and still alert.
const SyncAttemptBudget = 5

// Removal reports whether the event takes access away. Every receiver applies a removal
// idempotently, so one is retried until delivered and never held as uncertain.
func (ev AccountSyncEvent) Removal() bool {
	switch ev.EventType {
	case "user.deleted", "user.erased", "group.deleted":
		return true
	case "user.updated":
		var body struct {
			Active *bool `json:"active"`
		}
		return json.Unmarshal([]byte(ev.PayloadJSON), &body) == nil && body.Active != nil && !*body.Active
	}
	return false
}

// FinishSyncDelivery only releases the exact attempt whose HTTP outcome is known, together
// with its event. Without that event it fails and keeps the attempt, for an operator.
func (s *Store) FinishSyncDelivery(ev AccountSyncEvent, status, message string, attempts int, next *time.Time) error {
	return s.FinishSyncDeliveryAnswer(ev, status, message, attempts, next, DeliveryAnswer{})
}

// FinishSyncDeliveryAnswer is FinishSyncDelivery that also records the receiver's HTTP
// answer (status 0: none) and a bounded sanitised body. A delivery sets the connector
// active only while it holds no stuck work (stuckWorkSQL), so an unrelated success cannot
// hide a refused or overdue removal. When the receiver is busy, a create or update waits instead
// (waitForBusyTx), whatever status, attempts and next say, and the connector is slowed down.
func (s *Store) FinishSyncDeliveryAnswer(ev AccountSyncEvent, status, message string, attempts int, next *time.Time, ans DeliveryAnswer) error {
	if status == "pending" && PermanentRefusal(ans.HTTPStatus, ans.ErrorCode, ans.Body) {
		status, next = "failed", nil
	} else if status == "pending" && attempts >= SyncAttemptBudget && !ev.Removal() && ev.EventType != "user.mfa_reset" {
		status = "failed"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.Exec(`DELETE FROM sync_delivery_attempts WHERE token=?`, ev.ClaimToken)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("delivery attempt changed")
	}
	now := time.Now().UTC()
	busy, waits := status != "delivered" && busyAnswer(ans), false
	if status != "delivered" && message != "" {
		if dropped, err := s.dropRoleReplayTx(tx, ev, busy || ans.HTTPStatus == 0); err != nil {
			return err
		} else if dropped {
			if busy {
				if _, err := tx.Exec(`UPDATE paired_systems SET busy_until=? WHERE id=?`, now.Add(busyHold(ans.RetryAfter)), ev.SystemID); err != nil {
					return err
				}
			}
			return tx.Commit()
		}
	}
	if busy {
		may, until, err := s.waitForBusyTx(tx, ev.ID, ans.RetryAfter, now)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if waits = may; waits {
			status, attempts, next = "pending", ev.Attempts, &until
		} else if status == "pending" {
			if next, err = s.soonForResetTx(tx, ev.ID, next, now); err != nil {
				return err
			}
		}
	}
	// No answer at all says nothing about how busy the app is.
	forget := status != "pending" || (ans.HTTPStatus != 0 && !busy)
	r, err = tx.Exec(`UPDATE account_sync_events SET status=?,last_error=?,attempts=?,next_attempt_at=?,lease_until=NULL,claim_token='',updated_at=?,
 busy_since=CASE WHEN ? THEN NULL WHEN ? THEN COALESCE(busy_since,?) ELSE busy_since END WHERE id=? AND claim_token=?`, status, message, attempts, next, now, forget, waits, now, ev.ID, ev.ClaimToken)
	if err != nil {
		return err
	}
	if n, err = r.RowsAffected(); err != nil {
		return err
	}
	if n != 1 {
		return errors.New("the event of the delivery attempt changed")
	}
	if err = recordAnswerTx(tx, ev.ID, ans, status == "delivered", now); err != nil {
		return err
	}
	if err = settleRepeatsTx(tx, ev.ID, ev.EventType, status); err != nil {
		return err
	}
	if status == "pending" && ev.EventType == "user.mfa_reset" {
		// A removal queued during the attempt is due now, not when the reset is.
		if _, err = letRemovalGoFirstTx(tx, ev, now); err != nil {
			return err
		}
	}
	if status == "delivered" {
		if err = provisionedTx(tx, ev, now); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE paired_systems SET status=CASE WHEN `+s.stuckWorkSQL()+` THEN 'failing' ELSE 'active' END,last_synced_at=? WHERE id=? AND status<>'disabled'`, now.Add(-StuckRemovalAge), now, now, ev.SystemID)
	} else if message != "" && !waits {
		_, err = tx.Exec(`UPDATE paired_systems SET status='failing' WHERE id=? AND status<>'disabled'`, ev.SystemID)
	}
	if err != nil {
		return err
	}
	if busy {
		if _, err = tx.Exec(`UPDATE paired_systems SET busy_until=? WHERE id=?`, now.Add(busyHold(ans.RetryAfter)), ev.SystemID); err != nil {
			return err
		}
	}
	if status == "pending" && ans.HTTPStatus != 0 {
		if err = s.giveWayToRemovalTx(tx, ev.ID); err != nil {
			return err
		}
	}
	if err = forgetProfileTx(tx, ev.ID, false); err != nil {
		return err
	}
	return tx.Commit()
}

// giveWayToRemovalTx drops a create or update that the receiver answered without taking it, once a
// removal queued during the attempt waits behind it. Queued after the answer, the removal would
// have replaced it (queueStateBatchTx).
func (s *Store) giveWayToRemovalTx(tx *sql.Tx, eventID string) error {
	_, err := tx.Exec(`DELETE FROM account_sync_events WHERE id=? AND status='pending' AND `+s.createOrUpdateSQL()+`
 AND EXISTS(SELECT 1 FROM (SELECT system_id AS s,user_id AS u,rowid AS n FROM account_sync_events WHERE status='pending' AND `+s.removalSQL()+`) w
 WHERE w.s=account_sync_events.system_id AND w.u=account_sync_events.user_id AND w.n>account_sync_events.rowid)`, eventID)
	return err
}

// forgetProfileTx takes the name and addresses out of an event whose attempt has ended, or that
// repeats one, once the person is deleted. A reset that was sent before becomes a new event, as a
// receiver refuses a known ID with other content; a create or update that something newer waits behind is dropped. A deletion keeps
// its profile until it is delivered. unknown says that nobody knows whether the attempt arrived: then
// a create stays as it is, for its answer names the account.
func forgetProfileTx(tx *sql.Tx, eventID string, unknown bool) error {
	rows, err := tx.Query(`SELECT `+syncEventColumns+` FROM account_sync_events WHERE id=? AND event_type LIKE 'user.%' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=account_sync_events.user_id)`, eventID)
	if err != nil {
		return err
	}
	events, err := scanSyncEvents(rows)
	if err != nil || len(events) == 0 {
		return err
	}
	ev, bare := events[0], string(scimInactivePayload(events[0].UserID))
	switch {
	case ev.PayloadJSON == bare:
	case ev.Status == "delivered", ev.EventType == "user.mfa_reset" && ev.DeliveryRevision == 0:
		_, err = tx.Exec(`UPDATE account_sync_events SET payload_json=? WHERE id=?`, bare, ev.ID)
	case ev.EventType == "user.mfa_reset":
		_, err = renewEventTx(tx, ev.ID)
	case ev.EventType == "user.updated" || ev.EventType == "user.created" && !unknown:
		_, err = tx.Exec(`DELETE FROM account_sync_events WHERE id=? AND EXISTS(SELECT 1 FROM account_sync_events w
 WHERE w.system_id=account_sync_events.system_id AND w.user_id=account_sync_events.user_id AND w.status='pending' AND w.event_type<>'user.mfa_reset' AND w.rowid>account_sync_events.rowid)`, ev.ID)
	}
	return err
}

// settleRepeatsTx keeps a deletion, erasure or MFA reset from being applied twice, or not at
// all, when another waits behind its attempt. Delivered, the repeat of a reset that ResyncSystem
// queued is dropped: a second one would remove factors set up since. It stays if a higher version
// was given out meanwhile, as the app may then have dropped the first one for old. The repeat of a
// deletion or erasure always goes out: it changes nothing twice, and the app may have been
// restored to a state before the first one. Refused, an event
// gives way to the next of its kind, which takes the refusal over until it is delivered.
func settleRepeatsTx(tx *sql.Tx, eventID, eventType, status string) error {
	switch status {
	case "delivered":
		if overtaken, err := overtakenTx(tx, eventID); eventType != "user.mfa_reset" || err != nil || overtaken {
			return err
		}
		return dropRepeatTx(tx, eventID)
	case "failed":
		var next string
		err := tx.QueryRow(`SELECT w.id FROM account_sync_events e JOIN account_sync_events w ON w.org_id=e.org_id AND w.system_id=e.system_id AND w.user_id=e.user_id
 AND w.event_type=e.event_type AND w.id<>e.id AND w.status='pending' WHERE e.id=? AND e.`+statelessEventSQL+` ORDER BY w.rowid LIMIT 1`, eventID).Scan(&next)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE account_sync_events SET (last_error,last_http_status,last_error_body,refused_at,updated_at)=
 (SELECT e.last_error,e.last_http_status,e.last_error_body,COALESCE(account_sync_events.refused_at,e.refused_at),e.updated_at FROM account_sync_events e WHERE e.id=?) WHERE id=?`, eventID, next); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM account_sync_events WHERE id=?`, eventID)
		return err
	}
	return nil
}

// dropRepeatTx deletes the repeat that ResyncSystem queued behind the event, if there is one.
func dropRepeatTx(tx *sql.Tx, eventID string) error {
	_, err := tx.Exec(`DELETE FROM account_sync_events WHERE id=?`, repeatID(eventID))
	return err
}

type SyncDeliveryAttempt struct {
	Token        string    `json:"token"`
	UserID       string    `json:"userId"`
	EventID      string    `json:"eventId"`
	EventType    string    `json:"eventType"`
	StartedAt    time.Time `json:"startedAt"`
	RecoverAfter time.Time `json:"recoverAfter"`
}

func (s *Store) ListSyncDeliveryAttempts(systemID string) ([]SyncDeliveryAttempt, error) {
	rows, err := s.db.Query(`SELECT token,user_id,event_id,event_type,started_at,recover_after FROM sync_delivery_attempts WHERE system_id=? ORDER BY started_at LIMIT 100`, systemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SyncDeliveryAttempt{}
	for rows.Next() {
		var a SyncDeliveryAttempt
		if err := rows.Scan(&a.Token, &a.UserID, &a.EventID, &a.EventType, &a.StartedAt, &a.RecoverAfter); err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

// ResumeSyncDelivery requires an operator to establish remote quiescence first.
// A read-back or expired lease cannot establish that a timed-out write stopped.
func (s *Store) ResumeSyncDelivery(systemID, token string, allowCreateRetry bool, audit *AuditEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var eventID, userID string
	err = tx.QueryRow(`DELETE FROM sync_delivery_attempts WHERE system_id=? AND token=? AND recover_after<=? RETURNING event_id,user_id`, systemID, token, time.Now().UTC()).Scan(&eventID, &userID)
	if err != nil {
		return errors.New("attempt changed or still within delivery window")
	}
	if allowCreateRetry {
		if _, err = tx.Exec(`DELETE FROM scim_user_links WHERE system_id=? AND local_id=? AND remote_id=''`, systemID, userID); err != nil {
			return err
		}
	}
	if err = releaseAttemptEventTx(tx, eventID); err != nil {
		return err
	}
	if err = recordAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// releaseAttemptEventTx sends the attempt's event again. Where the receiver applies by version, it
// stays the same event: one that got the first refuses its ID with another version. Elsewhere a
// reset gets a new version, so it is its own repeat; a deletion keeps its version, and its repeat
// still waits behind it.
func releaseAttemptEventTx(tx *sql.Tx, eventID string) error {
	var reset bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_sync_events WHERE id=? AND event_type='user.mfa_reset' AND NOT `+appliesByVersionSQL("account_sync_events.system_id")+`)`, eventID).Scan(&reset); err != nil {
		return err
	}
	if reset {
		if err := dropRepeatTx(tx, eventID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`UPDATE account_sync_events SET status='pending',attempts=0,next_attempt_at=NULL,lease_until=NULL,claim_token='',last_error='',busy_since=NULL,delivery_revision=CASE WHEN ? THEN 0 ELSE delivery_revision END,updated_at=? WHERE id=?`, reset, time.Now().UTC(), eventID)
	if err != nil {
		return err
	}
	return forgetProfileTx(tx, eventID, true)
}

// ResumeSyncDeliveries is ResumeSyncDelivery for every expired attempt of one
// connector under one audit, whose details gain the tokens as releasedAttempts. It never clears
// an uncertain-create guard; that stays a per-attempt decision.
func (s *Store) ResumeSyncDeliveries(systemID string, audit *AuditEvent) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`DELETE FROM sync_delivery_attempts WHERE system_id=? AND recover_after<=? RETURNING token,event_id`, systemID, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	var tokens, events []string
	for rows.Next() {
		var token, eventID string
		if err := rows.Scan(&token, &eventID); err != nil {
			rows.Close()
			return 0, err
		}
		tokens, events = append(tokens, token), append(events, eventID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(tokens) == 0 {
		return 0, errors.New("no expired attempts")
	}
	for _, id := range events {
		if err := releaseAttemptEventTx(tx, id); err != nil {
			return 0, err
		}
	}
	details := map[string]any{}
	if audit.DetailsJSON != "" {
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return 0, err
		}
	}
	details[releasedAttempts] = tokens
	body, err := json.Marshal(details)
	if err != nil {
		return 0, err
	}
	audit.DetailsJSON = string(body)
	if err := recordAuditTx(tx, audit); err != nil {
		return 0, err
	}
	return len(tokens), tx.Commit()
}

// receivingSQL is true of an attempt a whose connector is sent something now: one that is disabled, or
// held after a restore, keeps its attempts.
const receivingSQL = `NOT EXISTS(SELECT 1 FROM paired_systems p WHERE p.id=a.system_id AND (p.status='disabled' OR p.provisioning_hold))`

// expiredAttemptsSQL selects the events whose attempt is past its recovery time. Argument: now.
const expiredAttemptsSQL = `SELECT a.event_id FROM sync_delivery_attempts a WHERE a.recover_after<=? AND ` + receivingSQL

// releaseFencesForRemovalsTx releases a removal's own fence past its recovery time, so
// a removal never waits on an operator for itself. A fence on any other write stays:
// an expired deadline does not prove that write cannot still land after the removal.
// releaseFencesByVersionTx releases it where that does no harm.
func (s *Store) releaseFencesForRemovalsTx(tx *sql.Tx, now time.Time) error {
	released, err := scanStrings(tx.Query(`DELETE FROM sync_delivery_attempts WHERE event_id IN (`+expiredAttemptsSQL+`)
 AND event_id IN (SELECT id FROM account_sync_events WHERE `+s.removalSQL()+`) RETURNING event_id`, now))
	if err != nil {
		return err
	}
	for _, id := range released {
		if _, err := tx.Exec(`UPDATE account_sync_events SET status='pending',next_attempt_at=NULL,lease_until=NULL,claim_token='',updated_at=? WHERE id=?`, now, id); err != nil {
			return err
		}
		if err := forgetProfileTx(tx, id, false); err != nil {
			return err
		}
	}
	return nil
}

// FailingSyncEvent is an outbox event that needs attention: given up, refused by the
// receiver, waiting for a busy one longer than busySilence, or a removal still retrying past the
// attempt budget or StuckRemovalAge.
type FailingSyncEvent struct {
	UserID      string     `json:"userId"`
	EventType   string     `json:"eventType"`
	Status      string     `json:"status"`
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"lastError"`
	HTTPStatus  int        `json:"httpStatus,omitempty"`
	ErrorBody   string     `json:"errorBody,omitempty"`
	RefusedAt   *time.Time `json:"refusedAt,omitempty"`
	NextAttempt *time.Time `json:"nextAttemptAt,omitempty"`
}

func (s *Store) ListFailingSyncEvents(systemID string) ([]FailingSyncEvent, error) {
	now := time.Now().UTC()
	rows, err := s.db.Query(`SELECT user_id,event_type,status,attempts,COALESCE(last_error,''),COALESCE(last_http_status,0),last_error_body,refused_at,next_attempt_at FROM account_sync_events
 WHERE system_id=? AND (status='failed' OR (status='pending' AND (attempts>=? OR refused_at IS NOT NULL OR busy_since<=? OR (created_at<=? AND `+s.removalSQL()+`)))) ORDER BY created_at LIMIT 100`, systemID, SyncAttemptBudget, now.Add(-busySilence), now.Add(-StuckRemovalAge))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FailingSyncEvent{}
	for rows.Next() {
		var f FailingSyncEvent
		var refused, next sql.NullTime
		if err := rows.Scan(&f.UserID, &f.EventType, &f.Status, &f.Attempts, &f.LastError, &f.HTTPStatus, &f.ErrorBody, &refused, &next); err != nil {
			return nil, err
		}
		if refused.Valid {
			f.RefusedAt = &refused.Time
		}
		if next.Valid {
			f.NextAttempt = &next.Time
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// An event whose attempt ended without a known outcome has one of these as its last_error:
// uncertainOutcome where only an operator may send again, unansweredOutcome where the receiver
// applies by version and releaseFencesByVersionTx does.
const (
	uncertainOutcome  = "remote write outcome uncertain; operator recovery required"
	unansweredOutcome = "no answer from the receiver; sent again automatically"
)

// versionedReceivers are the connectors whose receiver applies an update only if its version
// (meta.version) is above the last one it applied for the person, also after a removal and an
// erasure. An update without an answer is sent to them again: if the first one arrived, or
// still arrives, it changes nothing. Every other connector holds such an update for an
// operator, and so does a new type until it is listed here. A suite_webhook is known by the
// app it is linked to. hosted: only with TenancySetting "multi"; the app's self-hosted
// receiver does not compare versions. Before adding one, its receiver has to pass the tests in
// docs/PROVISIONING.md, Sent again without an answer.
var versionedReceivers = []struct {
	systemType, client string
	hosted             bool
}{
	{systemType: "kypost"},
	{systemType: "kynotes"},
	{systemType: "suite_webhook", client: "kydrive"},
	{systemType: "suite_webhook", client: "kypost"},
	{systemType: "suite_webhook", client: "kymessage"},
	{systemType: "suite_webhook", client: "kymessages"},
	{systemType: "suite_webhook", client: "kynotes"},
	{systemType: "suite_webhook", client: "kycalendar", hosted: true},
}

// appliesByVersionSQL holds when the connector with the ID system is one of versionedReceivers.
func appliesByVersionSQL(system string) string {
	var any []string
	for _, r := range versionedReceivers {
		is := `vs.system_type='` + r.systemType + `'`
		if r.client != "" {
			is += ` AND EXISTS(SELECT 1 FROM app_registry va WHERE va.system_id=vs.id AND va.client_id='` + r.client + `')`
		}
		if r.hosted {
			is += ` AND ` + orgEnrollmentEnabled
		}
		any = append(any, "("+is+")")
	}
	return `EXISTS(SELECT 1 FROM paired_systems vs WHERE vs.id=` + system + ` AND (` + strings.Join(any, " OR ") + `))`
}

// RetryDelay is how long to wait after the given number of attempts: exponential with a
// ceiling, so a system that is down is not hammered every tick.
func RetryDelay(attempts int) time.Duration {
	return min(time.Duration(1<<min(attempts, 6))*30*time.Second, 30*time.Minute)
}

// releasedAttempts names the attempts in an audit row. RedactAuditDetails blanks a key that says
// "token", and these are opaque IDs.
const releasedAttempts = "releasedAttempts"

// releasableByVersionSQL matches the attempts a that releaseFencesByVersionTx releases.
// Argument: now.
func releasableByVersionSQL() string {
	return `a.recover_after<=? AND a.event_type LIKE 'user.%' AND ` + appliesByVersionSQL("a.system_id") + ` AND ` + receivingSQL
}

// maxVersionReleases bounds the fences one claim releases; the next one takes the rest.
const maxVersionReleases = 200

// releaseFencesByVersionTx releases expired fences of connectors that apply by version, and
// sends their events again with the same ID, version and content. Like an answer that says "try
// later", it spends an attempt. A create or update that something newer waits behind is
// dropped instead. A reset that a removal waits behind goes after it, as in
// queueDesiredStateTx, with a new ID: the receiver may know the old one.
//
// A fence that this version of the server did not leave (a hold from an earlier version, or an
// attempt that a stopped process never finished) is audited; the caller logs all of them once
// they are committed.
func releaseFencesByVersionTx(tx *sql.Tx, now time.Time) (released, audited int, err error) {
	type fence struct {
		token, systemID, userID, eventID string
	}
	rows, err := tx.Query(`SELECT a.token,a.system_id,a.user_id,a.event_id FROM sync_delivery_attempts a
 WHERE `+releasableByVersionSQL()+` ORDER BY a.started_at LIMIT ?`, now, maxVersionReleases)
	if err != nil {
		return 0, 0, err
	}
	var fences []fence
	for rows.Next() {
		var f fence
		if err := rows.Scan(&f.token, &f.systemID, &f.userID, &f.eventID); err != nil {
			rows.Close()
			return 0, 0, err
		}
		fences = append(fences, f)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, 0, err
	}
	if len(fences) == 0 {
		return 0, 0, nil
	}
	left := map[string][]string{} // tokens to audit, by connector
	for _, f := range fences {
		if _, err := tx.Exec(`DELETE FROM sync_delivery_attempts WHERE token=?`, f.token); err != nil {
			return 0, 0, err
		}
		waiting, err := queuedForTx(tx, f.systemID, f.userID)
		if err != nil {
			return 0, 0, err
		}
		at := slices.IndexFunc(waiting, func(ev AccountSyncEvent) bool { return ev.ID == f.eventID })
		if at < 0 || waiting[at].LastError != unansweredOutcome {
			left[f.systemID] = append(left[f.systemID], f.token)
			audited++
		}
		if at >= 0 { // else the person was deleted, and the event with them
			if err := sendAgainTx(tx, waiting[at], waiting[at+1:], now); err != nil {
				return 0, 0, err
			}
			if err := forgetProfileTx(tx, f.eventID, false); err != nil {
				return 0, 0, err
			}
		}
	}
	if audited == 0 {
		return len(fences), 0, nil
	}
	details, err := json.Marshal(map[string]any{releasedAttempts: left})
	if err != nil {
		return 0, 0, err
	}
	return len(fences), audited, recordAuditTx(tx, &AuditEvent{ID: uuid.NewString(), Action: "system.sync_holds_released", ActorID: "system", ActorUsername: "system",
		TargetType: "system", Outcome: "success", DetailsJSON: string(details)})
}

// queuedForTx returns what is undelivered for one person at one connector, in order.
func queuedForTx(tx *sql.Tx, systemID, userID string) ([]AccountSyncEvent, error) {
	rows, err := tx.Query(`SELECT `+syncEventColumns+` FROM account_sync_events WHERE system_id=? AND user_id=? AND status IN ('pending','failed') ORDER BY rowid`, systemID, userID)
	if err != nil {
		return nil, err
	}
	return scanSyncEvents(rows)
}

// newestState is the last create, update or removal in events that waits to be sent. What has failed
// itself takes nobody's place.
func newestState(events []AccountSyncEvent) *AccountSyncEvent {
	for i := range slices.Backward(events) {
		if events[i].EventType != "user.mfa_reset" && events[i].Status == "pending" {
			return &events[i]
		}
	}
	return nil
}

// letRemovalGoFirstTx is followRemovalTx with what waits behind the reset now.
func letRemovalGoFirstTx(tx *sql.Tx, reset AccountSyncEvent, now time.Time) (bool, error) {
	waiting, err := queuedForTx(tx, reset.SystemID, reset.UserID)
	if err != nil {
		return false, err
	}
	at := slices.IndexFunc(waiting, func(ev AccountSyncEvent) bool { return ev.ID == reset.ID })
	return followRemovalTx(tx, reset, waiting[at+1:], now)
}

// followRemovalTx puts an MFA reset that no attempt holds behind the removal that waits among newer,
// if there is one, and reports whether it did. The reset becomes a new event, as in
// queueDesiredStateTx. Ahead of the removal it would hold that back, and get a version above one the
// removal may already have: the receiver would then take the removal for old.
func followRemovalTx(tx *sql.Tx, reset AccountSyncEvent, newer []AccountSyncEvent, now time.Time) (bool, error) {
	n := newestState(newer)
	if n == nil || !n.Removal() {
		return false, nil
	}
	payload := n.PayloadJSON
	if n.EventType != "user.updated" {
		payload = string(scimInactivePayload(n.UserID))
	}
	if err := dropRepeatTx(tx, reset.ID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,attempts,status,created_at,updated_at,revision,last_http_status,last_error_body,refused_at)
 SELECT org_id,?,user_id,system_id,event_type,?,0,'pending',created_at,?,?,last_http_status,last_error_body,refused_at FROM account_sync_events WHERE id=?`,
		uuid.NewString(), payload, now, n.Revision, reset.ID); err != nil {
		return false, err
	}
	_, err := tx.Exec(`DELETE FROM account_sync_events WHERE id=?`, reset.ID)
	return true, err
}

// sendAgainTx queues ev, whose attempt had no answer; newer is what was queued after it. What has
// failed itself takes nobody's place.
func sendAgainTx(tx *sql.Tx, ev AccountSyncEvent, newer []AccountSyncEvent, now time.Time) error {
	reset := ev.EventType == "user.mfa_reset"
	if reset {
		if moved, err := followRemovalTx(tx, ev, newer, now); err != nil || moved {
			return err
		}
	} else if newestState(newer) != nil {
		_, err := tx.Exec(`DELETE FROM account_sync_events WHERE id=?`, ev.ID)
		return err
	}
	attempts, status, next := ev.Attempts+1, "pending", any(now.Add(RetryDelay(ev.Attempts)))
	if attempts >= SyncAttemptBudget && !reset && !ev.Removal() {
		status, next = "failed", nil
	}
	_, err := tx.Exec(`UPDATE account_sync_events SET status=?,last_error=?,attempts=?,next_attempt_at=?,lease_until=NULL,claim_token='',updated_at=? WHERE id=?`,
		status, unansweredOutcome, attempts, next, now, ev.ID)
	return err
}

// MarkSyncDeliveryUncertain keeps the attempt, as its write may still be under way: until its
// recovery time for a receiver that applies by version, else until an operator resumes it.
func (s *Store) MarkSyncDeliveryUncertain(ev AccountSyncEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if dropped, err := s.dropRoleReplayTx(tx, ev, true); err != nil {
		return err
	} else if dropped {
		if _, err := tx.Exec(`DELETE FROM sync_delivery_attempts WHERE token=?`, ev.ClaimToken); err != nil {
			return err
		}
		return tx.Commit()
	}
	_, err = tx.Exec(`UPDATE account_sync_events SET last_error=CASE WHEN `+appliesByVersionSQL("account_sync_events.system_id")+` THEN '`+unansweredOutcome+`' ELSE '`+uncertainOutcome+`' END,updated_at=? WHERE id=? AND claim_token=?`, time.Now().UTC(), ev.ID, ev.ClaimToken)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE paired_systems SET status='failing' WHERE id=? AND status<>'disabled'
 AND EXISTS(SELECT 1 FROM sync_delivery_attempts WHERE token=?)`, ev.SystemID, ev.ClaimToken)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// signedWebhookTypes get signed suite webhooks: they hear of a deletion and an erasure.
const signedWebhookTypes = `('suite_webhook','kypost','kypasswords','kybookmarks','kynotes')`

// deliverableTypes are the connector types the worker sends to; others pause.
const deliverableTypes = `('scim','suite_webhook','kypost','kypasswords','kybookmarks','kynotes','active_directory')`

// SystemForClient returns the connector that shares an app with the OAuth client.
func (s *Store) SystemForClient(clientID string) (string, error) {
	var id string
	err := s.db.QueryRow(`SELECT system_id FROM app_registry WHERE client_id=? AND system_id IS NOT NULL`, clientID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// SyncBacklog is one connector's undelivered outbox. Failed is work that cannot finish
// without an operator: exhausted retries, an uncertain remote write, or work behind an
// attempt past its recovery time that neither releaseFencesForRemovalsTx nor
// releaseFencesByVersionTx releases (one a stopped process left without an outcome). Blocked names why the worker sends nothing at all:
// disabled, held or unsupported.
type SyncBacklog struct {
	Pending, Failed int
	Blocked         string
}

func (s *Store) SyncBacklog(systemID string) (SyncBacklog, error) {
	var b SyncBacklog
	err := s.db.QueryRow(`SELECT
 (SELECT COUNT(*) FROM account_sync_events e WHERE e.system_id=p.id AND e.status='pending'),
 (SELECT COUNT(*) FROM account_sync_events e WHERE e.system_id=p.id AND (e.status='failed'
   OR (NOT `+appliesByVersionSQL("e.system_id")+` AND ((e.last_error<>'' AND EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=e.id))
   OR (e.status='pending' AND EXISTS(SELECT 1 FROM sync_delivery_attempts a
     WHERE a.system_id=e.system_id AND a.user_id=e.user_id AND a.recover_after<=?
     AND a.event_id NOT IN (SELECT id FROM account_sync_events WHERE `+s.removalSQL()+`))))))),
 CASE WHEN p.status='disabled' THEN 'disabled' WHEN p.provisioning_hold THEN 'held'
  WHEN p.system_type NOT IN `+deliverableTypes+` THEN 'unsupported' ELSE '' END
 FROM paired_systems p WHERE p.id=?`, time.Now().UTC(), systemID).Scan(&b.Pending, &b.Failed, &b.Blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, err
}

// SystemBacklog counts what one connector's app has not taken yet: Refused is what it answered
// with a permanent refusal, Waiting the rest.
type SystemBacklog struct{ Waiting, Refused int }

// SystemBacklogs returns the undelivered work of every connector that has some.
func (s *Store) SystemBacklogs() (map[string]SystemBacklog, error) {
	rows, err := s.rdb.Query(`SELECT system_id, SUM(CASE WHEN refused_at IS NULL THEN 1 ELSE 0 END), SUM(CASE WHEN refused_at IS NULL THEN 0 ELSE 1 END)
 FROM account_sync_events WHERE status IN ('pending','failed') GROUP BY system_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SystemBacklog{}
	for rows.Next() {
		var id string
		var b SystemBacklog
		if err := rows.Scan(&id, &b.Waiting, &b.Refused); err != nil {
			return nil, err
		}
		out[id] = b
	}
	return out, rows.Err()
}

// prepareSyncDeliveryTx runs only after durable-fence exclusion. Wire ordering belongs
// to deliveries, not desired-state supersession: a reset consumes a version without
// making an exhausted create/update appear obsolete. Persist once so retries/restarts
// sign the same version. Explicit operator recovery re-prepares a reset after remote
// quiescence, allowing current authority even if the uncertain version already landed.
// Old queued resets get versions above pre-upgrade state. A version is at least now in
// milliseconds (the database's clock), so a counter that starts again (a new pairing) or
// goes back (a restore) still continues above what the receiver has seen; a clock that
// goes back only adds one.
func prepareSyncDeliveryTx(tx *sql.Tx, ev *AccountSyncEvent, now time.Time) error {
	if ev.DeliveryRevision != 0 || !strings.HasPrefix(ev.EventType, "user.") {
		return nil
	}
	if ev.EventType == "user.mfa_reset" {
		// Historical reset snapshots must never reactivate a lost/deleted account. An
		// inactive reset moved behind a removal stays inactive even after a regrant, whose
		// update follows it. Behind a restored one nothing need follow: the app may have had the
		// regrant before the backup. It says what is true now.
		if ev.LastError == restoredReason {
			var err error
			if ev.PayloadJSON, err = resetPayloadTx(tx, ev.SystemID, ev.UserID); err != nil {
				return err
			}
		}
		var profile map[string]json.RawMessage
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &profile); err != nil {
			return err
		}
		if profile == nil {
			return errors.New("sync user profile must be a JSON object")
		}
		var active bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sync_resource_state st
   JOIN users u ON u.id=st.resource_id WHERE st.system_id=? AND st.resource_id=? AND st.active
   AND u.status='active' AND (u.ends_at IS NULL OR u.ends_at>unixepoch())
   AND EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=u.id))`, ev.SystemID, ev.UserID).Scan(&active); err != nil {
			return err
		}
		if !active {
			profile["active"] = json.RawMessage(`false`)
			if _, exists := profile["status"]; exists {
				profile["status"] = json.RawMessage(`"disabled"`)
			}
			own, err := ownAccessTx(tx, ev.SystemID, []string{ev.UserID})
			if err != nil {
				return err
			}
			profile["ky_reason"] = json.RawMessage(`"` + inactiveReason(own[ev.UserID]) + `"`)
		}
		payload, err := json.Marshal(profile)
		if err != nil {
			return err
		}
		ev.PayloadJSON = string(payload)
	}
	if ev.EventType == "user.mfa_reset" || ev.Removal() {
		at, err := eventTimeTx(tx, ev)
		if err != nil {
			return err
		}
		if ev.PayloadJSON, err = withEventTime(ev.PayloadJSON, at); err != nil {
			return err
		}
	}
	// Some historical/manual outbox rows have no desired-state record. Keep their version
	// without inventing active/provisioned state.
	if _, err := tx.Exec(`INSERT OR IGNORE INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision) SELECT org_id,system_id,user_id,'user',FALSE,0 FROM account_sync_events WHERE id=?`, ev.ID); err != nil {
		return err
	}
	if err := tx.QueryRow(`UPDATE sync_resource_state SET delivery_revision=CASE WHEN delivery_revision>=? THEN delivery_revision+1 ELSE ? END WHERE system_id=? AND resource_id=? RETURNING delivery_revision`, now.UnixMilli(), now.UnixMilli(), ev.SystemID, ev.UserID).Scan(&ev.DeliveryRevision); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE account_sync_events SET delivery_revision=?,payload_json=? WHERE id=?`, ev.DeliveryRevision, ev.PayloadJSON, ev.ID)
	return err
}

// withEventTime adds ky_event_at to an update that ends sign-ins: when it happened, by this
// server's clock in Unix seconds (another replica's can differ by seconds, for which receivers
// have a margin). The signature's time is the attempt's, so without it a first delivery that
// comes late would end sign-ins made since. It goes in with the version, once, because a receiver
// refuses a version it knows with other content.
func withEventTime(payload string, at time.Time) (string, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return "", err
	}
	if body == nil {
		return "", errors.New("sync user profile must be a JSON object")
	}
	body["ky_event_at"] = json.RawMessage(strconv.FormatInt(at.Unix(), 10))
	out, err := json.Marshal(body)
	return string(out), err
}
