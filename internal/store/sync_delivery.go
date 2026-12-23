package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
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
// an update whose payload says "active": false (or 0).
func (s *Store) removalSQL() string {
	if s.postgres {
		return `(event_type IN ('user.deleted','user.erased','group.deleted') OR (event_type='user.updated'
 AND CASE WHEN payload_json IS JSON THEN payload_json::jsonb->'active' END IN ('false'::jsonb,'0'::jsonb)))`
	}
	return `(event_type IN ('user.deleted','user.erased','group.deleted') OR (event_type='user.updated'
 AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.active') END IS 0))`
}

// BeginSyncDelivery turns a valid unsent claim into a durable resource fence.
// Expiration is a diagnostic/recovery threshold, never permission to send again.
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
// hide a refused or overdue removal.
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
	r, err = tx.Exec(`UPDATE account_sync_events SET status=?,last_error=?,attempts=?,next_attempt_at=?,lease_until=NULL,claim_token='',updated_at=? WHERE id=? AND claim_token=?`, status, message, attempts, next, now, ev.ID, ev.ClaimToken)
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
	if err = settleRepeatsTx(tx, ev.ID, status); err != nil {
		return err
	}
	if status == "delivered" {
		if err = provisionedTx(tx, ev, now); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE paired_systems SET status=CASE WHEN `+s.stuckWorkSQL()+` THEN 'failing' ELSE 'active' END,last_synced_at=? WHERE id=? AND status<>'disabled'`, now.Add(-StuckRemovalAge), now, now, ev.SystemID)
	} else if message != "" {
		_, err = tx.Exec(`UPDATE paired_systems SET status='failing' WHERE id=? AND status<>'disabled'`, ev.SystemID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// settleRepeatsTx keeps a deletion, erasure or MFA reset from being applied twice, or not at
// all, when another waits behind its attempt. Delivered, the repeat that ResyncSystem queued
// is dropped: a second reset would remove factors set up since. Refused, it gives way to the
// next of its kind, which takes the refusal over until it is delivered.
func settleRepeatsTx(tx *sql.Tx, eventID, status string) error {
	switch status {
	case "delivered":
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

// releaseAttemptEventTx sends the attempt's event again. A reset gets a new version for it, so
// it is its own repeat; a deletion keeps its version, and its repeat still waits behind it.
func releaseAttemptEventTx(tx *sql.Tx, eventID string) error {
	var reset bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_sync_events WHERE id=? AND event_type='user.mfa_reset')`, eventID).Scan(&reset); err != nil {
		return err
	}
	if reset {
		if err := dropRepeatTx(tx, eventID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`UPDATE account_sync_events SET status='pending',attempts=0,next_attempt_at=NULL,lease_until=NULL,claim_token='',last_error='',delivery_revision=CASE WHEN event_type='user.mfa_reset' THEN 0 ELSE delivery_revision END,updated_at=? WHERE id=?`, time.Now().UTC(), eventID)
	return err
}

// ResumeSyncDeliveries is ResumeSyncDelivery for every expired attempt of one
// connector under one audit, whose details gain the released tokens. It never clears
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
	details["attemptTokens"] = tokens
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

// releaseFencesForRemovalsTx releases a removal's own fence past its recovery time, so
// a removal never waits on an operator for itself. A fence on any other write stays:
// an expired deadline does not prove that write cannot still land after the removal.
func (s *Store) releaseFencesForRemovalsTx(tx *sql.Tx, now time.Time) error {
	expired := `SELECT event_id FROM sync_delivery_attempts WHERE recover_after<=?`
	if _, err := tx.Exec(`UPDATE account_sync_events SET status='pending',next_attempt_at=NULL,lease_until=NULL,claim_token='',updated_at=?
 WHERE id IN (`+expired+`) AND `+s.removalSQL(), now, now); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM sync_delivery_attempts WHERE recover_after<=?
 AND event_id IN (SELECT id FROM account_sync_events WHERE `+s.removalSQL()+`)`, now)
	return err
}

// FailingSyncEvent is an outbox event that needs attention: given up, refused by the
// receiver, or a removal still retrying past the attempt budget or StuckRemovalAge.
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
	rows, err := s.db.Query(`SELECT user_id,event_type,status,attempts,COALESCE(last_error,''),COALESCE(last_http_status,0),last_error_body,refused_at,next_attempt_at FROM account_sync_events
 WHERE system_id=? AND (status='failed' OR (status='pending' AND (attempts>=? OR refused_at IS NOT NULL OR (created_at<=? AND `+s.removalSQL()+`)))) ORDER BY created_at LIMIT 100`, systemID, SyncAttemptBudget, time.Now().UTC().Add(-StuckRemovalAge))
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

// uncertainOutcome is the last_error of an event whose attempt ended without a known outcome.
const uncertainOutcome = "remote write outcome uncertain; operator recovery required"

func (s *Store) MarkSyncDeliveryUncertain(ev AccountSyncEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE account_sync_events SET last_error='`+uncertainOutcome+`',updated_at=? WHERE id=? AND claim_token=?`, time.Now().UTC(), ev.ID, ev.ClaimToken)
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
// attempt past its recovery time that releaseFencesForRemovalsTx keeps (one a stopped
// process left without an outcome). Blocked names why the worker sends nothing at all:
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
   OR (e.last_error<>'' AND EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=e.id))
   OR (e.status='pending' AND EXISTS(SELECT 1 FROM sync_delivery_attempts a
     WHERE a.system_id=e.system_id AND a.user_id=e.user_id AND a.recover_after<=?
     AND a.event_id NOT IN (SELECT id FROM account_sync_events WHERE `+s.removalSQL()+`))))),
 CASE WHEN p.status='disabled' THEN 'disabled' WHEN p.provisioning_hold THEN 'held'
  WHEN p.system_type NOT IN `+deliverableTypes+` THEN 'unsupported' ELSE '' END
 FROM paired_systems p WHERE p.id=?`, time.Now().UTC(), systemID).Scan(&b.Pending, &b.Failed, &b.Blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, err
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
		// inactive reset moved behind a removal stays inactive even after a regrant.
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
			reason, err := inactiveReasonTx(tx, ev.SystemID, ev.UserID)
			if err != nil {
				return err
			}
			profile["ky_reason"] = json.RawMessage(`"` + reason + `"`)
		}
		payload, err := json.Marshal(profile)
		if err != nil {
			return err
		}
		ev.PayloadJSON = string(payload)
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
