package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
	"github.com/google/uuid"
)

// LogoutDelivery is one back-channel logout owed to one client for one login. A row is
// queued when the session ends and survives restarts; the worker claims it under a lease
// and records each attempt, so an operator can see which apps were told and which were not.
type LogoutDelivery struct {
	ID, ClientID, ClientName, BackchannelLogoutURI, UserID, SID string
	OrgID                                                       string // the user's org when queued; the logout token carries it in multi-tenant mode
	Reason                                                      string // LogoutOrgNotActive, LogoutSignInAgain or empty; the logout token carries it
	Status                                                      string // queued, delivered, failed
	Waiting                                                     bool   // queued until its client is on again
	Attempts                                                    int
	LastError, ClaimToken                                       string
	NextAttemptAt, CreatedAt, UpdatedAt                         time.Time
}

const logoutDeliveryAttempts = 5

// LogoutBusy is a delivery the app could not take now: it answered 429, 502, 503 or 504, or
// did not answer at all. It costs none of the attempts and pauses the app's queue; the
// delivery is tried again until it is logoutBusyLimit old. RetryAfter is what the app asked
// for, or 0.
type LogoutBusy struct {
	Err        error
	RetryAfter time.Duration
}

func (b *LogoutBusy) Error() string { return b.Err.Error() }
func (b *LogoutBusy) Unwrap() error { return b.Err }

const (
	logoutBusyLimit   = 24 * time.Hour
	logoutPause       = 30 * time.Second // an app's queue, when it names no time
	logoutPauseMax    = 5 * time.Minute
	logoutRetryMax    = 30 * time.Minute
	logoutOutageAfter = 30 * time.Minute // a refused delivery this old is an outage (EvaluateAlerts)
)

// logoutFreshSQL holds for a delivery whose next attempt starts its logoutBusyLimit: it was not
// tried since it was queued or sent again (both leave last_error empty), or it was due for that
// long without being tried, because its client was off. Argument: logoutBusyLimit ago.
const logoutFreshSQL = `(last_error='' OR next_attempt_at<=?)`

// logoutOutageSQL finds the deliveries an app was not told: given up, or refused for longer than
// logoutOutageAfter. One that waits for its client isn't tried, so it is no outage.
// Arguments: logoutBusyLimit ago, logoutOutageAfter ago.
const logoutOutageSQL = `(status='failed' OR (status='queued' AND NOT ` + logoutFreshSQL + ` AND created_at<=? AND ` + logoutClientOnSQL + `))`

// logoutClientOnSQL holds while a delivery's client can be told: it is on and has a receiver.
const logoutClientOnSQL = `client_id IN (SELECT id FROM oauth_clients WHERE enabled AND backchannel_logout_uri<>'')`

// logoutWaitLimit is how long a delivery waits for such a client. No app session, linked
// device or token from before the logout lasts longer: the longest is a 90-day token.
const logoutWaitLimit = 90 * 24 * time.Hour

// logoutUpdateWait is how long a logout with LogoutOrgNotActive lets the account update of the
// same person at the same app go first, so that an app that keeps logins for that reason knows
// it already. Without a delivered update by then, the logout goes alone.
const logoutUpdateWait = 10 * time.Second

// logoutWaitsSQL holds for such a delivery while the app has not confirmed that update.
// Argument: the latest creation time that waits no more. Every other logout goes at once.
const logoutWaitsSQL = `(reason='` + LogoutOrgNotActive + `' AND created_at>? AND EXISTS(SELECT 1 FROM app_registry r
 JOIN sync_resource_state st ON st.system_id=r.system_id AND st.resource_id=logout_deliveries.user_id
 WHERE r.client_id=logout_deliveries.client_id AND st.kind='user' AND NOT st.active AND st.offboarded_at IS NULL))`

// LogoutOrgNotActive is the reason of a logout whose only cause is the organisation: it is
// suspended, its deletion is scheduled, or the app is turned off for it or for everyone. An
// inactive account update carries it too (inactiveReasonTx). The person did nothing
// and lost nothing of their own, so an app may keep the login and answer it by the
// organisation's status.
const LogoutOrgNotActive = "org_not_active"

// LogoutSignInAgain is the reason of a logout a restore queued: the login is over, but
// nobody's access was taken away, so an app ends its session as expired, not as revoked.
const LogoutSignInAgain = "sign_in_again"

// logoutScope covers the delivery worker's claims and outcomes. Revocations queue rows and
// administrators retry them under their own locks; the row predicates keep both safe.
var logoutScope = workerScope(pgdialect.LockLogoutDelivery, "logout-delivery")

func (s *Store) migrateLogoutDeliveries() error {
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('oauth_clients') WHERE name='backchannel_logout_uri'`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err := s.db.Exec(`ALTER TABLE oauth_clients ADD COLUMN backchannel_logout_uri TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS logout_deliveries (
 id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL, sid TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('queued','delivered','failed')),
 attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', claim_token TEXT NOT NULL DEFAULT '',
 lease_until DATETIME, next_attempt_at DATETIME NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_logout_deliveries_due ON logout_deliveries(status, next_attempt_at);
 CREATE INDEX IF NOT EXISTS idx_logout_deliveries_user ON logout_deliveries(user_id, created_at)`)
	return err
}

// enqueueLogoutTx queues one delivery per client that saw a login matching the predicate
// over oidc_client_sessions (alias cs) and ever registered a back-channel receiver. It must run
// before the session rows are deleted, because the sid mapping cascades with them. It
// covers logins whose browser session is already gone too (app_session_links), so where may
// use only cs.sid, cs.client_id and cs.user_id. An app that is off, or whose address was removed, is owed
// its logout too; ClaimLogoutDelivery holds it until the app can be told.
func enqueueLogoutTx(tx *sql.Tx, now time.Time, event logoutEvent, where string, args ...any) error {
	if err := enqueueLogoutFromTx(tx, now, event, "oidc_client_sessions", where, args...); err != nil {
		return err
	}
	return endKeptLinksTx(tx, now, event, where, args...)
}

// enqueueLogoutFromTx queues the logouts of the rows of one link table matching where, for a
// named event, with that event's reason. A login that was already told to an app without a
// reason gets none.
func enqueueLogoutFromTx(tx *sql.Tx, now time.Time, event logoutEvent, table, where string, args ...any) error {
	if event == 0 {
		return errors.New("a logout must name its event")
	}
	reason, session := `''`, `''`
	if r := event.reason(); r != "" {
		reason = `CASE WHEN EXISTS(SELECT 1 FROM logout_deliveries p WHERE p.user_id=cs.user_id AND p.client_id=cs.client_id AND p.sid=cs.sid AND p.reason='') THEN '' ELSE '` + r + `' END`
		if table == "oidc_client_sessions" { // a kept link's session is gone
			session = `cs.session_id`
		}
	}
	// A delivery is in its user's org; it outlives the user, so it keeps org_id itself.
	_, err := tx.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, reason, session_id, status, attempts, next_attempt_at, created_at, updated_at)
 SELECT u.org_id, lower(hex(randomblob(16))), cs.client_id, cs.user_id, cs.sid, `+reason+`, `+session+`, 'queued', 0, ?, ?, ?
 FROM `+table+` cs JOIN oauth_clients c ON c.id=cs.client_id JOIN users u ON u.id=cs.user_id
 WHERE c.had_logout_receiver AND `+where, append([]any{now, now, now}, args...)...)
	return err
}

// dropLogoutReasonSQL takes the reason from the logouts matching where (over
// logout_deliveries) because the person's own access has ended too. Each is due at once with
// all its attempts, also one already delivered (the app may have kept that login) or given up
// (the app was never told). One in flight is sent again by FinishLogoutDelivery, or once its
// lease lapses. While the app is off, it waits like any other logout (ClaimLogoutDelivery).
// Arguments: now, now, then where's.
func dropLogoutReasonSQL(where string) string {
	return `UPDATE logout_deliveries SET reason='', session_id='', status='queued', attempts=0, last_error='', next_attempt_at=?, updated_at=?
 WHERE reason<>'' AND ` + where
}

func dropLogoutReasonTx(tx *sql.Tx, now time.Time, where string, args ...any) error {
	_, err := tx.Exec(dropLogoutReasonSQL(where), append([]any{now, now}, args...)...)
	return err
}

const logoutDeliveryColumns = `d.id, d.client_id, COALESCE(c.client_name, d.client_id), COALESCE(c.backchannel_logout_uri, ''), d.user_id, d.sid, d.status, d.attempts, d.last_error, d.claim_token, d.next_attempt_at, d.created_at, d.updated_at, d.org_id, d.reason, d.status='queued' AND NOT ` + logoutClientOnSQL

func scanLogoutDelivery(row interface{ Scan(...any) error }) (*LogoutDelivery, error) {
	d := &LogoutDelivery{}
	err := row.Scan(&d.ID, &d.ClientID, &d.ClientName, &d.BackchannelLogoutURI, &d.UserID, &d.SID, &d.Status, &d.Attempts, &d.LastError, &d.ClaimToken, &d.NextAttemptAt, &d.CreatedAt, &d.UpdatedAt, &d.OrgID, &d.Reason, &d.Waiting)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// ClaimLogoutDelivery leases the oldest due delivery whose client has nothing in flight and is
// not paused (LogoutBusy: the refused row keeps a lease without a claim), or returns nil, so
// one unresponsive receiver never holds more than one worker. Logouts without a reason go
// first: a suspended organisation can queue thousands, and a sign-out must not wait behind
// them. The first attempt starts the delivery's age (logoutFreshSQL). A lapsed
// lease is claimable again; a delivery out of attempts is marked failed rather than retried.
// The UPDATE's own WHERE repeats the subquery's test, so a row is only taken while it is
// still claimable, whatever serialises the writers. Claims take turns on logoutScope, so
// two replicas never lease two rows of one client; queueing and retries run beside them.
// Nothing is sent to a client that is off or has no receiver: its rows wait, spending no
// attempt, for logoutWaitLimit. One that waits for its account update (logoutWaitsSQL) is passed
// over, so the client's other logouts go meanwhile.
func (p *PlatformStore) ClaimLogoutDelivery(lease time.Duration) (*LogoutDelivery, error) {
	s := p.s
	now := time.Now().UTC()
	waited, dayAgo := now.Add(-logoutUpdateWait), now.Add(-logoutBusyLimit)
	// Expired leases count as work even with no claimable deliveries: the final attempt must settle.
	// A client with a delivery in flight or a paused queue is no work: idle workers taking the write
	// lock for it on every poll would keep the one that records the outcome waiting.
	if ready, err := s.hasWork(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE status='queued'
 AND ((lease_until<=? AND attempts>=?) OR (next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?) AND `+logoutClientOnSQL+` AND NOT `+logoutWaitsSQL+`
 AND client_id NOT IN (SELECT client_id FROM logout_deliveries WHERE status='queued' AND lease_until>?))))`, now, logoutDeliveryAttempts, now, now, waited, now); err != nil || !ready {
		return nil, err
	}
	tx, err := s.db.BeginTx(logoutScope, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE logout_deliveries SET status='failed', last_error='interrupted repeatedly', claim_token='', lease_until=NULL, updated_at=?
 WHERE status='queued' AND lease_until IS NOT NULL AND lease_until<=? AND attempts>=?`, now, now, logoutDeliveryAttempts); err != nil {
		return nil, err
	}
	token := uuid.NewString()
	res, err := tx.Exec(`UPDATE logout_deliveries SET claim_token=?, lease_until=?, attempts=attempts+1, updated_at=?,
 created_at=CASE WHEN `+logoutFreshSQL+` THEN ? ELSE created_at END
 WHERE id=(SELECT id FROM logout_deliveries WHERE status='queued' AND next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?) AND attempts<?
   AND `+logoutClientOnSQL+` AND NOT `+logoutWaitsSQL+` AND client_id NOT IN (SELECT client_id FROM logout_deliveries WHERE status='queued' AND lease_until>?) ORDER BY (reason<>''), created_at LIMIT 1)
 AND status='queued' AND next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?) AND attempts<?
 AND `+logoutClientOnSQL+` AND NOT `+logoutWaitsSQL+` AND client_id NOT IN (SELECT client_id FROM logout_deliveries WHERE status='queued' AND lease_until>?)`,
		token, now.Add(lease), now, dayAgo, now, now, now, logoutDeliveryAttempts, waited, now, now, now, logoutDeliveryAttempts, waited, now)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, tx.Commit() // Persist exhausted leases even if nothing is claimable.
	}
	d, err := scanLogoutDelivery(tx.QueryRow(`SELECT `+logoutDeliveryColumns+` FROM logout_deliveries d LEFT JOIN oauth_clients c ON c.id=d.client_id WHERE d.claim_token=?`, token))
	if err != nil {
		return nil, err
	}
	return d, tx.Commit()
}

// FinishLogoutDelivery records an attempt's outcome under the worker's claim token. A
// failure schedules the next attempt with exponential backoff until the attempts run out, or,
// for LogoutBusy, until the delivery is too old. If
// the delivery lost its reason while it was in flight, the app has been told the wrong cause:
// it stays due at once with all its attempts, as dropLogoutReasonSQL left it.
func (p *PlatformStore) FinishLogoutDelivery(d *LogoutDelivery, attemptErr error) error {
	s := p.s
	now := time.Now().UTC()
	status, message, next := "delivered", "", now
	spent, paused := true, (*time.Time)(nil)
	var busy *LogoutBusy
	if errors.As(attemptErr, &busy) {
		pause := logoutPause
		if busy.RetryAfter > 0 {
			pause = min(busy.RetryAfter, logoutPauseMax)
		}
		until := now.Add(pause)
		// The wait is the delivery's age, so it doubles from a minute up to the maximum.
		age := now.Sub(d.CreatedAt)
		message, status, spent, paused = attemptErr.Error(), "queued", false, &until
		next = now.Add(max(pause, min(max(age, time.Minute, busy.RetryAfter), logoutRetryMax)))
		if age >= logoutBusyLimit {
			status = "failed"
		}
	} else if attemptErr != nil {
		message, status = attemptErr.Error(), "queued"
		if d.Attempts >= logoutDeliveryAttempts {
			status = "failed"
		}
		next = now.Add(logoutRetryDelay(d.Attempts))
	}
	if len(message) > 200 {
		message = message[:200]
	}
	res, err := s.db.ExecContext(logoutScope, `UPDATE logout_deliveries SET status=CASE WHEN reason=? THEN ? ELSE 'queued' END, attempts=CASE WHEN ? OR reason<>? THEN attempts ELSE attempts-1 END,
 last_error=CASE WHEN reason=? THEN ? ELSE '' END, next_attempt_at=CASE WHEN reason=? THEN ? ELSE next_attempt_at END, claim_token='', lease_until=?, updated_at=? WHERE id=? AND claim_token=? AND claim_token<>''`,
		d.Reason, status, spent, d.Reason, d.Reason, message, d.Reason, next, paused, now, d.ID, d.ClaimToken)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err != nil {
			return err
		}
		return ErrNotFound
	}
	return nil
}

// logoutReasonKept is the longest grace of a scheduled deletion (ScheduleDeletion).
const logoutReasonKept = 90 * 24 * time.Hour

func logoutRetryDelay(attempts int) time.Duration {
	delay := time.Duration(1<<attempts) * 30 * time.Second
	return min(delay, logoutRetryMax)
}

// RetryLogoutDeliveryNow makes one of userID's queued or failed deliveries due
// immediately with a fresh attempt budget; it reports whether a delivery was found.
func (o *OrgStore) RetryLogoutDeliveryNow(userID, id string, audit *AuditEvent) (bool, error) {
	now := time.Now().UTC()
	tx, err := o.beginWrite()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE logout_deliveries SET status='queued', attempts=0, last_error='', next_attempt_at=?, claim_token='', lease_until=NULL, updated_at=? WHERE org_id=? AND id=? AND user_id=? AND status<>'delivered'`, now, now, o.org, id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if err := recordAuditInOrgTx(tx, o.org, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// DeleteLogoutDeliveriesOlderThan prunes delivered rows last touched before cutoff. A
// failed delivery is evidence that an app was never told, so it stays until it succeeds
// or an administrator retries it; the completion view must never read absence as success. One
// delivered with a reason stays for logoutReasonKept: the app may have kept that login, and
// this row is what tells it when the person's own access ends. A delivery that waited
// logoutWaitLimit for its client to be on has nothing left to end.
func (p *PlatformStore) DeleteLogoutDeliveriesOlderThan(cutoff time.Time) error {
	s := p.s
	_, err := s.db.Exec(`DELETE FROM logout_deliveries WHERE (status='delivered' AND updated_at<? AND (reason='' OR updated_at<?))
 OR (status='queued' AND created_at<? AND NOT `+logoutClientOnSQL+`)`, cutoff, cutoff.Add(-logoutReasonKept), time.Now().UTC().Add(-logoutWaitLimit))
	return err
}

// ListLogoutDeliveries returns a user's most recent deliveries, newest first.
func (o *OrgStore) ListLogoutDeliveries(userID string, limit int) ([]LogoutDelivery, error) {
	s := o.s
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.rdb.Query(`SELECT `+logoutDeliveryColumns+` FROM logout_deliveries d LEFT JOIN oauth_clients c ON c.id=d.client_id WHERE d.org_id=? AND d.user_id=? ORDER BY d.created_at DESC, d.id LIMIT ?`, o.org, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogoutDelivery{}
	for rows.Next() {
		d, err := scanLogoutDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}
