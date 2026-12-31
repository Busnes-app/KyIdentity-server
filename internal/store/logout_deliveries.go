package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math/rand/v2"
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
	Reason                                                      string // one of the Logout… reasons, or empty in a row from before LogoutAccessRevoked; the logout token carries it
	Restored                                                    bool   // a restore ended this login, and nothing else has since (restoredLogout); the logout token says so
	Status                                                      string // queued or delivered; failed only from a release that gave up (RequeueFailedLogouts)
	Waiting                                                     bool   // queued until its client is on again
	Attempts                                                    int
	LastError, ClaimToken                                       string
	NextAttemptAt, CreatedAt                                    time.Time
	UpdatedAt                                                   time.Time // while queued: the first attempt the app didn't take, else the last change
}

// LogoutBusy is a delivery the app could not take now: it answered 429 or any 5xx, or did not
// answer at all. Like every other failure it is tried again, and it pauses the app's queue.
// RetryAfter is what the app asked for, or 0.
type LogoutBusy struct {
	Err        error
	RetryAfter time.Duration
}

func (b *LogoutBusy) Error() string { return b.Err.Error() }
func (b *LogoutBusy) Unwrap() error { return b.Err }

const (
	logoutPause        = 30 * time.Second // an app's queue, when it names no time
	logoutPauseMax     = 5 * time.Minute
	logoutRetryMax     = 30 * time.Minute
	logoutOutageAfter  = 15 * time.Minute // a delivery refused for this long is an outage (EvaluateAlerts)
	logoutUntried      = 24 * time.Hour   // due for this long without an attempt: its client was off, or no server ran
	logoutLeaseRetries = 5                // attempts after which one that ended without an outcome waits too
	logoutFairShare    = 4                // every so many claims, on average, takes the longest due
)

// logoutFreshSQL holds for a delivery whose next attempt starts the time it is refused: it was
// not tried since it was queued or sent again (both leave last_error empty), or it was due for
// logoutUntried without being tried. Argument: logoutUntried ago.
const logoutFreshSQL = `(last_error='' OR next_attempt_at<=?)`

// logoutOutageSQL finds the deliveries an app didn't take for logoutOutageAfter. One that waits
// for its client isn't tried, so it is no outage. Arguments: logoutUntried ago,
// logoutOutageAfter ago.
const logoutOutageSQL = `(status='failed' OR (status='queued' AND NOT ` + logoutFreshSQL + ` AND updated_at<=? AND ` + logoutClientOnSQL + `))`

// logoutInterruptedSQL holds for an attempt whose worker recorded no outcome, again and again.
// A paused queue has a lease without a claim. Arguments: now, logoutLeaseRetries.
const logoutInterruptedSQL = `(claim_token<>'' AND lease_until<=? AND attempts>=?)`

// logoutClientOnSQL holds while a delivery's client can be told: it is on and has a receiver.
const logoutClientOnSQL = `client_id IN (SELECT id FROM oauth_clients WHERE enabled AND backchannel_logout_uri<>'')`

// logoutWaitLimit is how long a delivery is tried, or waits for such a client, from when it was
// queued. No app session, linked device or token from before the logout lasts longer: the longest
// is a 90-day token.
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
// inactive account update carries it too (inactiveReason). The person did nothing
// and lost nothing of their own, so an app may keep the login and answer it by the
// organisation's status.
const LogoutOrgNotActive = "org_not_active"

// LogoutSignInAgain is the reason of a logout that a restore, a new password, a reset of the
// factors, a change of rights, a limit or an ordinary sign-out caused (logoutEvent.reason): the
// login is over, but nobody's access was taken away, so an app ends its session as expired, not
// as revoked.
const LogoutSignInAgain = "sign_in_again"

// LogoutAccessRevoked is the reason of a logout that somebody ordered to end a login elsewhere, or
// whose person has lost their own access: a phone then deletes what it keeps. It is final.
// Rows from before it existed have no reason and say either.
const LogoutAccessRevoked = "access_revoked"

// restoredLogout stands in session_id for a login that a restore ended (applyRestoredStateTx): its
// session is gone with every other, so no event can name it any more. Only a LogoutSignInAgain has
// it, and it goes as soon as anything else ends that login too (settleLogoutReasonSQL). No session's
// ID looks like it. A release that doesn't know it would leave it in place after such an event, so
// restoredLogoutsVersion keeps those off the database.
const restoredLogout = "restored"

// restoredLogoutsVersion is the first schema version whose servers all know restoredLogout. An
// older release refuses to start on it. One that already runs keeps running, so a mark is written
// only while no other session uses the database: FenceRestoredDatabase and ImportSQLite leave it out
// otherwise, and a server's start always does on PostgreSQL.
const restoredLogoutsVersion = 83

// migrateRestoredLogouts changes nothing in the database; its number is the point.
func migrateRestoredLogouts(*sql.Tx) error { return nil }

// restoredLogoutSQL holds for such a delivery.
const restoredLogoutSQL = `(reason='` + LogoutSignInAgain + `' AND session_id='` + restoredLogout + `')`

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
// named event, with that event's reason. A login that an app was already told to end for a
// stronger one keeps that, and one of somebody whose own access is over gets
// LogoutAccessRevoked: it may have ended a moment ago, before anything has cleaned up after it.
func enqueueLogoutFromTx(tx *sql.Tx, now time.Time, event logoutEvent, table, where string, args ...any) error {
	if event == 0 {
		return errors.New("a logout must name its event")
	}
	reason, session := `'`+event.reason()+`'`, `''`
	if event.reason() != LogoutAccessRevoked {
		told := func(earlier string) string {
			return `EXISTS(SELECT 1 FROM logout_deliveries p WHERE p.user_id=cs.user_id AND p.client_id=cs.client_id AND p.sid=cs.sid AND p.reason='` + earlier + `')`
		}
		reason = `CASE WHEN NOT ` + ownAppAccessSQL("cs.user_id", "cs.client_id") + ` OR ` + told(LogoutAccessRevoked) + ` THEN '` + LogoutAccessRevoked + `'
 WHEN ` + told("") + ` THEN '' WHEN ` + told(LogoutSignInAgain) + ` THEN '` + LogoutSignInAgain + `' ELSE ` + reason + ` END`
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

// settleLogoutReasonSQL gives the earlier logouts matching where (over logout_deliveries) the
// reason of an event that ends their logins too, if it is a stronger one: LogoutAccessRevoked
// replaces every other and none, LogoutSignInAgain only LogoutOrgNotActive and the mark of a
// restore (restoredLogout), and LogoutOrgNotActive nothing. Each is due at once with its whole logoutWaitLimit, also one
// already delivered (the app may have kept that login). One in flight is sent again by
// FinishLogoutDelivery, or once its lease lapses. While the app is off, it waits like any other
// logout (ClaimLogoutDelivery). A marker changes only with an event that means "everywhere":
// ending one login or one app must not reach every computer. A logout of the whole person never changes
// (personLogoutSQL). Arguments: now, now, now, then where's.
func settleLogoutReasonSQL(event logoutEvent, where string) string {
	set := `UPDATE logout_deliveries SET reason='` + LogoutAccessRevoked + `', session_id=''`
	from := `reason<>'` + LogoutAccessRevoked + `'`
	switch event.reason() {
	case LogoutSignInAgain:
		set = `UPDATE logout_deliveries SET reason=` + signInAgainSQL("logout_deliveries.user_id", "logout_deliveries.client_id") +
			`, session_id=CASE WHEN session_id='` + restoredLogout + `' THEN '' ELSE session_id END`
		from = `(reason='` + LogoutOrgNotActive + `' OR ` + restoredLogoutSQL + `)`
	case LogoutOrgNotActive:
		from = `FALSE`
	default:
		if !event.everywhere() {
			from += ` AND ` + loginSIDSQL
		}
	}
	return set + `, status='queued', attempts=0, last_error='', next_attempt_at=?, created_at=?, updated_at=?
 WHERE ` + from + ` AND NOT ` + personLogoutSQL + ` AND ` + where
}

// weakLogoutReasonSQL holds for a logout that must change when the person's own access ends. It
// begins with the column, for an alias before it, and names each value, so that
// idx_logout_deliveries_reason serves it.
const weakLogoutReasonSQL = `reason IN ('` + LogoutOrgNotActive + `','` + LogoutSignInAgain + `')`

// loginSIDSQL holds for a login's sid; a marker's has a dot (DevicesSIDPrefix), and a logout of the
// whole person has none (personLogoutSQL).
const loginSIDSQL = `(sid<>'' AND sid NOT LIKE '%.%')`

// personLogoutSQL holds for a logout that ends all that one person signed in to at one app before it
// was sent (endEveryoneTx). It keeps the reason it was queued with, whatever happens later: sent again
// it would also end the sign-ins made since, and with LogoutAccessRevoked a phone would then delete
// what it holds.
const personLogoutSQL = `sid=''`

// signInAgainSQL is LogoutSignInAgain, or LogoutAccessRevoked once the user's own access is over.
func signInAgainSQL(user, client string) string {
	return `CASE WHEN ` + ownAppAccessSQL(user, client) + ` THEN '` + LogoutSignInAgain + `' ELSE '` + LogoutAccessRevoked + `' END`
}

func settleLogoutReasonTx(tx *sql.Tx, now time.Time, event logoutEvent, where string, args ...any) error {
	_, err := tx.Exec(settleLogoutReasonSQL(event, where), append([]any{now, now, now}, args...)...)
	return err
}

const logoutDeliveryColumns = `d.id, d.client_id, COALESCE(c.client_name, d.client_id), COALESCE(c.backchannel_logout_uri, ''), d.user_id, d.sid, d.status, d.attempts, d.last_error, d.claim_token, d.next_attempt_at, d.created_at, d.updated_at, d.org_id, d.reason, d.reason='` + LogoutSignInAgain + `' AND d.session_id='` + restoredLogout + `', d.status='queued' AND NOT ` + logoutClientOnSQL

func scanLogoutDelivery(row interface{ Scan(...any) error }) (*LogoutDelivery, error) {
	d := &LogoutDelivery{}
	err := row.Scan(&d.ID, &d.ClientID, &d.ClientName, &d.BackchannelLogoutURI, &d.UserID, &d.SID, &d.Status, &d.Attempts, &d.LastError, &d.ClaimToken, &d.NextAttemptAt, &d.CreatedAt, &d.UpdatedAt, &d.OrgID, &d.Reason, &d.Restored, &d.Waiting)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// ClaimLogoutDelivery leases a due delivery whose client has nothing in flight and is not
// paused (LogoutBusy: the refused row keeps a lease without a claim), a repeat included
// (ClaimLogoutRepeat), or returns nil, so one
// unresponsive receiver never holds more than one worker. Logouts with LogoutAccessRevoked go
// first, with those from before it existed: a lost phone must not wait behind the thousands that
// a suspended organisation can queue. Those with LogoutOrgNotActive go last, since an app may
// keep these logins. Then those not tried yet go before those an app refused. Now and then (logoutLongestDueTurn) the longest due goes first
// instead, so that a steady flow of new logouts keeps none waiting for ever.
// The first attempt starts the time a delivery is refused (logoutFreshSQL). A lapsed
// lease is claimable again; after logoutLeaseRetries attempts it waits logoutRetryMax first.
// The UPDATE's own WHERE repeats the subquery's test, so a row is only taken while it is
// still claimable, whatever serialises the writers. Claims take turns on logoutScope, so
// two replicas never lease two rows of one client; queueing and retries run beside them.
// Nothing is sent to a client that is off or has no receiver: its rows wait, spending no
// attempt, for logoutWaitLimit. One that waits for its account update (logoutWaitsSQL) is passed
// over, so the client's other logouts go meanwhile. Leases and waits go by the database's clock,
// wherever they are written or compared: a server whose own clock is wrong neither takes a live
// lease nor ends a pause. On PostgreSQL a claim passes over a row that somebody's sign-out,
// password change or loss of access is changing just then: waiting for it while holding another
// could end that request as a deadlock.
func (p *PlatformStore) ClaimLogoutDelivery(lease time.Duration) (*LogoutDelivery, error) {
	s := p.s
	now, err := s.logoutClock()
	if err != nil {
		return nil, err
	}
	waited, untried := now.Add(-logoutUpdateWait), now.Add(-logoutUntried)
	// Interrupted attempts count as work even with no claimable deliveries: they must settle.
	// A client with a delivery in flight or a paused queue is no work: idle workers taking the write
	// lock for it on every poll would keep the one that records the outcome waiting.
	if ready, err := s.hasWork(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE status='queued'
 AND (`+logoutInterruptedSQL+` OR (next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?) AND `+logoutClientOnSQL+` AND NOT `+logoutWaitsSQL+`
 AND client_id NOT IN (SELECT client_id FROM logout_deliveries WHERE lease_until>?))))`, now, logoutLeaseRetries, now, now, waited, now); err != nil || !ready {
		return nil, err
	}
	tx, err := s.db.BeginTx(logoutScope, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	skipLocked := s.skipLockedSQL()
	if _, err := tx.Exec(`UPDATE logout_deliveries SET last_error='interrupted repeatedly', claim_token='', lease_until=NULL, next_attempt_at=?
 WHERE id IN (SELECT id FROM logout_deliveries WHERE status='queued' AND `+logoutInterruptedSQL+skipLocked+`)`, now.Add(logoutRetryMax), now, logoutLeaseRetries); err != nil {
		return nil, err
	}
	order := `(reason NOT IN ('','` + LogoutAccessRevoked + `')), (reason='` + LogoutOrgNotActive + `'), (last_error<>''), created_at`
	if s.logoutLongestDueTurn() {
		order = `next_attempt_at`
	}
	token := uuid.NewString()
	const claimable = `status='queued' AND next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?)
 AND ` + logoutClientOnSQL + ` AND NOT ` + logoutWaitsSQL + ` AND client_id NOT IN (SELECT client_id FROM logout_deliveries WHERE lease_until>?)`
	res, err := tx.Exec(`UPDATE logout_deliveries SET claim_token=?, lease_until=?, attempts=attempts+1,
 updated_at=CASE WHEN `+logoutFreshSQL+` THEN ? ELSE updated_at END
 WHERE id=(SELECT id FROM logout_deliveries WHERE `+claimable+` ORDER BY `+order+` LIMIT 1`+skipLocked+`) AND `+claimable,
		token, now.Add(lease), untried, now, now, now, waited, now, now, now, waited, now)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, tx.Commit() // Persist settled attempts even if nothing is claimable.
	}
	d, err := scanLogoutDelivery(tx.QueryRow(`SELECT `+logoutDeliveryColumns+` FROM logout_deliveries d LEFT JOIN oauth_clients c ON c.id=d.client_id WHERE d.claim_token=?`, token))
	if err != nil {
		return nil, err
	}
	return d, tx.Commit()
}

// logoutClock is the database's clock, rounded up to the next millisecond, so that what was
// queued in this one is due.
func (s *Store) logoutClock() (time.Time, error) {
	now, err := s.databaseClock(s.rdb)
	return now.Add(time.Millisecond), err
}

// FinishLogoutDelivery records an attempt's outcome under the worker's claim token. Whatever the
// failure, the delivery is tried again, ever more slowly, until the app takes it or
// logoutWaitLimit has passed (GiveUpOldLogouts). LogoutBusy pauses the app's queue too. If
// the delivery's reason, or that a restore is its only cause, changed while it was in flight, the app has been told the wrong cause:
// it stays due at once and as if never tried, as settleLogoutReasonSQL left it.
func (p *PlatformStore) FinishLogoutDelivery(d *LogoutDelivery, attemptErr error) error {
	s := p.s
	now, err := s.logoutClock()
	if err != nil {
		return err
	}
	status, message, next, since := "delivered", "", now, now
	paused := (*time.Time)(nil)
	if attemptErr != nil {
		status, message, since = "queued", attemptErr.Error(), d.UpdatedAt
		// The wait is how long the app has refused it, so it doubles from a minute up to the maximum.
		wait := max(now.Sub(since), time.Minute)
		var busy *LogoutBusy
		if errors.As(attemptErr, &busy) {
			pause := logoutPause
			if busy.RetryAfter > 0 {
				pause = min(busy.RetryAfter, logoutPauseMax)
			}
			until := now.Add(pause)
			paused, wait = &until, max(wait, busy.RetryAfter)
		}
		next = now.Add(min(wait, logoutRetryMax))
	}
	if len(message) > 200 {
		message = message[:200]
	}
	same := `reason=? AND NOT ` + restoredLogoutSQL
	if d.Restored {
		same = `reason=? AND ` + restoredLogoutSQL
	}
	res, err := s.db.ExecContext(logoutScope, `UPDATE logout_deliveries SET status=CASE WHEN `+same+` THEN ? ELSE 'queued' END,
 last_error=CASE WHEN `+same+` THEN ? ELSE '' END, next_attempt_at=CASE WHEN `+same+` THEN ? ELSE next_attempt_at END, claim_token='', lease_until=?, updated_at=CASE WHEN `+same+` THEN ? ELSE updated_at END WHERE id=? AND claim_token=? AND claim_token<>''`,
		d.Reason, status, d.Reason, message, d.Reason, next, paused, d.Reason, since, d.ID, d.ClaimToken)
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

// logoutLongestDueTurn picks one claim in logoutFairShare, at random, so that no pattern of
// claims can leave the same client out every time.
func (s *Store) logoutLongestDueTurn() bool {
	if s.logoutTurn != nil {
		return s.logoutTurn()
	}
	return rand.IntN(logoutFairShare) == 0
}

// RetryLogoutDeliveryNow makes one of userID's undelivered logouts due immediately, as if it
// had never been tried; it reports whether a delivery was found.
func (o *OrgStore) RetryLogoutDeliveryNow(userID, id string, audit *AuditEvent) (bool, error) {
	now, err := o.s.logoutClock()
	if err != nil {
		return false, err
	}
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

// DeleteLogoutDeliveriesOlderThan prunes delivered rows last touched before cutoff. Every other
// one stays: the completion view must never read absence as success. One delivered with a weaker
// reason than LogoutAccessRevoked stays for logoutReasonKept: the app, or a phone, may have kept
// what the login opened, and this row is what tells it when that must go. A logout of the whole person tells nothing later
// (personLogoutSQL). A row that is being
// changed just then is left for the next pass.
func (p *PlatformStore) DeleteLogoutDeliveriesOlderThan(cutoff time.Time) error {
	const old = `status='delivered' AND updated_at<? AND (reason='` + LogoutAccessRevoked + `' OR ` + personLogoutSQL + ` OR updated_at<?)`
	return p.s.deleteExpiredBatched(`DELETE FROM logout_deliveries WHERE `+old,
		`DELETE FROM logout_deliveries WHERE id IN (SELECT id FROM logout_deliveries WHERE `+old+` LIMIT 1000 FOR UPDATE SKIP LOCKED)`,
		cutoff, cutoff.Add(-logoutReasonKept))
}

// logoutGivenUpAction names the audit row that takes the place of deliveries that were given up.
const logoutGivenUpAction = "system.logout_given_up"

type logoutGivenUpDetails struct {
	ClientID string `json:"clientId"`
	App      string `json:"app"`
	Count    int    `json:"count"`
	Reason   string `json:"reason"`
}

// logoutGiveUpBatch bounds what one transaction of GiveUpOldLogouts holds the writer lock for.
const logoutGiveUpBatch = 200

// GiveUpOldLogouts removes the deliveries an app didn't take within logoutWaitLimit: nothing
// from before the logout is left there to end. One audit row per person and app says that the
// app was never told, in the person's organisation, or on the platform once that is deleted.
// Somebody who was erased is not named again in the organisation's trail.
// A live organisation keeps the same in logouts_given_up for UserOffboarding, so that the missing delivery isn't taken for a delivered one.
func (p *PlatformStore) GiveUpOldLogouts(now time.Time) error {
	for {
		if n, err := p.giveUpOldLogouts(now); err != nil || n < logoutGiveUpBatch {
			return err
		}
	}
}

// giveUpOldLogouts is one transaction of it: the first logoutGiveUpBatch people and apps, with
// all their old deliveries. It reports how many there were.
func (p *PlatformStore) giveUpOldLogouts(now time.Time) (int, error) {
	const old = `status<>'delivered' AND created_at<? AND (lease_until IS NULL OR lease_until<=?)`
	limit := now.Add(-logoutWaitLimit)
	now, err := p.s.logoutClock() // leases go by it
	if err != nil {
		return 0, err
	}
	if work, err := p.s.hasWork(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE `+old+`)`, limit, now); err != nil || !work {
		return 0, err
	}
	tx, err := p.s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	type given struct {
		org, user, client, app string
		count                  int
	}
	var all []given
	// The writer lock keeps the queue as it is between the two statements that choose by this.
	const batch = `FROM logout_deliveries WHERE ` + old + ` GROUP BY org_id, user_id, client_id ORDER BY org_id, user_id, client_id LIMIT ?`
	rows, err := tx.Query(`SELECT CASE WHEN o.id IS NULL OR o.status='deleted' THEN '' ELSE d.org_id END, CASE WHEN o.status<>'deleted' AND EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=d.user_id) THEN '' ELSE d.user_id END,
 d.client_id, COALESCE(c.client_name, d.client_id), d.count
 FROM (SELECT org_id, user_id, client_id, COUNT(*) AS count `+batch+`) d
 LEFT JOIN orgs o ON o.id=d.org_id LEFT JOIN oauth_clients c ON c.id=d.client_id ORDER BY d.org_id, d.user_id, d.client_id`, limit, now, logoutGiveUpBatch)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var g given
		if err := rows.Scan(&g.org, &g.user, &g.client, &g.app, &g.count); err != nil {
			return 0, err
		}
		all = append(all, g)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, g := range all {
		details, err := json.Marshal(logoutGivenUpDetails{ClientID: g.client, App: g.app, Count: g.count, Reason: "the app was never told of this sign-out; given up after 90 days"})
		if err != nil {
			return 0, err
		}
		audit := &AuditEvent{ID: uuid.NewString(), Action: logoutGivenUpAction, ActorUsername: "system",
			TargetID: g.user, TargetType: "user", Outcome: "failure", DetailsJSON: string(details)}
		if err := recordAuditInOrgTx(tx, g.org, audit); err != nil {
			return 0, err
		}
		if g.org == "" || g.user == "" {
			continue // no completion view is left to read it
		}
		if err := recordLogoutGivenUpTx(tx, g.org, audit, g.app, g.count); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`DELETE FROM logout_deliveries WHERE `+old+` AND (org_id, user_id, client_id) IN (SELECT org_id, user_id, client_id `+batch+`)`, limit, now, limit, now, logoutGiveUpBatch); err != nil {
		return 0, err
	}
	return len(all), tx.Commit()
}

const (
	logoutRequeueBatch = 200              // one statement each, under the writer lock
	logoutRequeueOver  = 15 * time.Minute // the pause between two housekeeping passes
	logoutRequeueStep  = 10 * time.Second
)

// RequeueFailedLogouts makes the deliveries an earlier release gave up due again, also those a
// replica on it still gives up during an update. Their first attempts are spread out, app by app and the
// newest first, so that the start after an update is no burst at one app. They keep their error
// and its time, so an alert about them stays open.
func (p *PlatformStore) RequeueFailedLogouts() error {
	if work, err := p.s.hasWork(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE status='failed')`); err != nil || !work {
		return err
	}
	now, err := p.s.logoutClock()
	if err != nil {
		return err
	}
	tx, err := p.s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id, client_id FROM logout_deliveries WHERE status='failed' ORDER BY created_at DESC, id LIMIT ?`, logoutRequeueBatch)
	if err != nil {
		return err
	}
	defer rows.Close()
	byClient := map[string][]string{}
	for rows.Next() {
		var id, client string
		if err := rows.Scan(&id, &client); err != nil {
			return err
		}
		byClient[client] = append(byClient[client], id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, ids := range byClient {
		step := min(logoutRequeueStep, logoutRequeueOver/time.Duration(len(ids)))
		for i, id := range ids {
			if _, err := tx.Exec(`UPDATE logout_deliveries SET status='queued', claim_token='', lease_until=NULL, next_attempt_at=? WHERE id=? AND status='failed'`, now.Add(time.Duration(i+1)*step), id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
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
