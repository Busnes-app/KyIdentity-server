package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

const (
	// removalReplayEvery is how old a confirmation is before the app is told again: once a day
	// for a timer that runs every hour.
	removalReplayEvery = 23 * time.Hour
	// removalReplayFor is how long after a removal it is repeated: longer than any backup an
	// app is restored from is kept. One the app never confirmed has no such limit.
	removalReplayFor = 45 * 24 * time.Hour
	// removalReplayMax bounds one run, so an app never gets everybody at once.
	removalReplayMax = 500
	// removalReplayBatch bounds one transaction, during which sign-ins wait.
	removalReplayBatch = 50
	// replaysPerClaim bounds what a change that happens now may have to wait for.
	replaysPerClaim = 10
	// roleReplayFrom and roleReplayUntil are the ages between which an update that took a role
	// away is repeated: about twice, removalReplayEvery apart.
	roleReplayFrom  = 12 * time.Hour
	roleReplayUntil = 48 * time.Hour
)

// roleReplaySQL holds for a connector st.system_id of an app that keeps people's roles from account
// updates alone. The others end the login a role change names (PlatformStore.ClaimLogoutRepeat).
// The app has to apply by version, as a repeat without an answer is dropped (dropRoleReplayTx).
var roleReplaySQL = `EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=st.system_id AND a.client_id IN ('kypost','kynotes')) AND ` + appliesByVersionSQL("st.system_id")

// removalReplaySetting and a connector's ID are the system_settings key of the Unix time of its
// last finished run of ReplayRemovals.
const removalReplaySetting = "removals_replayed:"

// unrecordedRemovalSQL is true of a sync_resource_state row st of somebody without access of
// their own that does not say since when: nothing was sent when they lost it, as with an app
// switched off for the organisation or a switched-off connector.
const unrecordedRemovalSQL = `st.kind='user' AND NOT st.active AND st.removed_at IS NULL AND ` + noOwnAccessSQL

const noOwnAccessSQL = `NOT EXISTS(SELECT 1 FROM own_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=st.resource_id)`

// migrateRemovalReplay adds removed_at, since when a person has lacked access of their own, and
// replay, which marks a repeated removal. For somebody removed earlier the app's
// confirmation stands in for the time, or else that of the upgrade.
func migrateRemovalReplay(tx *sql.Tx) error {
	for _, c := range [][3]string{{"sync_resource_state", "removed_at", "DATETIME"}, {"account_sync_events", "replay", "BOOLEAN NOT NULL DEFAULT FALSE"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
	}
	return recordEarlierRemovalsTx(tx)
}

func migrateRemovalReplayPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE sync_resource_state ADD COLUMN IF NOT EXISTS removed_at TIMESTAMPTZ`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE account_sync_events ADD COLUMN IF NOT EXISTS replay BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		return err
	}
	return recordEarlierRemovalsTx(tx)
}

func recordEarlierRemovalsTx(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE sync_resource_state SET removed_at=COALESCE(offboarded_at,?) WHERE kind='user' AND NOT active AND reason<>'`+LogoutOrgNotActive+`' AND removed_at IS NULL`, time.Now().UTC())
	return err
}

// eventTimeTx is when what ev tells happened: for a replay the removal itself.
func eventTimeTx(tx *sql.Tx, ev *AccountSyncEvent) (time.Time, error) {
	var removed time.Time
	err := tx.QueryRow(`SELECT st.removed_at FROM account_sync_events e JOIN sync_resource_state st ON st.system_id=e.system_id AND st.resource_id=e.user_id
 WHERE e.id=? AND e.replay AND st.removed_at IS NOT NULL`, ev.ID).Scan(&removed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && removed.After(ev.CreatedAt)) {
		return ev.CreatedAt, nil
	}
	return removed, err
}

// RemovalReplay is one run of ReplayRemovals.
type RemovalReplay struct {
	Accounts ResyncCounts
	// Skipped: the app has not answered the last run's removals yet, and nothing was queued.
	Skipped bool
	// Blocked is why the worker sends this connector nothing, as in SyncBacklog.
	Blocked string
	// unanswered: the app keeps failing on a removal of an earlier run, so this one does not
	// count as finished.
	unanswered bool
}

// ReplayRemovals tells a connector again of people who are disabled, unassigned or deleted, in
// case a removal was lost there: at most once a day each and for removalReplayFor, those it
// never confirmed first and in the next run. It says nothing of groups, nor of
// people who only wait for their organisation or the app to be switched on. With what is left of
// the run, KyPost and KyNotes are told again of active people who lost a role (roleLosses). The audit row
// commits with the first queued work. Two servers may run it at once: each batch looks again.
func (s *Store) ReplayRemovals(systemID string, audit *AuditEvent) (run RemovalReplay, err error) {
	now := time.Now().UTC()
	backlog, err := s.SyncBacklog(systemID)
	if err != nil {
		return run, err
	}
	if run.Blocked = backlog.Blocked; run.Blocked != "" {
		return run, s.startReplayClock(systemID, now)
	}
	due, args := s.dueReplaysSQL(systemID, now)
	people, err := scanStrings(s.rdb.Query(`SELECT st.resource_id `+due+` ORDER BY CASE WHEN st.offboarded_at IS NULL THEN 0 ELSE 1 END,st.offboarded_at,st.resource_id LIMIT ?`, append(args, removalReplayMax)...))
	if err != nil {
		return run, err
	}
	lost, err := s.roleLosses(systemID, now, removalReplayMax-len(people))
	if err != nil {
		return run, err
	}
	removals := slices.Collect(slices.Chunk(people, removalReplayBatch))
	batches := append(removals, slices.Collect(slices.Chunk(lost, removalReplayBatch))...)
	if len(batches) == 0 {
		batches = [][]string{nil}
	}
	for i, batch := range batches {
		if err := s.replayBatch(systemID, batch, i >= len(removals), i == 0, i == len(batches)-1, audit, now, &run); err != nil {
			return run, err
		}
		if run.Skipped {
			return run, s.startReplayClock(systemID, now)
		}
	}
	if run.unanswered {
		return run, s.startReplayClock(systemID, now)
	}
	return run, nil
}

// startReplayClock has the age of the last finished run grow from now for a connector that has
// had none yet, so that an alert on it also finds one that never gets that far.
func (s *Store) startReplayClock(systemID string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO system_settings(key,value,updated_at) SELECT ?,?,CURRENT_TIMESTAMP FROM paired_systems WHERE id=? ON CONFLICT(key) DO NOTHING`,
		removalReplaySetting+systemID, strconv.FormatInt(now.Unix(), 10), systemID)
	return err
}

// dueReplaysSQL finds whom ReplayRemovals names: FROM and WHERE, with their arguments.
func (s *Store) dueReplaysSQL(systemID string, now time.Time) (string, []any) {
	return `FROM sync_resource_state st WHERE st.system_id=? AND st.kind='user' AND NOT st.active AND st.removed_at IS NOT NULL
 AND (st.offboarded_at IS NULL OR (st.offboarded_at<=? AND st.removed_at>?)) AND ` + noOwnAccessSQL + `
 AND NOT EXISTS(SELECT 1 FROM sync_delivery_attempts d WHERE d.system_id=st.system_id AND d.user_id=st.resource_id)
 AND NOT EXISTS(SELECT 1 FROM account_sync_events WHERE system_id=st.system_id AND user_id=st.resource_id AND status IN ('pending','failed') AND ` + s.removalSQL() + `)`,
		[]any{systemID, now.Add(-removalReplayEvery), now.Add(-removalReplayFor)}
}

// dueRoleReplaysSQL finds active people without anything on its way to them, whom no repeat named
// for a day: FROM and WHERE, with their arguments.
func dueRoleReplaysSQL(systemID string, now time.Time) (string, []any) {
	return `FROM sync_resource_state st WHERE st.system_id=? AND st.kind='user' AND st.active AND st.provisioned AND ` + roleReplaySQL + `
 AND EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=st.resource_id)
 AND NOT EXISTS(SELECT 1 FROM sync_delivery_attempts d WHERE d.system_id=st.system_id AND d.user_id=st.resource_id)
 AND NOT EXISTS(SELECT 1 FROM account_sync_events e WHERE e.system_id=st.system_id AND e.user_id=st.resource_id AND (e.status<>'delivered' OR (e.replay AND e.created_at>?)))`,
		[]any{systemID, now.Add(-removalReplayEvery)}
}

// roleUpdatesSQL finds what the outbox says of the roles of people who had an update between the
// two times: those updates and the last one before them. FROM, WHERE and ORDER BY, with their
// arguments. However many updates it keeps, a run reads no others.
func roleUpdatesSQL(systemID string, now, from, until time.Time) (string, []any) {
	const update = `u.system_id=st.system_id AND u.user_id=st.resource_id AND u.status='delivered' AND NOT u.replay AND u.event_type IN ('user.created','user.updated')`
	due, args := dueRoleReplaysSQL(systemID, now)
	return `FROM account_sync_events u JOIN (SELECT st.system_id,st.resource_id ` + due + `
 AND EXISTS(SELECT 1 FROM account_sync_events u WHERE ` + update + ` AND u.created_at>? AND u.created_at<=?)) st ON ` + update + ` AND u.created_at<=?
 AND (u.created_at>? OR NOT EXISTS(SELECT 1 FROM account_sync_events l WHERE l.system_id=u.system_id AND l.user_id=u.user_id AND l.status='delivered' AND NOT l.replay
  AND l.event_type IN ('user.created','user.updated') AND l.created_at<=? AND l.rowid>u.rowid)) ORDER BY u.user_id,u.rowid`, append(args, from, until, until, from, from)
}

// roleLosses returns up to limit active people an update of the last two days took a role from.
// It reads that from the outbox (kept 7 days). Without an earlier update there it can't tell, so
// such a person counts too, after the others.
func (s *Store) roleLosses(systemID string, now time.Time, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	from, until := now.Add(-roleReplayUntil), now.Add(-roleReplayFrom)
	updates, args := roleUpdatesSQL(systemID, now, from, until)
	rows, err := s.rdb.Query(`SELECT u.user_id,u.created_at,u.revision,u.payload_json `+updates, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type loss struct {
		user string
		at   time.Time
	}
	var known, possible []loss
	add := func(to *[]loss, l loss) {
		if n := len(*to); n > 0 && (*to)[n-1].user == l.user {
			(*to)[n-1] = l
		} else {
			*to = append(*to, l)
		}
	}
	var last string
	var had []string
	for rows.Next() {
		var l loss
		var revision int
		var payload string
		if err := rows.Scan(&l.user, &l.at, &revision, &payload); err != nil {
			return nil, err
		}
		var body struct {
			Active *bool
			Roles  []struct{ Value string }
		}
		if json.Unmarshal([]byte(payload), &body) != nil || body.Active == nil || !*body.Active {
			continue // what the app was told of somebody inactive says nothing of their roles
		}
		has := make([]string, len(body.Roles))
		for i, r := range body.Roles {
			has[i] = r.Value
		}
		if inTime := l.at.After(from) && !l.at.After(until); !inTime {
		} else if l.user != last {
			if revision > 1 {
				add(&possible, l)
			}
		} else if slices.ContainsFunc(had, func(role string) bool { return !slices.Contains(has, role) }) {
			add(&known, l)
		}
		last, had = l.user, has
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var people []string
	for _, losses := range [][]loss{known, possible} {
		slices.SortStableFunc(losses, func(a, b loss) int { return a.at.Compare(b.at) })
		for _, l := range losses {
			if len(people) < limit && !slices.Contains(people, l.user) {
				people = append(people, l.user)
			}
		}
	}
	return people, nil
}

// dropRoleReplayTx takes a repeat about somebody active out of the outbox once the app didn't take
// it, and reports whether ev was one: it must neither mark the connector as failing nor be tried
// like a change. The next run queues it again. If the app was busy or gave no answer, the others
// that wait go too. A receiver that applies by version takes nothing older than what it has, so an
// attempt without an answer holds nothing up.
func (s *Store) dropRoleReplayTx(tx *sql.Tx, ev AccountSyncEvent, all bool) (bool, error) {
	mine := `replay AND ` + s.createOrUpdateSQL()
	res, err := tx.Exec(`DELETE FROM account_sync_events WHERE id=? AND claim_token=? AND `+mine, ev.ID, ev.ClaimToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 || !all {
		return n > 0, err
	}
	_, err = tx.Exec(`DELETE FROM account_sync_events WHERE system_id=? AND status='pending' AND lease_until IS NULL AND `+unsentSQL+` AND `+mine, ev.SystemID)
	return true, err
}

// DropStaleRoleReplay ends the attempt of a repeat about somebody active if they, or what they
// have, changed since it was queued, and reports whether it did: asked directly before the request,
// so that the change goes out alone. A change recorded later than this waits behind the attempt
// and has a higher version.
func (s *Store) DropStaleRoleReplay(ev AccountSyncEvent) (bool, error) {
	if ev.Removal() {
		return false, nil
	}
	stale := `id=? AND claim_token=? AND replay AND ` + s.createOrUpdateSQL() + ` AND NOT EXISTS(SELECT 1 FROM sync_resource_state st
 WHERE st.system_id=account_sync_events.system_id AND st.resource_id=account_sync_events.user_id AND st.active AND st.revision=account_sync_events.revision)`
	if is, err := s.hasWork(`SELECT EXISTS(SELECT 1 FROM account_sync_events WHERE `+stale+`)`, ev.ID, ev.ClaimToken); err != nil || !is {
		return false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM account_sync_events WHERE `+stale, ev.ID, ev.ClaimToken); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM sync_delivery_attempts WHERE token=?`, ev.ClaimToken); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// replayBatch queues those of people who are still due: removals, or active people with their
// roles.
func (s *Store) replayBatch(systemID string, people []string, active, first, last bool, audit *AuditEvent, now time.Time, run *RemovalReplay) error {
	tx, err := s.db.BeginTx(pgdialect.WithLockCaller(context.Background(), pgdialect.LockProvisioning), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if first {
		// One the app keeps failing on does not stop the others, once it takes something again.
		waits := `EXISTS(SELECT 1 FROM account_sync_events e JOIN paired_systems p ON p.id=e.system_id WHERE e.system_id=? AND e.replay AND e.status='pending'`
		if err := tx.QueryRow(`SELECT `+waits+`),`+waits+` AND (e.attempts<? OR p.last_synced_at IS NULL OR p.last_synced_at<=e.created_at))`,
			systemID, systemID, SyncAttemptBudget).Scan(&run.unanswered, &run.Skipped); err != nil || run.Skipped {
			return err
		}
	}
	if len(people) > 0 {
		due, args := s.dueReplaysSQL(systemID, now)
		if active {
			due, args = dueRoleReplaysSQL(systemID, now)
		}
		theirs, list := inListSQL(`st.resource_id`, people)
		if people, err = scanStrings(tx.Query(`SELECT st.resource_id `+due+` AND `+theirs+` ORDER BY st.resource_id`, append(args, list)...)); err != nil {
			return err
		}
	}
	counts := run.Accounts
	if len(people) > 0 {
		if err := userStatesTx(tx, systemID, people, active, true, now); err != nil {
			return err
		}
		if active {
			counts.Active += len(people)
		} else if err := countReplaysTx(tx, systemID, people, &counts); err != nil {
			return err
		}
		if run.Accounts == (ResyncCounts{}) {
			if err := recordAuditTx(tx, audit); err != nil {
				return err
			}
		}
	}
	if last && !run.unanswered {
		if _, err := tx.Exec(`INSERT INTO system_settings(key,value,updated_at) SELECT ?,?,CURRENT_TIMESTAMP FROM paired_systems WHERE id=?
 ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, removalReplaySetting+systemID, strconv.FormatInt(now.Unix(), 10), systemID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	run.Accounts = counts
	return nil
}

func countReplaysTx(tx *sql.Tx, systemID string, people []string, c *ResyncCounts) error {
	theirs, list := inListSQL(`user_id`, people)
	rows, err := tx.Query(`SELECT event_type,COUNT(*) FROM account_sync_events WHERE system_id=? AND replay AND status='pending' AND `+theirs+` GROUP BY event_type`, systemID, list)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			return err
		}
		switch kind {
		case "user.erased":
			c.Erased += n
		case "user.deleted":
			c.Deleted += n
		default:
			c.Inactive += n
		}
	}
	return rows.Err()
}

// RemovalReplayTimes is when each enabled connector's last finished run of ReplayRemovals was.
func (s *Store) RemovalReplayTimes() (map[string]int64, error) {
	rows, err := s.rdb.Query(`SELECT s.key,s.value FROM system_settings s JOIN paired_systems p ON s.key=?||p.id WHERE p.status<>'disabled'`, removalReplaySetting)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	times := map[string]int64{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		if at, err := strconv.ParseInt(value, 10, 64); err == nil {
			times[strings.TrimPrefix(key, removalReplaySetting)] = at
		}
	}
	return times, rows.Err()
}
