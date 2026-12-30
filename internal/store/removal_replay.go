package store

import (
	"context"
	"database/sql"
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
)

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
// never confirmed first and in the next run. It says nothing of active people or groups, nor of
// people who only wait for their organisation or the app to be switched on. The audit row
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
	batches := slices.Collect(slices.Chunk(people, removalReplayBatch))
	if len(batches) == 0 {
		batches = [][]string{nil}
	}
	for i, batch := range batches {
		if err := s.replayBatch(systemID, batch, i == 0, i == len(batches)-1, audit, now, &run); err != nil {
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

// replayBatch queues those of people who are still due.
func (s *Store) replayBatch(systemID string, people []string, first, last bool, audit *AuditEvent, now time.Time, run *RemovalReplay) error {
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
		theirs, list := inListSQL(`st.resource_id`, people)
		if people, err = scanStrings(tx.Query(`SELECT st.resource_id `+due+` AND `+theirs+` ORDER BY st.resource_id`, append(args, list)...)); err != nil {
			return err
		}
	}
	counts := run.Accounts
	if len(people) > 0 {
		if err := userStatesTx(tx, systemID, people, false, true, now); err != nil {
			return err
		}
		if err := countReplaysTx(tx, systemID, people, &counts); err != nil {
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
