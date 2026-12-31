package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/jackc/pgx/v5/pgconn"
)

// A database restored outside this program (a point-in-time restore of PostgreSQL) carries no
// marker file, and nothing in its rows says that time went back. PostgreSQL does tell: every
// restore, like every failover, starts a new timeline. A failover happens on a server that was
// already running, a restore on one started for it. So the servers note the timeline and the
// database's time each minute, and a new timeline on a server started after the last note is
// taken for a restore until an operator says otherwise (docs/RESTORE.md).

const (
	// DatabaseMarkSetting holds the last databaseMark.
	DatabaseMarkSetting = "database_mark"
	// RestoreFenceSetting holds the databaseMark of the last FenceRestoredDatabase.
	RestoreFenceSetting = "restore_fence"
	// FenceSource is the "source" in the details of the fence's system.restored audit row.
	FenceSource = "database"

	databaseRewoundRule = "database_rewound"
)

// ErrDatabaseRewound is a database that looks restored and hasn't been fenced.
var ErrDatabaseRewound = errors.New("this database looks restored from a backup")

// ErrFencePending is a database waiting for its fence: one was started and hasn't finished
// (BeginFence), or whoever swapped the database in wrote the empty mark and none was started.
var ErrFencePending = fmt.Errorf("%w, and fence-restored-database has not finished on it", ErrDatabaseRewound)

// ErrAlreadyFenced is a second fence of the same restore.
var ErrAlreadyFenced = errors.New("this restore was fenced before")

// databaseMark is a moment of one database: its timeline (0 on SQLite, which has none) and its
// own clock in microseconds.
type databaseMark struct {
	Timeline int64 `json:"timeline"`
	At       int64 `json:"at"`
}

func (m databaseMark) String() string { b, _ := json.Marshal(m); return string(b) }

type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

func readMark(q rowQuerier, key string) (raw string, m databaseMark, err error) {
	err = q.QueryRow(`SELECT value FROM system_settings WHERE key=?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", m, nil
	}
	if err != nil {
		return "", m, err
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return "", m, fmt.Errorf("the setting %s is unreadable: %w", key, err)
	}
	return raw, m, nil
}

// databaseNow reads the present mark and when the database server started. A managed
// PostgreSQL that doesn't tell its timeline (a missing function or right) answers ok false; it
// is asked outside a transaction, which the refused question would end.
func (s *Store) databaseNow() (m databaseMark, started int64, ok bool, err error) {
	q := s.atomicDB()
	if !s.postgres {
		err = q.QueryRow(`SELECT ` + s.leaseNow()).Scan(&m.At)
		m.At *= 1000
		return m, 0, true, err
	}
	// The first eight hexadecimal digits of a WAL file's name are its timeline.
	err = q.QueryRow(`SELECT CAST(CAST(('x'||substr(pg_walfile_name(pg_current_wal_lsn()),1,8)) AS bit(32)) AS bigint),
 CAST(floor(extract(epoch from clock_timestamp())*1000000) AS bigint), CAST(floor(extract(epoch from pg_postmaster_start_time())*1000000) AS bigint)`).Scan(&m.Timeline, &m.At, &started)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "42883" || pg.Code == "42501" || pg.Code == "0A000") {
		err = q.QueryRow(`SELECT ` + s.leaseNow()).Scan(&m.At)
		return databaseMark{At: m.At * 1000}, 0, false, err
	}
	return m, started, err == nil, err
}

// MarkDatabase notes the present database timeline and time, or answers ErrDatabaseRewound and
// notes nothing, so that the next start sees the same. A server that has noted before knows
// more than the timeline tells: while its own last note, or a later one, is still there, the
// database lost at most what came after that note, about a minute, and the new timeline is
// taken for a failover or a restart. SQLite and a database that doesn't tell its timeline are
// refused only for an unfinished fence; ok says whether this one is watched.
func (s *Store) MarkDatabase() (ok bool, err error) {
	raw, last, err := readMark(s.atomicDB(), DatabaseMarkSetting)
	if err != nil {
		return false, err
	}
	if raw != "" && last == (databaseMark{}) {
		return true, ErrFencePending
	}
	if !s.postgres {
		return false, nil
	}
	now, started, ok, err := s.databaseNow()
	if err != nil || !ok {
		return false, err
	}
	own := s.lastMark.Load()
	if raw != "" && last.Timeline != now.Timeline && started > last.At && (own == 0 || last.At < own) {
		return true, ErrDatabaseRewound
	}
	// Only over the note just judged: a replica that wrote meanwhile judged a newer one.
	var res sql.Result
	if raw == "" {
		res, err = s.atomicDB().Exec(`INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`, DatabaseMarkSetting, now.String())
	} else {
		res, err = s.atomicDB().Exec(`UPDATE system_settings SET value=?, updated_at=CURRENT_TIMESTAMP WHERE key=? AND value=?`, now.String(), DatabaseMarkSetting, raw)
	}
	if err != nil {
		return true, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return true, err
	} else if n == 1 {
		s.lastMark.Store(now.At)
	}
	return true, nil
}

// AlertDatabaseRewound opens the platform alert of a database that looks restored while servers
// run on it, unless one is open. key names the sign: "timeline", or the app that has read
// further than the directory goes.
func (s *Store) AlertDatabaseRewound(now time.Time, key, title, summary string) error {
	const liveSQL = `SELECT EXISTS(SELECT 1 FROM alerts WHERE org_id IS NULL AND rule='` + databaseRewoundRule + `' AND key=? AND status<>'resolved')`
	if live, err := s.hasWork(liveSQL, key); err != nil || live {
		return err
	}
	settings, err := s.AlertSettings()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(alertScope, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var live bool
	if err := tx.QueryRow(liveSQL, key).Scan(&live); err != nil || live {
		return err
	}
	recipients, err := staffAdminsTx(tx)
	if err != nil {
		return err
	}
	if len(recipients) == 0 {
		recipients = settings.Recipients
	}
	if err := raiseAlertTx(tx, now, alertSpec{databaseRewoundRule, key, "critical", title, summary, 1}, recipients, sql.NullString{}); err != nil {
		return err
	}
	return tx.Commit()
}

// NoticeReadAhead opens an alert when an app has read the organisations further than any number
// this directory ever gave out: it is an older copy that nothing was told about, such as a
// loaded dump, and the app won't see its changes. A restore that is applied renumbers them above.
func (p *PlatformStore) NoticeReadAhead(now time.Time, client *OAuthClient, after int64) error {
	var last int64
	if err := p.s.rdb.QueryRow(`SELECT COALESCE(MAX(revision),0) FROM orgs`).Scan(&last); err != nil || after <= last {
		return err
	}
	name := alertText(client.ClientName)
	return p.s.AlertDatabaseRewound(now, client.ID, "The database looks restored: "+name,
		name+" has read the list of organisations further than this database goes. If the database was restored, stop every KyIdentity server and run fence-restored-database (docs/RESTORE.md).")
}

// SchemaIsOlder tells whether this release would first have to migrate the database. One that a
// newer release migrated is an error.
func (s *Store) SchemaIsOlder() (bool, error) {
	if !s.postgres { // a file from before schema versions
		if versions, err := s.hasWork(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='schema_migrations')`); err != nil || !versions {
			return true, err
		}
	}
	var top, applied int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version),0), COUNT(*) FROM schema_migrations`).Scan(&top, &applied); err != nil {
		return false, err
	}
	if known := migrations[len(migrations)-1].version; top > known {
		return false, fmt.Errorf("the database has schema version %d and this release knows only up to %d: use the release that wrote it, or a newer one", top, known)
	}
	return applied != len(migrations)+1, nil
}

// BeginFence makes every start refuse (ErrFencePending) until FenceRestoredDatabase or
// AcceptDatabaseTimeline has finished. It comes before the migration of a restored database,
// which would otherwise be ready to serve if the fence then failed. It works on every schema
// version, and refuses a restore that was fenced before unless again.
func (s *Store) BeginFence(again bool) error {
	// Not in the transaction: a refused timeline would end it.
	now, _, _, err := s.databaseNow()
	if err != nil {
		return err
	}
	return s.inTx(func(tx *sql.Tx) error {
		if !again {
			if err := notFenced(tx, now); err != nil {
				return err
			}
		}
		return setSetting(tx, DatabaseMarkSetting, databaseMark{}.String())
	})
}

// notFenced answers ErrAlreadyFenced if the last fence was on the present timeline.
func notFenced(tx *sql.Tx, now databaseMark) error {
	raw, last, err := readMark(tx, RestoreFenceSetting)
	if err == nil && raw != "" && last.Timeline == now.Timeline {
		err = fmt.Errorf("%w, on %s", ErrAlreadyFenced, time.UnixMicro(last.At).UTC().Format(time.RFC3339))
	}
	return err
}

// OpenMaintenanceStore opens an initialized database as OpenInstallerStore does; on PostgreSQL
// its sessions carry the application name app (OtherSessions).
func OpenMaintenanceStore(databaseURL, path, app string) (*Store, error) {
	if databaseURL == "" {
		return OpenInstallerStore(path, false)
	}
	named, err := WithApplicationName(databaseURL, app)
	if err != nil {
		return nil, err
	}
	return openPostgres(named, "", false, false, false, config.PostgresPoolConfig{})
}

// WithApplicationName is databaseURL with sessions that carry the application name app.
func WithApplicationName(databaseURL, app string) (string, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return "", errors.New("the database address is not a URL") // the error would quote it
	}
	q := u.Query()
	q.Set("application_name", app)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// OtherSessions counts the sessions of the same database login on this PostgreSQL database that
// don't carry the application name app: servers still running, or the pooler's connections of
// stopped ones. pg_stat_activity names the login, which a role set in the address doesn't change,
// so it is compared with session_user. SQLite can't tell and answers 0.
func (s *Store) OtherSessions(app string) (n int, err error) {
	if !s.postgres {
		return 0, nil
	}
	err = s.atomicDB().QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE datname=current_database() AND usename=session_user AND application_name<>?`, app).Scan(&n)
	return n, err
}

// PostgreSQL shows every login the database, pid, usesysid and application_name of other logins'
// sessions, but not their state or backend_type, so don't filter on those. Only autovacuum has no
// usesysid. A name it doesn't show counts as another session.
const otherSessionsSQL = `SELECT pid, COALESCE(usename,''), COALESCE(application_name,'') FROM pg_stat_activity
 WHERE datname=current_database() AND usesysid IS NOT NULL AND application_name IS DISTINCT FROM ? ORDER BY pid`

// DatabaseSession is another session on the database, with what PostgreSQL shows every login of it.
type DatabaseSession struct {
	PID        int64
	Login, App string
}

func (d DatabaseSession) String() string {
	return fmt.Sprintf("pid %d, login %q, application %q", d.PID, d.Login, d.App)
}

// rowsQuery is a transaction or a pool.
type rowsQuery interface {
	Query(string, ...any) (*sql.Rows, error)
}

// anyOtherSessions lists every session on db's database that doesn't carry the application name
// app, of whatever login: more than OtherSessions counts.
func anyOtherSessions(db rowsQuery, app string) (found []DatabaseSession, err error) {
	rows, err := db.Query(otherSessionsSQL, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d DatabaseSession
		if err := rows.Scan(&d.PID, &d.Login, &d.App); err != nil {
			return nil, err
		}
		found = append(found, d)
	}
	return found, rows.Err()
}

// AnyOtherSessions is anyOtherSessions outside a transaction; SQLite can't tell and answers none.
// It only reads and takes no writer's turn: put-back-records asks while it holds that itself.
func (s *Store) AnyOtherSessions(app string) (found []DatabaseSession, err error) {
	if !s.postgres {
		return nil, nil
	}
	return anyOtherSessions(s.atomicDB(), app)
}

// SessionsOn is AnyOtherSessions on a PostgreSQL database that may still be empty. It changes nothing.
// A pooler keeps its session, so a restore that follows has to use the same app (ImportOptions.App).
func SessionsOn(databaseURL, app string) ([]DatabaseSession, error) {
	named, err := WithApplicationName(databaseURL, app)
	if err != nil {
		return nil, err
	}
	s, _, err := connectPostgres(named, "", false)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.AnyOtherSessions(app)
}

// FenceRestoredDatabase does for a database restored outside this program what a start does
// after `kyidentity restore`: applyRestoredStateTx, once per restore unless again, with its
// audit row, in one transaction. A dry run rolls it back and still reports. alone says that no
// server uses the database (AnyOtherSessions, asked once the schema was up to date).
func (s *Store) FenceRestoredDatabase(audit *AuditEvent, again, dryRun, alone bool) (RestoreReport, error) {
	var report RestoreReport
	return report, s.settleRestoreTx(audit, dryRun, func(tx *sql.Tx, now databaseMark) error {
		if !again {
			if err := notFenced(tx, now); err != nil {
				return err
			}
		}
		// The restore's clock is the database's: every server that starts afterwards reads it.
		var err error
		if report, err = s.applyRestoredStateTx(tx, time.UnixMicro(now.At).UTC(), audit, alone); err != nil {
			return err
		}
		return setSetting(tx, RestoreFenceSetting, now.String())
	})
}

// AcceptDatabaseTimeline records that the database's new timeline is not a restore, with its
// audit row. It changes nothing else.
func (s *Store) AcceptDatabaseTimeline(audit *AuditEvent, dryRun bool) error {
	if !s.postgres {
		return errors.New("only PostgreSQL has timelines")
	}
	return s.settleRestoreTx(audit, dryRun, func(*sql.Tx, databaseMark) error { return nil })
}

var errDryRun = errors.New("dry run")

// settleRestoreTx runs fn, makes the present the noted mark and closes the alerts about it.
func (s *Store) settleRestoreTx(audit *AuditEvent, dryRun bool, fn func(*sql.Tx, databaseMark) error) error {
	now, _, ok, err := s.databaseNow()
	if err != nil {
		return err
	}
	err = s.auditedTx(audit, func(tx *sql.Tx) error {
		if err := fn(tx, now); err != nil {
			return err
		}
		if s.postgres && ok {
			if err := setSetting(tx, DatabaseMarkSetting, now.String()); err != nil {
				return err
			}
		} else if _, err := tx.Exec(`DELETE FROM system_settings WHERE key=?`, DatabaseMarkSetting); err != nil {
			return err
		}
		at := time.UnixMicro(now.At).UTC()
		if _, err := tx.Exec(`UPDATE alerts SET status='resolved', resolved_at=?, last_seen=? WHERE rule=? AND status<>'resolved'`, at, at, databaseRewoundRule); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	})
	if errors.Is(err, errDryRun) {
		return nil
	}
	return err
}
