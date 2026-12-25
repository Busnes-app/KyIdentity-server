package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"
)

// Postgres reports whether this store runs on Postgres.
func (s *Store) Postgres() bool { return s.postgres }

// atomicDB is the pool for a statement that is atomic on its own (see
// pgdialect.NewUnlockedConnector): on Postgres it skips the writer lock, so rate limits,
// session touches and sign-in counters never queue behind other writes.
func (s *Store) atomicDB() *sql.DB {
	if s.free != nil {
		return s.free
	}
	return s.db
}

// MaxWriterLockWait is the longest this process has waited for the store's writer lock,
// 0 on SQLite. ResetWriterLockWait starts the count again.
func (s *Store) MaxWriterLockWait() time.Duration {
	if !s.postgres {
		return 0
	}
	return pgdialect.MaxLockWait(s.writerKey)
}

func (s *Store) ResetWriterLockWait() { pgdialect.ResetLockWait(s.writerKey) }

// NewPostgres opens the shared Postgres database at rawURL and brings its schema to the
// version this code knows. Logs and errors name only the host and the database.
func NewPostgres(rawURL string) (*Store, error) {
	return NewPostgresWithTenancy(rawURL, "single", config.PostgresPoolConfig{})
}

// NewPostgresWithTenancy records tenancy when creating a fresh database.
func NewPostgresWithTenancy(rawURL, tenancy string, pools config.PostgresPoolConfig) (*Store, error) {
	return openPostgres(rawURL, "", true, false, tenancy == "multi", pools)
}

// openPostgres opens the pools; migrate brings the schema up to date, otherwise the schema
// must exist already. readOnly makes both pools read-only sessions (OpenInstallerStore's
// inspection mode): every write is refused by the server, as SQLite's mode=ro does.
func openPostgres(rawURL, searchPath string, migrate, readOnly, initializeMulti bool, pools config.PostgresPoolConfig) (*Store, error) {
	where := pgdialect.Describe(rawURL)
	writeLimits, readLimits, atomicLimits := pools.Pools()
	s, read, err := connectPostgresPool(rawURL, searchPath, readOnly, writeLimits)
	if err != nil {
		return nil, err
	}
	u := rawURL
	if searchPath != "" {
		u = withSearchPath(rawURL, searchPath)
	}
	if !readOnly {
		free, err := pgdialect.NewUnlockedConnector(u)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		// Atomic statements are short; a few connections keep them off the locked pool,
		// whose connections can all be waiting for the writer lock.
		s.free = openPool(free, atomicLimits)
		s.ddlConnector = free
	}
	var needOnlineIndexRetry bool
	var onlineIndexCfg pgOnlineIndexConfig
	if migrate {
		onlineIndexCfg = currentPGOnlineIndexConfig()
		if err := s.withPostgresMigrationLockCtx(context.Background(), func() error {
			if _, err := s.db.Exec(`CREATE EXTENSION IF NOT EXISTS citext`); err != nil {
				return fmt.Errorf("creating the citext extension: %w", err)
			}
			if err := checkPostgresCollation(s.db); err != nil {
				return err
			}
			if initializeMulti {
				if err := s.initializeMultiTenantPostgres(); err != nil {
					return fmt.Errorf("initializing multi-tenant schema: %w", err)
				}
			}
			return s.migrate()
		}); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("schema creation failed on %s: %w", where, err)
		}
	} else {
		var initialized bool
		if err := s.db.QueryRow(`SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&initialized); err != nil || !initialized {
			_ = s.Close()
			return nil, fmt.Errorf("the Postgres database at %s is not initialized (err %v)", where, err)
		}
	}
	s.rdb = openPool(read, readLimits)
	if migrate {
		// Online indexes are purely an optimization: check validity on s.rdb and, if any
		// index is missing or INVALID, run CREATE/DROP INDEX CONCURRENTLY on a dedicated
		// standalone connection outside Store.free/db/rdb. Never abort startup if a
		// concurrent long-running transaction causes lock_timeout.
		startupCtx := context.Background()
		var cancel context.CancelFunc
		if onlineIndexCfg.startupBudget > 0 {
			startupCtx, cancel = context.WithTimeout(startupCtx, onlineIndexCfg.startupBudget)
			defer cancel()
		}
		if err := s.ensurePostgresOnlineIndexesWithConfig(startupCtx, onlineIndexCfg); err != nil {
			logPostgresOnlineIndexWarning("startup", err, 0)
			needOnlineIndexRetry = true
		}
	}
	if !readOnly {
		probe, err := pgdialect.NewUnlockedConnector(u)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		// One connection beyond KYIDENTITY_DB_MAX_OPEN_CONNS, for readiness only.
		s.probe = openPool(probe, config.PostgresPool{Open: 1, Idle: 1, Lifetime: atomicLimits.Lifetime})
		s.idle = map[*sql.DB]int{s.db: writeLimits.Idle, s.rdb: readLimits.Idle, s.free: atomicLimits.Idle}
	}
	if needOnlineIndexRetry {
		s.startPostgresOnlineIndexRetry(onlineIndexCfg)
	}
	log.Printf("database: Postgres at %s", where)
	return s, nil
}

// connectPostgres opens the write pool, checks it connects, and returns a Store on it with
// the read pool's connector; nothing in the database is read or written.
func connectPostgres(rawURL, searchPath string, readOnly bool) (*Store, driver.Connector, error) {
	write, _, _ := (config.PostgresPoolConfig{}).Pools()
	return connectPostgresPool(rawURL, searchPath, readOnly, write)
}

func connectPostgresPool(rawURL, searchPath string, readOnly bool, limits config.PostgresPool) (*Store, driver.Connector, error) {
	where := pgdialect.Describe(rawURL)
	if searchPath != "" {
		rawURL = withSearchPath(rawURL, searchPath)
	}
	write, err := pgdialect.NewConnector(rawURL, readOnly)
	if err != nil {
		return nil, nil, err
	}
	read, err := pgdialect.NewConnector(rawURL, true)
	if err != nil {
		return nil, nil, err
	}
	db := openPool(write, limits)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("connecting to Postgres at %s: %w", where, err)
	}
	writerKey, migrationKey := pgdialect.LockKeys(searchPath)
	onlineIndexKey := postgresAdvisoryKey(searchPath + ":online_indexes")
	return &Store{
		db:             db,
		rdb:            db,
		postgres:       true,
		writerKey:      writerKey,
		migrationKey:   migrationKey,
		onlineIndexKey: onlineIndexKey,
	}, read, nil
}

// PostgresPoolStats omits aliases and pools that are not configured.
func (s *Store) PostgresPoolStats() map[string]sql.DBStats {
	out := make(map[string]sql.DBStats, 3)
	if s.postgres {
		out["write"] = s.db.Stats()
		if s.rdb != s.db {
			out["read"] = s.rdb.Stats()
		}
		if s.free != nil {
			out["atomic"] = s.free.Stats()
		}
	}
	return out
}

func openPool(c driver.Connector, limits config.PostgresPool) *sql.DB {
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(limits.Open)
	db.SetMaxIdleConns(limits.Idle)
	db.SetConnMaxLifetime(limits.Lifetime)
	db.SetConnMaxIdleTime(limits.IdleTime)
	return db
}

// checkPostgresCollation refuses a database whose text rules differ from SQLite's: NOCASE
// and lower() fold ASCII letters only and compare bytes otherwise, which on Postgres needs
// the C locale (LC_COLLATE and LC_CTYPE) and citext for the case-insensitive columns.
func checkPostgresCollation(q interface{ QueryRow(string, ...any) *sql.Row }) error {
	var recent, utf8, lowerASCII, citextKeepsAccents, citextFoldsASCII, bytewise bool
	err := q.QueryRow(`SELECT current_setting('server_version_num')::int>=160000, current_setting('server_encoding')='UTF8', lower('É')='É', 'É'::citext<>'é'::citext, 'A'::citext='a'::citext, 'B'<'a'`).
		Scan(&recent, &utf8, &lowerASCII, &citextKeepsAccents, &citextFoldsASCII, &bytewise)
	if err != nil {
		return fmt.Errorf("checking the database collation: %w", err)
	}
	if !recent {
		return errors.New("Postgres 16 or newer is required") // IS JSON
	}
	if !utf8 || !lowerASCII || !citextKeepsAccents || !citextFoldsASCII || !bytewise {
		return errors.New("the Postgres database must use encoding UTF8 with the C locale (LC_COLLATE and LC_CTYPE C), so names compare exactly as on SQLite; create it with CREATE DATABASE ... ENCODING 'UTF8' LOCALE 'C' TEMPLATE template0")
	}
	return nil
}

// withPostgresMigrationLock is withMigrationLease on Postgres: a session advisory lock held
// on one pinned connection, so a holder that dies releases it with its connection.
func (s *Store) withPostgresMigrationLock(fn func() error) error {
	return s.withPostgresMigrationLockCtx(context.Background(), fn)
}

// postgresAdvisoryKey derives a deterministic 64-bit PostgreSQL advisory lock key from name.
func postgresAdvisoryKey(name string) int64 {
	sum := sha256.Sum256([]byte("kyidentity:advisory:" + name))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

// errOnlineIndexLockBusy reports that another replica currently holds s.onlineIndexKey for
// an active CONCURRENTLY index build. Callers treat it as non-fatal so startup proceeds
// immediately and the background retry re-checks on its next backoff tick.
var errOnlineIndexLockBusy = errors.New("online index lock held by another replica")

// withPostgresMigrationLockCtx acquires the session migration advisory lock on Store.free
// (falling back to Store.db when free is nil) so a single-connection writer pool
// (KYIDENTITY_DB_MAX_OPEN_CONNS=4) never deadlocks against its own short schema migrations.
func (s *Store) withPostgresMigrationLockCtx(ctx context.Context, fn func() error) error {
	pool := s.free
	if pool == nil {
		pool = s.db
	}
	c, err := pool.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	for waited := false; ; {
		var ok bool
		if err := c.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, s.migrationKey).Scan(&ok); err != nil {
			return err
		}
		if ok {
			break
		}
		if !waited {
			waited = true
			log.Printf("database: another process is migrating; waiting for it")
		}
		if err := sleepContext(ctx, 50*time.Millisecond); err != nil {
			return err
		}
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = c.ExecContext(unlockCtx, `SELECT pg_advisory_unlock(?)`, s.migrationKey)
	}()
	return fn()
}

// withPostgresDedicatedOnlineIndexLock opens a temporary single-connection PostgreSQL handle
// outside Store.db / Store.rdb / Store.free and attempts a single-shot non-blocking
// pg_try_advisory_lock(s.onlineIndexKey). Keeping online index builds on a distinct lock key
// ensures s.migrationKey is held only for short transactional schema migrations and never
// stalls another replica's startup or future migrations. If another replica already holds
// s.onlineIndexKey, the dedicated connection closes immediately and errOnlineIndexLockBusy
// is returned without blocking.
func (s *Store) withPostgresDedicatedOnlineIndexLock(ctx context.Context, fn func(ddlConn *sql.Conn) error) error {
	if s.ddlConnector == nil {
		return errors.New("dedicated postgres DDL connector is not configured")
	}
	ddlDB := sql.OpenDB(s.ddlConnector)
	ddlDB.SetMaxOpenConns(1)
	ddlDB.SetMaxIdleConns(0)
	defer ddlDB.Close()

	c, err := ddlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	var ok bool
	if err := c.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, s.onlineIndexKey).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errOnlineIndexLockBusy
	}
	defer func() {
		// On a dedicated single-use connection whose context was canceled, closing the
		// connection releases the session advisory lock immediately without waiting on
		// a canceled socket.
		if ctx.Err() != nil {
			return
		}
		unlockCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = c.ExecContext(unlockCtx, `SELECT pg_advisory_unlock(?)`, s.onlineIndexKey)
	}()
	return fn(c)
}

func withSearchPath(rawURL, searchPath string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL // NewConnector reports it
	}
	q := u.Query()
	q.Set("search_path", searchPath)
	u.RawQuery = q.Encode()
	return u.String()
}

// rowTime is now for a row whose time is also handed back to the caller as a version (the
// SCIM ETag is updated_at in nanoseconds). Postgres keeps microseconds, so the value is
// truncated to them on both backends and the caller's copy equals what a later read sees.
func rowTime() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

// isUniqueViolation and isForeignKeyViolation classify a constraint error on either backend.
func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "23505"
	}
	var lite *sqlite.Error
	return errors.As(err, &lite) && lite.Code() == 2067 || err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func isForeignKeyViolation(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "23503"
	}
	var lite *sqlite.Error
	return errors.As(err, &lite) && lite.Code() == 787
}

// Tests run on Postgres when KYIDENTITY_TEST_DATABASE_URL is set: New(path) then opens a
// schema named after path, so two New calls on one path share it, as two handles on one
// file share the file, and different tests are isolated.
func testDatabaseURL() string {
	if !testing.Testing() {
		return ""
	}
	return os.Getenv("KYIDENTITY_TEST_DATABASE_URL")
}

// OnPostgresTest reports whether this test binary runs its stores on Postgres; tests about
// SQLite itself skip with it.
func OnPostgresTest() bool { return testDatabaseURL() != "" }

var testAdminDB = sync.OnceValues(func() (*sql.DB, error) {
	db, err := sql.Open("kypg", testDatabaseURL())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	return db, nil
})

var testSetup = sync.OnceValue(func() error {
	db, err := testAdminDB()
	if err != nil {
		return err
	}
	// citext lives in public, shared by every test schema, so dropping one keeps it. The
	// statement runs under the default writer lock: one process at a time.
	if _, err := db.Exec(`CREATE EXTENSION IF NOT EXISTS citext SCHEMA public`); err != nil {
		return err
	}
	if err := checkPostgresCollation(db); err != nil {
		return err
	}
	// Drop the schemas of finished tests: their directory is gone, or, for :memory:, they
	// are hours old. One at a time: a schema holds hundreds of objects to lock.
	rows, err := db.Query(`SELECT nspname, COALESCE(obj_description(oid, 'pg_namespace'), '') FROM pg_namespace WHERE nspname LIKE 'kt\_%'`)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var name, note string
		if err := rows.Scan(&name, &note); err != nil {
			rows.Close()
			return err
		}
		if dir, ok := strings.CutPrefix(note, "path:"); ok {
			if _, err := os.Stat(filepath.Dir(dir)); os.IsNotExist(err) {
				stale = append(stale, name)
			}
		} else if at, ok := strings.CutPrefix(note, "memory:"); ok {
			if t, err := time.Parse(time.RFC3339, at); err != nil || time.Since(t) > 3*time.Hour {
				stale = append(stale, name)
			}
		}
	}
	rows.Close()
	for _, name := range stale {
		if _, err := db.Exec(`DROP SCHEMA IF EXISTS "` + name + `" CASCADE`); err != nil {
			return err
		}
	}
	return nil
})

// testSchema names the Postgres schema a test path maps to and the note that lets a later
// run drop it once the test is gone.
func testSchema(path string) (schema, note string, err error) {
	if path == ":memory:" || path == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		return "kt_mem_" + hex.EncodeToString(b[:]), "memory:" + time.Now().UTC().Format(time.RFC3339), nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return "kt_" + hex.EncodeToString(sum[:12]), "path:" + abs, nil
}

// testPostgresPools caps per-Store Postgres pools in test binaries so parallel tests do
// not exhaust Postgres's default max_connections=100.
var testPostgresPools = config.PostgresPoolConfig{MaxOpen: 10, AtomicOpen: 2}

func tightenTestPostgresIdle(s *Store) {
	if s == nil {
		return
	}
	s.db.SetMaxIdleConns(1)
	if s.rdb != s.db {
		s.rdb.SetMaxIdleConns(0)
	}
	if s.free != nil {
		s.free.SetMaxIdleConns(0)
	}
	if s.probe != nil {
		s.probe.SetMaxIdleConns(0)
	}
	if s.idle != nil {
		s.idle[s.db] = 1
		s.idle[s.rdb] = 0
		s.idle[s.free] = 0
	}
}

// newTestPostgres is New(path) in a test binary with KYIDENTITY_TEST_DATABASE_URL set.
func newTestPostgres(rawURL, path string, migrate bool) (*Store, error) {
	if err := testSetup(); err != nil {
		return nil, fmt.Errorf("preparing the test database: %w", err)
	}
	schema, note, err := testSchema(path)
	if err != nil {
		return nil, err
	}
	if migrate {
		if err := createTestSchema(rawURL, schema, note); err != nil {
			return nil, err
		}
	}
	s, err := openPostgres(rawURL, schema+",public", migrate, false, false, testPostgresPools)
	tightenTestPostgresIdle(s)
	return s, err
}

// newTestPostgresFast is NewTest(path) on Postgres: for a brand-new schema it applies the
// whole current schema in a single transaction instead of 40 separate migration transactions.
func newTestPostgresFast(rawURL, path string) (*Store, error) {
	if err := testSetup(); err != nil {
		return nil, fmt.Errorf("preparing the test database: %w", err)
	}
	schema, note, err := testSchema(path)
	if err != nil {
		return nil, err
	}
	created, err := createFreshTestSchema(schema, note)
	if err != nil {
		return nil, err
	}
	if !created {
		s, err := openPostgres(rawURL, schema+",public", true, false, false, testPostgresPools)
		tightenTestPostgresIdle(s)
		return s, err
	}
	searchPath := schema + ",public"
	writeLimits, readLimits, atomicLimits := testPostgresPools.Pools()
	s, read, err := connectPostgresPool(rawURL, searchPath, false, writeLimits)
	if err != nil {
		return nil, err
	}
	if err := s.retrySchemaChange(func() error {
		return s.inTx(func(tx *sql.Tx) error {
			if err := createPostgresSchemaTx(tx); err != nil {
				return err
			}
			// Test-only fixture shortcut: parallel NewTest schemas share one PostgreSQL database,
			// where CREATE INDEX CONCURRENTLY waits on unrelated schemas' open transactions.
			// Production fresh installs, imports, and upgrades all build these online via
			// ensurePostgresOnlineIndexes (and migration tests call New, not NewTest).
			for _, idx := range pgOnlineIndexes {
				if _, err := tx.Exec(strings.Replace(idx.createSQL, "CONCURRENTLY ", "", 1)); err != nil {
					return fmt.Errorf("creating test index %s: %w", idx.name, err)
				}
			}
			return nil
		})
	}); err != nil {
		_ = s.db.Close()
		return nil, fmt.Errorf("schema creation failed on %s: %w", pgdialect.Describe(rawURL), err)
	}
	s.rdb = openPool(read, readLimits)
	u := withSearchPath(rawURL, searchPath)
	free, err := pgdialect.NewUnlockedConnector(u)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.free = openPool(free, atomicLimits)
	s.ddlConnector = free
	if err := s.ensurePostgresOnlineIndexes(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("online index creation failed on %s: %w", pgdialect.Describe(rawURL), err)
	}
	probe, err := pgdialect.NewUnlockedConnector(u)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.probe = openPool(probe, config.PostgresPool{Open: 1, Idle: 0, Lifetime: atomicLimits.Lifetime})
	s.idle = map[*sql.DB]int{s.db: 1, s.rdb: 0, s.free: 0}
	tightenTestPostgresIdle(s)
	return s, nil
}

func createFreshTestSchema(schema, note string) (bool, error) {
	db, err := testAdminDB()
	if err != nil {
		return false, err
	}
	if _, err := db.Exec(`CREATE SCHEMA "` + schema + `"`); err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "42P06" {
			return false, nil
		}
		return false, err
	}
	_, err = db.Exec(`COMMENT ON SCHEMA "` + schema + `" IS '` + strings.ReplaceAll(note, "'", "''") + `'`)
	return true, err
}

func createTestSchema(rawURL, schema, note string) error {
	db, err := testAdminDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`CREATE SCHEMA IF NOT EXISTS "` + schema + `"; COMMENT ON SCHEMA "` + schema + `" IS '` + strings.ReplaceAll(note, "'", "''") + `'`)
	return err
}

// PostgresURLForTest is the test database URL with search_path set to the schema New(path)
// would use, created empty, for commands that take a database URL. Test binaries only.
func PostgresURLForTest(path string) (string, error) {
	rawURL := testDatabaseURL()
	if rawURL == "" {
		return "", errors.New("KYIDENTITY_TEST_DATABASE_URL is not set")
	}
	if err := testSetup(); err != nil {
		return "", err
	}
	schema, note, err := testSchema(path)
	if err != nil {
		return "", err
	}
	if err := createTestSchema(rawURL, schema, note); err != nil {
		return "", err
	}
	return withSearchPath(rawURL, schema+",public"), nil
}

// OpenRawForTest opens the database New(path) uses, for tests that read or change rows
// directly: the SQLite file (a ?query suffix is kept), or on Postgres its test schema
// through the kypg driver, so the same SQL runs.
func OpenRawForTest(path string) (*sql.DB, error) {
	rawURL := testDatabaseURL()
	if rawURL == "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return sql.Open("sqlite", path+sep+"_timezone=UTC") // as New writes times
	}
	path, _, _ = strings.Cut(path, "?")
	schema, _, err := testSchema(path)
	if err != nil {
		return nil, err
	}
	return sql.Open("kypg", withSearchPath(rawURL, schema+",public"))
}

// SkipOnPostgres skips a test that is about SQLite itself (it opens the file, reads the
// SQLite catalog or fakes a legacy install) when the suite runs on Postgres.
func SkipOnPostgres(t testing.TB, reason string) {
	t.Helper()
	if OnPostgresTest() {
		t.Skip("SQLite only: " + reason)
	}
}

// WriterLockHeldForTest reports, without waiting, whether a transaction holds the writer
// lock: the advisory lock on Postgres, a write transaction on SQLite. Test binaries only.
func (s *Store) WriterLockHeldForTest() (bool, error) {
	if !testing.Testing() {
		return false, errors.New("WriterLockHeldForTest is for tests")
	}
	ctx := context.Background()
	if s.postgres {
		tx, err := s.atomicDB().BeginTx(ctx, nil)
		if err != nil {
			return false, err
		}
		defer tx.Rollback() // releases the lock if it was free
		var got bool
		err = tx.QueryRow(`SELECT pg_try_advisory_xact_lock(?)`, s.writerKey).Scan(&got)
		return !got, err
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil {
		return false, err
	}
	defer func() { _, _ = c.ExecContext(ctx, `PRAGMA busy_timeout=5000`) }()
	tx, err := c.BeginTx(ctx, nil) // BEGIN IMMEDIATE
	var busy *sqlite.Error
	if errors.As(err, &busy) && busy.Code()&0xff == 5 {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, tx.Rollback()
}

// SaturatePoolsForTest holds every connection of the write, read and atomic pools, the
// write one inside a transaction holding the global writer lock, until release. Test
// binaries on PostgreSQL only.
func (s *Store) SaturatePoolsForTest(ctx context.Context) (release func(), err error) {
	if !testing.Testing() || !s.postgres {
		return nil, errors.New("PostgreSQL test binaries only")
	}
	var held []func()
	release = func() {
		for _, f := range held {
			f()
		}
	}
	for _, db := range []*sql.DB{s.db, s.rdb, s.free} {
		db.SetMaxOpenConns(1)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, func() { _ = tx.Rollback() })
	}
	return release, nil
}

// SetPoolSizesForTest caps the write, read and atomic pools. Test binaries only.
func (s *Store) SetPoolSizesForTest(write, read, atomic int) {
	if testing.Testing() && s.postgres {
		s.db.SetMaxOpenConns(write)
		s.rdb.SetMaxOpenConns(read)
		s.free.SetMaxOpenConns(atomic)
	}
}

// KeepPoolsWarmForTest keeps up to n idle connections in every pool, as production does;
// test stores keep almost none (tightenTestPostgresIdle), so each statement would open a
// backend with cold caches. Test binaries only; a no-op on SQLite.
func (s *Store) KeepPoolsWarmForTest(n int) {
	if !testing.Testing() || !s.postgres {
		return
	}
	for _, pool := range []*sql.DB{s.db, s.rdb, s.free} {
		pool.SetMaxIdleConns(n)
		if s.idle != nil {
			s.idle[pool] = n
		}
	}
}

// SetWritePoolSizeForTest caps the write pool's connections. Test binaries only.
func (s *Store) SetWritePoolSizeForTest(n int) {
	if testing.Testing() {
		s.db.SetMaxOpenConns(n)
	}
}
