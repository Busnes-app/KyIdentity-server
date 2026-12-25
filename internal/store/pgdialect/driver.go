package pgdialect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// Org writers take this key in shared mode, so global writers (including old replicas)
// still exclude them. LockKeys isolates test schemas.
const writerLockKey int64 = 0x4b79_4964_0001 // "KyId", 1

func init() { sql.Register("kypg", Driver{}) }

// Driver is the kypg database/sql driver: pgx's stdlib driver with Translate applied to
// every statement, and the writer lock.
type Driver struct{}

func (Driver) Open(name string) (driver.Conn, error) {
	c, err := Driver{}.OpenConnector(name)
	if err != nil {
		return nil, err
	}
	return c.Connect(context.Background())
}

func (Driver) OpenConnector(name string) (driver.Connector, error) {
	return NewConnector(name, false)
}

// ErrBadURL is returned for a database URL pgx cannot parse. It never repeats the URL,
// which carries a password.
var ErrBadURL = errors.New("the database URL cannot be parsed (check KYIDENTITY_DATABASE_URL)")

// Config parses a postgres:// URL and applies the store's connection rules: a 5 s connect
// timeout, a writable primary (target_session_attrs=read-write unless the URL sets it),
// lock_timeout 5 s (SQLite's busy timeout) and idle_in_transaction_session_timeout 30 s
// unless the URL sets them, and timestamps read back in UTC. sessionSettings sends the settings.
func Config(rawURL string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(rawURL)
	if err != nil {
		return nil, ErrBadURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, ErrBadURL
	}
	q := u.Query()
	if !q.Has("connect_timeout") {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if !q.Has("target_session_attrs") {
		cfg.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	}
	for k, v := range map[string]string{"lock_timeout": "5s", "idle_in_transaction_session_timeout": "30s"} {
		if _, set := cfg.RuntimeParams[k]; !set {
			cfg.RuntimeParams[k] = v
		}
	}
	return cfg, nil
}

// Describe names the server and database of a URL for logs: host and database only.
func Describe(rawURL string) string {
	cfg, err := pgx.ParseConfig(rawURL)
	if err != nil {
		return "(unparsable database URL)"
	}
	return cfg.Host + "/" + cfg.Database
}

// NewConnector opens connections for one pool. A readOnly pool (Store.rdb) runs its
// transactions READ ONLY at REPEATABLE READ, a snapshot as a SQLite read transaction is,
// and never takes the writer lock.
func NewConnector(rawURL string, readOnly bool) (driver.Connector, error) {
	return newConnector(rawURL, readOnly, false)
}

// NewUnlockedConnector opens a read-write pool that never takes the writer lock. It is
// only for statements that are atomic on their own, one row's upsert or update whose
// result depends on nothing another transaction could change between its reads.
func NewUnlockedConnector(rawURL string) (driver.Connector, error) {
	return newConnector(rawURL, false, true)
}

func newConnector(rawURL string, readOnly, unlocked bool) (driver.Connector, error) {
	cfg, err := Config(rawURL)
	if err != nil {
		return nil, err
	}
	if readOnly {
		cfg.RuntimeParams["default_transaction_read_only"] = "on"
		// Its own sessions are read-only by the line above; what matters is that it reads
		// the primary the writes go to, never a lagging standby.
		if cfg.ValidateConnect != nil {
			cfg.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
		}
	}
	pool := writePool
	if readOnly {
		pool = readPool
	} else if unlocked {
		pool = atomicPool
	}
	if testing.Testing() {
		cfg.Tracer = tracer{poolNames[pool]}
	}
	writer, _ := LockKeys(cfg.RuntimeParams["search_path"])
	set := sessionSettings(cfg)
	base := stdlib.GetConnector(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		if err := set(ctx, c); err != nil {
			_ = c.PgConn().Close(ctx) // stdlib leaves it open
			return err
		}
		c.TypeMap().RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC}})
		return nil
	}))
	return &connector{base: base, readOnly: readOnly, unlocked: unlocked, lockKey: writer, pool: pool}, nil
}

// sessionSettings takes the settings the store relies on out of cfg's startup parameters, which
// PgBouncer drops without a word, and returns what sets them on a new connection instead, for no
// longer than the connect timeout. A later connection gets them again, also when the pooler hands
// it a session it has reset.
func sessionSettings(cfg *pgx.ConnConfig) func(context.Context, *pgx.Conn) error {
	var calls []string
	var args [][]byte
	for _, name := range []string{"search_path", "lock_timeout", "idle_in_transaction_session_timeout", "statement_timeout", "default_transaction_read_only"} {
		v, ok := cfg.RuntimeParams[name]
		if !ok {
			continue
		}
		delete(cfg.RuntimeParams, name)
		args = append(args, []byte(v))
		calls = append(calls, fmt.Sprintf("set_config('%s',$%d,false)", name, len(args)))
	}
	query, timeout := "SELECT "+strings.Join(calls, ","), cfg.ConnectTimeout
	return func(ctx context.Context, c *pgx.Conn) error {
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		return c.PgConn().ExecParams(ctx, query, args, nil, nil, nil).Read().Err
	}
}

// SlowLockWait is how long a writer lock wait runs before it is logged.
const SlowLockWait = time.Second

var lockWaits sync.Map // lock key -> *atomic.Int64, the longest wait in nanoseconds

// MaxLockWait is the longest any transaction in this process waited for the writer lock
// with key, since the last ResetLockWait.
func MaxLockWait(key int64) time.Duration {
	if v, ok := lockWaits.Load(key); ok {
		return time.Duration(v.(*atomic.Int64).Load())
	}
	return 0
}

// ResetLockWait forgets the longest wait for key.
func ResetLockWait(key int64) { lockWaits.Delete(key) }

type LockCaller uint8

const (
	LockStorageReport LockCaller = iota + 1
	LockExpiry
	LockProvisioning
	LockPrincipal
	LockSignIn
	LockAlerts
	LockLogoutDelivery
	LockRecoveryDelivery
	LockOfficeNetworks
	lockCallerCount
)

type lockCallerKey struct{}

func WithLockCaller(ctx context.Context, caller LockCaller) context.Context {
	return context.WithValue(ctx, lockCallerKey{}, caller)
}

func (c LockCaller) String() string {
	switch c {
	case LockStorageReport:
		return "storage_report"
	case LockExpiry:
		return "expiry"
	case LockProvisioning:
		return "provisioning"
	case LockPrincipal:
		return "principal_write"
	case LockSignIn:
		return "sign_in"
	case LockAlerts:
		return "alerts"
	case LockLogoutDelivery:
		return "logout_delivery"
	case LockRecoveryDelivery:
		return "recovery_delivery"
	case LockOfficeNetworks:
		return "office_networks"
	default:
		return "other"
	}
}

type lockScope uint8

const (
	globalLock lockScope = iota
	sharedAndOrgLock
	sharedAndUserLock
	lockScopeCount
)

var lockScopeNames = [...]string{"global", "shared_and_org", "shared_and_user"}

var lockStats [lockCallerCount][lockScopeCount]struct {
	attempts atomic.Uint64
	nanos    atomic.Uint64
}

type LockWaitStat struct {
	Caller, Scope string
	Attempts      uint64
	Seconds       float64
}

// LockWaitStats is process-wide and never includes a schema, org or credential label.
func LockWaitStats() []LockWaitStat {
	out := make([]LockWaitStat, 0, lockCallerCount*LockCaller(lockScopeCount))
	for caller := range lockStats {
		for scope := range lockStats[caller] {
			s := &lockStats[caller][scope]
			out = append(out, LockWaitStat{LockCaller(caller).String(), lockScopeNames[scope], s.attempts.Load(), float64(s.nanos.Load()) / float64(time.Second)})
		}
	}
	return out
}

func recordLockWait(ctx context.Context, key int64, scope lockScope, d time.Duration) {
	caller, _ := ctx.Value(lockCallerKey{}).(LockCaller)
	if caller >= lockCallerCount {
		caller = 0
	}
	lockStats[caller][scope].attempts.Add(1)
	lockStats[caller][scope].nanos.Add(uint64(d))
	v, _ := lockWaits.LoadOrStore(key, new(atomic.Int64))
	m := v.(*atomic.Int64)
	for old := m.Load(); int64(d) > old && !m.CompareAndSwap(old, int64(d)); old = m.Load() {
	}
	if d >= SlowLockWait {
		log.Printf("database: a transaction waited %s for the writer lock caller=%s scope=%s", d.Round(time.Millisecond), caller, lockScopeNames[scope])
	}
}

// LockKeys returns the writer lock key and the migration lock key for a schema: the
// fixed production keys for the default schema, keys derived from the name otherwise.
func LockKeys(schema string) (writer, migration int64) {
	if schema == "" {
		return writerLockKey, writerLockKey + 1
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(schema))
	k := int64(h.Sum64() &^ 1)
	return k, k + 1
}

type connector struct {
	base     driver.Connector
	readOnly bool
	unlocked bool
	lockKey  int64
	pool     int
}

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	inner, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &conn{inner: inner.(*stdlib.Conn), readOnly: c.readOnly, unlocked: c.unlocked, lockKey: c.lockKey, pool: c.pool}, nil
}

func (c *connector) Driver() driver.Driver { return Driver{} }

type conn struct {
	inner    *stdlib.Conn
	readOnly bool
	unlocked bool
	lockKey  int64
	pool     int
	inTx     bool
}

func (c *conn) lock(ctx context.Context) error {
	start := time.Now()
	scope := globalLock
	defer func() { recordLockWait(ctx, c.lockKey, scope, time.Since(start)) }()
	orgs, _ := ctx.Value(writeOrgsKey{}).([]string)
	user, isUser := ctx.Value(writeUserKey{}).(userScope)
	args := []driver.NamedValue{{Ordinal: 1, Value: c.lockKey}}
	if len(orgs) == 0 && !isUser {
		_, err := c.inner.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", args)
		return err
	}
	scope = sharedAndOrgLock
	keys := orgLockKeys(c.lockKey, orgs)
	// The materialized barrier is read before evaluating the target expression.
	// PostgreSQL evaluates the volatile lock calls after sorting by ordinality.
	from, orgCTE, orgArgs := "barrier", "", []driver.NamedValue(nil)
	if isUser {
		// A principal's org key in shared mode, so org writers exclude it and other
		// principals' writers in the org do not; then the principal keys.
		scope, keys = sharedAndUserLock, userLockKeys(c.lockKey, user.keys)
		if user.org != "" {
			from, orgCTE = "org", `,
 org AS MATERIALIZED (SELECT pg_advisory_xact_lock_shared($4::int, $5::int) FROM barrier)`
			org := orgLockKeys(c.lockKey, []string{user.org})[0]
			orgArgs = []driver.NamedValue{{Ordinal: 4, Value: int32(org >> 32)}, {Ordinal: 5, Value: int32(org)}}
		}
	}
	hi, lo := make([]int32, len(keys)), make([]int32, len(keys))
	for i, key := range keys {
		hi[i], lo[i] = int32(key>>32), int32(key)
	}
	args = append(append(args, driver.NamedValue{Ordinal: 2, Value: hi}, driver.NamedValue{Ordinal: 3, Value: lo}), orgArgs...)
	_, err := c.inner.ExecContext(ctx, `WITH barrier AS MATERIALIZED (SELECT pg_advisory_xact_lock_shared($1))`+orgCTE+`
 SELECT pg_advisory_xact_lock(hi, lo) FROM `+from+`
 CROSS JOIN unnest($2::int[], $3::int[]) WITH ORDINALITY AS keys(hi, lo, ord) ORDER BY ord`, args)
	return err
}

var writerUses atomic.Uint64

// WriterUses counts what took a writer-pool connection in this process: each read-write
// transaction, and each statement outside one. Reads belong on Store.rdb.
func WriterUses() uint64 { return writerUses.Load() }

const (
	writePool = iota
	readPool
	atomicPool
)

var poolNames = [...]string{"write", "read", "atomic"}

var acquisitions [len(poolNames)]atomic.Uint64

// Acquired is the statement a QueryTrace sees when a pool hands out a connection.
const Acquired = "(connection acquired)"

// Acquisitions counts, by pool ("write", "read", "atomic"), how often this process took a
// connection: each transaction, and each statement outside one.
func Acquisitions() map[string]uint64 {
	out := make(map[string]uint64, len(poolNames))
	for i, name := range poolNames {
		out[name] = acquisitions[i].Load()
	}
	return out
}

func (c *conn) acquired() {
	acquisitions[c.pool].Add(1)
	if f := queryTrace.Load(); f != nil {
		(*f)(poolNames[c.pool], Acquired)()
	}
}

func (c *conn) used() {
	if !c.readOnly && !c.unlocked {
		writerUses.Add(1)
	}
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return &stmt{c: c, query: query}, nil
}

func (c *conn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	return &stmt{c: c, query: query}, nil
}

func (c *conn) Close() error { return c.inner.Close() }

func (c *conn) Begin() (driver.Tx, error) { return c.BeginTx(context.Background(), driver.TxOptions{}) }

func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.acquired()
	if c.readOnly {
		opts.ReadOnly = true
		if sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
			opts.Isolation = driver.IsolationLevel(sql.LevelRepeatableRead)
		}
	} else if sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
		// The writer lock is taken after BEGIN, so each statement must see what the
		// previous holder committed: READ COMMITTED, whatever the server's default is.
		opts.Isolation = driver.IsolationLevel(sql.LevelReadCommitted)
	}
	tx, err := c.inner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	if !opts.ReadOnly && !c.unlocked {
		c.used()
		if err := c.lock(ctx); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	c.inTx = true
	return &txn{tx: tx, c: c}, nil
}

type txn struct {
	tx driver.Tx
	c  *conn
}

func (t *txn) Commit() error {
	t.c.inTx = false
	return t.tx.Commit()
}

func (t *txn) Rollback() error {
	t.c.inTx = false
	return t.tx.Rollback()
}

// autoWrap reports whether a statement must run in its own locked transaction: a write
// outside a transaction on a locked read-write pool.
func (c *conn) autoWrap(query string) bool {
	return !c.inTx && !c.readOnly && !c.unlocked && !IsRead(query)
}

func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if !c.inTx && !c.autoWrap(query) {
		c.used()
		c.acquired()
	}
	run := func() (driver.Result, error) { return c.inner.ExecContext(ctx, Translate(query), args) }
	if stmts, params := Split(query); len(args) > 0 && len(stmts) > 1 {
		// One round trip: the statements go as one pipeline, and the first error skips the
		// rest. Outside a transaction the pipeline is one implicit transaction.
		run = func() (driver.Result, error) {
			b := &pgx.Batch{}
			for i, q := range stmts {
				part := make([]any, params[i])
				for j := range part {
					part[j] = args[j].Value
				}
				args = args[params[i]:]
				b.Queue(Translate(q), part...)
			}
			br := c.inner.Conn().SendBatch(ctx, b)
			var tag pgconn.CommandTag
			for range stmts {
				var err error
				if tag, err = br.Exec(); err != nil {
					_ = br.Close()
					return nil, err
				}
			}
			if err := br.Close(); err != nil {
				return nil, err
			}
			return driver.RowsAffected(tag.RowsAffected()), nil
		}
	}
	if !c.autoWrap(query) {
		return run()
	}
	tx, err := c.BeginTx(ctx, driver.TxOptions{})
	if err != nil {
		return nil, err
	}
	res, err := run()
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return res, tx.Commit()
}

func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if !c.inTx && !c.autoWrap(query) {
		c.used()
		c.acquired()
	}
	query = Translate(query)
	if !c.autoWrap(query) {
		return c.inner.QueryContext(ctx, query, args)
	}
	tx, err := c.BeginTx(ctx, driver.TxOptions{})
	if err != nil {
		return nil, err
	}
	r, err := c.inner.QueryContext(ctx, query, args)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return &wrappedRows{Rows: r, tx: tx}, nil
}

// wrappedRows ends the transaction of an auto-wrapped write that returns rows (UPDATE ...
// RETURNING): commit when the rows run out, or at Close if the caller stopped early with
// no error; roll back on any error. A failed commit is reported by Next, so rows.Err and
// QueryRow's Scan see it.
type wrappedRows struct {
	driver.Rows
	tx   driver.Tx
	done bool
}

func (r *wrappedRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	switch {
	case err == nil || r.done:
	case err == io.EOF:
		r.done = true
		if cerr := r.tx.Commit(); cerr != nil {
			return cerr
		}
	default:
		r.done = true
		_ = r.tx.Rollback()
	}
	return err
}

func (r *wrappedRows) Close() error {
	err := r.Rows.Close()
	if !r.done {
		r.done = true
		if err != nil {
			_ = r.tx.Rollback()
			return err
		}
		return r.tx.Commit()
	}
	return err
}

// Ping fails on a server that cannot take writes, so readiness fails while the database
// is a read-only standby and the pool reconnects to the new primary afterwards.
func (c *conn) Ping(ctx context.Context) error {
	if err := c.inner.Ping(ctx); err != nil {
		return err
	}
	if c.readOnly {
		return nil
	}
	var ro string
	if err := c.inner.Conn().QueryRow(ctx, "SHOW transaction_read_only").Scan(&ro); err != nil {
		return driver.ErrBadConn
	}
	if ro == "on" {
		return driver.ErrBadConn
	}
	return nil
}

func (c *conn) ResetSession(ctx context.Context) error { return c.inner.ResetSession(ctx) }

func (c *conn) IsValid() bool { return !c.inner.Conn().IsClosed() }

// CheckNamedValue passes every argument to pgx unchanged, as pgx's own driver does.
func (c *conn) CheckNamedValue(nv *driver.NamedValue) error { return c.inner.CheckNamedValue(nv) }

type stmt struct {
	c     *conn
	query string
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return -1 }

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), named(args))
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), named(args))
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.c.ExecContext(ctx, s.query, args)
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.c.QueryContext(ctx, s.query, args)
}

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
