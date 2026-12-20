package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"modernc.org/sqlite"
)

// State every replica must agree on lives here, in the database, never in process memory:
// leases for work that runs once, rate-limit buckets, and the push relay keys.

func (s *Store) migrateSharedState() error {
	if _, err := s.db.Exec(leasesSchema + `
 CREATE TABLE IF NOT EXISTS rate_limits (bucket TEXT PRIMARY KEY, tat INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_rate_limits_tat ON rate_limits(tat);
 CREATE TABLE IF NOT EXISTS push_relay_keys (
  name TEXT PRIMARY KEY, key_sealed TEXT NOT NULL, version INTEGER NOT NULL, updated_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	return s.addColumnIfMissing("alert_deliveries", "lease_until_ms", `ALTER TABLE alert_deliveries ADD COLUMN lease_until_ms INTEGER NOT NULL DEFAULT 0`)
}

const leasesSchema = `CREATE TABLE IF NOT EXISTS leases (name TEXT PRIMARY KEY, token TEXT NOT NULL, until_ms INTEGER NOT NULL);`

// leaseNow is the database's clock in milliseconds. Every replica reads the one clock, so a
// replica whose own clock is wrong can neither take a live lease nor keep a dead one.
func (s *Store) leaseNow() string {
	if s.postgres {
		return `(floor(extract(epoch from clock_timestamp())*1000))::bigint`
	}
	return `CAST(unixepoch('subsec')*1000 AS INTEGER)`
}

// AcquireLease takes the named lease for ttl when nobody holds it. The upsert is one
// statement, so of any number of replicas asking at once exactly one gets ok. release
// gives it back early; a holder that dies simply lets it expire. There is no renewal:
// pick a ttl longer than the work, or use HoldLease.
func (s *Store) AcquireLease(name string, ttl time.Duration) (release func(), ok bool, err error) {
	token := uuid.New().String()
	if ok, err := s.takeLease(context.Background(), name, token, ttl); err != nil || !ok {
		return nil, false, err
	}
	return func() { s.dropLease(name, token) }, true, nil
}

func (s *Store) takeLease(ctx context.Context, name, token string, ttl time.Duration) (bool, error) {
	now := s.leaseNow()
	res, err := s.atomicDB().ExecContext(ctx, `INSERT INTO leases(name, token, until_ms) VALUES(?,?,`+now+`+?)
 ON CONFLICT(name) DO UPDATE SET token=excluded.token, until_ms=excluded.until_ms WHERE leases.until_ms<=`+now,
		name, token, ttl.Milliseconds())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// LeaseHeld reports whether someone holds the named lease now, by the database's clock: an
// expired row is free. A waiter uses it to stop waiting on a holder that gave up or died.
func (s *Store) LeaseHeld(name string) (bool, error) {
	var held bool
	err := s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM leases WHERE name=? AND until_ms>`+s.leaseNow()+`)`, name).Scan(&held)
	return held, err
}

// leaseDropTimeout bounds giving a lease back. A database that does not answer keeps the
// row until it expires, which is what a holder that died does too.
const leaseDropTimeout = 5 * time.Second

func (s *Store) dropLease(name, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), leaseDropTimeout)
	defer cancel()
	_, _ = s.atomicDB().ExecContext(ctx, `DELETE FROM leases WHERE name=? AND token=?`, name, token)
}

// leaseTicks, set only by LeaseTicksForTest, replaces the renewal ticker.
var leaseTicks atomic.Pointer[<-chan time.Time]

// ErrLeaseLost is the cause of a HoldLease context that ended because the lease did.
var ErrLeaseLost = errors.New("the lease was lost to another holder or could not be renewed in time")

// HoldLease takes the named lease like AcquireLease and keeps it for as long as the work
// runs, renewing it every ttl/4 on the database clock with a token-checked update. The
// returned context ends, with cause ErrLeaseLost, when renewal finds the lease is no longer
// this holder's, or when renewals that fail or do not answer leave less than one renewal
// interval of it; parent ending ends it too. release stops renewing and gives the lease
// back, both bounded when the database does not answer. A lease is single ownership of
// scheduling, not exactly-once: the work keeps its own idempotency.
func (s *Store) HoldLease(parent context.Context, name string, ttl time.Duration) (ctx context.Context, release func(), ok bool, err error) {
	token := uuid.New().String()
	start := time.Now()
	takeCtx, cancelTake := context.WithTimeout(parent, ttl/4)
	ok, err = s.takeLease(takeCtx, name, token, ttl)
	if err == nil {
		err = takeCtx.Err() // an ambiguous late commit never grants ownership
	}
	cancelTake()
	if err != nil || !ok {
		return nil, nil, false, err
	}
	ctx, cancel := context.WithCancelCause(parent)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		keepLease(ctx, stop, cancel, ttl, start.Add(ttl), func(rctx context.Context) (bool, error) {
			res, err := s.atomicDB().ExecContext(rctx, `UPDATE leases SET until_ms=`+s.leaseNow()+`+? WHERE name=? AND token=?`, ttl.Milliseconds(), name, token)
			if err != nil {
				return false, err
			}
			n, err := res.RowsAffected()
			return n == 1, err
		})
	}()
	return ctx, sync.OnceFunc(func() {
		// Cancel first: a renewal stuck on a database that does not answer returns now.
		cancel(context.Canceled)
		close(stop)
		<-stopped
		s.dropLease(name, token)
	}), true, nil
}

// keepLease renews every ttl/4 until stop or ctx ends. Each renewal must answer before the
// lease, as this process measures it, has less than one interval left: the database clock
// can be ahead of ours by the time the statement took, and another replica may take the
// lease the moment it expires there. A renewal that finds the row gone or another token's
// ends the hold at once; one that fails or runs out of time ends it only once less than one
// interval is left, since the next try would land after the lease expired.
func keepLease(ctx context.Context, stop <-chan struct{}, lost context.CancelCauseFunc, ttl time.Duration, expires time.Time, renew func(context.Context) (bool, error)) {
	every := ttl / 4
	if time.Until(expires) <= every {
		lost(ErrLeaseLost)
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	ticks := tick.C
	if t := leaseTicks.Load(); t != nil {
		ticks = *t
	}
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-ticks:
		}
		start := time.Now()
		rctx, cancel := context.WithDeadline(ctx, expires.Add(-every))
		held, err := renew(rctx)
		cancel()
		if ctx.Err() != nil {
			return // released, or the parent ended
		}
		switch {
		case err == nil && held:
			expires = start.Add(ttl)
		case err == nil:
			lost(ErrLeaseLost)
			return
		case time.Until(expires) <= every:
			log.Printf("lease: renewal failed with too little of the lease left: %v", err)
			lost(ErrLeaseLost)
			return
		default:
			log.Printf("lease: renewal failed, retrying: %v", err)
		}
	}
}

// withMigrationLease runs fn while holding the migration lease, waiting out another
// process that is migrating the same database. A holder that died is waited out for
// migrationLease, which is why that is short.
func (s *Store) withMigrationLease(fn func() error) error {
	if s.postgres {
		return s.withPostgresMigrationLock(fn)
	}
	// SQLITE_BUSY here means another process holds the write lock, most likely while it
	// migrates: a migration can outlast the busy timeout, so that is waited out too.
	waited := false
	for deadline := time.Now().Add(migrationLease); ; time.Sleep(50 * time.Millisecond) {
		_, err := s.db.Exec(leasesSchema)
		var release func()
		ok := false
		if err == nil {
			release, ok, err = s.AcquireLease("migrate", migrationLease)
		}
		if ok {
			defer release()
			return fn()
		}
		if err != nil && (!sqliteBusy(err) || time.Now().After(deadline)) {
			return err
		}
		if !waited {
			waited = true
			log.Printf("database: another process is migrating; waiting for it (at most %s if it died)", migrationLease)
		}
	}
}

// sqliteBusy reports a SQLite SQLITE_BUSY error, whatever its extended code.
func sqliteBusy(err error) bool {
	var busy *sqlite.Error
	return errors.As(err, &busy) && busy.Code()&0xff == 5
}

const migrationLease = 2 * time.Minute

// AllowRate spends one request from a shared token bucket of burst requests refilling at
// perSecond, and reports whether it was there to spend. The bucket is one number, the
// time at which it will be full again (GCRA), so the check and the spend are a single
// statement and N replicas share one allowance. create=false never adds a bucket, for a
// table at its cap: a bucket with no row is then ErrNoBucket.
func (s *Store) AllowRate(bucket string, burst, perSecond float64, now time.Time, create bool) (bool, error) {
	n, interval, tolerance := gcra(burst, perSecond, now)
	var res sql.Result
	var err error
	if create {
		res, err = s.atomicDB().Exec(`INSERT INTO rate_limits(bucket, tat) VALUES(?, ?) ON CONFLICT(bucket) DO UPDATE SET `+spend,
			bucket, n+interval, n, n, interval, n, tolerance)
	} else {
		res, err = s.atomicDB().Exec(`UPDATE rate_limits SET `+spend+` AND bucket=?`, n, n, interval, n, tolerance, bucket)
	}
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil || rows == 1 || create {
		return rows == 1, err
	}
	var exists bool
	if err := s.atomicDB().QueryRow(`SELECT EXISTS(SELECT 1 FROM rate_limits WHERE bucket=?)`, bucket).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, ErrNoBucket
	}
	return false, nil
}

// PeekRate reports whether AllowRate would admit one request now, spending nothing. A
// bucket with no row is full.
func (s *Store) PeekRate(bucket string, burst, perSecond float64, now time.Time) (bool, error) {
	n, _, tolerance := gcra(burst, perSecond, now)
	var tat int64
	err := s.atomicDB().QueryRow(`SELECT tat FROM rate_limits WHERE bucket=?`, bucket).Scan(&tat)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return tat-n <= tolerance, nil
}

const spend = `tat = CASE WHEN rate_limits.tat > ? THEN rate_limits.tat ELSE ? END + ? WHERE rate_limits.tat - ? <= ?`

// gcra is AllowRate's arithmetic: now in microseconds, the microseconds one request takes
// to refill (capped at about 30 years, so a rate of zero never refills and burst*interval
// cannot overflow), and how far ahead of now a bucket may run.
func gcra(burst, perSecond float64, now time.Time) (n, interval, tolerance int64) {
	interval = int64(1e15)
	if perSecond > 0 && 1e6/perSecond < 1e15 {
		interval = int64(1e6 / perSecond)
	}
	return now.UnixMicro(), interval, int64(math.Min((burst-1)*float64(interval), 1e18))
}

// RateSpend is one shared bucket a request spends with its first write (Rates).
type RateSpend struct {
	Bucket           string
	Burst, PerSecond float64
}

// Rates are shared buckets to spend in order, each only if every one before it allowed,
// as AllowRate calls one after another would (create=true). A store method that takes
// Rates spends them in the same statement as its own write, which runs only if all
// allowed; ErrRateLimited is a refusal.
type Rates struct {
	Now   time.Time
	Spend []RateSpend
}

// ErrRateLimited is a shared bucket in Rates refusing the request.
var ErrRateLimited = errors.New("store: rate limited")

// ctes are the chain's steps for one Postgres statement, r0 … rN-1, each an AllowRate
// upsert that returns a row when it allowed and runs only if the step before it did;
// last names the step a following write waits for ("" when there are none).
func (r Rates) ctes() (steps []string, args []any, last string) {
	for i, b := range r.Spend {
		n, interval, tolerance := gcra(b.Burst, b.PerSecond, r.Now)
		after := ""
		if last != "" {
			after = " WHERE EXISTS(SELECT 1 FROM " + last + ")"
		}
		last = fmt.Sprintf("r%d", i)
		steps = append(steps, last+` AS (INSERT INTO rate_limits(bucket, tat) SELECT ?, ?`+after+` ON CONFLICT(bucket) DO UPDATE SET `+spend+` RETURNING 1)`)
		args = append(args, b.Bucket, n+interval, n, n, interval, n, tolerance)
	}
	return steps, args, last
}

// spend is the chain on SQLite, one AllowRate after another: SQLite has one writer, so
// statements gain nothing from being joined.
func (s *Store) spend(r Rates) error {
	for _, b := range r.Spend {
		ok, err := s.AllowRate(b.Bucket, b.Burst, b.PerSecond, r.Now, true)
		if err != nil {
			return err
		}
		if !ok {
			return ErrRateLimited
		}
	}
	return nil
}

// SpendRates spends r alone, for a request that ended before the write it was meant for.
func (s *Store) SpendRates(r Rates) error {
	if !s.postgres || len(r.Spend) == 0 {
		return s.spend(r)
	}
	steps, args, last := r.ctes()
	var ok bool
	if err := s.atomicDB().QueryRow(`WITH `+strings.Join(steps, ",\n")+` SELECT EXISTS(SELECT 1 FROM `+last+`)`, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrRateLimited
	}
	return nil
}

// ErrNoBucket is AllowRate refusing to add a bucket to a full table.
var ErrNoBucket = errors.New("store: rate limit table is full")

// SweepRateLimits drops buckets that have refilled, which are indistinguishable from ones
// that never existed, and reports how many remain.
func (s *Store) SweepRateLimits(now time.Time) (int, error) {
	if _, err := s.atomicDB().Exec(`DELETE FROM rate_limits WHERE tat<=?`, now.UnixMicro()); err != nil {
		return 0, err
	}
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM rate_limits`).Scan(&n)
	return n, err
}

// RelayKey returns the sealed push relay key stored under name and its version, or "" and 0.
func (s *Store) RelayKey(name string) (sealed string, version int64, err error) {
	err = s.db.QueryRow(`SELECT key_sealed, version FROM push_relay_keys WHERE name=?`, name).Scan(&sealed, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return sealed, version, err
}

// SetRelayKey stores sealed under name only if the stored version is still version (0 for
// none), so a replica that lost a renewal race cannot overwrite the winner's key.
func (s *Store) SetRelayKey(name, sealed string, version int64) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO push_relay_keys(name, key_sealed, version, updated_at) VALUES(?,?,?,?)
 ON CONFLICT(name) DO UPDATE SET key_sealed=excluded.key_sealed, version=excluded.version, updated_at=excluded.updated_at
 WHERE push_relay_keys.version=?`, name, sealed, version+1, time.Now().UTC(), version)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordSetting stores value under key unless the key already holds one, and returns what
// it holds afterwards: of replicas starting at once, one records and the rest read its value.
func (s *Store) RecordSetting(key, value string) (string, error) {
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`, key, value); err != nil {
		return "", err
	}
	return s.GetSetting(key)
}

// SwapSetting replaces key's value only while it still holds old.
func (s *Store) SwapSetting(key, old, value string) (bool, error) {
	res, err := s.db.Exec(`UPDATE system_settings SET value=?, updated_at=CURRENT_TIMESTAMP WHERE key=? AND value=?`, value, key, old)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// migrateLimiterKeyHashes purges limiter state keyed on raw client addresses (issue #477).
// Per-address keys are now rotating iphash tokens (api limiterKey); earlier versions stored
// IPv4 addresses and IPv6 /64 or /48 prefixes in rate_limits.bucket, login_failures.source,
// opaque_login_failures.source and opaque_logins.pow_source. Address-free rows stay: account,
// client and office buckets, the account-wide sources "" and "*", and the name pressure.
// A purged per-address window or lockout count starts again from zero.
func migrateLimiterKeyHashes(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT bucket FROM rate_limits`)
	if err != nil {
		return err
	}
	var purge []string
	for rows.Next() {
		var bucket string
		if err := rows.Scan(&bucket); err != nil {
			rows.Close()
			return err
		}
		if addressBucket(bucket) {
			purge = append(purge, bucket)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, bucket := range purge {
		if _, err := tx.Exec(`DELETE FROM rate_limits WHERE bucket=?`, bucket); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`DELETE FROM login_failures WHERE source NOT IN ('', '` + AccountWideSource + `')`,
		`UPDATE opaque_login_failures SET source='' WHERE source<>''`,
		`UPDATE opaque_logins SET pow_source='' WHERE pow_source<>''`,
		// Recovery send caps by source restart: a day's address caps, never the account,
		// destination or daily caps.
		`UPDATE recovery_sends SET source='', prefix='' WHERE source<>'' OR prefix<>''`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// addressBucket reports whether a rate_limits key ends in a raw address or prefix after one
// of its colons ("login:192.0.2.1", "authorize:ip:2001:db8::/64", "login_account:<h>:<ip>").
func addressBucket(bucket string) bool {
	for i := strings.IndexByte(bucket, ':'); i >= 0 && i < len(bucket); {
		id := bucket[i+1:]
		if _, err := netip.ParseAddr(id); err == nil {
			return true
		}
		if _, err := netip.ParsePrefix(id); err == nil {
			return true
		}
		next := strings.IndexByte(id, ':')
		if next < 0 {
			return false
		}
		i += next + 1
	}
	return false
}
