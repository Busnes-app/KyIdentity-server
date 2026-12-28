package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

func (s *Store) beginOrgWrite(ctx context.Context, orgs ...string) (*sql.Tx, error) {
	if s.postgres && len(orgs) > 0 {
		ctx = pgdialect.WithWriteOrgs(ctx, orgs...)
	}
	return s.db.BeginTx(ctx, nil)
}

func (o *OrgStore) beginWrite() (*sql.Tx, error) {
	return o.s.beginOrgWrite(context.Background(), o.org)
}

func (o *OrgStore) beginCustomerWrite() (*sql.Tx, error) {
	if !o.s.postgres || o.org == DefaultOrgID {
		return o.s.db.Begin()
	}
	var customer bool
	if err := o.s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='customer')`, o.org).Scan(&customer); err != nil {
		return nil, err
	}
	if !customer {
		return o.s.db.Begin()
	}
	return o.beginWrite()
}

func (s *Store) beginUserWrite(userID string) (*sql.Tx, error) {
	return s.beginPrincipalWrite(`SELECT org_id FROM users WHERE id=?`, userID)
}

func (s *Store) beginRefreshWrite(tokenHash string) (*sql.Tx, error) {
	return s.beginPrincipalWrite(`SELECT u.org_id FROM refresh_tokens r
 JOIN issued_tokens t ON t.jti=r.family_jti JOIN users u ON u.id=t.user_id WHERE r.token_hash=?`, tokenHash)
}

// Look up only the lock key. User ownership is immutable; callers still check all live
// credentials and authorization in the locked transaction. Missing rows keep the global
// lock so a concurrent create cannot turn a missing principal into an unlocked write.
func (s *Store) beginPrincipalWrite(query, id string) (*sql.Tx, error) {
	if !s.postgres {
		return s.db.Begin()
	}
	var org string
	err := s.rdb.QueryRow(query, id).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return s.db.Begin()
	}
	if err != nil {
		return nil, err
	}
	return s.beginOrgWrite(pgdialect.WithLockCaller(context.Background(), pgdialect.LockPrincipal), org)
}

// beginSignInWrite scopes a sign-in write to userID: the writer and org keys in shared
// mode, then the user's key and each of keys. Org and global writers (revocations,
// lifecycle, policy) still exclude it; other users' sign-ins in the org do not. Every
// caller writes only this user's rows, or one row a narrower key names, and rechecks
// eligibility inside the transaction. A missing user keeps the global lock.
func (s *Store) beginSignInWrite(userID string, keys ...string) (*sql.Tx, error) {
	return s.beginSignInScope(`SELECT org_id, id FROM users WHERE id=?`, userID, keys...)
}

func (s *Store) beginRefreshSignInWrite(tokenHash string) (*sql.Tx, error) {
	return s.beginSignInScope(`SELECT u.org_id, u.id FROM refresh_tokens r
 JOIN issued_tokens t ON t.jti=r.family_jti JOIN users u ON u.id=t.user_id WHERE r.token_hash=?`, tokenHash)
}

func (s *Store) beginSignInScope(query, id string, keys ...string) (*sql.Tx, error) {
	if !s.postgres {
		return s.db.Begin()
	}
	var org, user string
	err := s.rdb.QueryRow(query, id).Scan(&org, &user)
	if errors.Is(err, sql.ErrNoRows) {
		return s.db.Begin()
	}
	if err != nil {
		return nil, err
	}
	return s.beginNarrowWrite(org, append(keys, "user:"+user)...)
}

// beginNarrowWrite is beginSignInWrite for known keys; org "" takes no org key.
func (s *Store) beginNarrowWrite(org string, keys ...string) (*sql.Tx, error) {
	if !s.postgres {
		return s.db.Begin()
	}
	ctx := pgdialect.WithLockCaller(context.Background(), pgdialect.LockSignIn)
	return s.db.BeginTx(pgdialect.WithWriteUser(ctx, org, keys...), nil)
}

// A negative PostgreSQL probe only skips this tick; a positive probe grants no lease.
func (s *Store) pollHasWork(query string, args ...any) (bool, error) {
	if !s.postgres {
		return true, nil
	}
	return s.hasWork(query, args...)
}

// hasWork is that probe on SQLite too, for a queue several workers of one process poll.
func (s *Store) hasWork(query string, args ...any) (bool, error) {
	var ready bool
	err := s.rdb.QueryRow(query, args...).Scan(&ready)
	return ready, err
}

// workerScope scopes a background worker's writes to its own tables: the writer key in
// shared mode, so sign-ins and org writers run beside it, and one exclusive key per worker
// (in the principal key space), so its passes on every replica still run one at a time.
// Global writers still exclude it. Use it with Store.db; SQLite ignores it.
func workerScope(caller pgdialect.LockCaller, worker string) context.Context {
	return pgdialect.WithWriteUser(pgdialect.WithLockCaller(context.Background(), caller), "", "worker:"+worker)
}

// alertScope covers every writer of alerts, alert_queue, alert_deliveries and the paired_systems
// columns failing_since and failing_seen except the global ones (settings, acknowledgment, erasure,
// retention, restore), which exclude it.
var alertScope = workerScope(pgdialect.LockAlerts, "alerts")

// sweepBatchLimit bounds each PostgreSQL expired-row delete so housekeeping runs on
// s.atomicDB() without taking a global writer lock or holding long row locks.
const sweepBatchLimit = 1000

// skipLockedSQL ends a SELECT that picks rows to change: on PostgreSQL it locks them and passes
// over those somebody else is changing. SQLite has one writer at a time.
func (s *Store) skipLockedSQL() string {
	if s.postgres {
		return ` FOR UPDATE SKIP LOCKED`
	}
	return ""
}

// deleteExpiredBatched deletes expired rows on s.atomicDB() without acquiring the writer
// lock. On SQLite it executes sqliteQuery once; on PostgreSQL it repeats pgQuery (which
// must bound each batch to LIMIT 1000 via ctid) until fewer than sweepBatchLimit rows match.
func (s *Store) deleteExpiredBatched(sqliteQuery, pgQuery string, args ...any) error {
	if !s.postgres {
		_, err := s.atomicDB().Exec(sqliteQuery, args...)
		return err
	}
	for {
		res, err := s.atomicDB().Exec(pgQuery, args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n < sweepBatchLimit {
			return err
		}
	}
}
