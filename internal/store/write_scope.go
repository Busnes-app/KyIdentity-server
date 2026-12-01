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
