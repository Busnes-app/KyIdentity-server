package store

import (
	"context"
	"database/sql"
	"time"
)

// Spent proof-of-work salts (schema version 27). One row per solved challenge until it
// expires, shared by every replica, so a solution buys one attempt anywhere.

func migratePoWSpent(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS pow_spent (salt TEXT PRIMARY KEY, expires_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pow_spent_expires ON pow_spent(expires_at);`)
	return err
}

// SpendPoW records salt as spent until the given time and reports false when it already
// was. One INSERT, so of any number of replicas racing on one salt exactly one wins.
func (s *Store) SpendPoW(ctx context.Context, salt string, until time.Time) (bool, error) {
	res, err := s.atomicDB().ExecContext(ctx, `INSERT INTO pow_spent(salt, expires_at) VALUES(?, ?) ON CONFLICT(salt) DO NOTHING`, salt, until.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// PoWSpentGrace keeps a spent salt this long past its challenge's expiry. Replicas check
// expiry by their own clocks: without the grace, a replica whose clock runs ahead could sweep
// a salt that a replica running behind still accepts, and the solution would work twice.
const PoWSpentGrace = 10 * time.Minute

// SweepPoW deletes salts whose challenges expired more than PoWSpentGrace ago.
func (s *Store) SweepPoW(now time.Time) error {
	_, err := s.atomicDB().Exec(`DELETE FROM pow_spent WHERE expires_at < ?`, now.Add(-PoWSpentGrace).Unix())
	return err
}
