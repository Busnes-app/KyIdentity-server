package store

import (
	"context"
	"database/sql"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// The states of an app key in a list. A key row is live, or revoked when nothing is sealed in
// it. Erased and deleted people have no key any more: their entries have version 0 and don't say
// whether they ever had one for this client.
const (
	AppKeyLive    = "live"
	AppKeyRevoked = "revoked"
	AppKeyErased  = "erased"
	AppKeyDeleted = "deleted"
)

// AppKeyEntry is one person's key for one client, without the key.
type AppKeyEntry struct {
	OrgID, UserID string
	Version       int64
	State         string
}

// OpenReadOnlyStore opens the database without changing it, also one that was restored and not
// fenced. SQLite may still make its -shm file to read what is in the -wal file; immutable=1 would
// avoid that and miss those changes. On PostgreSQL the sessions carry the application name app, for OtherSessions.
func OpenReadOnlyStore(databaseURL, path, app string) (*Store, error) {
	if databaseURL == "" {
		return OpenInstallerStore(path, true)
	}
	named, err := WithApplicationName(databaseURL, app)
	if err != nil {
		return nil, err
	}
	return openPostgres(named, "", false, true, false, config.PostgresPoolConfig{})
}

// appKeyListSQL names a person once per org. An account, also one in the waiting time of its
// deletion, goes by its key row alone; without one it is not in the list, so that the reader
// finds the key missing. Only who has no account is erased (a tombstone) or else deleted.
const appKeyListSQL = `SELECT org_id AS org,user_id AS person,key_version AS version,CASE WHEN length(sealed)=0 THEN '` + AppKeyRevoked + `' ELSE '` + AppKeyLive + `' END AS state
 FROM keyring_app_keys WHERE client_id=?
UNION ALL SELECT e.org_id,e.subject,0,'` + AppKeyErased + `' FROM erased_subjects e WHERE NOT EXISTS(SELECT 1 FROM users u WHERE u.id=e.subject AND u.org_id=e.org_id)
UNION ALL SELECT d.org_id,d.person,0,'` + AppKeyDeleted + `' FROM (SELECT org_id,user_id AS person FROM deleted_accounts UNION SELECT org_id,subject FROM earlier_deletions) d
 WHERE NOT EXISTS(SELECT 1 FROM users u WHERE u.id=d.person AND u.org_id=d.org_id) AND NOT EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=d.person AND e.org_id=d.org_id)
ORDER BY 1,2`

// ListAppKeys calls fn for every entry of the client, from one snapshot. It writes nothing. An
// unknown client is ErrNotFound. After any error the entries fn got are not the whole list.
func (s *Store) ListAppKeys(ctx context.Context, clientID string, fn func(AppKeyEntry) error) error {
	opts := &sql.TxOptions{ReadOnly: true}
	if s.postgres {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.rdb.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.postgres {
		if err := carrySession(tx); err != nil {
			return err
		}
	}
	var known bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE id=?)`, clientID).Scan(&known); err != nil {
		return err
	}
	if !known {
		return ErrNotFound
	}
	rows, err := tx.QueryContext(ctx, appKeyListSQL, clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e AppKeyEntry
		if err := rows.Scan(&e.OrgID, &e.UserID, &e.Version, &e.State); err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}
