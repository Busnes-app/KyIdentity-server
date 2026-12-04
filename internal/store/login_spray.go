package store

import (
	"database/sql"
	"fmt"
	"time"
)

// Password-spray signal (schema version 28): one row per sign-in name that failed recently,
// shared by every replica, so the install sees many accounts each failing once even when
// the attempts are spread over replicas and addresses. name_hash is a keyed hash of the
// name as typed (never the name); domain is the part after '@' as typed, or "".

func migrateLoginSpray(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS login_spray (name_hash TEXT PRIMARY KEY, domain TEXT NOT NULL, seen_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_login_spray_seen ON login_spray(seen_at);
CREATE INDEX IF NOT EXISTS idx_login_spray_domain ON login_spray(domain, seen_at);`)
	return err
}

// RecordLoginSpray notes a failed sign-in for a name. Rows past limit are not added (a
// name already present is still refreshed): by then the signal is far past any threshold,
// and the table stays bounded under a flood of fresh names.
func (s *Store) RecordLoginSpray(nameHash, domain string, now time.Time, limit int) error {
	res, err := s.atomicDB().Exec(`UPDATE login_spray SET seen_at=? WHERE name_hash=?`, now.Unix(), nameHash)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	_, err = s.atomicDB().Exec(`INSERT INTO login_spray(name_hash, domain, seen_at) SELECT ?, ?, ? WHERE (SELECT COUNT(*) FROM login_spray) < ?
 ON CONFLICT(name_hash) DO UPDATE SET seen_at=excluded.seen_at`, nameHash, domain, now.Unix(), limit)
	return err
}

// ForgetLoginSpray drops a name whose sign-in proved its password after all.
func (s *Store) ForgetLoginSpray(nameHash string) error {
	_, err := s.atomicDB().Exec(`DELETE FROM login_spray WHERE name_hash=?`, nameHash)
	return err
}

// LoginSprayCounts is the number of distinct names that failed since since, and the
// domains with at least domainMin of them (at most 100, busiest first).
func (s *Store) LoginSprayCounts(since time.Time, domainMin int) (int, map[string]int, error) {
	var total int
	if err := s.atomicDB().QueryRow(`SELECT COUNT(*) FROM login_spray WHERE seen_at>?`, since.Unix()).Scan(&total); err != nil {
		return 0, nil, err
	}
	rows, err := s.atomicDB().Query(`SELECT domain, COUNT(*) FROM login_spray WHERE seen_at>? AND domain<>'' GROUP BY domain HAVING COUNT(*)>=? ORDER BY COUNT(*) DESC LIMIT 100`, since.Unix(), domainMin)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	domains := map[string]int{}
	for rows.Next() {
		var d string
		var n int
		if err := rows.Scan(&d, &n); err != nil {
			return 0, nil, err
		}
		domains[d] = n
	}
	return total, domains, rows.Err()
}

// SweepLoginSpray drops rows not seen since before.
func (s *Store) SweepLoginSpray(before time.Time) error {
	_, err := s.atomicDB().Exec(`DELETE FROM login_spray WHERE seen_at<?`, before.Unix())
	return err
}

// evaluateSpray keeps one platform login_spray alert open while at least
// LoginSprayAccounts accounts (known accounts by id, other names as typed) each have
// fewer than LoginFailureThreshold failed sign-ins within LoginSprayWindowSeconds, and
// resolves it, unmailed, once they are fewer. Opening mails under the same per-rule
// cooldown as login_failures; an open alert only updates its count, so mail stays one per
// cooldown however long the spray lasts. The text carries numbers only, never a name.
func (s *Store) evaluateSpray(now time.Time, settings AlertSettings) error {
	since := now.Add(-time.Duration(settings.LoginSprayWindowSeconds) * time.Second)
	var n int
	if err := s.rdb.QueryRow(`SELECT COUNT(*) FROM (SELECT 1 FROM audit_events WHERE action='auth.login' AND outcome<>'success' AND created_at>?
 GROUP BY COALESCE(NULLIF(target_id,''), 'name:' || LOWER(COALESCE(actor_username,''))) HAVING COUNT(*)<?) few`, since, settings.LoginFailureThreshold).Scan(&n); err != nil {
		return err
	}
	if n < settings.LoginSprayAccounts {
		if live, err := s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM alerts WHERE rule='login_spray' AND status<>'resolved')`); err != nil || !live {
			return err
		}
	}
	tx, err := s.db.BeginTx(alertScope, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if n < settings.LoginSprayAccounts {
		if _, err := tx.Exec(`UPDATE alerts SET status='resolved', resolved_at=?, last_seen=? WHERE rule='login_spray' AND status<>'resolved'`, now, now); err != nil {
			return err
		}
		return tx.Commit()
	}
	summary := fmt.Sprintf("%d accounts each had fewer than %d failed sign-ins within %d minutes: someone may be trying common passwords across many accounts.",
		n, settings.LoginFailureThreshold, settings.LoginSprayWindowSeconds/60)
	res, err := tx.Exec(`UPDATE alerts SET count=?, summary=?, last_seen=? WHERE org_id IS NULL AND rule='login_spray' AND key='install' AND status<>'resolved'`, n, summary, now)
	if err != nil {
		return err
	}
	k, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if k == 0 {
		if err := raiseAlertTx(tx, now, alertSpec{"login_spray", "install", "warning", "Possible password spraying", summary, n}, settings.Recipients, sql.NullString{}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
