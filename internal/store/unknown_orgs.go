package store

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// An organisation created after a backup is missing from the restored directory, while its data
// is still in the apps. Their storage reports name it: what this directory has never heard of is
// noted here for staff to compare with billing's list. A deleted organisation keeps its row in
// orgs and is not one of these. Nothing acts on the list, and the app's answer is unchanged.

const (
	// UnknownOrgLife is how long an organisation no app reports any more stays on the list.
	UnknownOrgLife = 90 * 24 * time.Hour
	// maxUnknownOrgs bounds the rows one app can cause. The writer lock keeps the count exact:
	// NoteUnknownOrgs must not run under an org's or a person's lock.
	maxUnknownOrgs = 1000
	// unknownOrgPause is the time between two writes about one organisation of one app.
	unknownOrgPause = time.Hour
)

const unknownOrgsSchema = `CREATE TABLE IF NOT EXISTS unknown_orgs (
 client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE, org_id TEXT NOT NULL,
 used_bytes BIGINT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(client_id, org_id))`

func migrateUnknownOrgs(tx *sql.Tx) error {
	_, err := tx.Exec(unknownOrgsSchema)
	return err
}

// NoteUnknownOrgs keeps the reports about organisations this directory doesn't have at all.
func (p *PlatformStore) NoteUnknownOrgs(ctx context.Context, clientID string, reports []StorageReport, results []StorageResult, now time.Time) error {
	var ids []string
	for _, r := range results {
		if r.Result == "unknown_org" {
			ids = append(ids, r.OrgID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	in, arg := inListSQL("id", ids)
	known, err := scanStrings(p.s.rdb.QueryContext(ctx, `SELECT id FROM orgs WHERE `+in, arg))
	if err != nil {
		return err
	}
	in, arg = inListSQL("org_id", ids)
	fresh, err := scanStrings(p.s.rdb.QueryContext(ctx, `SELECT org_id FROM unknown_orgs WHERE client_id=? AND last_seen>? AND `+in, clientID, now.Add(-unknownOrgPause).Unix(), arg))
	if err != nil {
		return err
	}
	ids = slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(known, id) || slices.Contains(fresh, id) })
	if len(ids) == 0 {
		return nil
	}
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range reports {
		if !slices.Contains(ids, r.OrgID) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO unknown_orgs(client_id,org_id,used_bytes,first_seen,last_seen)
 SELECT CAST(? AS TEXT),CAST(? AS TEXT),CAST(? AS BIGINT),CAST(? AS BIGINT),CAST(? AS BIGINT)
 WHERE (SELECT COUNT(*) FROM unknown_orgs WHERE client_id=? AND org_id<>?)<?
 ON CONFLICT(client_id,org_id) DO UPDATE SET used_bytes=excluded.used_bytes,last_seen=excluded.last_seen WHERE unknown_orgs.last_seen<=?`,
			clientID, r.OrgID, r.UsedBytes, now.Unix(), now.Unix(), clientID, r.OrgID, maxUnknownOrgs, now.Add(-unknownOrgPause).Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteOldUnknownOrgs drops what no app has reported since cutoff.
func (p *PlatformStore) DeleteOldUnknownOrgs(cutoff time.Time) error {
	_, err := p.s.db.Exec(`DELETE FROM unknown_orgs WHERE last_seen<?`, cutoff.Unix())
	return err
}

// UnknownOrg is one app's report about an organisation this directory doesn't have.
type UnknownOrg struct {
	ID        string `json:"id"`
	App       string `json:"app"`
	UsedBytes int64  `json:"used_bytes"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

// unknownOrgsTx counts the unknown organisations and lists their reports, at most limit.
func unknownOrgsTx(tx *sql.Tx, limit int) (int, []UnknownOrg, error) {
	const from = ` FROM unknown_orgs u WHERE NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=u.org_id)`
	var n int
	if err := tx.QueryRow(`SELECT COUNT(DISTINCT u.org_id)` + from).Scan(&n); err != nil {
		return 0, nil, err
	}
	rows, err := tx.Query(`SELECT u.org_id,(SELECT client_name FROM oauth_clients WHERE id=u.client_id),u.used_bytes,u.first_seen,u.last_seen`+from+` ORDER BY u.org_id,u.client_id LIMIT ?`, limit)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []UnknownOrg{}
	for rows.Next() {
		var u UnknownOrg
		if err := rows.Scan(&u.ID, &u.App, &u.UsedBytes, &u.FirstSeen, &u.LastSeen); err != nil {
			return 0, nil, err
		}
		out = append(out, u)
	}
	return n, out, rows.Err()
}
