package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
)

// storageBatchReadSQL reads a batch of orgs for one reporting app. One index read of each
// org's org_apps rows (ap) and one of its org_storage rows (st) give what the one-org path
// (reportStorageTx) reads separately: the app's own row and enablement, the fair-share
// divisor (enabledAppsSQL; a reporter is storageReporterSQL) and the other apps' usage.
// The visibility test is suiteOrgVisibleSQL's for a customer org that is not deleted.
// Arguments: the org IDs, the client ID and the current Unix second.
const storageBatchReadSQL = `SELECT batch.ord, a.id, o.status, o.storage_bytes+o.storage_per_seat_bytes*o.max_seats,
 o.storage_over_since, (o.all_apps OR ap.app_enabled),
 CASE WHEN o.all_apps THEN (SELECT COUNT(*) FROM app_registry r WHERE ` + storageReporterSQL + `) ELSE ap.reporters END,
 st.used, st.seq, st.ceiling, st.fence_ceiling, st.fence_until, st.other_used, st.held
 FROM unnest(CAST(? AS text[])) WITH ORDINALITY AS batch(id,ord)
 JOIN orgs o ON o.id=batch.id
 JOIN app_registry a ON a.client_id=? AND a.id<>''
 CROSS JOIN LATERAL (
   SELECT COALESCE(bool_or(e.app_id=a.id),FALSE) AS listed, COALESCE(bool_or(e.app_id=a.id AND e.enabled),FALSE) AS app_enabled,
   COUNT(c.id) FILTER (WHERE e.enabled) AS reporters
   FROM org_apps e JOIN app_registry r ON r.id=e.app_id
   LEFT JOIN oauth_clients c ON c.id=r.client_id AND c.enabled AND c.client_type='confidential'
   WHERE e.org_id=o.id
 ) ap
 CROSS JOIN LATERAL (
   SELECT COALESCE(MAX(used_bytes) FILTER (WHERE app_id=a.id),0) AS used, COALESCE(MAX(seq) FILTER (WHERE app_id=a.id),0) AS seq,
   COALESCE(MAX(ceiling_bytes) FILTER (WHERE app_id=a.id),0) AS ceiling, COALESCE(MAX(fence_ceiling_bytes) FILTER (WHERE app_id=a.id),0) AS fence_ceiling,
   COALESCE(MAX(fence_until) FILTER (WHERE app_id=a.id),0) AS fence_until,
   CAST(COALESCE(SUM(used_bytes) FILTER (WHERE app_id<>a.id),0) AS BIGINT) AS other_used,
   CAST(COALESCE(SUM(` + reservedCeilingSQL + `-used_bytes) FILTER (WHERE app_id<>a.id),0) AS BIGINT) AS held
   FROM org_storage WHERE org_id=o.id
 ) st
 WHERE o.kind='` + customerKind + `' AND o.status<>'deleted' AND (o.all_apps OR ap.listed)
 ORDER BY batch.ord`

// The shared writer barrier fences global quota, lifecycle and app registry changes.
// All org keys are already held, including for rows that do not exist yet.
func (p *PlatformStore) reportStorageBatchTx(ctx context.Context, tx *sql.Tx, clientID string, reports []StorageReport, orgs []string, now time.Time) ([]StorageResult, error) {
	out := make([]StorageResult, len(reports))
	for i, r := range reports {
		out[i] = StorageResult{OrgID: r.OrgID, Result: "unknown_org"}
	}
	rows, err := tx.QueryContext(ctx, storageBatchReadSQL, orgs, clientID, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var app string
	var ids []string
	var usedBytes, seqs, ceilings, fenceCeilings, fenceUntils []int64
	var flips []storageFlip
	for rows.Next() {
		var ord int
		var status string
		var pool, apps, used, seq, ceiling, otherUsed, held int64
		var fence storageFence
		var enabled bool
		var overSince *int64
		if err := rows.Scan(&ord, &app, &status, &pool, &overSince, &enabled, &apps, &used, &seq, &ceiling, &fence.ceiling, &fence.until, &otherUsed, &held); err != nil {
			return nil, err
		}
		r := reports[ord-1]
		result := "ok"
		found, advance := seq != 0, seq == 0 || r.Seq > seq
		if advance {
			used, seq = r.UsedBytes, r.Seq
		} else if r.Seq < seq || r.UsedBytes != used {
			result = "stale"
		}
		if used > math.MaxInt64-otherUsed {
			return nil, fmt.Errorf("store: org_storage total exceeds int64")
		}
		total := otherUsed + used
		if advance {
			next := used
			if status == "active" && enabled && total <= pool {
				next += grantBytes(r.WantBytes, pool, total, held, apps)
			}
			if found {
				fence = nextFence(ceiling, next, fence, now.Unix())
			}
			ceiling = next
			ids, usedBytes, seqs, ceilings = append(ids, r.OrgID), append(usedBytes, used), append(seqs, seq), append(ceilings, ceiling)
			fenceCeilings, fenceUntils = append(fenceCeilings, fence.ceiling), append(fenceUntils, fence.until)
			if (total > pool) != (overSince != nil) {
				action := "org.storage_within"
				overSince = nil
				if total > pool {
					at := now.Unix()
					overSince, action = &at, "org.storage_over"
				}
				flips = append(flips, storageFlip{r.OrgID, uuid.NewString(), action, pool, total, overSince, len(flips)})
			}
		}
		out[ord-1].Result = result
		g := &StorageGrant{Seq: seq, CeilingBytes: ceiling, TTLSeconds: StorageGrantTTL, PoolBytes: pool, OrgUsedBytes: total, OverSince: overSince}
		g.fenced(fence, now.Unix())
		out[ord-1].StorageGrant = g
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return out, nil
	}
	q, err := tx.ExecContext(ctx, `INSERT INTO org_storage (org_id,app_id,used_bytes,seq,ceiling_bytes,fence_ceiling_bytes,fence_until,reported_at)
 SELECT id,?,used,seq,ceiling,fence_ceiling,fence_until,? FROM unnest(CAST(? AS text[]), CAST(? AS bigint[]), CAST(? AS bigint[]), CAST(? AS bigint[]), CAST(? AS bigint[]), CAST(? AS bigint[]))
 AS batch(id,used,seq,ceiling,fence_ceiling,fence_until)
 ON CONFLICT (org_id,app_id) DO UPDATE SET used_bytes=excluded.used_bytes, seq=excluded.seq, ceiling_bytes=excluded.ceiling_bytes,
 fence_ceiling_bytes=excluded.fence_ceiling_bytes, fence_until=excluded.fence_until, reported_at=excluded.reported_at WHERE org_storage.seq<excluded.seq`,
		app, now.Unix(), ids, usedBytes, seqs, ceilings, fenceCeilings, fenceUntils)
	if err != nil {
		return nil, err
	}
	if n, err := q.RowsAffected(); err != nil || n != int64(len(ids)) {
		return nil, fmt.Errorf("store: org_storage write changed %d of %d rows: %v", n, len(ids), err)
	}
	return out, p.applyStorageFlips(ctx, tx, flips, now)
}

type storageFlip struct {
	Org    string `json:"org"`
	Audit  string `json:"audit"`
	Action string `json:"action"`
	Pool   int64  `json:"pool"`
	Used   int64  `json:"used"`
	Since  *int64 `json:"since"`
	Offset int    `json:"offset"`
}

func (p *PlatformStore) applyStorageFlips(ctx context.Context, tx *sql.Tx, flips []storageFlip, now time.Time) error {
	if len(flips) == 0 {
		return nil
	}
	batch, err := json.Marshal(flips)
	if err != nil {
		return err
	}
	// Read MAX in a new Read Committed statement AFTER acquiring the revision lock.
	// The shared barrier also excludes every global revision writer.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(-1, ?)`, int32(p.s.writerKey)); err != nil {
		return err
	}
	q, err := tx.ExecContext(ctx, `WITH flips AS MATERIALIZED (
 SELECT * FROM json_to_recordset(CAST(? AS json)) AS f(org text,audit text,action text,pool bigint,used bigint,since bigint,"offset" integer)
 ), changed AS (
 UPDATE orgs o SET storage_over_since=f.since,revision=`+nextOrgRevisionSQL+`+f."offset",updated_at=?
 FROM flips f WHERE o.id=f.org RETURNING o.id
 ) INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 SELECT org,audit,'','',action,org,'org','','','success',CAST(json_build_object('pool_bytes',pool,'used_bytes',used) AS text),?
 FROM flips JOIN changed ON changed.id=flips.org`, string(batch), now, now)
	if err != nil {
		return err
	}
	if n, err := q.RowsAffected(); err != nil || n != int64(len(flips)) {
		return fmt.Errorf("store: storage transition audited %d of %d rows: %v", n, len(flips), err)
	}
	return nil
}
