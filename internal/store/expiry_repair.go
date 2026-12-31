package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

const repairBatchSize = 32

func repairScopeSQL(column string, ids []string) (string, []any) {
	if ids == nil {
		return "", nil
	}
	if len(ids) == 1 { // also on SQLite, which has no arrays
		return ` AND ` + column + `=?`, []any{ids[0]}
	}
	return ` AND ` + column + `=ANY(CAST(? AS text[]))`, []any{ids}
}

// Read candidates without a writer lock. Each write rechecks the original predicates
// under the global barrier; resources that change after the scan recur on the next pass.
func (s *Store) repairBatches(caller pgdialect.LockCaller, query string, args []any, apply func(*sql.Tx, []string) error) error {
	ids, err := scanStrings(s.rdb.Query(query, args...))
	if err != nil {
		return err
	}
	var errs []error
	ctx := pgdialect.WithLockCaller(context.Background(), caller)
	for chunk := range slices.Chunk(ids, repairBatchSize) {
		if err := s.repairBatch(ctx, chunk, apply); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Store) repairBatch(ctx context.Context, ids []string, apply func(*sql.Tx, []string) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := apply(tx, ids); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) repairExpiries(now time.Time) error {
	requests := s.repairBatches(pgdialect.LockExpiry, `SELECT id FROM access_requests WHERE `+dueAccessRequestSQL+` ORDER BY id`, []any{now.Unix()},
		func(tx *sql.Tx, ids []string) error {
			scope, args := repairScopeSQL("id", ids)
			_, err := tx.Exec(`UPDATE access_requests SET status='expired', decided_at=? WHERE `+dueAccessRequestSQL+scope, append([]any{now, now.Unix()}, args...)...)
			return err
		})
	access := s.repairBatches(pgdialect.LockExpiry, accessRepairSQL, []any{now}, revokeUsersLostAppAccessTx)
	return errors.Join(requests, access, s.repairProvisioning(now))
}

// accessRepairSQL finds the users who hold a token, code, device code, sid, kept link or
// workstation session for an app they can no longer use, or a login's logout whose reason no
// longer holds (ownAppAccessSQL; a marker keeps its own, settleLogoutReasonSQL). The sids and
// kept links of somebody who only lacks the app because it is off are left alone. Effective
// access is evaluated once (x) for every branch, and live tokens are read through
// idx_issued_tokens_live_pairs.
// An expired token grants nothing, so leaving it out finds no fewer users who still hold
// access; the write rechecks every token of each user found, expired or not. Its one
// argument is the current time.
var accessRepairSQL = `WITH x AS MATERIALIZED (SELECT e.user_id,a.client_id FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id)
 SELECT t.user_id FROM issued_tokens t WHERE ` + liveIssuedTokenSQL + ` AND t.expires_at>? AND NOT EXISTS(SELECT 1 FROM x WHERE x.user_id=t.user_id AND x.client_id=t.client_id)
 UNION SELECT t.user_id FROM authorization_codes t WHERE NOT EXISTS(SELECT 1 FROM x WHERE x.user_id=t.user_id AND x.client_id=t.client_id)
 UNION SELECT COALESCE(t.user_id,'') FROM device_codes t WHERE ` + liveDeviceCodeSQL + ` AND NOT EXISTS(SELECT 1 FROM x WHERE x.user_id=t.user_id AND x.client_id=t.client_id)
 UNION SELECT t.user_id FROM oidc_client_sessions t WHERE NOT EXISTS(SELECT 1 FROM x WHERE x.user_id=t.user_id AND x.client_id=t.client_id) AND NOT ` + onlyClientOffSQL("t.user_id", "t.client_id") + `
 UNION SELECT t.user_id FROM app_session_links t WHERE NOT EXISTS(SELECT 1 FROM x WHERE x.user_id=t.user_id AND x.client_id=t.client_id) AND NOT ` + onlyClientOffSQL("t.user_id", "t.client_id") + `
 UNION SELECT t.user_id FROM sessions t WHERE t.workstation_client_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM x WHERE x.user_id=t.user_id AND x.client_id=t.workstation_client_id)
 UNION SELECT d.user_id FROM logout_deliveries d WHERE d.` + weakLogoutReasonSQL + ` AND d.` + loginSIDSQL + ` AND NOT ` + ownAppAccessSQL("d.user_id", "d.client_id") + ` ORDER BY 1`

// provisioningDriftSQL finds, in one pass over effective access and sync_resource_state,
// the users provisioningGainsSQL and provisioningLossesSQL find: a user with access to a
// connector's app and no active state there, and an active user state with no access.
// Both are limited to connectors that are not disabled.
const provisioningDriftSQL = `SELECT COALESCE(x.user_id,st.resource_id)
 FROM (SELECT a.system_id,e.user_id FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id JOIN paired_systems s ON s.id=a.system_id WHERE s.status<>'disabled') x
 FULL JOIN (SELECT st.system_id,st.resource_id,st.kind,st.active FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id WHERE s.status<>'disabled') st
 ON st.system_id=x.system_id AND st.resource_id=x.user_id
 WHERE (x.user_id IS NOT NULL AND (st.resource_id IS NULL OR NOT st.active)) OR (x.user_id IS NULL AND st.kind='user' AND st.active)`

// provisioningRepairSQL finds every resource whose desired state may have drifted.
var provisioningRepairSQL = provisioningDriftSQL + `
 UNION SELECT st.resource_id ` + provisioningRecauseSQL + `
 UNION SELECT st.resource_id FROM sync_resource_state st WHERE ` + unrecordedRemovalSQL + `
 UNION SELECT g.id ` + provisioningGroupsSQL + ` AND NOT EXISTS (
  SELECT 1 FROM sync_resource_state st WHERE st.system_id=s.id AND st.resource_id=g.id AND st.active
  AND st.members=encode(sha256(convert_to(g.name||chr(10)||COALESCE((
   SELECT string_agg(m.user_id,chr(10) ORDER BY m.user_id) FROM live_group_memberships m
   WHERE m.group_id=g.id AND ` + groupMemberAccessSQL("s.id") + `
  ),''),'UTF8')),'hex'))
 UNION SELECT st.resource_id ` + provisioningLostGroupsSQL + `
 UNION SELECT user_id FROM account_sync_events WHERE ` + retryableProvisioningSQL + ` ORDER BY 1`

func (s *Store) repairProvisioning(now time.Time) error {
	return s.repairBatches(pgdialect.LockProvisioning, provisioningRepairSQL, nil,
		func(tx *sql.Tx, ids []string) error { return reconcileResourcesTx(tx, now, "", "", ids) })
}
