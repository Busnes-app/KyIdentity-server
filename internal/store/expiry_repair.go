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
	lost := lostAppAccessSQL("t.user_id", "t.client_id")
	access := s.repairBatches(pgdialect.LockExpiry, `SELECT t.user_id FROM issued_tokens t WHERE `+liveIssuedTokenSQL+` AND `+lost+`
 UNION SELECT t.user_id FROM authorization_codes t WHERE `+lost+`
 UNION SELECT COALESCE(t.user_id,'') FROM device_codes t WHERE `+liveDeviceCodeSQL+` AND `+lost+`
 UNION SELECT t.user_id FROM oidc_client_sessions t WHERE `+lost+`
 UNION SELECT t.user_id FROM sessions t WHERE t.workstation_client_id IS NOT NULL AND `+lostAppAccessSQL("t.user_id", "t.workstation_client_id")+` ORDER BY 1`, nil, revokeUsersLostAppAccessTx)
	return errors.Join(requests, access, s.repairProvisioning(now))
}

func (s *Store) repairProvisioning(now time.Time) error {
	return s.repairBatches(pgdialect.LockProvisioning, `SELECT u.id `+provisioningGainsSQL+`
 UNION SELECT st.resource_id `+provisioningLossesSQL+`
 UNION SELECT g.id `+provisioningGroupsSQL+` AND NOT EXISTS (
  SELECT 1 FROM sync_resource_state st WHERE st.system_id=s.id AND st.resource_id=g.id AND st.active
  AND st.members=encode(sha256(convert_to(g.name||chr(10)||COALESCE((
   SELECT string_agg(m.user_id,chr(10) ORDER BY m.user_id) FROM live_group_memberships m
   WHERE m.group_id=g.id AND `+groupMemberAccessSQL("s.id")+`
  ),''),'UTF8')),'hex'))
 UNION SELECT st.resource_id `+provisioningLostGroupsSQL+`
 UNION SELECT user_id FROM account_sync_events WHERE `+retryableProvisioningSQL+` ORDER BY 1`, nil,
		func(tx *sql.Tx, ids []string) error { return reconcileResourcesTx(tx, now, "", ids) })
}
