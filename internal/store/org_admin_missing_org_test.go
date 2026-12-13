package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

// Missing organisations keep the operation's pre-admission error, including
// termination's holder check, which deliberately precedes the organisation read.
func TestOrgAdminMissingOrgWriters(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, writer := range []string{"patch", "terminate", "platform-bulk", "connector-bulk", "edit-user", "delete-user", "erase"} {
			t.Run(fmt.Sprintf("enabled=%t/%s", enabled, writer), func(t *testing.T) {
				t.Parallel()
				s, cleanup := setupTestStore(t)
				defer cleanup()
				oaSetAdmission(t, s, enabled)
				const missing = "missing-org"
				o := s.Org(OrgID{id: missing})
				want := ErrNotFound
				var err error
				switch writer {
				case "patch", "terminate":
					_, err = lifecycle(s, "missing", func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
						if writer == "terminate" {
							return s.Platform().TerminateOrg(tx, now, testCaller, missing, "", &HolderTokenProof{UserID: "missing-user", ClientID: "portal", JTI: "missing-token"})
						}
						org, _, err := s.Platform().PatchOrg(tx, now, testCaller, missing, OrgPatch{Revision: 2})
						return org, err
					})
					if writer == "terminate" {
						want = ErrHolderToken
					}
				case "platform-bulk":
					called := false
					_, _, err = s.Platform().PlatformMemberWrite(context.Background(), missing, "tok", "missing", "missing", func(tx *sql.Tx, _ time.Time) (int, any, error) {
						called = true
						// Use the member writer's normal lookup, rather than a
						// synthetic error, to exercise the missing-org path.
						_, err := platformOrgTx(tx, missing)
						return 200, nil, err
					})
					if !called {
						t.Fatal("revision capture preempted the bulk operation")
					}
				case "connector-bulk":
					_, err = o.DeleteSCIMConnector("missing-connector", true, nil)
				case "edit-user":
					want = sql.ErrNoRows
					_, err = o.EditUser("missing-user", nil, func(*User) (bool, error) {
						t.Fatal("edit callback ran for missing user")
						return false, nil
					})
				case "delete-user":
					want = sql.ErrNoRows
					err = o.DeleteUserWithSyncEvents("missing-user", nil)
				case "erase":
					want = ErrErasureStepUp
					_, err = o.Erase("missing-user", "missing-session", "missing-grant", "POST /api/user/erase", nil)
				}
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
				if count(t, s, `SELECT COUNT(*) FROM platform_requests WHERE idempotency_key='missing'`) != 0 ||
					count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=?`, missing) != 0 {
					t.Fatal("refused operation persisted an answer or org audit")
				}
			})
		}
	}
}
