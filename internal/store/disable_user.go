package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ErrGuardAdministrator means the named guard is not another active, permanent
// administrator, so disabling the target could leave KyIdentity without one.
var ErrGuardAdministrator = errors.New("the guard must name another active administrator with no end date")

var errAlreadyDisabled = errors.New("account already disabled")

// DisableUserByName disables one account through the ordinary account update, so its
// sessions, tokens and app access are revoked and connectors receive the inactive state
// in the same transaction as the audit row. It never changes role, password or anything
// but status. Guard must name a different active administrator with no end date, checked
// under the same write lock. It reports false, writing nothing, when the account is
// already disabled with nothing left to revoke: no live account link and, for a
// source-owned account, the local override set. audit's TargetID and DetailsJSON are
// filled in here.
func (s *Store) DisableUserByName(username, guard string, audit *AuditEvent) (bool, error) {
	if strings.EqualFold(username, guard) {
		return false, ErrGuardAdministrator
	}
	u, err := s.GetUserByUsername(username)
	if err != nil {
		return false, err
	}
	if u == nil {
		return false, ErrNotFound
	}
	_, err = s.Org(u.Org()).updateUser(s.db.Begin, u.ID, audit, func(tx *sql.Tx, u *User) (bool, error) {
		if !strings.EqualFold(u.Username, username) {
			return false, ErrNotFound // renamed since the lookup
		}
		if u.EraseAfter != nil {
			return false, errAlreadyDisabled
		}
		// Already retired means nothing left could revive it: an upstream-disabled account
		// still needs the local override, and a pending one may hold a live activation link.
		if u.Status == "disabled" && (u.SourceConnectorID == "" || u.LocallyDisabled) {
			var live bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_tokens WHERE user_id=? AND used_at IS NULL AND expires_at>?)`, u.ID, time.Now().UTC()).Scan(&live); err != nil {
				return false, err
			}
			if !live {
				return false, errAlreadyDisabled
			}
		}
		if err := requirePermanentAdminTx(tx, `username=? AND id<>?`, guard, u.ID); err != nil {
			if errors.Is(err, ErrLastActiveAdmin) {
				return false, ErrGuardAdministrator
			}
			return false, err
		}
		var guardID string
		_ = tx.QueryRow(`SELECT id FROM users WHERE org_id=? AND username=? AND id<>?`, u.Org().String(), guard, u.ID).Scan(&guardID)
		u.Status = "disabled"
		if u.SourceConnectorID != "" {
			// As in the admin UI: a local disable is an override the upstream cannot lift.
			u.LocallyDisabled = true
		}
		if audit != nil {
			details, err := json.Marshal(map[string]any{"userId": u.ID, "role": u.Role, "status": "disabled", "accessRevoked": true, "roleChanged": false, "guardUserId": guardID, "via": "cli"})
			if err != nil {
				return false, err
			}
			audit.TargetID, audit.DetailsJSON = u.ID, string(details)
		}
		return true, nil
	})
	if errors.Is(err, errAlreadyDisabled) {
		return false, nil
	}
	return err == nil, err
}
