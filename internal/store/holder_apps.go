package store

import (
	"database/sql"
	"time"
)

// assignHolderAppsTx adds only missing ordinary grants for enabled entitlements.
// Creation calls this while the holder is still disabled: grants cannot yield access
// or provisioning until the activation path makes the holder active.
func assignHolderAppsTx(tx *sql.Tx, org, holder string, audit *AuditEvent, now time.Time) (int, error) {
	rows, err := tx.Query(`SELECT a.id FROM org_apps oa JOIN app_registry a ON a.id=oa.app_id
 JOIN oauth_clients c ON c.id=a.client_id
 WHERE oa.org_id=? AND oa.enabled AND a.enabled AND c.enabled
 AND NOT EXISTS(SELECT 1 FROM app_user_assignments d WHERE d.app_id=a.id AND d.user_id=?) ORDER BY a.id`, org, holder)
	if err != nil {
		return 0, err
	}
	var apps []string
	for rows.Next() {
		var app string
		if err := rows.Scan(&app); err != nil {
			rows.Close()
			return 0, err
		}
		apps = append(apps, app)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for _, app := range apps {
		if _, err := applyAppAssignmentTx(tx, org, app, "users", holder, true, nil); err != nil {
			return 0, err
		}
	}
	if len(apps) > 0 {
		if err := orgAuditTx(tx, org, audit, map[string]any{"userId": holder, "appIds": apps}, now); err != nil {
			return 0, err
		}
	}
	return len(apps), nil
}

// BackfillHostedHolderApps repairs one active customer org through the same grant
// path as bootstrap. Existing grants, expiries and roles are preserved. The global
// writer transaction also excludes concurrent app policy and holder changes.
func (p *PlatformStore) BackfillHostedHolderApps(org string, caller PlatformCaller) (int, error) {
	tx, err := p.s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := rowTime()
	var holder string
	err = tx.QueryRow(`SELECT u.id FROM orgs o JOIN users u ON u.org_id=o.id AND u.id=o.account_holder_user_id
 WHERE o.id=? AND o.kind='customer' AND o.status='active' AND u.status='active' AND NOT u.pending
 AND u.role='user' AND (u.ends_at IS NULL OR u.ends_at>?)`, org, now.Unix()).Scan(&holder)
	if err == sql.ErrNoRows {
		return 0, ErrOrgState
	}
	if err != nil {
		return 0, err
	}
	n, err := assignHolderAppsTx(tx, org, holder, caller.audit("platform.holder_apps_backfilled", holder, "user", now), now)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
