package store

import (
	"database/sql"
	"time"
)

// migrateHostedSessionCeiling (schema version 44) enforces the hosted multi-tenant
// session/token ceilings on existing rows:
//   - enables 8 h idle / 24 h absolute refresh tokens for the confidential kyvault client
//     when refresh is currently off;
//   - clamps any existing app refresh policy above 8 h / 24 h;
//   - clamps any existing forward-auth proxy app and live forward sessions above 24 h;
//   - caps live platform provisioning tokens to created_at + 90 d (or now + 90 d if the
//     token is already older than 90 d), never extending an existing expiry and never
//     silently invalidating an older live token.
//
// Single-tenant databases are untouched.
func migrateHostedSessionCeiling(tx *sql.Tx) error {
	var multi bool
	if err := tx.QueryRow(`SELECT ` + orgEnrollmentEnabled).Scan(&multi); err != nil || !multi {
		return err
	}
	res, err := tx.Exec(`UPDATE app_registry
 SET auth_refresh_idle=?, auth_refresh_lifetime=?, auth_revision=auth_revision+1, revision=revision+1
 WHERE client_id='kyvault' AND auth_refresh_idle=0 AND auth_refresh_lifetime=0
 AND EXISTS(SELECT 1 FROM oauth_clients c WHERE c.id=app_registry.client_id AND c.client_type='confidential')`,
		HostedMaxRefreshIdle, HostedMaxRefreshLifetime)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := tx.Exec(`DELETE FROM authorization_codes WHERE client_id='kyvault'`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE app_registry
 SET auth_refresh_idle=CASE WHEN auth_refresh_idle>? THEN ? ELSE auth_refresh_idle END,
     auth_refresh_lifetime=CASE WHEN auth_refresh_lifetime>? THEN ? ELSE auth_refresh_lifetime END,
     auth_revision=auth_revision+1, revision=revision+1
 WHERE auth_refresh_idle>? OR auth_refresh_lifetime>?`,
		HostedMaxRefreshIdle, HostedMaxRefreshIdle,
		HostedMaxRefreshLifetime, HostedMaxRefreshLifetime,
		HostedMaxRefreshIdle, HostedMaxRefreshLifetime); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE proxy_apps SET session_seconds=? WHERE session_seconds>?`, HostedMaxForwardSession, HostedMaxForwardSession); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE forward_sessions SET expires_at=created_at+? WHERE expires_at>created_at+?`, HostedMaxForwardSession, HostedMaxForwardSession); err != nil {
		return err
	}
	now := rowTime()
	rows, err := tx.Query(`SELECT id, created_at, expires_at FROM platform_tokens WHERE revoked_at IS NULL AND expires_at>?`, now)
	if err != nil {
		return err
	}
	type tokRow struct {
		id        string
		createdAt time.Time
		expiresAt time.Time
	}
	var live []tokRow
	for rows.Next() {
		var r tokRow
		if err := rows.Scan(&r.id, &r.createdAt, &r.expiresAt); err != nil {
			rows.Close()
			return err
		}
		live = append(live, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range live {
		capAt := r.createdAt.Add(HostedMaxPlatformTokenTTL)
		if !capAt.After(now) {
			capAt = now.Add(HostedMaxPlatformTokenTTL)
		}
		if capAt.Before(r.expiresAt) {
			if _, err := tx.Exec(`UPDATE platform_tokens SET expires_at=? WHERE id=?`, capAt, r.id); err != nil {
				return err
			}
		}
	}
	return nil
}
