package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// migrateHostedSessionCeiling (schema version 44) enforces the hosted multi-tenant
// session/token ceilings on existing rows:
//   - clamps any stored session_limits above 24 h absolute / 8 h idle and ends browser
//     sessions already beyond the clamped limits so upgraded cells start cleanly;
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
	now := rowTime()
	if raw, err := getSetting(tx, sessionLimitsKey); err == nil {
		var old SessionLimits
		if err := json.Unmarshal([]byte(raw), &old); err != nil {
			return err
		}
		clamped := clampHostedSessionLimits(old)
		if clamped != old {
			b, err := json.Marshal(clamped)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE system_settings SET value=?, updated_at=CURRENT_TIMESTAMP WHERE key=?`, string(b), sessionLimitsKey); err != nil {
				return err
			}
			if err := endSessionsAtVersion44Tx(tx, now, `workstation_client_id IS NULL AND (last_active_at<=? OR created_at<=?)`, now.Add(-clamped.IdleTTL()), now.Add(-clamped.AbsoluteTTL())); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, ErrNotFound) {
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

// endSessionsAtVersion44Tx ends the sessions matching sessionWhere with the statements version
// 44 shipped with. revokeSessionsTx reads columns that later versions add.
func endSessionsAtVersion44Tx(tx *sql.Tx, now time.Time, sessionWhere string, args ...any) error {
	sessions := `session_id IN (SELECT id FROM sessions WHERE ` + sessionWhere + `)`
	if _, err := tx.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, status, attempts, next_attempt_at, created_at, updated_at)
 SELECT u.org_id, lower(hex(randomblob(16))), cs.client_id, cs.user_id, cs.sid, 'queued', 0, ?, ?, ?
 FROM oidc_client_sessions cs JOIN oauth_clients c ON c.id=cs.client_id JOIN users u ON u.id=cs.user_id
 WHERE c.enabled AND c.backchannel_logout_uri<>'' AND cs.`+sessions, append([]any{now, now, now}, args...)...); err != nil {
		return err
	}
	if err := revokeSessionGrantsPipelineTx(tx, false, sessions, now, args...); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM sessions WHERE `+sessionWhere, args...)
	return err
}

func clampHostedSessionLimits(l SessionLimits) SessionLimits {
	minAbs := int64(config.MinSessionTTL / time.Second)
	maxAbs := int64(config.HostedMaxSessionTTL / time.Second)
	minIdle := int64(config.MinSessionIdleTTL / time.Second)
	maxIdle := int64(config.HostedMaxSessionIdleTTL / time.Second)
	if l.Absolute > maxAbs {
		l.Absolute = maxAbs
	}
	if l.Absolute < minAbs {
		l.Absolute = minAbs
	}
	if l.Idle > maxIdle {
		l.Idle = maxIdle
	}
	if l.Idle > l.Absolute {
		l.Idle = l.Absolute
	}
	if l.Idle < minIdle {
		l.Idle = minIdle
	}
	return l
}
