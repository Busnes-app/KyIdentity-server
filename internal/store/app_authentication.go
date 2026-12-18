package store

import (
	"database/sql"
	"errors"
	"time"
)

var ErrAppAuthentication = errors.New("application authentication requirements not met")

// ErrRefreshNeedsConfidential refuses refresh tokens for a client with no secret to
// protect them.
var ErrRefreshNeedsConfidential = errors.New("refresh tokens require a confidential client")

// Zero factor age means no additional age limit. Fresh mode requires a new bound
// login for each authorization; it does not give the resulting code a zero TTL.
type AppAuthenticationPolicy struct {
	Mode          string `json:"mode"`
	PrimaryMaxAge int64  `json:"primaryMaxAge"`
	Factor        string `json:"factor"`
	FactorMaxAge  int64  `json:"factorMaxAge"`
	// Refresh tokens (seconds, both zero when off): each must be used within
	// RefreshIdle of the last, and the family ends RefreshLifetime after sign-in.
	RefreshIdle     int64 `json:"refreshIdle"`
	RefreshLifetime int64 `json:"refreshLifetime"`
}

// Refresh token bounds: an administrator cannot set an absurd lifetime.
const (
	MinRefreshIdle     = 5 * 60
	MaxRefreshIdle     = 24 * 60 * 60
	MinRefreshLifetime = 15 * 60
	MaxRefreshLifetime = 7 * 24 * 60 * 60
	// Hosted (multi-tenant) refresh token ceilings: 8 h idle / 24 h absolute.
	HostedMaxRefreshIdle     = 8 * 60 * 60
	HostedMaxRefreshLifetime = 24 * 60 * 60
)

// MaxRefreshBounds returns the upper bounds on refresh idle and absolute lifetime (seconds).
func MaxRefreshBounds(multiTenant bool) (idle, lifetime int64) {
	if multiTenant {
		return HostedMaxRefreshIdle, HostedMaxRefreshLifetime
	}
	return MaxRefreshIdle, MaxRefreshLifetime
}

func (p AppAuthenticationPolicy) RefreshEnabled() bool { return p.RefreshLifetime > 0 }

func (p AppAuthenticationPolicy) Valid() bool { return p.ValidForTenancy(false) }

func (p AppAuthenticationPolicy) ValidForTenancy(multiTenant bool) bool {
	maxIdle, maxLifetime := MaxRefreshBounds(multiTenant)
	return (p.Mode == "reuse" || p.Mode == "fresh" || p.Mode == "max_age") &&
		(p.Factor == "password" || p.Factor == "mfa" || p.Factor == "passkey") &&
		p.PrimaryMaxAge >= 0 && p.PrimaryMaxAge <= 2147483647 && p.FactorMaxAge >= 0 && p.FactorMaxAge <= 2147483647 &&
		((p.Mode == "max_age" && p.PrimaryMaxAge > 0) || (p.Mode != "max_age" && p.PrimaryMaxAge == 0)) &&
		(p.Factor != "password" || p.FactorMaxAge == 0) &&
		((p.RefreshIdle == 0 && p.RefreshLifetime == 0) ||
			(p.RefreshIdle >= MinRefreshIdle && p.RefreshIdle <= maxIdle && p.RefreshLifetime >= MinRefreshLifetime &&
				p.RefreshLifetime <= maxLifetime && p.RefreshIdle <= p.RefreshLifetime))
}

// EvidenceReason checks only proof, not whether the request completed a fresh
// interaction. Both the HTTP decision and the final store transaction use it.
func (p AppAuthenticationPolicy) EvidenceReason(e AuthenticationEvidence, now time.Time) string {
	if p.Mode != "reuse" || p.Factor != "password" {
		if e.PrimaryAuthenticatedAt == nil || e.PrimaryAuthenticatedAt.After(now) {
			return "password_required"
		}
	}
	if p.Mode == "max_age" && e.PrimaryAuthenticatedAt.Add(time.Duration(p.PrimaryMaxAge)*time.Second).Before(now) {
		return "password_expired"
	}
	if p.Factor != "password" {
		if e.FactorAuthenticatedAt == nil || e.FactorAuthenticatedAt.After(now) {
			return "factor_required"
		}
		if p.Factor == "passkey" && e.FactorMethod != "webauthn" {
			return "passkey_required"
		}
		if e.FactorMethod != "totp" && e.FactorMethod != "push" && e.FactorMethod != "webauthn" {
			return "factor_required"
		}
		if p.FactorMaxAge > 0 && e.FactorAuthenticatedAt.Add(time.Duration(p.FactorMaxAge)*time.Second).Before(now) {
			return "factor_expired"
		}
	}
	return ""
}

func (p AppAuthenticationPolicy) Deadline(e AuthenticationEvidence) *time.Time {
	var deadline *time.Time
	if p.Mode == "max_age" && e.PrimaryAuthenticatedAt != nil {
		at := e.PrimaryAuthenticatedAt.Add(time.Duration(p.PrimaryMaxAge) * time.Second)
		deadline = &at
	}
	if p.FactorMaxAge > 0 && e.FactorAuthenticatedAt != nil {
		at := e.FactorAuthenticatedAt.Add(time.Duration(p.FactorMaxAge) * time.Second)
		if deadline == nil || at.Before(*deadline) {
			deadline = &at
		}
	}
	return deadline
}

func (s *Store) migrateAppAuthentication() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, spec := range []struct{ table, column, ddl string }{
		{"app_registry", "auth_mode", `ALTER TABLE app_registry ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'reuse' CHECK(auth_mode IN ('reuse','fresh','max_age'));
 ALTER TABLE app_registry ADD COLUMN auth_primary_max_age INTEGER NOT NULL DEFAULT 0 CHECK(auth_primary_max_age BETWEEN 0 AND 2147483647);
 ALTER TABLE app_registry ADD COLUMN auth_factor TEXT NOT NULL DEFAULT 'password' CHECK(auth_factor IN ('password','mfa','passkey'));
 ALTER TABLE app_registry ADD COLUMN auth_factor_max_age INTEGER NOT NULL DEFAULT 0 CHECK(auth_factor_max_age BETWEEN 0 AND 2147483647);
 ALTER TABLE app_registry ADD COLUMN auth_revision INTEGER NOT NULL DEFAULT 1;`},
		// Refresh lifetimes are part of the policy, so every reader of it sees them.
		{"app_registry", "auth_refresh_idle", `ALTER TABLE app_registry ADD COLUMN auth_refresh_idle INTEGER NOT NULL DEFAULT 0 CHECK(auth_refresh_idle BETWEEN 0 AND 86400);
 ALTER TABLE app_registry ADD COLUMN auth_refresh_lifetime INTEGER NOT NULL DEFAULT 0 CHECK(auth_refresh_lifetime BETWEEN 0 AND 604800);`},
		{"authorization_codes", "auth_app_id", `ALTER TABLE authorization_codes ADD COLUMN auth_app_id TEXT NOT NULL DEFAULT '';
 ALTER TABLE authorization_codes ADD COLUMN auth_policy_revision INTEGER NOT NULL DEFAULT 0;
 DELETE FROM authorization_codes;`},
	} {
		var exists int
		if err = tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, spec.table, spec.column).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			if _, err = tx.Exec(spec.ddl); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) ClientAuthenticationPolicy(clientID string) (AppAuthenticationPolicy, error) {
	p, _, err := s.ClientAuthenticationPolicyBinding(clientID)
	return p, err
}

// AppPolicyBinding names the app_registry revisions a policy decision was made against.
// RecordIssuedToken refuses the token if the app has moved on since.
type AppPolicyBinding struct {
	AppID        string
	AuthRevision int
	RoleRevision int
}

func (s *Store) ClientAuthenticationPolicyBinding(clientID string) (AppAuthenticationPolicy, AppPolicyBinding, error) {
	var p AppAuthenticationPolicy
	var b AppPolicyBinding
	err := s.rdb.QueryRow(`SELECT id,auth_revision,role_revision,auth_mode,auth_primary_max_age,auth_factor,auth_factor_max_age,auth_refresh_idle,auth_refresh_lifetime FROM app_registry WHERE client_id=?`, clientID).Scan(&b.AppID, &b.AuthRevision, &b.RoleRevision, &p.Mode, &p.PrimaryMaxAge, &p.Factor, &p.FactorMaxAge, &p.RefreshIdle, &p.RefreshLifetime)
	return p, b, err
}

func (s *Store) SetAppAuthenticationPolicy(id string, p AppAuthenticationPolicy, revision int, audit *AuditEvent) error {
	if !p.Valid() {
		return ErrAppAuthentication
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	multi, err := isMultiTenant(tx)
	if err != nil {
		return err
	}
	if !p.ValidForTenancy(multi) {
		return ErrAppAuthentication
	}
	a, err := lockAppRecord(tx, id, revision)
	if err != nil {
		return err
	}
	proxy := false
	if a.LauncherID != "" {
		if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM proxy_apps WHERE application_id=?)`, a.LauncherID).Scan(&proxy); err != nil {
			return err
		}
	}
	// A proxy app has no per-request interaction (fresh) and no tokens to refresh.
	if a.ClientID == "" && !proxy || proxy && (p.Mode == "fresh" || p.RefreshEnabled()) {
		return ErrAppAuthentication
	}
	if p.RefreshEnabled() {
		var clientType string
		if err = tx.QueryRow(`SELECT client_type FROM oauth_clients WHERE id=?`, a.ClientID).Scan(&clientType); err != nil {
			return err
		}
		if clientType != "confidential" {
			return ErrRefreshNeedsConfidential
		}
	}
	if a.Authentication == p {
		if err = appRegistryAudit(audit, map[string]any{"app": a, "authentication": p, "unchanged": true}); err != nil {
			return err
		}
		if err = recordAuditTx(tx, audit); err != nil {
			return err
		}
		return tx.Commit()
	}
	if _, err = tx.Exec(`UPDATE app_registry SET auth_mode=?,auth_primary_max_age=?,auth_factor=?,auth_factor_max_age=?,auth_refresh_idle=?,auth_refresh_lifetime=?,auth_revision=auth_revision+1,revision=revision+1 WHERE id=?`, p.Mode, p.PrimaryMaxAge, p.Factor, p.FactorMaxAge, p.RefreshIdle, p.RefreshLifetime, id); err != nil {
		return err
	}
	if proxy {
		if err = endForwardSessionsTx(tx, a.LauncherID); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`DELETE FROM authorization_interactions WHERE client_id=?`, a.ClientID); err != nil {
		return err
	}
	// All policy edits invalidate old grants, including relaxations. Reverting a
	// policy cannot revive an authorization that was already invalidated.
	if _, err = tx.Exec(`DELETE FROM authorization_codes WHERE client_id=?`, a.ClientID); err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE issued_tokens SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`, time.Now().UTC(), a.ClientID); err != nil {
		return err
	}
	if err = appRegistryAudit(audit, map[string]any{"app": a, "authentication": p, "policyRevision": a.AuthenticationRevision + 1}); err != nil {
		return err
	}
	if err = recordAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// Called under the code transaction's writer lock, before consuming an interaction.
func checkCodeAppAuthenticationTx(tx *sql.Tx, code *AuthorizationCode) error {
	var p AppAuthenticationPolicy
	if err := tx.QueryRow(`SELECT id,auth_revision,role_revision,auth_mode,auth_primary_max_age,auth_factor,auth_factor_max_age,auth_refresh_idle,auth_refresh_lifetime FROM app_registry WHERE client_id=?`, code.ClientID).Scan(&code.AuthenticationAppID, &code.AuthenticationPolicyRevision, &code.RoleRevision, &p.Mode, &p.PrimaryMaxAge, &p.Factor, &p.FactorMaxAge, &p.RefreshIdle, &p.RefreshLifetime); err != nil {
		return err
	}
	if !p.Valid() || p.EvidenceReason(code.AuthenticationEvidence, time.Now().UTC()) != "" {
		return ErrAppAuthentication
	}
	// A require-password workstation app: only this interaction's own password step counts.
	// Checked here, under the writer lock, so it cannot race the setting.
	var proven bool
	if err := tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM workstation_apps WHERE client_id=? AND require_password) OR EXISTS(SELECT 1 FROM authorization_interactions WHERE hash=? AND session_id=? AND session_id<>'' AND expires_at>? AND password_at IS NOT NULL AND password_at>=created_at)`,
		code.ClientID, code.InteractionHash, code.SessionID, time.Now().UTC()).Scan(&proven); err != nil {
		return err
	}
	if !proven {
		return ErrAppAuthentication
	}
	if p.Mode == "fresh" {
		var created time.Time
		if err := tx.QueryRow(`SELECT created_at FROM authorization_interactions WHERE hash=? AND session_id=? AND expires_at>?`, code.InteractionHash, code.SessionID, time.Now().UTC()).Scan(&created); err != nil {
			return ErrAppAuthentication
		}
		if code.PrimaryAuthenticatedAt == nil || code.PrimaryAuthenticatedAt.Before(created) {
			return ErrAppAuthentication
		}
	}
	if at := p.Deadline(code.AuthenticationEvidence); at != nil && (code.AuthenticationExpiresAt == nil || at.Before(*code.AuthenticationExpiresAt)) {
		code.AuthenticationExpiresAt = at
	}
	return nil
}
