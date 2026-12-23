package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHostedSessionLimitsRefusalAndSingleUnchanged(t *testing.T) {
	t.Parallel()
	t.Run("multi refuses above 24h absolute or 8h idle", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []SessionLimits{
			{Absolute: 24*3600 + 1, Idle: 8 * 3600},
			{Absolute: 7 * 24 * 3600, Idle: 8 * 3600},
			{Absolute: 24 * 3600, Idle: 8*3600 + 1},
			{Absolute: 24 * 3600, Idle: 24 * 3600},
		} {
			if err := s.LoadSessionLimits(bad); err == nil {
				t.Errorf("LoadSessionLimits(%+v) accepted in multi mode", bad)
			}
			if _, err := s.SetSessionLimits(bad, nil); err == nil {
				t.Errorf("SetSessionLimits(%+v) accepted in multi mode", bad)
			}
		}
		// Stored over-ceiling setting must also be refused by LoadSessionLimits,
		// while SetSessionLimits can still replace it with valid limits.
		if err := s.SetSetting(sessionLimitsKey, `{"absolute":172800,"idle":43200}`); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadSessionLimits(SessionLimits{Absolute: 24 * 3600, Idle: 8 * 3600}); err == nil {
			t.Fatal("LoadSessionLimits accepted stored 48h/12h limits in multi mode")
		}
		if _, err := s.SetSessionLimits(SessionLimits{Absolute: 24 * 3600, Idle: 8 * 3600}, nil); err != nil {
			t.Fatalf("SetSessionLimits failed to replace over-ceiling stored limits: %v", err)
		}
		if err := s.LoadSessionLimits(SessionLimits{Absolute: 24 * 3600, Idle: 8 * 3600}); err != nil {
			t.Fatalf("LoadSessionLimits(24h/8h) after recovery: %v", err)
		}
		if _, err := s.SetSessionLimits(SessionLimits{Absolute: 12 * 3600, Idle: 4 * 3600}, nil); err != nil {
			t.Fatalf("SetSessionLimits(12h/4h): %v", err)
		}
	})

	t.Run("single tenant keeps 7d and 24h", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.LoadSessionLimits(SessionLimits{Absolute: 7 * 24 * 3600, Idle: 24 * 3600}); err != nil {
			t.Fatalf("single LoadSessionLimits(7d/24h): %v", err)
		}
		if _, err := s.SetSessionLimits(SessionLimits{Absolute: 7 * 24 * 3600, Idle: 24 * 3600}, nil); err != nil {
			t.Fatalf("single SetSessionLimits(7d/24h): %v", err)
		}
	})
}

func TestHostedExportOnlySessionOneHourCap(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	erasureOrg(t, s, "delorg", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='delorg'`)

	now := time.Now().UTC()
	sess := &Session{ID: uuid.NewString(), UserID: "delorg-holder", SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(24 * time.Hour)}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	if sess.ExpiresAt.After(now.Add(time.Hour + 5*time.Second)) {
		t.Fatalf("export-only session ExpiresAt = %v (want <= +1h from %v)", sess.ExpiresAt, now)
	}
	// At 59m with recent activity: still valid.
	if _, err := s.db.Exec(`UPDATE sessions SET created_at=?, last_active_at=?, expires_at=? WHERE id=?`, now.Add(-59*time.Minute), now, now.Add(23*time.Hour), sess.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSessionByTokenHash(sess.SessionTokenHash, 8*time.Hour); err != nil || got == nil {
		t.Fatalf("export-only at 59m: got=%v err=%v", got, err)
	}
	if got, _, _, err := s.SessionSubject(sess.SessionTokenHash, 8*time.Hour); err != nil || got == nil {
		t.Fatalf("SessionSubject export-only at 59m: got=%v err=%v", got, err)
	}
	// At 61m, even with recent activity and a long stored expires_at: rejected.
	if _, err := s.db.Exec(`UPDATE sessions SET created_at=?, last_active_at=?, expires_at=? WHERE id=?`, now.Add(-61*time.Minute), now, now.Add(23*time.Hour), sess.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSessionByTokenHash(sess.SessionTokenHash, 8*time.Hour); err != nil || got != nil {
		t.Fatalf("export-only at 61m accepted by GetSessionByTokenHash: %+v %v", got, err)
	}
	if got, _, _, err := s.SessionSubject(sess.SessionTokenHash, 8*time.Hour); err != nil || got != nil {
		t.Fatalf("export-only at 61m accepted by SessionSubject: %+v %v", got, err)
	}
	if got, err := s.GetSessionByID(sess.ID); err != nil || got != nil {
		t.Fatalf("export-only at 61m accepted by GetSessionByID: %+v %v", got, err)
	}
}

func TestHostedRefreshPolicyAndKyVaultDefault(t *testing.T) {
	t.Parallel()
	t.Run("multi clamps refresh policy and enables kyvault", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateOAuthClient(&OAuthClient{ID: "kyvault", ClientName: "Vault", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://vault.test/cb"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		p, err := s.ClientAuthenticationPolicy("kyvault")
		if err != nil {
			t.Fatal(err)
		}
		if p.RefreshIdle != 8*3600 || p.RefreshLifetime != 24*3600 {
			t.Fatalf("kyvault default refresh policy in multi mode = %+v, want 8h/24h", p)
		}
		apps, _, err := s.ListAppRecords("kyvault", 10, 0)
		if err != nil || len(apps) != 1 {
			t.Fatal(apps, err)
		}
		for _, bad := range []AppAuthenticationPolicy{
			{Mode: "reuse", Factor: "password", RefreshIdle: 8*3600 + 1, RefreshLifetime: 24 * 3600},
			{Mode: "reuse", Factor: "password", RefreshIdle: 8 * 3600, RefreshLifetime: 24*3600 + 1},
			{Mode: "reuse", Factor: "password", RefreshIdle: MaxRefreshIdle, RefreshLifetime: MaxRefreshLifetime},
		} {
			if err := s.SetAppAuthenticationPolicy(apps[0].ID, bad, apps[0].Revision, nil); !errors.Is(err, ErrAppAuthentication) {
				t.Errorf("SetAppAuthenticationPolicy(%+v) = %v, want ErrAppAuthentication", bad, err)
			}
		}
		if err := s.SetAppAuthenticationPolicy(apps[0].ID, AppAuthenticationPolicy{Mode: "reuse", Factor: "password", RefreshIdle: 4 * 3600, RefreshLifetime: 12 * 3600}, apps[0].Revision, nil); err != nil {
			t.Fatalf("shorter multi refresh policy rejected: %v", err)
		}
	})

	t.Run("single tenant keeps 24h/7d refresh and kyvault refresh off", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.CreateOAuthClient(&OAuthClient{ID: "kyvault", ClientName: "Vault", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://vault.test/cb"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		p, err := s.ClientAuthenticationPolicy("kyvault")
		if err != nil {
			t.Fatal(err)
		}
		if p.RefreshIdle != 0 || p.RefreshLifetime != 0 {
			t.Fatalf("single-tenant kyvault refresh = %+v, want 0/0", p)
		}
		apps, _, err := s.ListAppRecords("kyvault", 10, 0)
		if err != nil || len(apps) != 1 {
			t.Fatal(apps, err)
		}
		if err := s.SetAppAuthenticationPolicy(apps[0].ID, AppAuthenticationPolicy{Mode: "reuse", Factor: "password", RefreshIdle: MaxRefreshIdle, RefreshLifetime: MaxRefreshLifetime}, apps[0].Revision, nil); err != nil {
			t.Fatalf("single-tenant 24h/7d refresh rejected: %v", err)
		}
	})
}

func TestHostedForwardAuthCeiling(t *testing.T) {
	t.Parallel()
	t.Run("multi refuses >24h and clamps live redemption", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		card := &Application{ID: uuid.NewString(), Name: "Grafana", URL: "https://grafana.test/", IconName: "favicon", Enabled: true}
		if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: 24*3600 + 1, SecretHash: "h"}, nil); err == nil {
			t.Fatal("CreateProxyApp >24h accepted in multi mode")
		}
		if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: 24 * 3600, SecretHash: "h"}, nil); err != nil {
			t.Fatalf("CreateProxyApp 24h rejected in multi mode: %v", err)
		}
		if err := s.UpdateProxyApp(&ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: 24*3600 + 1}, nil); err == nil {
			t.Fatal("UpdateProxyApp >24h accepted in multi mode")
		}
		// Pre-existing proxy_app with 7d is clamped to 24h at RedeemForwardCode and ForwardSessionFor.
		if _, err := s.db.Exec(`UPDATE proxy_apps SET session_seconds=? WHERE application_id=?`, MaxForwardSession, card.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE app_registry SET access_mode='all_active_users', auth_factor='password' WHERE launcher_id=?`, card.ID); err != nil {
			t.Fatal(err)
		}
		u := createTestUserNamed(t, s, "fwduser")
		now := time.Now().UTC()
		sess := &Session{ID: uuid.NewString(), UserID: u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(24 * time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &now}}
		if err := s.CreateSession(sess); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateForwardCode(&ForwardCode{Hash: "fc-h", AppID: card.ID, Host: "grafana.test", SessionID: sess.ID, UserID: u.ID, NonceHash: "nh", Path: "/"}, nil); err != nil {
			t.Fatal(err)
		}
		_, redeemed, err := s.RedeemForwardCode("fc-h", "grafana.test", "nh", "fs-h", nil)
		if err != nil {
			t.Fatalf("RedeemForwardCode: %v", err)
		}
		if redeemed.SessionSeconds != HostedMaxForwardSession {
			t.Fatalf("redeemed SessionSeconds = %d, want %d", redeemed.SessionSeconds, HostedMaxForwardSession)
		}
		fs, err := s.ForwardSessionFor("fs-h", "grafana.test")
		if err != nil || fs == nil || fs.ExpiresAt.After(now.Add(24*time.Hour+5*time.Second)) {
			t.Fatalf("ForwardSessionFor = %+v %v, want <= +24h", fs, err)
		}
		// Even a legacy forward_sessions row older than 24h is rejected by ForwardSessionFor in multi mode.
		if _, err := s.db.Exec(`UPDATE forward_sessions SET created_at=?, expires_at=? WHERE hash='fs-h'`, now.Add(-25*time.Hour).Unix(), now.Add(5*24*time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
		if fs, err := s.ForwardSessionFor("fs-h", "grafana.test"); err != nil || fs != nil {
			t.Fatalf("ForwardSessionFor past 24h age in multi mode = %+v %v, want nil", fs, err)
		}
	})

	t.Run("single tenant keeps 7d forward-auth", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		card := &Application{ID: uuid.NewString(), Name: "Grafana", URL: "https://grafana.test/", IconName: "favicon", Enabled: true}
		if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: MaxForwardSession, SecretHash: "h"}, nil); err != nil {
			t.Fatalf("single CreateProxyApp 7d rejected: %v", err)
		}
	})
}

func TestHostedPlatformTokenCeiling(t *testing.T) {
	t.Parallel()
	t.Run("multi caps platform tokens at 90d", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Platform().CreatePlatformToken("billing", []string{ScopeOrgsRead}, 90*24*time.Hour+time.Second, nil); err == nil {
			t.Fatal("platform token >90d accepted in multi mode")
		}
		if _, tok, err := s.Platform().CreatePlatformToken("billing", []string{ScopeOrgsRead}, 90*24*time.Hour, nil); err != nil || tok == nil {
			t.Fatalf("platform token 90d rejected in multi mode: %v", err)
		}
	})

	t.Run("single keeps MaxPlatformTokenTTL", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if _, _, err := s.Platform().CreatePlatformToken("billing", []string{ScopeOrgsRead}, 365*24*time.Hour, nil); err != nil {
			t.Fatalf("single platform token 365d rejected: %v", err)
		}
	})
}

func TestHostedWorkstationAbsoluteCap(t *testing.T) {
	t.Parallel()
	for _, multi := range []bool{true, false} {
		name := "single"
		if multi {
			name = "multi"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			if multi {
				if err := s.SetSetting(TenancySetting, "multi"); err != nil {
					t.Fatal(err)
				}
			}
			u := createTestUserNamed(t, s, "wsuser")
			if err := s.CreateWorkstationApp(&OAuthClient{ID: "ws-app", ClientName: "Workstation"}, nil); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateWorkstationApp("ws-app", WorkstationSettings{DeviceGrant: true, DeviceCodeTTL: 300, OfflineWindow: OfflineWindowMax + 1}, nil); err == nil {
				t.Fatal("workstation offline window >30d accepted")
			}
			if err := s.UpdateWorkstationApp("ws-app", WorkstationSettings{DeviceGrant: true, DeviceCodeTTL: 300, OfflineWindow: OfflineWindowDefault}, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='ws-app'`); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			sessID := uuid.NewString()
			famJTI := uuid.NewString()
			oldHash := "old-ws-tok-" + name
			if _, err := s.db.Exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at,workstation_client_id) VALUES(?,?,?,?,?,?,?,?,?)`,
				sessID, u.ID, "ws-hash-"+name, "127.0.0.1", "ws", now.Add(7*24*time.Hour), now.Add(-29*24*time.Hour), now, "ws-app"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`INSERT INTO issued_tokens(jti,user_id,client_id,session_id,expires_at,created_at) VALUES(?,?,?,?,?,?)`,
				famJTI, u.ID, "ws-app", sessID, now.Add(7*24*time.Hour), now.Add(-29*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			_, binding, err := s.ClientAuthenticationPolicyBinding("ws-app")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`INSERT INTO refresh_families(jti,scope,auth_app_id,auth_revision,role_revision,idle_seconds) VALUES(?,?,?,?,?,?)`,
				famJTI, "openid", binding.AppID, binding.AuthRevision, binding.RoleRevision, OfflineWindowDefault); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`INSERT INTO refresh_tokens(token_hash,family_jti,expires_at,created_at) VALUES(?,?,?,?)`,
				oldHash, famJTI, now.Add(7*24*time.Hour), now); err != nil {
				t.Fatal(err)
			}
			slideTo := now.Add(7 * 24 * time.Hour)
			fam, err := s.RotateWorkstationRefreshToken(oldHash, "ws-app", "new-ws-tok-"+name, &IssuedToken{JTI: uuid.NewString(), ExpiresAt: now.Add(15 * time.Minute)}, slideTo)
			if err != nil {
				t.Fatalf("rotate at day 29: %v", err)
			}
			if multi {
				// Must be clamped to created_at + 30d (~1d from now), not +7d.
				if fam.ExpiresAt.After(now.Add(25 * time.Hour)) {
					t.Fatalf("multi workstation rotated past 30d absolute cap: %v", fam.ExpiresAt)
				}
			} else {
				if fam.ExpiresAt.Before(now.Add(6 * 24 * time.Hour)) {
					t.Fatalf("single workstation unexpectedly clamped: %v", fam.ExpiresAt)
				}
			}
			// Now move created_at to 31 days ago: multi must reject, single still rotates.
			if _, err := s.db.Exec(`UPDATE sessions SET created_at=? WHERE id=?`, now.Add(-31*24*time.Hour), sessID); err != nil {
				t.Fatal(err)
			}
			_, err = s.RotateWorkstationRefreshToken("new-ws-tok-"+name, "ws-app", "third-ws-tok-"+name, &IssuedToken{JTI: uuid.NewString(), ExpiresAt: now.Add(15 * time.Minute)}, now.Add(7*24*time.Hour))
			if multi && !errors.Is(err, ErrRefreshInvalid) {
				t.Fatalf("multi workstation at day 31: err=%v, want ErrRefreshInvalid", err)
			}
			if !multi && err != nil {
				t.Fatalf("single workstation at day 31 rejected: %v", err)
			}
		})
	}
}

func hostedSessionCeilingUp(s *Store) func(*sql.Tx) error {
	if s.postgres {
		return migrateHostedSessionCeilingPostgres
	}
	return migrateHostedSessionCeiling
}

// Version 44 ends sessions on a database that version 61 has not touched yet: the logout of
// each is queued all the same.
func TestHostedSessionCeilingBeforeLogoutReceivers(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedLogoutClient(t, s, "app", "https://app.example/bc")
	u := createTestUser(t, s)
	now := time.Now().UTC()
	stale := seedSession(t, s, u.ID, now.Add(23*time.Hour), now.Add(-25*time.Hour))
	sid, err := s.EnsureClientSession("app", stale, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(sessionLimitsKey, `{"absolute":172800,"idle":43200}`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	drop := []string{`DROP TRIGGER oidc_client_sessions_keep_link`, `DROP TRIGGER oauth_clients_receiver_insert`, `DROP TRIGGER oauth_clients_receiver_update`}
	if s.postgres {
		drop = []string{`DROP TRIGGER oidc_client_sessions_keep_link ON oidc_client_sessions`, `DROP TRIGGER oauth_clients_receiver_insert ON oauth_clients`, `DROP TRIGGER oauth_clients_receiver_update ON oauth_clients`}
	}
	for _, q := range append(drop, `DROP TABLE app_session_links`, `ALTER TABLE oauth_clients DROP COLUMN had_logout_receiver`) {
		mustExec(t, s, q)
	}
	if err := s.inTx(hostedSessionCeilingUp(s)); err != nil {
		t.Fatal(err)
	}
	if n := countDeliveries(t, s, `sid=? AND status='queued'`, sid); n != 1 {
		t.Fatalf("%d logouts queued for the ended session, want 1", n)
	}
}

func TestMigrateHostedSessionCeiling(t *testing.T) {
	t.Parallel()
	t.Run("multi clamps existing rows and enables kyvault refresh", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		// Seed rows as if created before multi-tenant ceiling existed.
		if err := s.CreateOAuthClient(&OAuthClient{ID: "kyvault", ClientName: "Vault", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://vault.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateOAuthClient(&OAuthClient{ID: "overapp", ClientName: "Over", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://over.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateOAuthClient(&OAuthClient{ID: "tightapp", ClientName: "Tight", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://tight.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE app_registry SET auth_refresh_idle=86400, auth_refresh_lifetime=604800 WHERE client_id='overapp'`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE app_registry SET auth_refresh_idle=3600, auth_refresh_lifetime=7200 WHERE client_id='tightapp'`); err != nil {
			t.Fatal(err)
		}
		card := &Application{ID: uuid.NewString(), Name: "Grafana", URL: "https://grafana.test/", IconName: "favicon", Enabled: true}
		if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: MaxForwardSession, SecretHash: "h"}, nil); err != nil {
			t.Fatal(err)
		}
		// Seed over-ceiling session_limits (48h / 12h) and two sessions (one beyond 24h, one fresh).
		if err := s.SetSetting(sessionLimitsKey, `{"absolute":172800,"idle":43200}`); err != nil {
			t.Fatal(err)
		}
		u := createTestUserNamed(t, s, "proxyuser")
		now := time.Now().UTC()
		if _, err := s.db.Exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at) VALUES(?,?,?,?,?,?,?,?)`,
			"stale-sess", u.ID, "stale-tok", "127.0.0.1", "ua", now.Add(23*time.Hour), now.Add(-25*time.Hour), now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at) VALUES(?,?,?,?,?,?,?,?)`,
			"fresh-sess", u.ID, "fresh-tok", "127.0.0.1", "ua", now.Add(23*time.Hour), now.Add(-time.Hour), now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO forward_sessions(hash,application_id,host,user_id,session_id,created_at,expires_at) VALUES(?,?,?,?,?,?,?)`,
			"fs-hash", card.ID, "grafana.test", u.ID, "s1", now.Unix(), now.Unix()+MaxForwardSession); err != nil {
			t.Fatal(err)
		}
		// Seed 4 platform tokens covering every expiry case.
		insTok := func(id string, created, expires time.Time) {
			if _, err := s.db.Exec(`INSERT INTO platform_tokens(id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
				id, id, "hash-"+id, ScopeOrgsRead, created, expires); err != nil {
				t.Fatal(err)
			}
		}
		// 1. Created 10d ago, expires +365d -> clamped to created + 90d (~80d from now).
		insTok("young-long", now.Add(-10*24*time.Hour), now.Add(355*24*time.Hour))
		// 2. Created 10d ago, expires +30d -> untouched (~20d from now).
		insTok("young-short", now.Add(-10*24*time.Hour), now.Add(20*24*time.Hour))
		// 3. Created 120d ago, expires +365d (245d left) -> clamped to now + 90d (not invalidated!).
		insTok("old-long", now.Add(-120*24*time.Hour), now.Add(245*24*time.Hour))
		// 4. Created 300d ago, expires +365d (65d left) -> untouched (never extended!).
		insTok("old-short", now.Add(-300*24*time.Hour), now.Add(65*24*time.Hour))

		if err := s.SetSetting(TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		// Run migration 44 twice to prove idempotency.
		for range 2 {
			if err := s.inTx(hostedSessionCeilingUp(s)); err != nil {
				t.Fatal(err)
			}
		}
		// Stored session_limits clamped to 24h / 8h, LoadSessionLimits succeeds, stale session revoked, fresh kept.
		if err := s.LoadSessionLimits(SessionLimits{Absolute: 24 * 3600, Idle: 8 * 3600}); err != nil {
			t.Fatalf("LoadSessionLimits after migration 44 failed: %v", err)
		}
		if got := s.SessionLimits(); got != (SessionLimits{Absolute: 24 * 3600, Idle: 8 * 3600}) {
			t.Fatalf("session_limits after migration 44 = %+v, want 24h/8h", got)
		}
		if got, err := s.GetSessionByTokenHash("stale-tok", 8*time.Hour); err != nil || got != nil {
			t.Fatalf("stale-sess survived migration 44: %+v %v", got, err)
		}
		if got, err := s.GetSessionByTokenHash("fresh-tok", 8*time.Hour); err != nil || got == nil {
			t.Fatalf("fresh-sess lost in migration 44: %+v %v", got, err)
		}
		// kyvault enabled at 8h / 24h.
		if p, err := s.ClientAuthenticationPolicy("kyvault"); err != nil || p.RefreshIdle != HostedMaxRefreshIdle || p.RefreshLifetime != HostedMaxRefreshLifetime {
			t.Fatalf("kyvault policy after migration = %+v %v", p, err)
		}
		// overapp clamped to 8h / 24h; tightapp untouched.
		if p, err := s.ClientAuthenticationPolicy("overapp"); err != nil || p.RefreshIdle != HostedMaxRefreshIdle || p.RefreshLifetime != HostedMaxRefreshLifetime {
			t.Fatalf("overapp policy after migration = %+v %v", p, err)
		}
		if p, err := s.ClientAuthenticationPolicy("tightapp"); err != nil || p.RefreshIdle != 3600 || p.RefreshLifetime != 7200 {
			t.Fatalf("tightapp policy after migration = %+v %v", p, err)
		}
		// proxy_app and forward_sessions clamped to 24h.
		if pa, err := s.ProxyAppByHost("grafana.test"); err != nil || pa.SessionSeconds != HostedMaxForwardSession {
			t.Fatalf("proxy app after migration = %+v %v", pa, err)
		}
		var fsExp int64
		if err := s.db.QueryRow(`SELECT expires_at FROM forward_sessions WHERE hash='fs-hash'`).Scan(&fsExp); err != nil {
			t.Fatal(err)
		}
		if fsExp > now.Unix()+HostedMaxForwardSession {
			t.Fatalf("forward session expires_at = %d, want <= %d", fsExp, now.Unix()+HostedMaxForwardSession)
		}
		// Platform token expiry checks.
		tokExp := func(id string) time.Time {
			var exp time.Time
			if err := s.db.QueryRow(`SELECT expires_at FROM platform_tokens WHERE id=?`, id).Scan(&exp); err != nil {
				t.Fatal(err)
			}
			return exp
		}
		if got := tokExp("young-long"); got.Before(now.Add(79*24*time.Hour)) || got.After(now.Add(81*24*time.Hour)) {
			t.Fatalf("young-long expires_at = %v, want ~+80d", got)
		}
		if got := tokExp("young-short"); got.Before(now.Add(19*24*time.Hour)) || got.After(now.Add(21*24*time.Hour)) {
			t.Fatalf("young-short expires_at = %v, want ~+20d", got)
		}
		if got := tokExp("old-long"); got.Before(now.Add(89*24*time.Hour)) || got.After(now.Add(91*24*time.Hour)) {
			t.Fatalf("old-long expires_at = %v, want ~+90d", got)
		}
		if got := tokExp("old-short"); got.Before(now.Add(64*24*time.Hour)) || got.After(now.Add(66*24*time.Hour)) {
			t.Fatalf("old-short expires_at = %v, want ~+65d (not extended)", got)
		}
	})

	t.Run("single tenant database untouched by migration 44", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		if err := s.CreateOAuthClient(&OAuthClient{ID: "kyvault", ClientName: "Vault", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://vault.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		card := &Application{ID: uuid.NewString(), Name: "Grafana", URL: "https://grafana.test/", IconName: "favicon", Enabled: true}
		if err := s.CreateProxyApp(card, &ProxyApp{ID: card.ID, Host: "grafana.test", LoginHeader: "X-Ky-User", Bypass: []string{}, SessionSeconds: MaxForwardSession, SecretHash: "h"}, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.SetSetting(sessionLimitsKey, `{"absolute":172800,"idle":43200}`); err != nil {
			t.Fatal(err)
		}
		if err := s.inTx(hostedSessionCeilingUp(s)); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadSessionLimits(SessionLimits{Absolute: 24 * 3600, Idle: 8 * 3600}); err != nil || s.SessionLimits() != (SessionLimits{Absolute: 172800, Idle: 43200}) {
			t.Fatalf("single session_limits touched: %+v %v", s.SessionLimits(), err)
		}
		if p, err := s.ClientAuthenticationPolicy("kyvault"); err != nil || p.RefreshIdle != 0 || p.RefreshLifetime != 0 {
			t.Fatalf("single kyvault touched: %+v %v", p, err)
		}
		if pa, err := s.ProxyAppByHost("grafana.test"); err != nil || pa.SessionSeconds != MaxForwardSession {
			t.Fatalf("single proxy app touched: %+v %v", pa, err)
		}
	})
}
