package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
	"github.com/google/uuid"
)

func TestScaleIndexesAndEnrolledFactorsView(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")

	wantIndexes := []string{
		"idx_sessions_expires_at",
		"idx_auth_codes_expires_at",
		"idx_auth_codes_session_id",
		"idx_issued_tokens_session_active",
		"idx_opaque_records_user",
		"idx_step_up_tokens_session",
		"idx_step_up_tokens_expires_at",
		"idx_step_up_challenges_expires_at",
		"idx_mfa_challenges_expires_at",
		"idx_mfa_tokens_expires_at",
		"idx_device_pairing_tokens_expires_at",
		"idx_issued_tokens_live_pairs", // schema version 58
	}
	for _, idx := range wantIndexes {
		var exists bool
		var err error
		if s.Postgres() {
			err = s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname=current_schema() AND indexname=?)`, idx).Scan(&exists)
		} else {
			err = s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name=?)`, idx).Scan(&exists)
		}
		if err != nil || !exists {
			t.Fatalf("index %s missing: exists=%v err=%v", idx, exists, err)
		}
	}

	// Verify enrolled_factors_v2 emits exact disjoint distinct bits even with multiple approver
	// devices and multiple passkeys (forward_auth SUM(bit) depends on uniqueness per bit), and
	// matches enrolled_factors and mfa_session_access_v2 matches mfa_session_access.
	if err := s.SetMFAMethod(&MFAMethod{ID: uuid.NewString(), UserID: u.ID, MethodType: "totp", EncryptedSecret: "v2:totp"}, nil); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := s.UpsertNativeDevice(&NativeDevice{
			ID:            uuid.NewString(),
			UserID:        u.ID,
			DeviceName:    "Phone",
			Platform:      "android",
			PublicKey:     "pk-" + uuid.NewString(),
			PushTransport: "fcm",
			IsMFAApprover: true,
		}); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
		if err := s.CreateWebAuthnCredential(&WebAuthnCredential{
			ID:            uuid.NewString(),
			UserID:        u.ID,
			CredentialID:  "cred-" + uuid.NewString(),
			PublicKeySPKI: "spki",
			Name:          "Key",
		}, nil); err != nil {
			t.Fatalf("passkey %d: %v", i, err)
		}
	}

	for _, view := range []string{"enrolled_factors", "enrolled_factors_v2"} {
		rows, err := s.rdb.Query(`SELECT bit FROM `+view+` WHERE user_id=? ORDER BY bit`, u.ID)
		if err != nil {
			t.Fatalf("%s: %v", view, err)
		}
		var bits []int
		sum := 0
		for rows.Next() {
			var b int
			if err := rows.Scan(&b); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			bits = append(bits, b)
			sum += b
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bits, []int{1, 2, 4}) || sum != 7 {
			t.Fatalf("%s bits = %v (sum %d), want [1 2 4] (sum 7)", view, bits, sum)
		}
	}

	now := time.Now().UTC()
	sessID := uuid.NewString()
	if err := s.CreateSession(&Session{
		ID:                     sessID,
		UserID:                 u.ID,
		SessionTokenHash:       "v2-view-sess",
		ExpiresAt:              now.Add(time.Hour),
		PrimaryAuthenticatedAt: &now,
		FactorAuthenticatedAt:  &now,
		FactorMethod:           "totp",
	}); err != nil {
		t.Fatal(err)
	}
	var allowedV1, allowedV2 bool
	if err := s.rdb.QueryRow(`SELECT allowed FROM mfa_session_access WHERE id=?`, sessID).Scan(&allowedV1); err != nil {
		t.Fatal(err)
	}
	if err := s.rdb.QueryRow(`SELECT allowed FROM mfa_session_access_v2 WHERE id=?`, sessID).Scan(&allowedV2); err != nil {
		t.Fatal(err)
	}
	if allowedV1 != allowedV2 || !allowedV2 {
		t.Fatalf("mfa_session_access=%v vs mfa_session_access_v2=%v, want both true", allowedV1, allowedV2)
	}
}

func TestHotOIDCReadsUseReadPool(t *testing.T) {
	s, u := newStoreWithUser(t, "user")
	if !s.Postgres() {
		t.Skip("separate read/write pool accounting is Postgres only")
	}
	client := &OAuthClient{
		ID:                "read-pool-client",
		ClientName:        "Read Pool App",
		ClientType:        "confidential",
		ClientSecretHash:  "hash",
		RedirectURIsJSON:  `["https://app.example/cb"]`,
		AllowedScopesJSON: `["openid","profile","email"]`,
		Enabled:           true,
	}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sess := &Session{
		ID:                     uuid.NewString(),
		UserID:                 u.ID,
		SessionTokenHash:       "read-pool-sess",
		ExpiresAt:              now.Add(time.Hour),
		PrimaryAuthenticatedAt: &now,
	}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}

	// Hold the global exclusive writer lock so any stray s.db read or s.db.Begin() stalls
	// and fails the assertion.
	holder, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()

	beforeWriter := pgdialect.WriterUses()
	for name, read := range map[string]func() error{
		"GetOAuthClientByID": func() error {
			c, err := s.GetOAuthClientByID(client.ID)
			if err == nil && c == nil {
				t.Errorf("client missing")
			}
			return err
		},
		"ClientAuthenticationPolicyBinding": func() error {
			_, _, err := s.ClientAuthenticationPolicyBinding(client.ID)
			return err
		},
		"ClientAccessAllowed": func() error {
			_, err := s.ClientAccessAllowed(u.ID, client.ID)
			return err
		},
		"GetWorkstationApp": func() error {
			_, err := s.GetWorkstationApp(client.ID)
			return err
		},
		"GetSessionByID": func() error {
			got, err := s.GetSessionByID(sess.ID)
			if err == nil && got == nil {
				t.Errorf("session missing")
			}
			return err
		},
		"GetValidAuthorizationCode": func() error {
			_, err := s.GetValidAuthorizationCode("nonexistent")
			return err
		},
		"AccessEndsAt": func() error {
			_, err := s.AccessEndsAt(u.ID, client.ID)
			return err
		},
		"IsTokenRevoked": func() error {
			_, err := s.IsTokenRevoked("nonexistent")
			return err
		},
		"LookupRefreshFamily": func() error {
			_, err := s.LookupRefreshFamily("nonexistent")
			if err == ErrRefreshInvalid {
				return nil
			}
			return err
		},
		"UserAppClaims": func() error {
			_, err := s.UserAppClaims(u.ID, client.ID)
			return err
		},
		"GetMFAMethod": func() error {
			_, err := s.GetMFAMethod(u.ID, "totp")
			return err
		},
		"HasPendingLoginPush": func() error {
			_, err := s.HasPendingLoginPush(u.ID)
			return err
		},
		"GetMFAChallenge": func() error {
			_, err := s.GetMFAChallenge("nonexistent")
			return err
		},
		"GetValidMFAToken": func() error {
			_, err := s.GetValidMFAToken("nonexistent", 5)
			return err
		},
		"ListUserSessions": func() error {
			_, err := s.DefaultOrg().ListUserSessions(u.ID, time.Hour)
			return err
		},
		"ListUserAppGrants": func() error {
			_, err := s.DefaultOrg().ListUserAppGrants(u.ID)
			return err
		},
		"GetUserByID": func() error {
			_, err := s.DefaultOrg().GetUserByID(u.ID)
			return err
		},
		"SessionExportOnly": func() error {
			_, err := s.SessionExportOnly(sess.ID)
			return err
		},
		"KeyringAppKeyForToken": func() error {
			_, err := s.DefaultOrg().KeyringAppKeyForToken(u.ID, client.ID, "missing-jti")
			if err == ErrKeyringDenied {
				return nil
			}
			return err
		},
	} {
		start := time.Now()
		if err := read(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s waited %s behind the writer lock", name, d)
		}
	}
	if afterWriter := pgdialect.WriterUses(); afterWriter != beforeWriter {
		t.Fatalf("hot reads used writer pool %d times (want 0)", afterWriter-beforeWriter)
	}
}

func TestRecordIssuedTokenWithRefreshAtomic(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	client := &OAuthClient{
		ID:                "refresh-atomic-client",
		ClientName:        "Refresh App",
		ClientType:        "confidential",
		ClientSecretHash:  "hash",
		RedirectURIsJSON:  `["https://app.example/cb"]`,
		AllowedScopesJSON: `["openid","profile"]`,
		Enabled:           true,
	}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := s.ListAppRecords("", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var appID string
	for _, a := range apps {
		if a.ClientID == client.ID {
			appID = a.ID
			break
		}
	}
	if err := s.SetAppPolicy(appID, "all_active_users", true, 1, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sess := &Session{
		ID:                     uuid.NewString(),
		UserID:                 u.ID,
		SessionTokenHash:       "refresh-atomic-sess",
		ExpiresAt:              now.Add(time.Hour),
		PrimaryAuthenticatedAt: &now,
	}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	code := &AuthorizationCode{
		ID:                     uuid.NewString(),
		CodeHash:               "code-hash-atomic",
		ClientID:               client.ID,
		UserID:                 u.ID,
		SessionID:              sess.ID,
		RedirectURI:            "https://app.example/cb",
		Scope:                  "openid profile",
		CodeChallenge:          "chal",
		CodeChallengeMethod:    "S256",
		ExpiresAt:              now.Add(time.Minute),
		AuthenticationEvidence: sess.AuthenticationEvidence,
	}
	if err := s.CreateAuthorizationCode(code); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeAuthorizationCode(code.ID); err != nil || !ok {
		t.Fatalf("consume code: ok=%v err=%v", ok, err)
	}
	_, binding, err := s.ClientAuthenticationPolicyBinding(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	fam := &RefreshFamily{
		JTI:                    uuid.NewString(),
		UserID:                 u.ID,
		ClientID:               client.ID,
		SessionID:              sess.ID,
		Scope:                  "openid profile",
		AuthenticationEvidence: sess.AuthenticationEvidence,
		Policy:                 binding,
		Idle:                   30 * time.Minute,
		ExpiresAt:              now.Add(2 * time.Hour),
	}
	access := &IssuedToken{
		AuthorizationCodeID: code.ID,
		JTI:                 uuid.NewString(),
		UserID:              u.ID,
		ClientID:            client.ID,
		SessionID:           sess.ID,
		FamilyJTI:           fam.JTI,
		ExpiresAt:           now.Add(15 * time.Minute),
	}
	if err := s.RecordIssuedTokenWithRefresh(access, fam, "rt-hash-1"); err != nil {
		t.Fatalf("RecordIssuedTokenWithRefresh: %v", err)
	}
	if revoked, err := s.IsTokenRevoked(access.JTI); err != nil || revoked {
		t.Fatalf("access token revoked=%v err=%v", revoked, err)
	}
	gotFam, err := s.LookupRefreshFamily("rt-hash-1")
	if err != nil || gotFam.JTI != fam.JTI {
		t.Fatalf("LookupRefreshFamily = %+v, err=%v", gotFam, err)
	}
}

func TestPostgresUserScopedWritesDoNotSerializeAcrossUsers(t *testing.T) {
	t.Parallel()
	s, u1 := newStoreWithUser(t, "user")
	if !s.Postgres() {
		t.Skip("per-user advisory locking is Postgres only")
	}
	u2 := &User{ID: uuid.NewString(), Username: "user2-" + uuid.NewString()[:8], Email: uuid.NewString()[:8] + "@example.test", DisplayName: "U2", Role: "user", Status: "active", PasswordHash: u1.PasswordHash}
	if err := s.DefaultOrg().CreateUser(u2); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s2 := &Session{ID: uuid.NewString(), UserID: u2.ID, SessionTokenHash: "u2-sess-1", ExpiresAt: now.Add(time.Hour), PrimaryAuthenticatedAt: &now}
	if err := s.CreateSession(s2); err != nil {
		t.Fatal(err)
	}

	// Hold u1's narrow write lock; u2's ChangePassword, RevokeOtherSessions,
	// CreateLoginPushChallenge, CreateMFAToken and step-up writes must complete immediately.
	tx, err := s.beginNarrowWrite(u1.Org().String(), "user:"+u1.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	start := time.Now()
	if err := s.DefaultOrg().ChangePassword(u2.ID, s2.ID, 1, 1, []byte("rec"), nil); err != nil {
		t.Fatalf("ChangePassword for u2: %v", err)
	}
	if err := s.DefaultOrg().RevokeOtherSessions(u2.ID, s2.ID, nil); err != nil {
		t.Fatalf("RevokeOtherSessions for u2: %v", err)
	}
	if ok, err := s.CreateLoginPushChallenge(&MFAChallenge{ID: uuid.NewString(), UserID: u2.ID, MethodType: "push", Status: "pending", Purpose: "login", ExpiresAt: now.Add(time.Minute)}); err != nil || !ok {
		t.Fatalf("CreateLoginPushChallenge for u2: ok=%v err=%v", ok, err)
	}
	if err := s.CreateMFAToken(&MFAToken{ID: uuid.NewString(), UserID: u2.ID, TokenHash: "u2-mfa-tok", ExpiresAt: now.Add(time.Minute), ProvenCredential: "v1"}); err != nil {
		t.Fatalf("CreateMFAToken for u2: %v", err)
	}
	if err := s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: u2.ID, SessionID: s2.ID, TokenHash: "u2-stepup", Operation: "POST /api/user/password", FactorMethod: "password", ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
		t.Fatalf("CreateStepUpToken for u2: %v", err)
	}
	if ok, err := s.ConsumeStepUpToken("u2-stepup", u2.ID, s2.ID, "POST /api/user/password"); err != nil || !ok {
		t.Fatalf("ConsumeStepUpToken for u2: ok=%v err=%v", ok, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("u2 user-scoped writes waited %s behind u1's narrow write lock", d)
	}
}

// TestStoreRechecksOAuthClientInCodeAndTokenTx verifies that CreateAuthorizationCode,
// RecordIssuedTokenWithRefresh, and RotateRefreshToken enforce current OAuth client state
// (enabled, redirect URI allowlist, client_type, and secret hash) inside their write
// transactions so in-flight races cannot bypass a concurrent disable, redirect removal, or
// secret rotation.
func TestStoreRechecksOAuthClientInCodeAndTokenTx(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	client := &OAuthClient{
		ID:                "tx-recheck-client",
		ClientName:        "Tx Recheck App",
		ClientType:        "confidential",
		ClientSecretHash:  "hash-v1",
		RedirectURIsJSON:  `["https://app.example/cb1","https://app.example/cb2"]`,
		AllowedScopesJSON: `["openid","profile"]`,
		Enabled:           true,
	}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := s.ListAppRecords(client.ID, 10, 0)
	if err != nil || len(apps) != 1 {
		t.Fatalf("app records: %v %d", err, len(apps))
	}
	if err := s.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sess := &Session{
		ID:                     uuid.NewString(),
		UserID:                 u.ID,
		SessionTokenHash:       "tx-recheck-sess",
		ExpiresAt:              now.Add(time.Hour),
		PrimaryAuthenticatedAt: &now,
	}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}

	// Unregistered redirect URI is refused inside CreateAuthorizationCode.
	badCode := &AuthorizationCode{
		ID:                     uuid.NewString(),
		CodeHash:               "bad-redir-code",
		ClientID:               client.ID,
		UserID:                 u.ID,
		SessionID:              sess.ID,
		RedirectURI:            "https://evil.example/cb",
		Scope:                  "openid",
		CodeChallenge:          "chal",
		CodeChallengeMethod:    "S256",
		ExpiresAt:              now.Add(time.Minute),
		AuthenticationEvidence: sess.AuthenticationEvidence,
	}
	if err := s.CreateAuthorizationCode(badCode); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Fatalf("unregistered redirect URI: got %v, want ErrInvalidRedirectURI", err)
	}

	// Issue a valid code on cb2, then remove cb2 and rotate the secret before token registration.
	goodCode := &AuthorizationCode{
		ID:                     uuid.NewString(),
		CodeHash:               "good-redir-code",
		ClientID:               client.ID,
		UserID:                 u.ID,
		SessionID:              sess.ID,
		RedirectURI:            "https://app.example/cb2",
		Scope:                  "openid",
		CodeChallenge:          "chal",
		CodeChallengeMethod:    "S256",
		ExpiresAt:              now.Add(time.Minute),
		AuthenticationEvidence: sess.AuthenticationEvidence,
	}
	if err := s.CreateAuthorizationCode(goodCode); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeAuthorizationCode(goodCode.ID); err != nil || !ok {
		t.Fatalf("consume code: ok=%v err=%v", ok, err)
	}

	// Stale secret hash in ClientAuthBinding is rejected inside RecordIssuedTokenWithRefresh.
	if err := s.RecordIssuedTokenWithRefresh(&IssuedToken{
		AuthorizationCodeID: goodCode.ID,
		JTI:                 uuid.NewString(),
		UserID:              u.ID,
		ClientID:            client.ID,
		SessionID:           sess.ID,
		ExpiresAt:           now.Add(15 * time.Minute),
		ClientAuth: ClientAuthBinding{
			Checked:          true,
			ClientType:       "confidential",
			ClientSecretHash: "wrong-hash",
			RedirectURI:      "https://app.example/cb2",
		},
	}, nil, ""); !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("stale secret hash in token tx: got %v, want ErrAppAccessDenied", err)
	}

	// Removing cb2 causes token registration carrying cb2 to fail inside the tx.
	client.RedirectURIsJSON = `["https://app.example/cb1"]`
	if err := s.UpdateOAuthClientWithAudit(client, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIssuedTokenWithRefresh(&IssuedToken{
		AuthorizationCodeID: goodCode.ID,
		JTI:                 uuid.NewString(),
		UserID:              u.ID,
		ClientID:            client.ID,
		SessionID:           sess.ID,
		ExpiresAt:           now.Add(15 * time.Minute),
		ClientAuth: ClientAuthBinding{
			Checked:          true,
			ClientType:       "confidential",
			ClientSecretHash: "hash-v1",
			RedirectURI:      "https://app.example/cb2",
		},
	}, nil, ""); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Fatalf("removed redirect URI in token tx: got %v, want ErrInvalidRedirectURI", err)
	}

	// Valid registration on cb1 with matching secret succeeds and creates a refresh family.
	codeCB1 := &AuthorizationCode{
		ID:                     uuid.NewString(),
		CodeHash:               "cb1-code",
		ClientID:               client.ID,
		UserID:                 u.ID,
		SessionID:              sess.ID,
		RedirectURI:            "https://app.example/cb1",
		Scope:                  "openid",
		CodeChallenge:          "chal",
		CodeChallengeMethod:    "S256",
		ExpiresAt:              now.Add(time.Minute),
		AuthenticationEvidence: sess.AuthenticationEvidence,
	}
	if err := s.CreateAuthorizationCode(codeCB1); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeAuthorizationCode(codeCB1.ID); err != nil || !ok {
		t.Fatalf("consume cb1 code: ok=%v err=%v", ok, err)
	}
	_, binding, err := s.ClientAuthenticationPolicyBinding(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	fam := &RefreshFamily{
		JTI:                    uuid.NewString(),
		UserID:                 u.ID,
		ClientID:               client.ID,
		SessionID:              sess.ID,
		Scope:                  "openid",
		AuthenticationEvidence: sess.AuthenticationEvidence,
		Policy:                 binding,
		Idle:                   30 * time.Minute,
		ExpiresAt:              now.Add(2 * time.Hour),
	}
	if err := s.RecordIssuedTokenWithRefresh(&IssuedToken{
		AuthorizationCodeID: codeCB1.ID,
		JTI:                 uuid.NewString(),
		UserID:              u.ID,
		ClientID:            client.ID,
		SessionID:           sess.ID,
		FamilyJTI:           fam.JTI,
		ExpiresAt:           now.Add(15 * time.Minute),
		ClientAuth: ClientAuthBinding{
			Checked:          true,
			ClientType:       "confidential",
			ClientSecretHash: "hash-v1",
			RedirectURI:      "https://app.example/cb1",
		},
	}, fam, "rt-recheck-1"); err != nil {
		t.Fatalf("valid RecordIssuedTokenWithRefresh: %v", err)
	}

	// RotateRefreshToken rejects a stale secret hash inside its transaction without burning the token.
	if _, err := s.RotateRefreshToken("rt-recheck-1", client.ID, "rt-recheck-2", &IssuedToken{
		JTI:       uuid.NewString(),
		ExpiresAt: now.Add(15 * time.Minute),
		ClientAuth: ClientAuthBinding{
			Checked:          true,
			ClientType:       "confidential",
			ClientSecretHash: "stale-hash",
		},
	}); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("RotateRefreshToken with stale secret hash: got %v, want ErrRefreshInvalid", err)
	}
	// Valid rotation still works because the failed attempt rolled back cleanly.
	if _, err := s.RotateRefreshToken("rt-recheck-1", client.ID, "rt-recheck-2", &IssuedToken{
		JTI:       uuid.NewString(),
		ExpiresAt: now.Add(15 * time.Minute),
		ClientAuth: ClientAuthBinding{
			Checked:          true,
			ClientType:       "confidential",
			ClientSecretHash: "hash-v1",
		},
	}); err != nil {
		t.Fatalf("RotateRefreshToken after rolled-back stale attempt: %v", err)
	}
}

// TestPostgresOnlineMigration52ConcurrentWritesAndInvalidIndexRecovery verifies that
// upgrading a populated PostgreSQL database from schema 51 to 52:
//   - creates additive enrolled_factors_v2 / mfa_session_access_v2 views without taking an
//     AccessExclusiveLock on existing enrolled_factors / mfa_session_access even while a
//     long-running REPEATABLE READ transaction holds AccessShareLock on mfa_session_access,
//   - builds all eleven indexes via CREATE INDEX CONCURRENTLY outside any transaction without
//     failing or stalling concurrent mfa_session_access reads and sign-in/session writes,
//   - produces identical results between mfa_session_access_v2 and mfa_session_access,
//   - is idempotent on repeat startups, and
//   - automatically drops and rebuilds an existing INVALID index left behind by an interrupted build.
func TestPostgresOnlineMigration52ConcurrentWritesAndInvalidIndexRecovery(t *testing.T) {
	requirePostgres(t)

	// Slice migrations to version 51 to build a realistic pre-upgrade database.
	saved := migrations
	var pre52 []migration
	for _, m := range saved {
		if m.version < 52 {
			pre52 = append(pre52, m)
		}
	}
	if len(pre52) == len(saved) {
		t.Fatal("expected migration 52 in migrations")
	}
	migrations = pre52
	t.Cleanup(func() { migrations = saved })

	dbPath := filepath.Join(t.TempDir(), "online-upgrade-51-to-52.db")
	s51, err := New(dbPath)
	if err != nil {
		t.Fatalf("open schema 51: %v", err)
	}
	defer s51.Close()

	var topVer int
	if err := s51.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&topVer); err != nil || topVer != 51 {
		t.Fatalf("schema version = %d (err %v), want 51", topVer, err)
	}

	// Populate rows across every table indexed by migration 52, using schema-51 SQL
	// (an actual v51 replica queries mfa_session_access / enrolled_factors, not _v2).
	u := &User{
		ID:           uuid.NewString(),
		Username:     "upgrade-user",
		Email:        "upgrade-user@example.test",
		DisplayName:  "Upgrade User",
		Role:         "user",
		Status:       "active",
		PasswordHash: "hash",
	}
	if err := s51.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if err := s51.SetMFAMethod(&MFAMethod{ID: uuid.NewString(), UserID: u.ID, MethodType: "totp", EncryptedSecret: "v2:totp"}, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := range 2 {
		if _, err := s51.db.Exec(`INSERT INTO native_devices (id, user_id, device_name, device_identifier, platform, public_key, push_transport, is_mfa_approver) VALUES (?, ?, ?, ?, 'android', ?, 'fcm', TRUE)`,
			uuid.NewString(), u.ID, fmt.Sprintf("Phone-%d", i), fmt.Sprintf("dev-id-%d", i), "pk-"+uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		if _, err := s51.db.Exec(`INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key_spki, name, created_at) VALUES (?, ?, ?, 'spki', ?, ?)`,
			uuid.NewString(), u.ID, "cred-"+uuid.NewString(), fmt.Sprintf("Key-%d", i), now); err != nil {
			t.Fatal(err)
		}
	}
	// Require MFA at the organization scope so mfa_session_access exercises enrolled_factors.
	if _, err := s51.db.Exec(`UPDATE enrollment_policies SET required=TRUE, allowed_mask=7, grace_seconds=0 WHERE scope='organization'`); err != nil {
		t.Fatal(err)
	}

	client := &OAuthClient{
		ID:                "upgrade-app",
		ClientName:        "Upgrade App",
		ClientType:        "public",
		RedirectURIsJSON:  `["https://app.example/cb"]`,
		AllowedScopesJSON: `["openid"]`,
		Enabled:           true,
	}
	if err := s51.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := s51.ListAppRecords(client.ID, 10, 0)
	if err != nil || len(apps) != 1 {
		t.Fatalf("app records: %v", err)
	}
	// Today's access check reads app_session_links and had_logout_receiver (version 61): lend
	// them for this call.
	mustExec(t, s51, `ALTER TABLE oauth_clients ADD COLUMN had_logout_receiver BOOLEAN NOT NULL DEFAULT FALSE`)
	mustExec(t, s51, `CREATE TABLE app_session_links (sid TEXT, client_id TEXT, user_id TEXT, ended_at BIGINT)`)
	if err := s51.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s51, `DROP TABLE app_session_links`)
	mustExec(t, s51, `ALTER TABLE oauth_clients DROP COLUMN had_logout_receiver`)
	for i := range 60 {
		sid := fmt.Sprintf("seed-sess-%d", i)
		method := "totp"
		var factorAt any = now
		if i%3 == 0 {
			method = ""
			factorAt = nil
		}
		if _, err := s51.db.Exec(`INSERT INTO sessions (id, user_id, session_token_hash, ip_address, user_agent, expires_at, primary_authenticated_at, factor_authenticated_at, factor_method) VALUES (?, ?, ?, '', '', ?, ?, ?, ?)`,
			sid, u.ID, fmt.Sprintf("seed-hash-%d", i), now.Add(time.Hour), now, factorAt, method); err != nil {
			t.Fatalf("seed session %d: %v", i, err)
		}
		if _, err := s51.db.Exec(`UPDATE sessions SET enrollment_only = NOT (SELECT allowed FROM mfa_session_access WHERE id=?) WHERE id=?`, sid, sid); err != nil {
			t.Fatalf("seed session enrollment_only %d: %v", i, err)
		}
		codeID := fmt.Sprintf("seed-code-%d", i)
		if _, err := s51.db.Exec(`INSERT INTO authorization_codes (id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, session_id) VALUES (?, ?, ?, ?, 'https://app.example/cb', 'openid', 'chal', 'S256', ?, ?)`,
			codeID, codeID, client.ID, u.ID, now.Add(5*time.Minute), sid); err != nil {
			t.Fatalf("seed code %d: %v", i, err)
		}
		if _, err := s51.db.Exec(`INSERT INTO issued_tokens (jti, user_id, client_id, expires_at, created_at, session_id) VALUES (?, ?, ?, ?, ?, ?)`,
			fmt.Sprintf("seed-tok-%d", i), u.ID, client.ID, now.Add(time.Hour), now, sid); err != nil {
			t.Fatalf("seed token %d: %v", i, err)
		}
		if _, err := s51.db.Exec(`INSERT INTO mfa_tokens (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)`,
			fmt.Sprintf("seed-mfa-%d", i), u.ID, fmt.Sprintf("seed-mfa-hash-%d", i), now.Add(5*time.Minute)); err != nil {
			t.Fatalf("seed mfa token %d: %v", i, err)
		}
	}

	ctx := context.Background()
	rawURL, err := PostgresURLForTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	unlockedConn, err := pgdialect.NewUnlockedConnector(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	rawDB := sql.OpenDB(unlockedConn)
	rawDB.SetMaxOpenConns(8)
	defer rawDB.Close()

	// Connection A: hold a long-running REPEATABLE READ transaction that reads
	// mfa_session_access (acquiring AccessShareLock on mfa_session_access and
	// enrolled_factors) for the ENTIRE upgrade. If migration 52 tried CREATE OR REPLACE
	// VIEW enrolled_factors, it would queue behind Connection A and block Connection C.
	connATx, err := rawDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatalf("connA begin: %v", err)
	}
	defer connATx.Rollback()
	var connACount int
	if err := connATx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mfa_session_access`).Scan(&connACount); err != nil || connACount != 60 {
		t.Fatalf("connA initial mfa_session_access read: count=%d err=%v", connACount, err)
	}

	// Connection C workers: continuously read mfa_session_access and run v51-style session
	// writes concurrently throughout migration 52 + concurrent index creation.
	stopWorkers := make(chan struct{})
	var writesOK, readsOK atomic.Int64
	var firstWorkerErr atomic.Value
	var wg sync.WaitGroup
	for worker := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for seq := 0; ; seq++ {
				select {
				case <-stopWorkers:
					return
				default:
				}
				var allowed bool
				if err := rawDB.QueryRowContext(ctx, `SELECT allowed FROM mfa_session_access WHERE id='seed-sess-1'`).Scan(&allowed); err != nil || !allowed {
					firstWorkerErr.CompareAndSwap(nil, fmt.Errorf("reader %d seq %d: allowed=%v err=%w", id, seq, allowed, err))
					return
				}
				readsOK.Add(1)
			}
		}(worker)
	}
	for worker := range 3 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for seq := 0; ; seq++ {
				select {
				case <-stopWorkers:
					return
				default:
				}
				ts := time.Now().UTC()
				sid := fmt.Sprintf("live-%d-%d", id, seq)
				if _, err := rawDB.ExecContext(ctx, `INSERT INTO sessions (id, user_id, session_token_hash, ip_address, user_agent, expires_at, primary_authenticated_at, factor_authenticated_at, factor_method) VALUES (?, ?, ?, '', '', ?, ?, ?, 'totp')`,
					sid, u.ID, "live-hash-"+sid, ts.Add(time.Hour), ts, ts); err != nil {
					firstWorkerErr.CompareAndSwap(nil, fmt.Errorf("writer %d insert %d: %w", id, seq, err))
					return
				}
				if err := s51.TouchSession(sid); err != nil {
					firstWorkerErr.CompareAndSwap(nil, fmt.Errorf("writer %d TouchSession %d: %w", id, seq, err))
					return
				}
				writesOK.Add(1)
			}
		}(worker)
	}

	// Wait until live readers and writers are actively running before starting v52 rollout.
	deadline := time.Now().Add(5 * time.Second)
	for (writesOK.Load() < 8 || readsOK.Load() < 8) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if writesOK.Load() == 0 || readsOK.Load() == 0 {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("concurrent workers stalled before upgrade: writes=%d reads=%d err=%v", writesOK.Load(), readsOK.Load(), firstWorkerErr.Load())
	}

	// Phase 1: Restore migration 52 and apply the transactional view migration WHILE
	// Connection A STILL holds AccessShareLock on mfa_session_access and enrolled_factors.
	// Because migration 52 only adds enrolled_factors_v2 and mfa_session_access_v2 (never
	// replacing or locking the existing views), it must complete well under 500ms with
	// zero blocking on Connection A or Connection C. Later versions follow in phase 2: they
	// may alter a table Connection A reads and have their own lock-wait tests.
	migrations = slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version > 52 })
	viewStart := time.Now()
	if err := s51.withMigrationLease(s51.migrate); err != nil {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("migration 52 view DDL failed under AccessShareLock contention: %v", err)
	}
	if d := time.Since(viewStart); d >= 500*time.Millisecond {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("migration 52 view DDL took %s under AccessShareLock contention, want < 500ms", d)
	}

	// While Connection A STILL holds its REPEATABLE READ transaction, verify
	// mfa_session_access_v2 and enrolled_factors_v2 return identical results to the original views.
	var diffCount int
	if err := s51.rdb.QueryRow(`SELECT COUNT(*) FROM (
 (SELECT id, user_id, allowed FROM mfa_session_access EXCEPT SELECT id, user_id, allowed FROM mfa_session_access_v2)
 UNION ALL
 (SELECT id, user_id, allowed FROM mfa_session_access_v2 EXCEPT SELECT id, user_id, allowed FROM mfa_session_access)
) diff`).Scan(&diffCount); err != nil || diffCount != 0 {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("mfa_session_access vs mfa_session_access_v2 diff = %d (err %v)", diffCount, err)
	}
	var factorDiff int
	if err := s51.rdb.QueryRow(`SELECT COUNT(*) FROM (
 (SELECT user_id, bit FROM enrolled_factors EXCEPT SELECT user_id, bit FROM enrolled_factors_v2)
 UNION ALL
 (SELECT user_id, bit FROM enrolled_factors_v2 EXCEPT SELECT user_id, bit FROM enrolled_factors)
) diff`).Scan(&factorDiff); err != nil || factorDiff != 0 {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("enrolled_factors vs enrolled_factors_v2 diff = %d (err %v)", factorDiff, err)
	}

	// Phase 2: Close Connection A's long-running read snapshot so CREATE INDEX CONCURRENTLY's
	// phase-2 wait can complete, while Connection C continues live reads and session writes
	// throughout all 11 concurrent index builds.
	if err := connATx.Rollback(); err != nil {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("connA rollback: %v", err)
	}
	migrations = saved
	s52, err := New(dbPath)
	if err != nil {
		close(stopWorkers)
		wg.Wait()
		t.Fatalf("online concurrent index phase failed: %v", err)
	}
	defer s52.Close()

	close(stopWorkers)
	wg.Wait()
	if errVal := firstWorkerErr.Load(); errVal != nil {
		t.Fatalf("live auth read/write failed during online migration 52: %v", errVal)
	}
	if writesOK.Load() < 8 || readsOK.Load() < 8 {
		t.Fatalf("expected concurrent reads and writes during upgrade, got writes=%d reads=%d", writesOK.Load(), readsOK.Load())
	}

	assertAllValid := func(t *testing.T, s *Store, phase string) {
		t.Helper()
		conn, err := s.free.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for _, idx := range pgOnlineIndexes {
			exists, valid, err := pgIndexStatus(ctx, conn, idx.name)
			if err != nil || !exists || !valid {
				t.Fatalf("%s: index %s exists=%v valid=%v err=%v", phase, idx.name, exists, valid, err)
			}
		}
	}
	assertAllValid(t, s52, "after online upgrade")

	// Repeat startup must be idempotent.
	s52Repeat, err := New(dbPath)
	if err != nil {
		t.Fatalf("idempotent repeat startup failed: %v", err)
	}
	assertAllValid(t, s52Repeat, "after repeat startup")
	_ = s52Repeat.Close()

	// Test recovery from an existing INVALID index left by an interrupted concurrent build.
	const targetIdx = "idx_sessions_expires_at"
	if _, err := rawDB.ExecContext(ctx, `DROP INDEX IF EXISTS "`+targetIdx+`"`); err != nil {
		t.Fatalf("drop %s: %v", targetIdx, err)
	}

	// Hold an uncommitted write transaction on sessions so CREATE INDEX CONCURRENTLY finishes
	// phase 1 (marking the catalog entry INVALID) and then aborts in phase 2 on statement_timeout.
	blockerTx, err := rawDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blockerTx.ExecContext(ctx, `INSERT INTO sessions (id, user_id, session_token_hash, ip_address, user_agent, expires_at) VALUES (?, ?, ?, '', '', ?)`,
		"blocker-sess", u.ID, "blocker-hash", now.Add(time.Hour)); err != nil {
		_ = blockerTx.Rollback()
		t.Fatalf("blocker insert: %v", err)
	}

	buildConn, err := rawDB.Conn(ctx)
	if err != nil {
		_ = blockerTx.Rollback()
		t.Fatal(err)
	}
	defer buildConn.Close()
	if _, err := buildConn.ExecContext(ctx, `SET statement_timeout = '150ms'`); err != nil {
		_ = blockerTx.Rollback()
		t.Fatal(err)
	}
	_, createErr := buildConn.ExecContext(ctx, `CREATE INDEX CONCURRENTLY `+targetIdx+` ON sessions(expires_at)`)
	_ = blockerTx.Rollback()
	_, _ = buildConn.ExecContext(ctx, `RESET statement_timeout`)
	if createErr == nil {
		t.Fatal("expected interrupted CREATE INDEX CONCURRENTLY to fail under statement_timeout")
	}

	exists, valid, err := pgIndexStatus(ctx, buildConn, targetIdx)
	if err != nil || !exists || valid {
		t.Fatalf("expected %s to be INVALID after interrupted build: exists=%v valid=%v err=%v", targetIdx, exists, valid, err)
	}

	// Reopening the store must detect the INVALID index, DROP INDEX CONCURRENTLY, and rebuild it valid.
	sRecovered, err := New(dbPath)
	if err != nil {
		t.Fatalf("recovery startup after INVALID index failed: %v", err)
	}
	defer sRecovered.Close()
	assertAllValid(t, sRecovered, "after INVALID index recovery")
}

func BenchmarkEnrolledFactorsLookup(b *testing.B) {
	s, err := New(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	u := &User{ID: uuid.NewString(), Username: "benchuser", Email: "bench@example.test", DisplayName: "Bench", Role: "user", Status: "active", PasswordHash: "x"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		b.Fatal(err)
	}
	_ = s.SetMFAMethod(&MFAMethod{ID: uuid.NewString(), UserID: u.ID, MethodType: "totp", EncryptedSecret: "v2:s"}, nil)
	_ = s.CreateWebAuthnCredential(&WebAuthnCredential{ID: uuid.NewString(), UserID: u.ID, CredentialID: "c1", PublicKeySPKI: "pk", Name: "K1"}, nil)
	b.ResetTimer()
	for range b.N {
		var mask int
		if err := s.rdb.QueryRow(`SELECT COALESCE(SUM(bit),0) FROM enrolled_factors_v2 WHERE user_id=?`, u.ID).Scan(&mask); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHotOIDCReads(b *testing.B) {
	s, err := New(filepath.Join(b.TempDir(), "bench-oidc.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	u := &User{ID: uuid.NewString(), Username: "oidcuser", Email: "oidc@example.test", DisplayName: "OIDC", Role: "user", Status: "active", PasswordHash: "x"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		b.Fatal(err)
	}
	client := &OAuthClient{ID: "bench-app", ClientName: "App", ClientType: "confidential", ClientSecretHash: "h", RedirectURIsJSON: `["https://app.example/cb"]`, AllowedScopesJSON: `["openid","profile"]`, Enabled: true}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if _, err := s.GetOAuthClientByID(client.ID); err != nil {
			b.Fatal(err)
		}
		if _, _, err := s.ClientAuthenticationPolicyBinding(client.ID); err != nil {
			b.Fatal(err)
		}
		if _, err := s.UserAppClaims(u.ID, client.ID); err != nil {
			b.Fatal(err)
		}
	}
}

// TestPostgresOnlineIndexesNonFatalStartupAndBackgroundRetry verifies that a long-running
// transaction blocking CREATE INDEX CONCURRENTLY during openPostgres does NOT abort startup:
//  1. openPostgres succeeds promptly and immediately serves auth/session queries;
//  2. Once the blocking transaction releases, the background retry drops any INVALID index
//     left behind and builds all 11 online indexes to indisvalid = true;
//  3. Store.Close cancels an active background retry cleanly with zero goroutine leaks.
func TestPostgresOnlineIndexesNonFatalStartupAndBackgroundRetry(t *testing.T) {
	requirePostgres(t)

	prevLockTimeout := pgOnlineIndexLockTimeout
	prevMaxAttempts := pgOnlineIndexMaxAttempts
	prevRetryBackoff := pgOnlineIndexRetryBackoff
	prevStartupBudget := pgOnlineIndexStartupBudget
	prevBgInitial := pgOnlineIndexBgInitialBackoff
	prevBgMax := pgOnlineIndexBgMaxBackoff
	pgOnlineIndexLockTimeout = "150ms"
	pgOnlineIndexMaxAttempts = 2
	pgOnlineIndexRetryBackoff = 20 * time.Millisecond
	pgOnlineIndexStartupBudget = 1 * time.Second
	pgOnlineIndexBgInitialBackoff = 50 * time.Millisecond
	pgOnlineIndexBgMaxBackoff = 200 * time.Millisecond
	t.Cleanup(func() {
		pgOnlineIndexLockTimeout = prevLockTimeout
		pgOnlineIndexMaxAttempts = prevMaxAttempts
		pgOnlineIndexRetryBackoff = prevRetryBackoff
		pgOnlineIndexStartupBudget = prevStartupBudget
		pgOnlineIndexBgInitialBackoff = prevBgInitial
		pgOnlineIndexBgMaxBackoff = prevBgMax
	})

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nonfatal-online-idx.db")
	sInit, err := New(dbPath)
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	u := &User{
		ID:           uuid.NewString(),
		Username:     "nonfatal-user",
		DisplayName:  "Nonfatal User",
		Email:        "nonfatal@example.com",
		PasswordHash: "hash",
		Role:         "user",
		Status:       "active",
	}
	if err := sInit.DefaultOrg().CreateUser(u); err != nil {
		_ = sInit.Close()
		t.Fatalf("create user: %v", err)
	}
	now := time.Now().UTC()
	const seedHash = "nonfatal-seed-token-hash"
	if _, err := sInit.db.Exec(`INSERT INTO sessions (id, user_id, session_token_hash, ip_address, user_agent, expires_at, primary_authenticated_at) VALUES (?, ?, ?, '', '', ?, ?)`,
		"nonfatal-seed-sess", u.ID, seedHash, now.Add(time.Hour), now); err != nil {
		_ = sInit.Close()
		t.Fatalf("seed session: %v", err)
	}
	if err := sInit.Close(); err != nil {
		t.Fatalf("close init store: %v", err)
	}

	rawURL, err := PostgresURLForTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	unlockedConn, err := pgdialect.NewUnlockedConnector(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	rawDB := sql.OpenDB(unlockedConn)
	rawDB.SetMaxOpenConns(4)
	defer rawDB.Close()

	const targetIdx = "idx_sessions_expires_at"

	t.Run("blocking tx deferred to background and recovers INVALID index", func(t *testing.T) {
		if _, err := rawDB.ExecContext(ctx, `DROP INDEX IF EXISTS "`+targetIdx+`"`); err != nil {
			t.Fatalf("drop %s: %v", targetIdx, err)
		}

		// Hold an open write transaction on sessions so CREATE INDEX CONCURRENTLY completes
		// phase 1 (marking the index INVALID) and times out on lock_timeout in phase 2.
		blockerTx, err := rawDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin blocker tx: %v", err)
		}
		blockerReleased := false
		defer func() {
			if !blockerReleased {
				_ = blockerTx.Rollback()
			}
		}()
		if _, err := blockerTx.ExecContext(ctx, `INSERT INTO sessions (id, user_id, session_token_hash, ip_address, user_agent, expires_at) VALUES (?, ?, ?, '', '', ?)`,
			"blocker-tx-sess", u.ID, "blocker-tx-hash", now.Add(time.Hour)); err != nil {
			t.Fatalf("blocker insert: %v", err)
		}

		openStart := time.Now()
		s, err := New(dbPath)
		if err != nil {
			t.Fatalf("openPostgres must not fail when online index hits lock_timeout: %v", err)
		}
		defer s.Close()
		if d := time.Since(openStart); d > 3*time.Second {
			t.Fatalf("openPostgres took %s under blocked online index, want prompt startup", d)
		}

		// While the blocking transaction is STILL open, the store must immediately serve
		// auth/session queries and the blocked index should be INVALID/not yet valid.
		sess, err := s.GetSessionByTokenHash(seedHash, time.Hour)
		if err != nil || sess == nil || sess.UserID != u.ID {
			t.Fatalf("immediate GetSessionByTokenHash while blocker held: sess=%+v err=%v", sess, err)
		}
		gotUser, err := s.DefaultOrg().GetUserByID(u.ID)
		if err != nil || gotUser == nil || gotUser.ID != u.ID {
			t.Fatalf("immediate GetUserByID while blocker held: user=%+v err=%v", gotUser, err)
		}

		checkConn, err := rawDB.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer checkConn.Close()
		exists, valid, err := pgIndexStatus(ctx, checkConn, targetIdx)
		if err != nil {
			t.Fatalf("pgIndexStatus while blocked: %v", err)
		}
		if !exists || valid {
			t.Fatalf("expected %s to be left INVALID while blocker tx is open, got exists=%v valid=%v", targetIdx, exists, valid)
		}

		// Release the blocking transaction and wait for the background retry to drop the
		// INVALID index and rebuild all 11 online indexes to indisvalid = true.
		if err := blockerTx.Rollback(); err != nil {
			t.Fatalf("release blocker tx: %v", err)
		}
		blockerReleased = true

		deadline := time.Now().Add(5 * time.Second)
		for {
			validMap, err := pgIndexValidityMap(ctx, checkConn)
			if err != nil {
				t.Fatalf("pgIndexValidityMap: %v", err)
			}
			allValid := true
			for _, idx := range pgOnlineIndexes {
				if !validMap[idx.name] {
					allValid = false
					break
				}
			}
			if allValid {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("background retry did not complete all online indexes in time: %v", validMap)
			}
			time.Sleep(30 * time.Millisecond)
		}

		if err := s.Close(); err != nil {
			t.Fatalf("Store.Close after background index completion: %v", err)
		}
	})

	t.Run("Store.Close cancels active background retry promptly", func(t *testing.T) {
		if _, err := rawDB.ExecContext(ctx, `DROP INDEX IF EXISTS "`+targetIdx+`"`); err != nil {
			t.Fatalf("drop %s: %v", targetIdx, err)
		}

		// Hold SHARE UPDATE EXCLUSIVE on sessions so CREATE INDEX CONCURRENTLY fails phase 1
		// on lock_timeout throughout the test.
		lockTx, err := rawDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin lock tx: %v", err)
		}
		defer lockTx.Rollback()
		if _, err := lockTx.ExecContext(ctx, `LOCK TABLE sessions IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
			t.Fatalf("lock sessions: %v", err)
		}

		s, err := New(dbPath)
		if err != nil {
			t.Fatalf("openPostgres under SHARE UPDATE EXCLUSIVE lock: %v", err)
		}
		// Allow at least one background retry tick while the lock is still held.
		time.Sleep(100 * time.Millisecond)

		closeStart := time.Now()
		if err := s.Close(); err != nil {
			t.Fatalf("Store.Close while background retry active: %v", err)
		}
		if d := time.Since(closeStart); d > 2*time.Second {
			t.Fatalf("Store.Close took %s while cancelling background retry, want < 2s", d)
		}
	})
}

// TestPostgresOnlineIndexBuildDoesNotPinAtomicPool proves on PostgreSQL with the minimum
// budget (MaxOpen = 4: write=1, read=1, atomic=2) that a blocked background online index
// build runs on its own dedicated standalone connection outside Store.free:
//  1. While CREATE INDEX CONCURRENTLY is actively blocked in PostgreSQL on sessions,
//     Store.free.Stats().InUse == 0 (no atomic-pool slot is pinned).
//  2. Saturating PoW (active = 1 holding 1 of the 2 atomic connections in-flight) while
//     concurrently executing non-PoW atomic writes (SpendPoW, AllowRate, AcquireLease)
//     completes both promptly with zero starvation and zero wait on Store.free.
//  3. Releasing the blocking lock lets the dedicated connection finish building the index
//     (indisvalid = true) and close cleanly on completion and Store.Close().
func TestPostgresOnlineIndexBuildDoesNotPinAtomicPool(t *testing.T) {
	requirePostgres(t)
	if err := testSetup(); err != nil {
		t.Fatal(err)
	}

	prevLockTimeout := pgOnlineIndexLockTimeout
	prevMaxAttempts := pgOnlineIndexMaxAttempts
	prevRetryBackoff := pgOnlineIndexRetryBackoff
	prevStartupBudget := pgOnlineIndexStartupBudget
	prevBgInitial := pgOnlineIndexBgInitialBackoff
	prevBgMax := pgOnlineIndexBgMaxBackoff
	// Short startup budget defers promptly to the background goroutine; longer lock_timeout
	// keeps the background CREATE INDEX CONCURRENTLY actively blocked on the sessions lock
	// while we verify Store.free isolation and concurrent PoW + non-PoW atomic writes.
	pgOnlineIndexLockTimeout = "10s"
	pgOnlineIndexMaxAttempts = 2
	pgOnlineIndexRetryBackoff = 20 * time.Millisecond
	pgOnlineIndexStartupBudget = 250 * time.Millisecond
	pgOnlineIndexBgInitialBackoff = 20 * time.Millisecond
	pgOnlineIndexBgMaxBackoff = 100 * time.Millisecond
	t.Cleanup(func() {
		pgOnlineIndexLockTimeout = prevLockTimeout
		pgOnlineIndexMaxAttempts = prevMaxAttempts
		pgOnlineIndexRetryBackoff = prevRetryBackoff
		pgOnlineIndexStartupBudget = prevStartupBudget
		pgOnlineIndexBgInitialBackoff = prevBgInitial
		pgOnlineIndexBgMaxBackoff = prevBgMax
	})

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "online-idx-atomic-isolation.db")
	schema, note, err := testSchema(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rawBase := testDatabaseURL()
	if err := createTestSchema(rawBase, schema, note); err != nil {
		t.Fatal(err)
	}

	withAppName := func(base, app string) string {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("application_name", app)
		u.RawQuery = q.Encode()
		return u.String()
	}

	storeAppName := schema + "_store"
	storeURL := withAppName(rawBase, storeAppName)
	searchPath := schema + ",public"
	pools := config.PostgresPoolConfig{MaxOpen: 4}

	// Seed the schema and one PoW rate-limit bucket row before dropping the target index.
	sInit, err := openPostgres(storeURL, searchPath, true, false, false, pools)
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	now := time.Now().UTC()
	const powBucket = "pow:192.0.2.99"
	if ok, err := sInit.AllowRate(powBucket, 5, 1, now, true); err != nil || !ok {
		_ = sInit.Close()
		t.Fatalf("seed pow bucket: ok=%v err=%v", ok, err)
	}
	if err := sInit.Close(); err != nil {
		t.Fatalf("close init store: %v", err)
	}

	rawURL := withSearchPath(withAppName(rawBase, schema+"_observer"), searchPath)
	rawConn, err := pgdialect.NewUnlockedConnector(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	rawDB := sql.OpenDB(rawConn)
	rawDB.SetMaxOpenConns(4)
	defer rawDB.Close()

	const targetIdx = "idx_sessions_expires_at"
	if _, err := rawDB.ExecContext(ctx, `DROP INDEX IF EXISTS "`+targetIdx+`"`); err != nil {
		t.Fatalf("drop %s: %v", targetIdx, err)
	}

	// Hold SHARE UPDATE EXCLUSIVE on sessions so CREATE INDEX CONCURRENTLY blocks in phase 1.
	blockerTx, err := rawDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin blocker tx: %v", err)
	}
	blockerReleased := false
	defer func() {
		if !blockerReleased {
			_ = blockerTx.Rollback()
		}
	}()
	if _, err := blockerTx.ExecContext(ctx, `LOCK TABLE sessions IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock sessions: %v", err)
	}

	// Open the store with MaxOpen = 4 (write=1, read=1, atomic=2). Startup defers the blocked
	// online index build to the background retry goroutine after startupBudget (250ms).
	s, err := openPostgres(storeURL, searchPath, true, false, false, pools)
	if err != nil {
		t.Fatalf("openPostgres with MaxOpen=4 under blocked index: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = s.Close()
		}
	}()

	if w, r, a := s.db.Stats().MaxOpenConnections, s.rdb.Stats().MaxOpenConnections, s.free.Stats().MaxOpenConnections; w != 1 || r != 1 || a != 2 {
		t.Fatalf("MaxOpen=4 pool split = write:%d read:%d atomic:%d, want 1/1/2", w, r, a)
	}

	// Wait deterministically until the background online index build is actively blocked on
	// its dedicated connection inside PostgreSQL waiting for the sessions lock.
	activeBlockedDDL := func() (int, error) {
		var n int
		err := rawDB.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
 WHERE application_name = ? AND backend_type = 'client backend'
   AND state = 'active' AND wait_event_type = 'Lock'
   AND query ILIKE '%CREATE INDEX CONCURRENTLY%idx_sessions_expires_at%'`, storeAppName).Scan(&n)
		return n, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := activeBlockedDDL()
		if err != nil {
			t.Fatalf("query pg_stat_activity for blocked DDL: %v", err)
		}
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background CREATE INDEX CONCURRENTLY did not reach blocked Lock wait in time (count=%d)", n)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. The blocked online index build must NOT pin any Store.free atomic-pool slot.
	if inUse := s.free.Stats().InUse; inUse != 0 {
		t.Fatalf("Store.free.Stats().InUse = %d while background index build is blocked, want 0", inUse)
	}

	// 2. Occupy 1 of the 2 atomic-pool connections with an in-flight PoW rate-limit check
	// (matching active = effectiveAtomicOpen - 1 = 1 at MaxOpen = 4) and verify non-PoW
	// atomic writes (SpendPoW, AllowRate, AcquireLease) execute simultaneously without
	// starvation or waiting on Store.free.
	powLockTx, err := rawDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin pow row lock tx: %v", err)
	}
	powLockReleased := false
	defer func() {
		if !powLockReleased {
			_ = powLockTx.Rollback()
		}
	}()
	var lockedBucket string
	if err := powLockTx.QueryRowContext(ctx, `SELECT bucket FROM rate_limits WHERE bucket = ? FOR UPDATE`, powBucket).Scan(&lockedBucket); err != nil {
		t.Fatalf("lock pow bucket row: %v", err)
	}

	type powResult struct {
		ok  bool
		err error
	}
	powDone := make(chan powResult, 1)
	go func() {
		ok, err := s.AllowRate(powBucket, 5, 1, now.Add(time.Second), true)
		powDone <- powResult{ok: ok, err: err}
	}()

	// Wait until the PoW call genuinely holds 1 atomic-pool connection in-flight.
	powDeadline := time.Now().Add(3 * time.Second)
	for s.free.Stats().InUse < 1 {
		select {
		case res := <-powDone:
			t.Fatalf("PoW AllowRate returned unexpectedly while bucket row was locked: ok=%v err=%v", res.ok, res.err)
		default:
		}
		if time.Now().After(powDeadline) {
			t.Fatalf("PoW AllowRate did not acquire an atomic-pool slot in time: %+v", s.free.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if inUse := s.free.Stats().InUse; inUse != 1 {
		t.Fatalf("Store.free.Stats().InUse = %d with 1 in-flight PoW and 1 blocked index build, want 1", inUse)
	}
	// Confirm the background DDL is STILL actively blocked while we run the non-PoW writes.
	if n, err := activeBlockedDDL(); err != nil || n != 1 {
		t.Fatalf("expected background DDL to remain actively blocked during atomic test, got count=%d err=%v", n, err)
	}

	waitBefore := s.free.Stats().WaitCount
	nonPoWDone := make(chan error, 1)
	go func() {
		opCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		spent, err := s.SpendPoW(opCtx, "non-pow-salt-1", now.Add(time.Minute))
		if err != nil {
			nonPoWDone <- fmt.Errorf("SpendPoW: %w", err)
			return
		}
		if !spent {
			nonPoWDone <- errors.New("SpendPoW returned false for fresh salt")
			return
		}
		ok, err := s.AllowRate("login:198.51.100.42", 5, 1, now.Add(time.Second), true)
		if err != nil || !ok {
			nonPoWDone <- fmt.Errorf("AllowRate non-PoW: ok=%v err=%v", ok, err)
			return
		}
		releaseLease, gotLease, err := s.AcquireLease("online-idx-atomic-test", 10*time.Second)
		if err != nil || !gotLease {
			nonPoWDone <- fmt.Errorf("AcquireLease: got=%v err=%v", gotLease, err)
			return
		}
		releaseLease()
		nonPoWDone <- nil
	}()

	select {
	case err := <-nonPoWDone:
		if err != nil {
			t.Fatalf("non-PoW atomic writes failed while PoW + blocked index build active: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("non-PoW atomic writes starved while PoW + blocked index build active: atomic=%+v", s.free.Stats())
	}
	if waitAfter := s.free.Stats().WaitCount; waitAfter != waitBefore {
		t.Fatalf("non-PoW atomic writes waited on Store.free (WaitCount %d -> %d), want 0 waits", waitBefore, waitAfter)
	}

	// Release the PoW row lock and verify the in-flight PoW call finishes promptly too.
	if err := powLockTx.Rollback(); err != nil {
		t.Fatalf("release pow lock tx: %v", err)
	}
	powLockReleased = true
	select {
	case res := <-powDone:
		if res.err != nil || !res.ok {
			t.Fatalf("in-flight PoW AllowRate after unlock: ok=%v err=%v", res.ok, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight PoW AllowRate did not complete promptly after releasing row lock")
	}

	// 3. Release the sessions lock: the dedicated connection completes building the index
	// (indisvalid = true) and closes cleanly with zero extra steady-state connections.
	if err := blockerTx.Rollback(); err != nil {
		t.Fatalf("release blocker tx: %v", err)
	}
	blockerReleased = true

	checkConn, err := rawDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer checkConn.Close()

	validDeadline := time.Now().Add(5 * time.Second)
	for {
		validMap, err := pgIndexValidityMap(ctx, checkConn)
		if err != nil {
			t.Fatalf("pgIndexValidityMap: %v", err)
		}
		allValid := true
		for _, idx := range pgOnlineIndexes {
			if !validMap[idx.name] {
				allValid = false
				break
			}
		}
		if allValid {
			break
		}
		if time.Now().After(validDeadline) {
			t.Fatalf("background index build did not complete all indexes after unlock: %v", validMap)
		}
		time.Sleep(25 * time.Millisecond)
	}

	countStoreBackends := func() (int, error) {
		var n int
		err := rawDB.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
 WHERE application_name = ? AND backend_type = 'client backend'`, storeAppName).Scan(&n)
		return n, err
	}

	// Wait for the dedicated DDL backend to close cleanly and confirm steady-state stays <= 4.
	closeDDLDeadline := time.Now().Add(3 * time.Second)
	for {
		n, err := countStoreBackends()
		if err != nil {
			t.Fatalf("count store backends: %v", err)
		}
		if n <= 4 {
			break
		}
		if time.Now().After(closeDDLDeadline) {
			t.Fatalf("dedicated DDL connection did not close cleanly after index build: store backends = %d, want <= 4", n)
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Store.Close: %v", err)
	}
	closed = true

	zeroDeadline := time.Now().Add(3 * time.Second)
	for {
		n, err := countStoreBackends()
		if err != nil {
			t.Fatalf("count store backends after Close: %v", err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(zeroDeadline) {
			t.Fatalf("PostgreSQL still shows %d backends after Store.Close(), want 0", n)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestPostgresReplicaBStartsPromptlyWhileReplicaABuildsOnlineIndexes proves that a replica
// actively building online indexes (holding s.onlineIndexKey on its dedicated connection
// behind a table lock on sessions) NEVER blocks another replica from starting up on the
// same PostgreSQL schema and serving auth/session queries:
//  1. Replica A's background online index build holds s.onlineIndexKey (never s.migrationKey)
//     while blocked on sessions;
//  2. Replica B calls openPostgres against the exact same schema and starts well under 2s
//     (zero stall on s.migrationKey or s.onlineIndexKey, even with a 5s startupBudget) and
//     immediately serves auth/session queries;
//  3. Releasing the blocker allows all 11 online indexes to finish (indisvalid = true) and
//     both replicas close cleanly under -race.
func TestPostgresReplicaBStartsPromptlyWhileReplicaABuildsOnlineIndexes(t *testing.T) {
	requirePostgres(t)

	prevLockTimeout := pgOnlineIndexLockTimeout
	prevMaxAttempts := pgOnlineIndexMaxAttempts
	prevRetryBackoff := pgOnlineIndexRetryBackoff
	prevStartupBudget := pgOnlineIndexStartupBudget
	prevBgInitial := pgOnlineIndexBgInitialBackoff
	prevBgMax := pgOnlineIndexBgMaxBackoff
	pgOnlineIndexLockTimeout = "10s"
	pgOnlineIndexMaxAttempts = 2
	pgOnlineIndexRetryBackoff = 20 * time.Millisecond
	pgOnlineIndexStartupBudget = 200 * time.Millisecond
	pgOnlineIndexBgInitialBackoff = 40 * time.Millisecond
	pgOnlineIndexBgMaxBackoff = 80 * time.Millisecond
	t.Cleanup(func() {
		pgOnlineIndexLockTimeout = prevLockTimeout
		pgOnlineIndexMaxAttempts = prevMaxAttempts
		pgOnlineIndexRetryBackoff = prevRetryBackoff
		pgOnlineIndexStartupBudget = prevStartupBudget
		pgOnlineIndexBgInitialBackoff = prevBgInitial
		pgOnlineIndexBgMaxBackoff = prevBgMax
	})

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "replica-b-online-idx.db")
	schema, note, err := testSchema(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rawBase := testDatabaseURL()
	if err := createTestSchema(rawBase, schema, note); err != nil {
		t.Fatal(err)
	}

	withAppName := func(base, app string) string {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("application_name", app)
		u.RawQuery = q.Encode()
		return u.String()
	}

	searchPath := schema + ",public"
	pools := config.PostgresPoolConfig{MaxOpen: 4}

	// Seed the schema with a user and active session before dropping all 11 online indexes.
	sInit, err := openPostgres(withAppName(rawBase, schema+"_init"), searchPath, true, false, false, pools)
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	if sInit.onlineIndexKey == sInit.migrationKey || sInit.onlineIndexKey == sInit.writerKey {
		_ = sInit.Close()
		t.Fatalf("onlineIndexKey (%d) must be distinct from migrationKey (%d) and writerKey (%d)",
			sInit.onlineIndexKey, sInit.migrationKey, sInit.writerKey)
	}
	if defaultWriter, defaultMigration := pgdialect.LockKeys(""); postgresAdvisoryKey(":online_indexes") == defaultMigration || postgresAdvisoryKey(":online_indexes") == defaultWriter {
		_ = sInit.Close()
		t.Fatalf("default schema onlineIndexKey collided with writer/migration keys")
	}

	u := &User{
		ID:           uuid.NewString(),
		Username:     "rolling-upgrade-user",
		DisplayName:  "Rolling Upgrade User",
		Email:        "rolling-upgrade@example.com",
		PasswordHash: "hash",
		Role:         "user",
		Status:       "active",
	}
	if err := sInit.DefaultOrg().CreateUser(u); err != nil {
		_ = sInit.Close()
		t.Fatalf("create user: %v", err)
	}
	now := time.Now().UTC()
	const seedTokenHash = "rolling-upgrade-sess-token-hash"
	if _, err := sInit.db.Exec(`INSERT INTO sessions (id, user_id, session_token_hash, ip_address, user_agent, expires_at, primary_authenticated_at) VALUES (?, ?, ?, '', '', ?, ?)`,
		"rolling-upgrade-sess", u.ID, seedTokenHash, now.Add(time.Hour), now); err != nil {
		_ = sInit.Close()
		t.Fatalf("seed session: %v", err)
	}
	if err := sInit.Close(); err != nil {
		t.Fatalf("close init store: %v", err)
	}

	rawURL := withSearchPath(withAppName(rawBase, schema+"_observer"), searchPath)
	rawConn, err := pgdialect.NewUnlockedConnector(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	rawDB := sql.OpenDB(rawConn)
	rawDB.SetMaxOpenConns(4)
	defer rawDB.Close()

	for _, idx := range pgOnlineIndexes {
		if _, err := rawDB.ExecContext(ctx, `DROP INDEX IF EXISTS "`+idx.name+`"`); err != nil {
			t.Fatalf("drop %s: %v", idx.name, err)
		}
	}

	// 1. Hold SHARE UPDATE EXCLUSIVE on sessions so Replica A's background online index
	// build holds s.onlineIndexKey mid-build on its dedicated connection.
	blockerTx, err := rawDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin blocker tx: %v", err)
	}
	blockerReleased := false
	defer func() {
		if !blockerReleased {
			_ = blockerTx.Rollback()
		}
	}()
	if _, err := blockerTx.ExecContext(ctx, `LOCK TABLE sessions IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock sessions: %v", err)
	}

	replicaAApp := schema + "_replica_a"
	replicaA, err := openPostgres(withAppName(rawBase, replicaAApp), searchPath, true, false, false, pools)
	if err != nil {
		t.Fatalf("open Replica A: %v", err)
	}
	replicaAClosed := false
	defer func() {
		if !replicaAClosed {
			_ = replicaA.Close()
		}
	}()

	activeBlockedDDL := func(appName string) (int, error) {
		var n int
		err := rawDB.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
 WHERE application_name = ? AND backend_type = 'client backend'
   AND state = 'active' AND wait_event_type = 'Lock'
   AND query ILIKE '%CREATE INDEX CONCURRENTLY%idx_sessions_expires_at%'`, appName).Scan(&n)
		return n, err
	}
	advisoryLockHeld := func(appName string, key int64) (bool, error) {
		var held bool
		err := rawDB.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_locks l
 JOIN pg_stat_activity a ON a.pid = l.pid
 WHERE a.application_name = ? AND l.locktype = 'advisory' AND l.objsubid = 1 AND l.granted
   AND ((l.classid::bigint << 32) | l.objid::bigint) = ?
)`, appName, key).Scan(&held)
		return held, err
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := activeBlockedDDL(replicaAApp)
		if err != nil {
			t.Fatalf("query pg_stat_activity for Replica A blocked DDL: %v", err)
		}
		heldOnline, err := advisoryLockHeld(replicaAApp, replicaA.onlineIndexKey)
		if err != nil {
			t.Fatalf("query pg_locks for onlineIndexKey: %v", err)
		}
		if n == 1 && heldOnline {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica A background DDL did not reach blocked Lock wait holding onlineIndexKey in time (ddl=%d heldOnline=%v)", n, heldOnline)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Confirm Replica A does NOT hold s.migrationKey while building online indexes.
	heldMigration, err := advisoryLockHeld(replicaAApp, replicaA.migrationKey)
	if err != nil {
		t.Fatalf("query pg_locks for migrationKey: %v", err)
	}
	if heldMigration {
		t.Fatalf("Replica A must not hold migrationKey (%d) while building online indexes", replicaA.migrationKey)
	}

	// 2. Give Replica B a large startupBudget (5s) so any stall on s.migrationKey or
	// s.onlineIndexKey would blow past the 2s assertion, then open Replica B against the
	// exact same PostgreSQL schema.
	pgOnlineIndexStartupBudget = 5 * time.Second
	replicaBApp := schema + "_replica_b"
	startB := time.Now()
	replicaB, err := openPostgres(withAppName(rawBase, replicaBApp), searchPath, true, false, false, pools)
	openElapsed := time.Since(startB)
	if err != nil {
		t.Fatalf("open Replica B while Replica A builds online indexes: %v", err)
	}
	replicaBClosed := false
	defer func() {
		if !replicaBClosed {
			_ = replicaB.Close()
		}
	}()

	// 3. Assert Replica B starts and serves auth/session queries promptly (< 2s total).
	if openElapsed >= 2*time.Second {
		t.Fatalf("Replica B openPostgres took %s while Replica A held onlineIndexKey, want < 2s", openElapsed)
	}
	queryStart := time.Now()
	sess, err := replicaB.GetSessionByTokenHash(seedTokenHash, time.Hour)
	if err != nil || sess == nil || sess.UserID != u.ID {
		t.Fatalf("Replica B GetSessionByTokenHash: sess=%+v err=%v", sess, err)
	}
	gotUser, err := replicaB.DefaultOrg().GetUserByID(u.ID)
	if err != nil || gotUser == nil || gotUser.ID != u.ID {
		t.Fatalf("Replica B GetUserByID: user=%+v err=%v", gotUser, err)
	}
	if ok, err := replicaB.AllowRate("replica-b-login:198.51.100.7", 5, 1, now.Add(time.Second), true); err != nil || !ok {
		t.Fatalf("Replica B AllowRate: ok=%v err=%v", ok, err)
	}
	if qd := time.Since(queryStart); qd >= 2*time.Second {
		t.Fatalf("Replica B auth/session queries took %s while Replica A held onlineIndexKey, want < 2s", qd)
	}
	if total := time.Since(startB); total >= 2*time.Second {
		t.Fatalf("Replica B startup + auth/session queries took %s, want < 2s", total)
	}

	// Confirm Replica A is still actively blocked mid-build when Replica B finished starting.
	if n, err := activeBlockedDDL(replicaAApp); err != nil || n != 1 {
		t.Fatalf("expected Replica A background DDL to remain blocked while Replica B started, got count=%d err=%v", n, err)
	}

	// 4. Release the blocking lock and verify all 11 online indexes finish (indisvalid = true)
	// and both replicas close cleanly under -race.
	if err := blockerTx.Rollback(); err != nil {
		t.Fatalf("release blocker tx: %v", err)
	}
	blockerReleased = true

	checkConn, err := rawDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer checkConn.Close()

	validDeadline := time.Now().Add(10 * time.Second)
	for {
		validMap, err := pgIndexValidityMap(ctx, checkConn)
		if err != nil {
			t.Fatalf("pgIndexValidityMap: %v", err)
		}
		allValid := true
		for _, idx := range pgOnlineIndexes {
			if !validMap[idx.name] {
				allValid = false
				break
			}
		}
		if allValid {
			break
		}
		if time.Now().After(validDeadline) {
			t.Fatalf("online indexes did not all reach indisvalid = true after unblocking: %v", validMap)
		}
		time.Sleep(30 * time.Millisecond)
	}

	for _, rep := range []struct {
		name string
		s    *Store
		done *bool
	}{
		{"Replica A", replicaA, &replicaAClosed},
		{"Replica B", replicaB, &replicaBClosed},
	} {
		closeStart := time.Now()
		if err := rep.s.Close(); err != nil {
			t.Fatalf("%s Close: %v", rep.name, err)
		}
		*rep.done = true
		if d := time.Since(closeStart); d > 5*time.Second {
			t.Fatalf("%s Close took %s, want <= 5s", rep.name, d)
		}
	}
}
