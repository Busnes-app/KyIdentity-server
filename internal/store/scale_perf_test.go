package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

	// Verify enrolled_factors emits exact disjoint distinct bits even with multiple approver
	// devices and multiple passkeys (forward_auth SUM(bit) depends on uniqueness per bit).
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

	rows, err := s.rdb.Query(`SELECT bit FROM enrolled_factors WHERE user_id=? ORDER BY bit`, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var bits []int
	sum := 0
	for rows.Next() {
		var b int
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		bits = append(bits, b)
		sum += b
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(bits, []int{1, 2, 4}) || sum != 7 {
		t.Fatalf("enrolled_factors bits = %v (sum %d), want [1 2 4] (sum 7)", bits, sum)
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

// TestPostgresOnlineMigration51ConcurrentWritesAndInvalidIndexRecovery verifies that
// upgrading a populated PostgreSQL database from schema 50 to 51 builds all eleven indexes
// via CREATE INDEX CONCURRENTLY outside any transaction without failing concurrent sign-in
// and session writes, is idempotent on repeat startups, and automatically drops and rebuilds
// an existing INVALID index left behind by an interrupted prior build.
func TestPostgresOnlineMigration51ConcurrentWritesAndInvalidIndexRecovery(t *testing.T) {
	requirePostgres(t)

	// Slice migrations to version 50 to build a realistic pre-upgrade database.
	saved := migrations
	var pre51 []migration
	for _, m := range saved {
		if m.version < 51 {
			pre51 = append(pre51, m)
		}
	}
	if len(pre51) == len(saved) {
		t.Fatal("expected migration 51 in migrations")
	}
	migrations = pre51
	t.Cleanup(func() { migrations = saved })

	dbPath := filepath.Join(t.TempDir(), "online-upgrade-50-to-51.db")
	s50, err := New(dbPath)
	if err != nil {
		t.Fatalf("open schema 50: %v", err)
	}
	defer s50.Close()

	var topVer int
	if err := s50.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&topVer); err != nil || topVer != 50 {
		t.Fatalf("schema version = %d (err %v), want 50", topVer, err)
	}

	// Populate rows across every table indexed by migration 51.
	u := &User{
		ID:           uuid.NewString(),
		Username:     "upgrade-user",
		Email:        "upgrade-user@example.test",
		DisplayName:  "Upgrade User",
		Role:         "user",
		Status:       "active",
		PasswordHash: "hash",
	}
	if err := s50.DefaultOrg().CreateUser(u); err != nil {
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
	if err := s50.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := s50.ListAppRecords(client.ID, 10, 0)
	if err != nil || len(apps) != 1 {
		t.Fatalf("app records: %v", err)
	}
	if err := s50.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := range 60 {
		sid := fmt.Sprintf("seed-sess-%d", i)
		if err := s50.CreateSession(&Session{
			ID:                     sid,
			UserID:                 u.ID,
			SessionTokenHash:       fmt.Sprintf("seed-hash-%d", i),
			ExpiresAt:              now.Add(time.Hour),
			PrimaryAuthenticatedAt: &now,
		}); err != nil {
			t.Fatalf("seed session %d: %v", i, err)
		}
		codeID := fmt.Sprintf("seed-code-%d", i)
		if err := s50.CreateAuthorizationCode(&AuthorizationCode{
			ID:                     codeID,
			CodeHash:               codeID,
			ClientID:               client.ID,
			UserID:                 u.ID,
			RedirectURI:            "https://app.example/cb",
			SessionID:              sid,
			ExpiresAt:              now.Add(5 * time.Minute),
			AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &now},
		}); err != nil {
			t.Fatalf("seed code %d: %v", i, err)
		}
		if err := s50.RecordIssuedToken(&IssuedToken{
			JTI:       fmt.Sprintf("seed-tok-%d", i),
			UserID:    u.ID,
			ClientID:  client.ID,
			SessionID: sid,
			ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("seed token %d: %v", i, err)
		}
		if err := s50.CreateMFAToken(&MFAToken{
			ID:        fmt.Sprintf("seed-mfa-%d", i),
			UserID:    u.ID,
			TokenHash: fmt.Sprintf("seed-mfa-hash-%d", i),
			ExpiresAt: now.Add(5 * time.Minute),
		}); err != nil {
			t.Fatalf("seed mfa token %d: %v", i, err)
		}
	}

	// Start concurrent live sign-in / session writes through the existing v50 handle while
	// migrating to v51 + running the online concurrent index builds.
	stopWriters := make(chan struct{})
	var writesOK atomic.Int64
	var firstWriteErr atomic.Value
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for seq := 0; ; seq++ {
				select {
				case <-stopWriters:
					return
				default:
				}
				ts := time.Now().UTC()
				sid := fmt.Sprintf("live-%d-%d", id, seq)
				if err := s50.CreateSession(&Session{
					ID:                     sid,
					UserID:                 u.ID,
					SessionTokenHash:       "live-hash-" + sid,
					ExpiresAt:              ts.Add(time.Hour),
					PrimaryAuthenticatedAt: &ts,
				}); err != nil {
					firstWriteErr.CompareAndSwap(nil, fmt.Errorf("worker %d CreateSession %d: %w", id, seq, err))
					return
				}
				if err := s50.TouchSession(sid); err != nil {
					firstWriteErr.CompareAndSwap(nil, fmt.Errorf("worker %d TouchSession %d: %w", id, seq, err))
					return
				}
				writesOK.Add(1)
			}
		}(worker)
	}

	// Wait until live writers are actively writing before starting the v51 rollout.
	deadline := time.Now().Add(5 * time.Second)
	for writesOK.Load() < 8 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if writesOK.Load() == 0 {
		close(stopWriters)
		wg.Wait()
		t.Fatalf("concurrent writers produced 0 writes before upgrade (err=%v)", firstWriteErr.Load())
	}

	// Restore migration 51 and open a v51 replica against the live database.
	migrations = saved
	s51, err := New(dbPath)
	if err != nil {
		close(stopWriters)
		wg.Wait()
		t.Fatalf("online upgrade to schema 51 failed: %v", err)
	}
	defer s51.Close()

	close(stopWriters)
	wg.Wait()
	if errVal := firstWriteErr.Load(); errVal != nil {
		t.Fatalf("live sign-in write failed during online migration 51: %v", errVal)
	}
	if writesOK.Load() < 8 {
		t.Fatalf("expected concurrent writes during upgrade, got %d", writesOK.Load())
	}

	assertAllValid := func(t *testing.T, s *Store, phase string) {
		t.Helper()
		ctx := context.Background()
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
	assertAllValid(t, s51, "after online upgrade")

	// Repeat startup must be idempotent.
	s51Repeat, err := New(dbPath)
	if err != nil {
		t.Fatalf("idempotent repeat startup failed: %v", err)
	}
	assertAllValid(t, s51Repeat, "after repeat startup")
	_ = s51Repeat.Close()

	// Test recovery from an existing INVALID index left by an interrupted concurrent build.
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
	rawDB.SetMaxOpenConns(3)
	defer rawDB.Close()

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
		if err := s.rdb.QueryRow(`SELECT COALESCE(SUM(bit),0) FROM enrolled_factors WHERE user_id=?`, u.ID).Scan(&mask); err != nil {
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
