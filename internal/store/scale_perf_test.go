package store

import (
	"path/filepath"
	"slices"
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
