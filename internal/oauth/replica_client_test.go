package oauth

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// TestCrossReplicaOAuthClientRotationDisableAndRedirectRemoval proves two independent
// Store handles sharing one database (two replicas on PostgreSQL, or two handles on SQLite)
// observe OAuth client secret rotation, redirect URI removal, and client disablement with
// zero staleness — both on initial lookups and inside code/token issuance write transactions.
func TestCrossReplicaOAuthClientRotationDisableAndRedirectRemoval(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "replica-oauth.db")
	storeA, err := store.New(dbPath)
	if err != nil {
		t.Fatalf("open storeA: %v", err)
	}
	defer storeA.Close()

	storeB, err := store.New(dbPath)
	if err != nil {
		t.Fatalf("open storeB: %v", err)
	}
	defer storeB.Close()

	km, err := crypto.LoadOrCreateRSAKey(filepath.Join(t.TempDir(), "rsa.key"))
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	engineA := NewEngine(storeA, km, "https://id.example.test")
	engineB := NewEngine(storeB, km, "https://id.example.test")

	const (
		clientID  = "replica-client"
		secretV1  = "client-secret-version-1"
		secretV2  = "client-secret-version-2"
		redirect1 = "https://app.example.test/cb1"
		redirect2 = "https://app.example.test/cb2"
	)

	user := &store.User{
		ID:           uuid.NewString(),
		Username:     "replica-user",
		Email:        "replica-user@example.test",
		DisplayName:  "Replica User",
		Role:         "user",
		Status:       "active",
		PasswordHash: "hash",
	}
	if err := storeA.DefaultOrg().CreateUser(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	client := &store.OAuthClient{
		ID:                clientID,
		ClientName:        "Replica App",
		ClientType:        "confidential",
		ClientSecretHash:  crypto.HashSHA256(secretV1),
		RedirectURIsJSON:  `["` + redirect1 + `","` + redirect2 + `"]`,
		AllowedScopesJSON: `["openid","profile","email"]`,
		Enabled:           true,
	}
	if err := storeA.CreateOAuthClient(client, nil); err != nil {
		t.Fatalf("create client: %v", err)
	}
	apps, _, err := storeA.ListAppRecords(clientID, 10, 0)
	if err != nil || len(apps) != 1 {
		t.Fatalf("list app records: %v (len=%d)", err, len(apps))
	}
	if err := storeA.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
		t.Fatalf("set app policy: %v", err)
	}
	if err := storeA.SetAppAuthenticationPolicy(apps[0].ID, store.AppAuthenticationPolicy{
		Mode:            "reuse",
		Factor:          "password",
		RefreshIdle:     1800,
		RefreshLifetime: 7200,
	}, apps[0].Revision+1, nil); err != nil {
		t.Fatalf("set app auth policy: %v", err)
	}

	now := time.Now().UTC()
	sessID := uuid.NewString()
	if err := storeA.CreateSession(&store.Session{
		ID:                     sessID,
		UserID:                 user.ID,
		SessionTokenHash:       crypto.HashSHA256("replica-session-token"),
		ExpiresAt:              now.Add(time.Hour),
		PrimaryAuthenticatedAt: &now,
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Warm up storeB / engineB with a full authorize -> token -> refresh flow under secretV1.
	if _, err := engineB.AuthenticateConfidentialClient(clientID, secretV1); err != nil {
		t.Fatalf("warmup AuthenticateConfidentialClient on B: %v", err)
	}
	verifier, challenge := pkcePair()
	warmCode, err := engineB.CreateAuthorizationCode(clientID, sessID, redirect2, "openid profile", challenge, "S256")
	if err != nil {
		t.Fatalf("warmup CreateAuthorizationCode on B: %v", err)
	}
	warmTok, err := engineB.ExchangeAuthorizationCode(warmCode, clientID, secretV1, redirect2, verifier)
	if err != nil || warmTok.RefreshToken == "" {
		t.Fatalf("warmup ExchangeAuthorizationCode on B: tok=%+v err=%v", warmTok, err)
	}

	// 1. Secret rotation on storeA must immediately reject secretV1 on engineB.
	// Issue a fresh code before rotation to test code redemption with the stale secret.
	vRot, cRot := pkcePair()
	codeBeforeRotate, err := engineB.CreateAuthorizationCode(clientID, sessID, redirect1, "openid", cRot, "S256")
	if err != nil {
		t.Fatalf("code before rotate: %v", err)
	}
	client.ClientSecretHash = crypto.HashSHA256(secretV2)
	if err := storeA.UpdateOAuthClientWithAudit(client, true, nil); err != nil {
		t.Fatalf("rotate secret on storeA: %v", err)
	}
	if _, err := engineB.AuthenticateConfidentialClient(clientID, secretV1); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("storeB accepted rotated-out secretV1 for AuthenticateConfidentialClient: err=%v", err)
	}
	if _, err := engineB.ExchangeAuthorizationCode(codeBeforeRotate, clientID, secretV1, redirect1, vRot); err == nil {
		t.Fatal("storeB accepted rotated-out secretV1 for ExchangeAuthorizationCode")
	}
	if _, _, err := engineB.ExchangeRefreshToken(warmTok.RefreshToken, clientID, secretV1, ""); err == nil {
		t.Fatal("storeB accepted rotated-out secretV1 for ExchangeRefreshToken")
	}
	if _, err := engineB.AuthenticateConfidentialClient(clientID, secretV2); err != nil {
		t.Fatalf("storeB rejected new secretV2: %v", err)
	}
	// The pre-rotation code was NOT burned by the failed secretV1 attempt and still redeems with secretV2.
	tokAfterRotate, err := engineB.ExchangeAuthorizationCode(codeBeforeRotate, clientID, secretV2, redirect1, vRot)
	if err != nil || tokAfterRotate.RefreshToken == "" {
		t.Fatalf("exchange with secretV2 failed: tok=%+v err=%v", tokAfterRotate, err)
	}

	// 2. Redirect URI removal on storeA must immediately reject redirect2 on engineB
	// both for new authorization codes and for exchanging an already-issued code.
	vRedir, cRedir := pkcePair()
	codeForRemovedRedirect, err := engineB.CreateAuthorizationCode(clientID, sessID, redirect2, "openid", cRedir, "S256")
	if err != nil {
		t.Fatalf("code for redirect2 before removal: %v", err)
	}
	client.RedirectURIsJSON = `["` + redirect1 + `"]`
	if err := storeA.UpdateOAuthClientWithAudit(client, false, nil); err != nil {
		t.Fatalf("remove redirect2 on storeA: %v", err)
	}
	if _, err := engineB.CreateAuthorizationCode(clientID, sessID, redirect2, "openid", cRedir, "S256"); !errors.Is(err, store.ErrInvalidRedirectURI) {
		t.Fatalf("storeB issued code for removed redirect2: err=%v, want ErrInvalidRedirectURI", err)
	}
	if _, err := engineB.ExchangeAuthorizationCode(codeForRemovedRedirect, clientID, secretV2, redirect2, vRedir); err == nil {
		t.Fatal("storeB exchanged code for removed redirect2")
	}
	// Existing redirect1 still works on engineB.
	vKeep, cKeep := pkcePair()
	codeKeep, err := engineB.CreateAuthorizationCode(clientID, sessID, redirect1, "openid", cKeep, "S256")
	if err != nil {
		t.Fatalf("code for kept redirect1 on B: %v", err)
	}
	if _, err := engineB.ExchangeAuthorizationCode(codeKeep, clientID, secretV2, redirect1, vKeep); err != nil {
		t.Fatalf("exchange for kept redirect1 on B: %v", err)
	}

	// 3. Disabling client on storeA must immediately reject authorize, auth, exchange, and refresh on engineB.
	vDis, cDis := pkcePair()
	codeBeforeDisable, err := engineA.CreateAuthorizationCode(clientID, sessID, redirect1, "openid", cDis, "S256")
	if err != nil {
		t.Fatalf("code before disable: %v", err)
	}
	client.Enabled = false
	if err := storeA.UpdateOAuthClientWithAudit(client, true, nil); err != nil {
		t.Fatalf("disable client on storeA: %v", err)
	}
	if _, err := engineB.AuthenticateConfidentialClient(clientID, secretV2); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("storeB authenticated disabled client: err=%v", err)
	}
	if _, err := engineB.CreateAuthorizationCode(clientID, sessID, redirect1, "openid", cDis, "S256"); !errors.Is(err, store.ErrOAuthClientDisabled) {
		t.Fatalf("storeB issued code for disabled client: err=%v, want ErrOAuthClientDisabled", err)
	}
	if _, err := engineB.ExchangeAuthorizationCode(codeBeforeDisable, clientID, secretV2, redirect1, vDis); err == nil {
		t.Fatal("storeB exchanged code for disabled client")
	}
	if _, _, err := engineB.ExchangeRefreshToken(tokAfterRotate.RefreshToken, clientID, secretV2, ""); err == nil {
		t.Fatal("storeB refreshed token for disabled client")
	}
}
