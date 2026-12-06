package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

var sharedTestRSAKeyPEM = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "kyidentity-oauth-rsa-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "jwt.key")
	if _, err := crypto.LoadOrCreateRSAKey(p); err != nil {
		return nil, err
	}
	return os.ReadFile(p)
})

func loadTestRSAKey(t testing.TB, keyPath string) *crypto.JWTKeyManager {
	t.Helper()
	pemBytes, err := sharedTestRSAKeyPEM()
	if err != nil {
		t.Fatalf("generate test RSA key: %v", err)
	}
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write test RSA key: %v", err)
	}
	km, err := crypto.LoadOrCreateRSAKey(keyPath)
	if err != nil {
		t.Fatalf("crypto.LoadOrCreateRSAKey failed: %v", err)
	}
	return km
}

func setupTestOAuthEngine(t *testing.T) (*Engine, *store.Store, func()) {
	tmpDir, err := os.MkdirTemp("", "kyidentity-oauth-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}

	dbPath := filepath.Join(tmpDir, "test.db")
	dbStore, err := store.NewTest(dbPath)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}

	keyPath := filepath.Join(tmpDir, "test_jwt.key")
	km := loadTestRSAKey(t, keyPath)

	engine := NewEngine(dbStore, km, "http://localhost:5867")

	cleanup := func() {
		_ = dbStore.Close()
		_ = os.RemoveAll(tmpDir)
	}

	return engine, dbStore, cleanup
}

func TestPKCEValidation(t *testing.T) {
	t.Parallel()
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	if !ValidatePKCE(verifier, challenge, "S256") {
		t.Fatal("S256 PKCE validation failed")
	}

	if ValidatePKCE("wrong_verifier_12345678901234567890", challenge, "S256") {
		t.Fatal("S256 PKCE validation should have failed for invalid verifier")
	}

	// The plain method leaves the challenge equal to the verifier, so observing the
	// authorize request is enough to complete the exchange. It is not supported.
	if ValidatePKCE("plain_verifier", "plain_verifier", "plain") {
		t.Fatal("plain PKCE must be rejected")
	}
	if ValidatePKCE("plain_verifier", "plain_verifier", "") {
		t.Fatal("an empty code_challenge_method must not fall back to plain")
	}
}

func TestAuthorizationCodeExchangeWithPKCE(t *testing.T) {
	t.Parallel()
	engine, dbStore, cleanup := setupTestOAuthEngine(t)
	defer cleanup()

	// Create user
	user := &store.User{
		ID:           uuid.New().String(),
		Username:     "alice",
		DisplayName:  "Alice",
		Email:        "alice@example.com",
		PasswordHash: "dummyhash",
		Role:         "user",
		Status:       "active",
	}
	if err := dbStore.DefaultOrg().CreateUser(user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// Create public OAuth client (e.g. KyPost web client)
	client := &store.OAuthClient{
		ID:                uuid.New().String(),
		ClientName:        "KyPost",
		ClientType:        "public",
		RedirectURIsJSON:  `["https://kypost.local/callback"]`,
		AllowedScopesJSON: `["openid","profile","email"]`,
		Enabled:           true,
	}
	if err := dbStore.CreateOAuthClient(client, nil); err != nil {
		t.Fatalf("CreateOAuthClient failed: %v", err)
	}

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	// Create Auth Code
	allowTestAppAccess(t, dbStore, client.ID)
	code, err := engine.CreateAuthorizationCode(client.ID, oauthSession(t, dbStore, user.ID), "https://kypost.local/callback", "openid profile", challenge, "S256")
	if err != nil {
		t.Fatalf("CreateAuthorizationCode failed: %v", err)
	}

	// Exchange Code for Tokens
	tokenResp, err := engine.ExchangeAuthorizationCode(code, client.ID, "", "https://kypost.local/callback", verifier)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode failed: %v", err)
	}

	if tokenResp.AccessToken == "" || tokenResp.IDToken == "" {
		t.Fatalf("missing tokens in response: %+v", tokenResp)
	}

	// Verify ID Token
	idClaims, err := engine.keyManager.VerifyJWT(tokenResp.IDToken, engine.issuerURL, "id_token")
	if err != nil {
		t.Fatalf("ID token verification failed: %v", err)
	}
	if idClaims["sub"] != user.ID || idClaims["preferred_username"] != "alice" {
		t.Fatalf("unexpected id token claims: %+v", idClaims)
	}

	// Test Single-Use Replay Rejection
	_, err = engine.ExchangeAuthorizationCode(code, client.ID, "", "https://kypost.local/callback", verifier)
	if err == nil {
		t.Fatal("expected authorization code replay to be rejected")
	}
}

func oauthSession(t *testing.T, db *store.Store, userID string) string {
	t.Helper()
	id := uuid.NewString()
	if err := db.CreateSession(&store.Session{ID: id, UserID: userID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return id
}
