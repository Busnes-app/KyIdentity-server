package api

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// TestOptionalAuthPropagatesEnrollmentToAuthorize verifies that OptionalAuth passes the
// enrollment status loaded by SessionSubject into the request context so /oauth/authorize
// does not re-query SessionEnrollmentStatus, and that preloaded client/session/policy
// produce a valid authorization code that exchanges cleanly with refresh tokens.
func TestOptionalAuthPropagatesEnrollmentToAuthorize(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	u := &store.User{
		ID:           uuid.NewString(),
		Username:     "sso-user",
		Email:        "sso-user@example.test",
		DisplayName:  "SSO User",
		Role:         "user",
		Status:       "active",
		PasswordHash: "x",
	}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	clientSecret := "super-secret-client-value"
	client := &store.OAuthClient{
		ID:                "sso-app",
		ClientName:        "SSO App",
		ClientType:        "confidential",
		ClientSecretHash:  crypto.HashSHA256(clientSecret),
		RedirectURIsJSON:  `["https://app.example/cb"]`,
		AllowedScopesJSON: `["openid","profile","email"]`,
		Enabled:           true,
	}
	if err := db.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := db.ListAppRecords("", 100, 0)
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
	if err := db.SetAppPolicy(appID, "all_active_users", true, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppAuthenticationPolicy(appID, store.AppAuthenticationPolicy{
		Mode:            "reuse",
		Factor:          "password",
		RefreshIdle:     1800,
		RefreshLifetime: 7200,
	}, 2, nil); err != nil {
		t.Fatal(err)
	}

	rawSess := "raw-session-token-for-authorize"
	now := time.Now().UTC()
	if err := db.CreateSession(&store.Session{
		ID:                     uuid.NewString(),
		UserID:                 u.ID,
		SessionTokenHash:       crypto.HashSHA256(rawSess),
		ExpiresAt:              now.Add(time.Hour),
		PrimaryAuthenticatedAt: &now,
	}); err != nil {
		t.Fatal(err)
	}

	// Verify OptionalAuth puts EnrollmentStatus into context.
	var sawEnrollment bool
	probe := srv.middleware.OptionalAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sawEnrollment = enrollmentFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: rawSess})
	probe.ServeHTTP(httptest.NewRecorder(), req)
	if !sawEnrollment {
		t.Fatal("OptionalAuth did not propagate enrollment status into request context")
	}

	// Drive full /oauth/authorize -> /oauth/token with refresh enabled.
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authURL := "/oauth/authorize?client_id=sso-app&redirect_uri=" + url.QueryEscape("https://app.example/cb") +
		"&response_type=code&scope=openid+profile&state=st1&code_challenge=" + challenge + "&code_challenge_method=S256"
	r := httptest.NewRequest(http.MethodGet, authURL, nil)
	r.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: rawSess})
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("/oauth/authorize status = %d, body = %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st1" {
		t.Fatalf("unexpected authorize redirect: %s", loc.String())
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example/cb"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(client.ID, clientSecret)
	tokW := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(tokW, tokReq)
	if tokW.Code != http.StatusOK || !strings.Contains(tokW.Body.String(), `"refresh_token"`) || !strings.Contains(tokW.Body.String(), `"access_token"`) {
		t.Fatalf("/oauth/token status = %d, body = %s", tokW.Code, tokW.Body.String())
	}
}
