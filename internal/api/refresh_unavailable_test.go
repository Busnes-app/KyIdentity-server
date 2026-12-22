package api

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

const unavailClient, unavailSecret, unavailCallback = "kydrive", "s3cret", "https://drive.example/cb"

// unavailRefreshClient registers a confidential kydrive with refresh on.
func unavailRefreshClient(t *testing.T, db *store.Store) {
	t.Helper()
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: unavailClient, ClientName: "KyDrive", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(unavailSecret),
		RedirectURIsJSON: `["` + unavailCallback + `"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, unavailClient)
	rows, _, _ := db.ListAppRecords(unavailClient, 10, 0)
	if err := db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "reuse", Factor: "password", RefreshIdle: 3600, RefreshLifetime: 86400}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
}

// unavailSignIn runs one authorization-code sign-in to kydrive for the session cookie and
// returns its refresh token, the start of a new family.
func unavailSignIn(t *testing.T, srv *Server, cookie string) string {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {unavailClient}, "redirect_uri": {unavailCallback}, "response_type": {"code"}, "scope": {"openid"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	req := httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	r := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(r, req)
	loc, _ := url.Parse(r.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("authorize: %d %s", r.Code, r.Header().Get("Location"))
	}
	status, body := postToken(srv, unavailClient, unavailSecret, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {unavailCallback}, "code_verifier": {verifier}})
	rt, _ := body["refresh_token"].(string)
	if status != 200 || rt == "" {
		t.Fatalf("code exchange: %d %v", status, body)
	}
	return rt
}

// unavailRefresh posts a refresh of token as client and returns the whole response.
func unavailRefresh(srv *Server, client, secret, token string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(client, secret)
	r := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(r, req)
	var body map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &body)
	return r, body
}

// A server-side failure before the token is spent answers 503 temporarily_unavailable
// with Retry-After, not invalid_grant: the token stays good, and the same token rotates
// once the database answers (docs/refresh-tokens-and-reauth.md).
func TestRefreshServerFailureIsRetryable(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	unavailRefreshClient(t, db)
	token := unavailSignIn(t, srv, cookie)

	faults := map[string]error{
		"lock timeout":          &pgconn.PgError{Code: "55P03", Message: "canceling statement due to lock timeout"},
		"serialization failure": fmt.Errorf("commit: %w", &pgconn.PgError{Code: "40001"}),
		"connection lost":       driver.ErrBadConn,
		"deadline":              fmt.Errorf("begin: %w", context.DeadlineExceeded),
	}
	for name, fault := range faults {
		db.FailRefreshRotationForTest(fault)
		for range 3 {
			r, body := unavailRefresh(srv, unavailClient, unavailSecret, token)
			if r.Code != http.StatusServiceUnavailable || body["error"] != "temporarily_unavailable" || body["access_token"] != nil || body["refresh_token"] != nil {
				t.Fatalf("%s: %d %v, want 503 temporarily_unavailable and no tokens", name, r.Code, body)
			}
			if r.Header().Get("Retry-After") != "5" || r.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: Retry-After %q, Cache-Control %q", name, r.Header().Get("Retry-After"), r.Header().Get("Cache-Control"))
			}
		}
	}
	db.FailRefreshRotationForTest(nil)

	// The token was never spent: the retry rotates it, and nothing was revoked or audited
	// as reuse.
	r, body := unavailRefresh(srv, unavailClient, unavailSecret, token)
	if next, _ := body["refresh_token"].(string); r.Code != 200 || next == "" || next == token {
		t.Fatalf("retry after the failure: %d %v", r.Code, body)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var reuse int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='oauth.refresh_reuse' AND actor_id=?`, u.ID).Scan(&reuse); err != nil || reuse != 0 {
		t.Fatalf("reuse audit rows: %d %v", reuse, err)
	}
}

// Every refused grant stays 400 invalid_grant, the terminal "sign in again" answer, and
// never 503: whatever the store refuses with, and an unknown, expired, spent or
// wrong-client token. A refused token must never be retried.
func TestRefusedRefreshIsNeverRetryable(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	unavailRefreshClient(t, db)
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kynotes", ClientName: "KyNotes", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256("other"),
		RedirectURIsJSON: `["https://notes.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, r *httptest.ResponseRecorder, body map[string]any) {
		t.Helper()
		if r.Code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil || r.Header().Get("Retry-After") != "" {
			t.Fatalf("%s: %d %v (Retry-After %q), want 400 invalid_grant", what, r.Code, body, r.Header().Get("Retry-After"))
		}
	}

	// What the store refuses with, and what it raises that is not the database failing.
	token := unavailSignIn(t, srv, cookie)
	answers := map[string]error{
		"invalid":               store.ErrRefreshInvalid,
		"reuse":                 store.ErrRefreshReuse,
		"app access denied":     store.ErrAppAccessDenied,
		"client disabled":       store.ErrOAuthClientDisabled,
		"foreign key violation": &pgconn.PgError{Code: "23503"},
		"raised exception":      &pgconn.PgError{Code: "P0001"},
		"unclassified":          errors.New("something else"),
	}
	for name, answer := range answers {
		db.FailRefreshRotationForTest(answer)
		r, body := unavailRefresh(srv, unavailClient, unavailSecret, token)
		refused(name, r, body)
	}
	db.FailRefreshRotationForTest(nil)
	r, body := unavailRefresh(srv, unavailClient, unavailSecret, token)
	rotated, _ := body["refresh_token"].(string)
	if r.Code != 200 || rotated == "" {
		t.Fatalf("rotation: %d %v", r.Code, body)
	}

	// The real refusals.
	r, body = unavailRefresh(srv, unavailClient, unavailSecret, "no-such-token")
	refused("an unknown token", r, body)
	r, body = unavailRefresh(srv, unavailClient, unavailSecret, token)
	refused("a spent token", r, body)
	r, body = unavailRefresh(srv, unavailClient, unavailSecret, rotated)
	refused("a token of a family ended by reuse", r, body)

	expiring := unavailSignIn(t, srv, cookie)
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE refresh_tokens SET expires_at=? WHERE token_hash=?`, time.Now().UTC().Add(-time.Minute), crypto.HashSHA256(expiring)); err != nil {
		t.Fatal(err)
	}
	r, body = unavailRefresh(srv, unavailClient, unavailSecret, expiring)
	refused("an expired token", r, body)

	stolen := unavailSignIn(t, srv, cookie)
	r, body = unavailRefresh(srv, "kynotes", "other", stolen)
	refused("another client's token", r, body)
	r, body = unavailRefresh(srv, unavailClient, unavailSecret, stolen)
	refused("a token another client presented", r, body)
}

// A wrong client secret answers 401 invalid_client as JSON, whatever the token, and looks at
// no token: a live one still rotates with the right secret, and a spent one does not end its
// family (docs/refresh-tokens-and-reauth.md).
func TestRefreshWithAWrongClientSecret(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	unavailRefreshClient(t, db)
	spent := unavailSignIn(t, srv, cookie)
	r, body := unavailRefresh(srv, unavailClient, unavailSecret, spent)
	live, _ := body["refresh_token"].(string)
	if r.Code != http.StatusOK || live == "" {
		t.Fatalf("rotation: %d %v", r.Code, body)
	}

	for name, token := range map[string]string{"live": live, "spent": spent, "unknown": "no-such-token"} {
		for _, secret := range []string{"wrong", ""} {
			r, body := unavailRefresh(srv, unavailClient, secret, token)
			if r.Code != http.StatusUnauthorized || body["error"] != "invalid_client" || body["access_token"] != nil || body["refresh_token"] != nil {
				t.Fatalf("%s token, secret %q: %d %v, want 401 invalid_client and no tokens", name, secret, r.Code, body)
			}
			if h := r.Header(); h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("WWW-Authenticate") == "" || h.Get("Retry-After") != "" {
				t.Fatalf("%s token, secret %q: headers %v", name, secret, h)
			}
		}
	}

	if r, body := unavailRefresh(srv, unavailClient, unavailSecret, live); r.Code != http.StatusOK || body["refresh_token"] == nil {
		t.Fatalf("the live token with the right secret: %d %v", r.Code, body)
	}
}

// A deleted or disabled app, and a rotated secret, still end the sign-in: invalid_grant.
func TestRefreshAfterTheClientChanged(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	unavailRefreshClient(t, db)
	token := unavailSignIn(t, srv, cookie)
	refused := func(what, client, secret string) {
		t.Helper()
		if r, body := unavailRefresh(srv, client, secret, token); r.Code != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("%s: %d %v, want 400 invalid_grant", what, r.Code, body)
		}
	}
	refused("an unknown client", "ghost", unavailSecret)

	client, err := db.GetOAuthClientByID(unavailClient)
	if err != nil {
		t.Fatal(err)
	}
	client.ClientSecretHash = crypto.HashSHA256("rotated")
	if err := db.UpdateOAuthClientWithAudit(client, true, nil); err != nil {
		t.Fatal(err)
	}
	refused("a rotated secret", unavailClient, "rotated")
	client.Enabled = false
	if err := db.UpdateOAuthClientWithAudit(client, false, nil); err != nil {
		t.Fatal(err)
	}
	refused("a disabled client", unavailClient, "rotated")
}
