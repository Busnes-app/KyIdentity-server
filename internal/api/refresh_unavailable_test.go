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
	"sync"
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
	status, body := postToken(srv, unavailClient, unavailSecret, unavailCode(t, srv, cookie))
	rt, _ := body["refresh_token"].(string)
	if status != 200 || rt == "" {
		t.Fatalf("code exchange: %d %v", status, body)
	}
	return rt
}

// unavailCode is the exchange request of a new authorization code for the session cookie.
func unavailCode(t *testing.T, srv *Server, cookie string) url.Values {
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
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {unavailCallback}, "code_verifier": {verifier}}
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

// databaseOutage lets the database answer nobody until the returned function is called: on
// PostgreSQL about these tables, on SQLite no write.
func databaseOutage(t *testing.T, srv *Server, tables string) (release func()) {
	t.Helper()
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	end := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if store.OnPostgresTest() {
		tx, err := raw.Begin()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := tx.Exec(`LOCK TABLE ` + tables + ` IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		return func() { t.Helper(); end(tx.Rollback()) }
	}
	conn, err := raw.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.ExecContext(t.Context(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		_, err := conn.ExecContext(t.Context(), `ROLLBACK`)
		end(err)
	}
}

// While the database doesn't answer, the code exchange, userinfo and revocation answer 503
// with Retry-After too, never the refusal that makes an app end a session that is fine. The
// same requests then succeed.
func TestOAuthOutageIsNotARefusal(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	cookie := newSession(t, db, newUser(t, db, "user"), time.Now().UTC().Add(time.Hour))
	unavailRefreshClient(t, db)
	status, first := postToken(srv, unavailClient, unavailSecret, unavailCode(t, srv, cookie))
	token, _ := first["access_token"].(string)
	if status != http.StatusOK || token == "" {
		t.Fatalf("code exchange: %d %v", status, first)
	}
	form := func(path string, v url.Values) func() *http.Request {
		return func() *http.Request {
			req := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(unavailClient, unavailSecret)
			return req
		}
	}
	calls := map[string]func() *http.Request{
		"exchange": form("/oauth/token", unavailCode(t, srv, cookie)),
		"revoke":   form("/oauth/revoke", url.Values{"token": {token}}),
		"userinfo": func() *http.Request {
			req := httptest.NewRequest("GET", "/oauth/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			return req
		},
	}
	send := func(name string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, calls[name]())
		return w
	}
	// SQLite's writer lock holds only writes back, so userinfo is checked on PostgreSQL.
	blocked := []string{"exchange", "revoke"}
	if store.OnPostgresTest() {
		blocked = append(blocked, "userinfo")
	}
	release := databaseOutage(t, srv, "issued_tokens, authorization_codes")
	var asked sync.WaitGroup
	for _, name := range blocked {
		asked.Go(func() {
			w := send(name)
			var body map[string]string
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if w.Code != http.StatusServiceUnavailable || body["error"] != "temporarily_unavailable" || w.Header().Get("Retry-After") != "5" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("%s during an outage: %d %v %s", name, w.Code, w.Header(), w.Body)
			}
		})
	}
	asked.Wait()
	release()
	for _, name := range []string{"userinfo", "exchange", "revoke"} {
		if w := send(name); w.Code != http.StatusOK {
			t.Errorf("%s after the outage: %d %s", name, w.Code, w.Body)
		}
	}
	if w := send("userinfo"); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("a revoked token: %d %s", w.Code, w.Body)
	}
}
