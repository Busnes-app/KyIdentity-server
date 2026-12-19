package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The refresh grant through the real token route: rotation, generic refusal, the reuse
// audit row and discovery.
func TestRefreshGrantViaHTTP(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kynotes", ClientName: "KyNotes", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256("s3cret"),
		RedirectURIsJSON: `["https://notes.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, "kynotes")
	rows, _, _ := db.ListAppRecords("kynotes", 10, 0)
	if err := db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "reuse", Factor: "password", RefreshIdle: 3600, RefreshLifetime: 86400}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"kynotes"}, "redirect_uri": {"https://notes.example/cb"}, "response_type": {"code"}, "scope": {"openid"},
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
	token := func(form url.Values) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("kynotes", "s3cret")
		r := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(r, req)
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("token response cacheable: %q", r.Header().Get("Cache-Control"))
		}
		var body map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &body)
		return r.Code, body
	}
	status, first := token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://notes.example/cb"}, "code_verifier": {verifier}})
	rt, _ := first["refresh_token"].(string)
	if status != 200 || rt == "" {
		t.Fatalf("code exchange: %d %v", status, first)
	}
	status, second := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if status != 200 || second["refresh_token"] == rt || second["id_token"] == nil {
		t.Fatalf("refresh: %d %v", status, second)
	}
	status, replay := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if status != 400 || replay["error"] != "invalid_grant" || replay["error_description"] != "The refresh token or client credentials are invalid" {
		t.Fatalf("replay: %d %v", status, replay)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var audited int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='oauth.refresh_reuse' AND actor_id=?`, u.ID).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("reuse audit rows: %d %v", audited, err)
	}

	r = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(r, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	if !strings.Contains(r.Body.String(), `"grant_types_supported":["authorization_code","refresh_token",`) {
		t.Fatalf("discovery: %s", r.Body.String())
	}
}

// postToken posts a token request as clientID through the real route. It does not touch
// t, so racing goroutines may call it.
func postToken(srv *Server, clientID, secret string, form url.Values) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	r := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(r, req)
	var body map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &body)
	return r.Code, body
}

// Two replicas of KyDrive refresh the same token at once (docs/refresh-tokens-and-reauth.md,
// Concurrent refreshes and sign in again). One rotates; the other is reuse, revokes the
// family and gets 400 invalid_grant. From then on both tokens get that same answer, the
// winner's new access token is dead, and repeated presentations mint nothing.
func TestConcurrentRefreshRevokesTheFamilyViaHTTP(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	const client, secret, cb = "kydrive", "s3cret", "https://drive.example/cb"
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: client, ClientName: "KyDrive", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(secret),
		RedirectURIsJSON: `["` + cb + `"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, client)
	rows, _, _ := db.ListAppRecords(client, 10, 0)
	if err := db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "reuse", Factor: "password", RefreshIdle: 3600, RefreshLifetime: 86400}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {client}, "redirect_uri": {cb}, "response_type": {"code"}, "scope": {"openid"},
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
	status, first := postToken(srv, client, secret, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cb}, "code_verifier": {verifier}})
	stale, _ := first["refresh_token"].(string)
	if status != 200 || stale == "" {
		t.Fatalf("code exchange: %d %v", status, first)
	}

	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {stale}}
	type answer struct {
		status int
		body   map[string]any
	}
	answers := make([]answer, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range answers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			answers[i].status, answers[i].body = postToken(srv, client, secret, refresh)
		}()
	}
	close(start)
	wg.Wait()

	signInAgain := func(what string, a answer) {
		t.Helper()
		if a.status != http.StatusBadRequest || a.body["error"] != "invalid_grant" || a.body["access_token"] != nil || a.body["refresh_token"] != nil {
			t.Fatalf("%s: %d %v, want 400 invalid_grant and no tokens", what, a.status, a.body)
		}
	}
	var won answer
	switch {
	case answers[0].status == 200:
		won = answers[0]
		signInAgain("the racing refresh that lost", answers[1])
	case answers[1].status == 200:
		won = answers[1]
		signInAgain("the racing refresh that lost", answers[0])
	default:
		t.Fatalf("neither racing refresh rotated: %v", answers)
	}
	rotated, _ := won.body["refresh_token"].(string)
	access, _ := won.body["access_token"].(string)
	if rotated == "" || rotated == stale || access == "" {
		t.Fatalf("winner's answer: %v", won.body)
	}

	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := raw.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The loser took the reuse path, which revoked the family, not a transient refusal.
	if n := count(`SELECT COUNT(*) FROM audit_events WHERE action='oauth.refresh_reuse' AND actor_id=?`, u.ID); n != 1 {
		t.Fatalf("reuse audit rows after the race: %d, want 1", n)
	}
	if n := count(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=? AND client_id=? AND revoked_at IS NULL`, u.ID, client); n != 0 {
		t.Fatalf("%d of KyDrive's tokens survived the reuse", n)
	}

	// The winner's new access token is revoked with the family.
	ui := httptest.NewRequest("GET", "/oauth/userinfo", nil)
	ui.Header.Set("Authorization", "Bearer "+access)
	r = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(r, ui)
	if r.Code != http.StatusUnauthorized {
		t.Fatalf("winner's access token after the family ended: %d", r.Code)
	}

	// Either token, presented again and again, gets the same answer and mints nothing.
	issued := count(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=?`, u.ID)
	spendable := count(`SELECT COUNT(*) FROM refresh_tokens`)
	for range 3 {
		for _, tok := range []string{stale, rotated} {
			status, body := postToken(srv, client, secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}})
			signInAgain("a refresh after the family ended", answer{status, body})
		}
	}
	if n := count(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=?`, u.ID); n != issued {
		t.Fatalf("issued tokens %d -> %d after the family ended", issued, n)
	}
	if n := count(`SELECT COUNT(*) FROM refresh_tokens`); n != spendable {
		t.Fatalf("refresh tokens %d -> %d after the family ended", spendable, n)
	}
	if n := count(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=? AND client_id=? AND revoked_at IS NULL`, u.ID, client); n != 0 {
		t.Fatalf("%d of KyDrive's tokens came back", n)
	}
}
