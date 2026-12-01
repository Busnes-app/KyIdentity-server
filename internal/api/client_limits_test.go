package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Apps on one node share its address. An authenticated confidential client is limited by
// its own client_id; a public client, a wrong secret or no secret keeps the per-IP limit.
func TestAppCallsAreLimitedByClientNotAddress(t *testing.T) {
	srv, db, _, _, oe, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	const secret = "s3cret-for-limit-test"
	uris, _ := json.Marshal([]string{covRedirect})
	for _, c := range []*store.OAuthClient{
		{ID: "drive", ClientName: "Drive", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(secret), RedirectURIsJSON: string(uris), AllowedScopesJSON: `["openid"]`, Enabled: true},
		{ID: "notes", ClientName: "Notes", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(secret), RedirectURIsJSON: string(uris), AllowedScopesJSON: `["openid"]`, Enabled: true},
		{ID: "native", ClientName: "Native", ClientType: "public", RedirectURIsJSON: string(uris), AllowedScopesJSON: `["openid"]`, Enabled: true},
	} {
		if err := db.CreateOAuthClient(c, nil); err != nil {
			t.Fatal(err)
		}
		allowTestAppAccess(t, db, c.ID)
	}
	const node = "10.42.0.7"
	post := func(path string, form url.Values, user, pass string) int {
		req := httptest.NewRequest("POST", path, nil)
		req.PostForm = form
		req.RemoteAddr = node + ":41000"
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr.Code
	}
	exchange := url.Values{"grant_type": {"authorization_code"}, "code": {"spent"}, "redirect_uri": {covRedirect}, "code_verifier": {covVerifier}}

	// Two apps on one node: far past the old shared 30 per address, by Basic and by form.
	for i := range 100 {
		if code := post("/oauth/token", exchange, "drive", secret); code == http.StatusTooManyRequests {
			t.Fatalf("drive's token call %d met a per-address limit", i+1)
		}
		form := url.Values{"client_id": {"notes"}, "client_secret": {secret}, "token": {"x"}}
		if code := post("/oauth/revoke", form, "", ""); code == http.StatusTooManyRequests {
			t.Fatalf("notes' revoke %d met a per-address limit", i+1)
		}
	}
	// The app's own runaway cap holds.
	for range appClientBurst - 100 {
		post("/oauth/token", exchange, "drive", secret)
	}
	if code := post("/oauth/token", exchange, "drive", secret); code != http.StatusTooManyRequests {
		t.Fatalf("drive past its own cap answered %d", code)
	}
	if code := post("/oauth/token", exchange, "notes", secret); code == http.StatusTooManyRequests {
		t.Fatal("one app's cap limited another")
	}

	// The node's address still has its whole per-IP bucket for everything else: a public
	// client is limited there, and so is a guessed secret.
	public := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {"native"}, "code_verifier": {covVerifier}}
	for i := range 30 {
		if code := post("/oauth/token", public, "", ""); code == http.StatusTooManyRequests {
			t.Fatalf("public call %d refused early", i+1)
		}
	}
	if code := post("/oauth/token", public, "", ""); code != http.StatusTooManyRequests {
		t.Fatalf("a public client skipped the per-IP limit: %d", code)
	}
	other := "10.42.0.8"
	guess := func() int {
		req := httptest.NewRequest("POST", "/oauth/token", nil)
		req.PostForm = exchange
		req.RemoteAddr = other + ":41000"
		req.SetBasicAuth("drive", "guess")
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr.Code
	}
	for range 30 {
		guess()
	}
	if code := guess(); code != http.StatusTooManyRequests {
		t.Fatalf("a wrong secret skipped the per-IP limit: %d", code)
	}

	// Userinfo with a confidential client's access token is the app's call too.
	cookie := newSession(t, db, newUser(t, db, "user"), time.Now().UTC().Add(time.Hour))
	code, err := oe.CreateAuthorizationCode("notes", sessionIDFor(t, db, cookie), covRedirect, "openid", covChallenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := oe.ExchangeAuthorizationCode(code, "notes", secret, covRedirect, covVerifier)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		req := httptest.NewRequest("GET", "/oauth/userinfo", nil)
		req.RemoteAddr = "10.42.0.9:41000"
		req.Header.Set("Authorization", "Bearer "+resp.AccessToken)
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("userinfo %d: %d %s", i+1, rr.Code, rr.Body)
		}
	}
	// And the suite API, past the old 120 per address.
	for i := range 150 {
		req := httptest.NewRequest("GET", "/api/suite/apps", nil)
		req.RemoteAddr = "10.42.0.10:41000"
		req.SetBasicAuth("notes", secret)
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("suite call %d: %d %s", i+1, rr.Code, rr.Body)
		}
	}
}
