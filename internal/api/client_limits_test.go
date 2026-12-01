package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const limitSecret = "s3cret-for-limit-test"

func appLimitFixture(t *testing.T) (*Server, *store.Store, func(peer, path string, form url.Values, user, pass string) int) {
	t.Helper()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	t.Cleanup(cleanup)
	freeze(srv)
	uris, _ := json.Marshal([]string{covRedirect})
	for _, c := range []*store.OAuthClient{
		{ID: "drive", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(limitSecret)},
		{ID: "notes", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(limitSecret)},
		{ID: "mail", ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(limitSecret)},
		{ID: "native", ClientType: "public"},
	} {
		c.ClientName, c.RedirectURIsJSON, c.AllowedScopesJSON, c.Enabled = c.ID, string(uris), `["openid"]`, true
		if err := db.CreateOAuthClient(c, nil); err != nil {
			t.Fatal(err)
		}
		allowTestAppAccess(t, db, c.ID)
	}
	post := func(peer, path string, form url.Values, user, pass string) int {
		req := httptest.NewRequest("POST", path, nil)
		req.PostForm = form
		req.RemoteAddr = peer + ":41000"
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr.Code
	}
	return srv, db, post
}

var limitExchange = url.Values{"grant_type": {"authorization_code"}, "code": {"spent"}, "redirect_uri": {covRedirect}, "code_verifier": {covVerifier}}

// Apps on one node share its address. An authenticated confidential client is limited by
// its own client_id; a public client, a wrong secret or no secret keeps the per-IP limit.
func TestAppCallsAreLimitedByClientNotAddress(t *testing.T) {
	srv, db, post := appLimitFixture(t)
	const node = "10.42.0.7"

	// Two apps on one node: far past the old shared 30 per address, by Basic and by form.
	for i := range 100 {
		if code := post(node, "/oauth/token", limitExchange, "drive", limitSecret); code == http.StatusTooManyRequests {
			t.Fatalf("drive's token call %d met a per-address limit", i+1)
		}
		form := url.Values{"client_id": {"notes"}, "client_secret": {limitSecret}, "token": {"x"}}
		if code := post(node, "/oauth/revoke", form, "", ""); code == http.StatusTooManyRequests {
			t.Fatalf("notes' revoke %d met a per-address limit", i+1)
		}
	}
	// The app's own runaway cap holds, and only for that app.
	for range appClientBurst - 100 {
		post(node, "/oauth/token", limitExchange, "drive", limitSecret)
	}
	if code := post(node, "/oauth/token", limitExchange, "drive", limitSecret); code != http.StatusTooManyRequests {
		t.Fatalf("drive past its own cap answered %d", code)
	}
	if code := post(node, "/oauth/token", limitExchange, "notes", limitSecret); code == http.StatusTooManyRequests {
		t.Fatal("one app's cap limited another")
	}

	// A public client keeps the per-IP limit.
	public := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {"native"}, "code_verifier": {covVerifier}}
	for i := range 30 {
		if code := post(node, "/oauth/token", public, "", ""); code == http.StatusTooManyRequests {
			t.Fatalf("public call %d refused early", i+1)
		}
	}
	if code := post(node, "/oauth/token", public, "", ""); code != http.StatusTooManyRequests {
		t.Fatalf("a public client skipped the per-IP limit: %d", code)
	}
	// So does a guessed secret, and invented client IDs, at another address.
	const other = "10.42.0.8"
	for range 30 {
		post(other, "/oauth/token", limitExchange, "drive", "guess")
	}
	if code := post(other, "/oauth/token", limitExchange, "drive", "guess"); code != http.StatusTooManyRequests {
		t.Fatalf("a wrong secret skipped the per-IP limit: %d", code)
	}

	// Userinfo with a confidential client's access token is the app's call too.
	cookie := newSession(t, db, newUser(t, db, "user"), time.Now().UTC().Add(time.Hour))
	code, err := srv.oauthEngine.CreateAuthorizationCode("notes", sessionIDFor(t, db, cookie), covRedirect, "openid", covChallenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.oauthEngine.ExchangeAuthorizationCode(code, "notes", limitSecret, covRedirect, covVerifier)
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
		req.SetBasicAuth("notes", limitSecret)
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("suite call %d: %d %s", i+1, rr.Code, rr.Body)
		}
	}
}

// Nothing another caller at the address does stops a healthy app reaching its own
// bucket: not public traffic spending the per-IP bucket, not another app's stale secret,
// not invented client IDs. A stale secret slows only its own app.
func TestOneAppsFailuresDoNotThrottleAnother(t *testing.T) {
	srv, _, post := appLimitFixture(t)
	const node = "10.42.0.20"
	// Each app has authenticated here once.
	for _, app := range []string{"notes", "mail"} {
		if code := post(node, "/oauth/token", limitExchange, app, limitSecret); code == http.StatusTooManyRequests {
			t.Fatal(app, code)
		}
	}
	public := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {"native"}, "code_verifier": {covVerifier}}
	for range 40 {
		post(node, "/oauth/token", public, "", "")
	}
	for i := range appAuthFailBurst + 10 {
		post(node, "/oauth/token", limitExchange, "notes", "stale")
		post(node, "/oauth/token", limitExchange, fmt.Sprint("invented-", i), "guess")
	}
	for _, path := range []string{"/oauth/token", "/api/suite/apps"} {
		var code int
		if path == "/oauth/token" {
			code = post(node, path, limitExchange, "mail", limitSecret)
		} else {
			req := httptest.NewRequest("GET", path, nil)
			req.RemoteAddr = node + ":41000"
			req.SetBasicAuth("mail", limitSecret)
			rr := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(rr, req)
			code = rr.Code
		}
		if code == http.StatusTooManyRequests {
			t.Fatalf("%s: a healthy app was throttled by others at its address", path)
		}
	}
	if code := post(node, "/oauth/token", limitExchange, "notes", limitSecret); code != http.StatusTooManyRequests {
		t.Fatalf("an app past its own failure budget, on a spent address, answered %d", code)
	}
}
