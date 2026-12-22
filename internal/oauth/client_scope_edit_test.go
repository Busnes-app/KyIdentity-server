package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const scopeEditVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// code issues an authorization code for scope without exchanging it.
func (f *refreshFixture) code(scope string) string {
	f.t.Helper()
	h := sha256.Sum256([]byte(scopeEditVerifier))
	code, err := f.e.CreateAuthorizationCodeWithNonce(f.client.ID, f.session, "https://app.example/cb", scope, base64.RawURLEncoding.EncodeToString(h[:]), "S256", "n-0")
	if err != nil {
		f.t.Fatal(err)
	}
	return code
}

func (f *refreshFixture) redeem(code string) (*TokenResponse, error) {
	return f.e.ExchangeAuthorizationCode(code, f.client.ID, f.secret, "https://app.example/cb", scopeEditVerifier)
}

// granted is the scope /oauth/authorize would put on a code for requested.
func (f *refreshFixture) granted(requested string) string {
	f.t.Helper()
	scope, err := f.e.GrantedScope(f.client.ID, requested)
	if err != nil {
		f.t.Fatal(err)
	}
	return scope
}

// setScopes edits the client's allowed scopes through db, as the admin edit does.
func (f *refreshFixture) setScopes(db *store.Store, scopesJSON string) {
	f.t.Helper()
	c, err := db.GetOAuthClientByID(f.client.ID)
	if err != nil || c == nil {
		f.t.Fatalf("load client: %v", err)
	}
	c.AllowedScopesJSON = scopesJSON
	if err := db.UpdateOAuthClient(c); err != nil {
		f.t.Fatal(err)
	}
}

// secondHandle opens another store on the fixture's database, as a second replica would.
func (f *refreshFixture) secondHandle() *store.Store {
	f.t.Helper()
	db, err := store.NewTest(f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestClientScopeEditEndsExistingGrants(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	held := f.login("openid profile email")
	unused := f.code("openid profile email")
	narrowUnused := f.code("openid profile")

	f.setScopes(f.db, `["openid","profile"]`)

	if _, err := f.e.GetUserinfo(held.AccessToken); err == nil {
		t.Fatal("an access token issued with a removed scope still reads")
	}
	if _, err := f.redeem(unused); err == nil {
		t.Fatal("a code issued with a removed scope was exchanged")
	}
	if _, err := f.redeem(narrowUnused); err == nil {
		t.Fatal("an unused code survived the scope removal")
	}
	if _, err := f.refresh(held.RefreshToken); err == nil {
		t.Fatal("a refresh family survived the scope removal")
	}
	if _, _, err := f.e.ExchangeRefreshToken(held.RefreshToken, f.client.ID, f.secret, "openid"); err == nil {
		t.Fatal("a refresh asking for fewer scopes revived the family")
	}

	// A new sign-in gets only what is still allowed, and refreshes normally.
	fresh := f.login(f.granted("openid profile email"))
	if fresh.Scope != "openid profile" {
		t.Fatalf("new grant scope %q", fresh.Scope)
	}
	if _, err := f.refresh(fresh.RefreshToken); err != nil {
		t.Fatalf("refresh after the edit: %v", err)
	}
}

func TestClientScopeEditKeepsGrantsWhenNoScopeIsLost(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]struct{ before, after string }{
		"reordered":  {`["openid","profile","email"]`, `["email","openid","profile"]`},
		"duplicated": {`["openid","profile","email"]`, `["openid","profile","email","email","openid"]`},
		"added":      {`["openid","profile"]`, `["openid","profile","email"]`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRefreshFixture(t)
			f.setScopes(f.db, edit.before)
			held := f.login(f.granted("openid profile email"))
			unused := f.code("openid profile")

			f.setScopes(f.db, edit.after)

			if _, err := f.e.GetUserinfo(held.AccessToken); err != nil {
				t.Fatalf("access token revoked: %v", err)
			}
			if _, err := f.redeem(unused); err != nil {
				t.Fatalf("unused code refused: %v", err)
			}
			next, err := f.refresh(held.RefreshToken)
			if err != nil {
				t.Fatalf("refresh refused: %v", err)
			}
			if _, _, err := f.e.ExchangeRefreshToken(next.RefreshToken, f.client.ID, f.secret, "openid"); err != nil {
				t.Fatalf("narrowed refresh refused: %v", err)
			}
		})
	}
}

func TestClientScopeEditRefusesASpentCodesToken(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	other := f.secondHandle()
	register := func(scope string) error {
		code := f.code(scope)
		ac, err := f.db.GetValidAuthorizationCode(crypto.HashSHA256(code))
		if err != nil || ac == nil {
			t.Fatalf("load code: %v", err)
		}
		if spent, err := f.db.ConsumeAuthorizationCode(ac.ID); err != nil || !spent {
			t.Fatalf("spend code: %v %v", spent, err)
		}
		// The exchange spent its code and read the grant; the edit lands before it writes.
		f.setScopes(other, `["openid","profile"]`)
		defer f.setScopes(other, `["openid","profile","email"]`)
		return f.db.RecordIssuedTokenWithRefresh(&store.IssuedToken{AuthorizationCodeID: ac.ID, JTI: uuid.NewString(), UserID: f.user.ID, ClientID: f.client.ID,
			ExpiresAt: time.Now().UTC().Add(AccessTokenTTL), SessionID: f.session,
			ClientAuth: store.ClientAuthBinding{Checked: true, ClientType: "confidential", ClientSecretHash: crypto.HashSHA256(f.secret), RedirectURI: "https://app.example/cb", Scope: ac.Scope}}, nil, "")
	}
	if err := register("openid profile email"); !errors.Is(err, store.ErrScopeNotAllowed) || !errors.Is(err, store.ErrAppAccessDenied) {
		t.Fatalf("token with a removed scope: %v", err)
	}
	if err := register("openid profile"); err != nil {
		t.Fatalf("token within the remaining scopes: %v", err)
	}
}

// The edit and a refresh run at once on two store handles. Whichever commits first, no
// token carrying the removed scope is left usable.
func TestClientScopeEditRacesRefresh(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	other := f.secondHandle()
	for round := range 8 {
		f.setScopes(f.db, `["openid","profile","email"]`)
		held := f.login("openid profile email")
		var (
			wg        sync.WaitGroup
			start     = make(chan struct{})
			refreshed *TokenResponse
			refreshEr error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			refreshed, refreshEr = f.refresh(held.RefreshToken)
		}()
		go func() {
			defer wg.Done()
			<-start
			c, err := other.GetOAuthClientByID(f.client.ID)
			if err == nil {
				c.AllowedScopesJSON = `["openid","profile"]`
				err = other.UpdateOAuthClient(c)
			}
			if err != nil {
				t.Errorf("round %d edit: %v", round, err)
			}
		}()
		close(start)
		wg.Wait()
		if t.Failed() {
			return
		}
		if _, err := f.e.GetUserinfo(held.AccessToken); err == nil {
			t.Fatalf("round %d: the original access token still reads", round)
		}
		if refreshEr == nil {
			if _, err := f.e.GetUserinfo(refreshed.AccessToken); err == nil {
				t.Fatalf("round %d: the refreshed access token still reads", round)
			}
			if _, err := f.refresh(refreshed.RefreshToken); err == nil {
				t.Fatalf("round %d: the refreshed family still rotates", round)
			}
		}
	}
}

// Device sign-on and a scope removal, in each order and at once on two store handles. No
// token carrying the removed scope is left usable.
func TestClientScopeEditRacesDeviceSignOn(t *testing.T) {
	t.Parallel()
	f := newSignOnFixture(t)
	other, err := store.NewTest(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	setScopes := func(db *store.Store, scopesJSON string) {
		t.Helper()
		c, err := db.GetOAuthClientByID(f.client.ID)
		if err != nil || c == nil {
			t.Fatalf("load client: %v", err)
		}
		c.AllowedScopesJSON = scopesJSON
		if err := db.UpdateOAuthClient(c); err != nil {
			t.Fatal(err)
		}
	}
	signOn := func() (*TokenResponse, error) {
		compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
		resp, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test")
		return resp, err
	}
	// usable fails the test if a token that still works carries the removed scope.
	usable := func(what string, resp *TokenResponse) {
		t.Helper()
		if resp == nil {
			return
		}
		if _, err := f.engine.GetUserinfo(resp.AccessToken); err == nil && hasScope(resp.Scope, "email") {
			t.Fatalf("%s: a token with the removed scope still reads (scope %q)", what, resp.Scope)
		}
	}
	all, narrow := `["openid","profile","email"]`, `["openid","profile"]`

	// Removal first: sign-on is granted only what is left.
	setScopes(other, narrow)
	resp, err := signOn()
	if err != nil || hasScope(resp.Scope, "email") {
		t.Fatalf("sign-on after the removal: %v %+v", err, resp)
	}
	// Sign-on first: the removal revokes its token.
	setScopes(f.db, all)
	resp, err = signOn()
	if err != nil || !hasScope(resp.Scope, "email") {
		t.Fatalf("sign-on before the removal: %v %+v", err, resp)
	}
	setScopes(other, narrow)
	usable("sign-on before the removal", resp)
	// The removal lands after sign-on read its scope and before it registers the token.
	setScopes(f.db, all)
	sess := oauthSession(t, f.db, f.user.ID)
	setScopes(other, narrow)
	err = f.db.RecordIssuedToken(&store.IssuedToken{JTI: uuid.NewString(), UserID: f.user.ID, ClientID: f.client.ID, ExpiresAt: time.Now().UTC().Add(AccessTokenTTL),
		SessionID: sess, ClientAuth: store.ClientAuthBinding{Scope: "openid profile email"}})
	if !errors.Is(err, store.ErrScopeNotAllowed) {
		t.Fatalf("registering a token with a scope removed after it was read: %v", err)
	}
	// At once, several rounds.
	for round := range 8 {
		setScopes(f.db, all)
		var (
			wg    sync.WaitGroup
			start = make(chan struct{})
			got   *TokenResponse
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			got, _ = signOn()
		}()
		go func() {
			defer wg.Done()
			<-start
			c, err := other.GetOAuthClientByID(f.client.ID)
			if err == nil {
				c.AllowedScopesJSON = narrow
				err = other.UpdateOAuthClient(c)
			}
			if err != nil {
				t.Errorf("round %d edit: %v", round, err)
			}
		}()
		close(start)
		wg.Wait()
		if t.Failed() {
			return
		}
		usable("round "+strconv.Itoa(round), got)
	}
}

// A stored scope list that is empty, null or not a JSON list allows nothing: saving one
// ends the grants made under the old list, no new token is registered against it, and a
// later edit back to a real list neither fails nor revives anything.
func TestClientScopeListsThatAllowNothing(t *testing.T) {
	t.Parallel()
	for name, stored := range map[string]string{"empty list": `[]`, "null": `null`, "empty text": ``, "not JSON": `openid profile`, "object": `{"openid":true}`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRefreshFixture(t)
			f.setScopes(f.db, `["openid","profile"]`)
			held := f.login("openid profile")

			f.setScopes(f.db, stored)

			if _, err := f.e.GetUserinfo(held.AccessToken); err == nil {
				t.Fatal("an access token outlived a list that allows nothing")
			}
			if _, err := f.refresh(held.RefreshToken); err == nil {
				t.Fatal("a refresh family outlived a list that allows nothing")
			}
			err := f.db.RecordIssuedToken(&store.IssuedToken{JTI: uuid.NewString(), UserID: f.user.ID, ClientID: f.client.ID,
				ExpiresAt: time.Now().UTC().Add(AccessTokenTTL), SessionID: f.session, ClientAuth: store.ClientAuthBinding{Scope: "openid"}})
			if !errors.Is(err, store.ErrScopeNotAllowed) {
				t.Fatalf("token registered against %q: %v", stored, err)
			}

			f.setScopes(f.db, `["openid","profile"]`)
			if _, err := f.e.GetUserinfo(held.AccessToken); err == nil {
				t.Fatal("restoring the list revived a revoked token")
			}
			if fresh := f.login("openid profile"); fresh.Scope != "openid profile" {
				t.Fatalf("new grant after restoring the list: %q", fresh.Scope)
			}
		})
	}
}
