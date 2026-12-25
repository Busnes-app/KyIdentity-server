package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/tenancy-golden from this build")

// Values that differ on every run: when a token was signed and its IDs, the login's sid,
// the test key's kid, and the device assertion's iat (its auth_time).
var goldenVolatile = regexp.MustCompile(`"(jti|iat|exp|sid|kid|auth_time)":("[^"]*"|[0-9]+)`)

// goldenJWT is a token's header and payload as signed, with the volatile values masked.
func goldenJWT(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	var out []string
	for _, p := range parts[:2] {
		raw, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, goldenVolatile.ReplaceAllString(string(raw), `"$1":"*"`))
	}
	return strings.Join(out, "\n") + "\n"
}

// tenancyTokens issues every token kind KyIdentity signs for one user of org: the code
// flow's access and ID tokens and UserInfo, the device sign-on's access and ID tokens,
// and a back-channel logout token through the delivery worker.
func tenancyTokens(t *testing.T, e *Engine, db *store.Store, org *store.OrgStore) map[string]string {
	t.Helper()
	return tenancyTokensFor(t, e, db, org, "golden-app", "", "openid profile email")
}

// tenancyTokensFor is tenancyTokens for another client, scope and mailbox address (none if "").
func tenancyTokensFor(t *testing.T, e *Engine, db *store.Store, org *store.OrgStore, clientID, mailbox, scope string) map[string]string {
	t.Helper()
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	user := &store.User{ID: "golden-user", Username: "golden", DisplayName: "Golden", Email: "golden@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := org.CreateUser(user); err != nil {
		t.Fatal(err)
	}
	if mailbox != "" {
		if _, _, err := org.SetMailboxAddress(user.ID, mailbox, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	client := testClient(t, db, clientID, "public", []string{"https://golden.example/cb"}, strings.Fields(scope))
	if org.ID().String() != store.DefaultOrgID {
		apps, _, err := db.ListAppRecords(client.ID, 1, 0)
		if err != nil || len(apps) != 1 {
			t.Fatal(apps, err)
		}
		if err := store.EnableOrgAppForTest(db, org.ID(), apps[0].ID, "{}"); err != nil {
			t.Fatal(err)
		}
	}
	out := map[string]string{}

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sess := &store.Session{ID: uuid.NewString(), UserID: user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
	if err := db.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	verifier, challenge := pkcePair()
	code, err := e.CreateAuthorizationCode(client.ID, sess.ID, "https://golden.example/cb", scope, challenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.ExchangeAuthorizationCode(code, client.ID, "", "https://golden.example/cb", verifier)
	if err != nil {
		t.Fatal(err)
	}
	out["code_access"], out["code_id"] = goldenJWT(t, resp.AccessToken), goldenJWT(t, resp.IDToken)
	info, err := e.GetUserinfo(resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(info)
	out["userinfo"] = string(raw) + "\n"

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err := db.UpsertNativeDevice(&store.NativeDevice{ID: "golden-dev", UserID: user.ID, DeviceName: "phone", DeviceIdentifier: "golden-ident",
		PublicKey: base64.StdEncoding.EncodeToString(spki), IsMFAApprover: true, CanSignOn: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	assertion := signDeviceAssertionForTest(t, priv, testHeader("golden-dev"), map[string]any{
		"iss": "device:golden-dev", "sub": user.ID, "aud": e.issuerURL + "/oauth/token", "client_id": client.ID,
		"origin": "https://golden.example", "iat": now, "exp": now + 120, "jti": uuid.NewString()})
	dresp, _, err := e.ExchangeDeviceAssertion(assertion, client.ID, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	out["device_access"], out["device_id"] = goldenJWT(t, dresp.AccessToken), goldenJWT(t, dresp.IDToken)

	tokens := make(chan string, 1)
	rcv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		tokens <- r.PostForm.Get("logout_token")
	}))
	defer rcv.Close()
	client.BackchannelLogoutURI = rcv.URL + "/logout"
	if err := db.UpdateOAuthClient(client); err != nil {
		t.Fatal(err)
	}
	if err := org.RevokeSession(user.ID, sess.ID, nil); err != nil {
		t.Fatal(err)
	}
	if did, err := e.DeliverPendingLogout(context.Background()); err != nil || !did {
		t.Fatalf("deliver: %v %v", did, err)
	}
	out["logout"] = goldenJWT(t, <-tokens)
	return out
}

// A single-tenant install signs exactly what it signed before tenancy: every token,
// UserInfo and the logout token match master's, apart from the volatile values.
func TestSingleTenantTokensAreUnchanged(t *testing.T) {
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	got := tenancyTokens(t, e, db, db.DefaultOrg())
	discovery, _ := json.Marshal(e.GetOIDCConfiguration())
	got["discovery"] = string(discovery) + "\n"
	for name, text := range got {
		path := filepath.Join("testdata", "tenancy-golden", name+".txt")
		if *updateGolden {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if text != string(want) {
			t.Errorf("%s changed:\n got %s\nwant %s", name, text, want)
		}
	}
}

var orgClaim = regexp.MustCompile(`"org_id":"([^"]*)",`)

// plainUsername gives the golden user's username back where text has the one that apps are told.
func plainUsername(text, told string) string {
	return strings.ReplaceAll(text, `username":"`+told+`"`, `username":"golden"`)
}

// In multi-tenant mode every token, UserInfo and the logout token carry the user's org as
// org_id, read from the user row, a customer's member without a mailbox address has a username
// made from the ID, and nothing else changes; discovery lists the claim.
func TestMultiTenantTokensCarryTheOrg(t *testing.T) {
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	e.SetMultiTenant(true)
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range tenancyTokens(t, e, db, db.Org(org)) {
		found := orgClaim.FindAllStringSubmatch(text, -1)
		if len(found) != 1 || found[0][1] != org.String() {
			t.Errorf("%s: org_id %v, want once %s: %s", name, found, org, text)
		}
		want, err := os.ReadFile(filepath.Join("testdata", "tenancy-golden", name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		if got := plainUsername(orgClaim.ReplaceAllString(text, ""), "member-golden-u"); got != string(want) {
			t.Errorf("%s: more than org_id and the username changed:\n got %s\nwant %s", name, got, want)
		}
	}
	if supported := e.GetOIDCConfiguration().ClaimsSupported; !slices.Contains(supported, "org_id") || !slices.Contains(supported, "mailbox_address") {
		t.Fatalf("claims_supported %v", supported)
	}
}

var mailboxClaim = regexp.MustCompile(`"mailbox_address":"([^"]*)",`)

// The hosted Calendar's ID tokens, from a browser and from a phone, name the member's mailbox
// address beside the unchanged sign-in email. Nothing else carries it: no access token,
// UserInfo or logout token, no other app, no sign-in without the email scope, no
// single-tenant token, and nothing for a member who has none. The username is the mailbox
// address in every multi-tenant app.
func TestCalendarIDTokensNameTheMailbox(t *testing.T) {
	const address, all = "golden@mail.example", "openid profile email"
	for name, c := range map[string]struct {
		client, mailbox, scope string
		single, want           bool
		username               string
	}{
		"Calendar":                 {client: "kycalendar", mailbox: address, scope: all, want: true, username: address},
		"no mailbox yet":           {client: "kycalendar", scope: all, username: "member-golden-u"},
		"another app":              {client: "kydrive", mailbox: address, scope: all, username: address},
		"without the email scope":  {client: "kycalendar", mailbox: address, scope: "openid profile", username: address},
		"not a multi-tenant token": {client: "kycalendar", mailbox: address, scope: all, single: true, username: "golden"},
	} {
		t.Run(name, func(t *testing.T) {
			e, db, cleanup := setupTestOAuthEngine(t)
			defer cleanup()
			e.SetMultiTenant(!c.single)
			if _, _, err := db.SetSuiteEmailDomains([]string{"mail.example"}, nil); err != nil {
				t.Fatal(err)
			}
			org, err := store.CreateOrgForTest(db, "customer")
			if err != nil {
				t.Fatal(err)
			}
			for kind, text := range tenancyTokensFor(t, e, db, db.Org(org), c.client, c.mailbox, c.scope) {
				if n := strings.Count(text, `username":"`+c.username+`"`); n != 2 && (kind == "userinfo" || strings.HasSuffix(kind, "_id")) {
					t.Errorf("%s: the username isn't %s: %s", kind, c.username, text)
				}
				text = plainUsername(text, c.username)
				found := mailboxClaim.FindAllStringSubmatch(text, -1)
				if !c.want || !strings.HasSuffix(kind, "_id") {
					if strings.Contains(text, "mailbox_address") || strings.Contains(text, address) {
						t.Errorf("%s names the mailbox: %s", kind, text)
					}
				} else if len(found) != 1 || found[0][1] != address {
					t.Errorf("%s: mailbox_address %v, want %s: %s", kind, found, address, text)
				}
				if c.scope != all {
					continue
				}
				want, err := os.ReadFile(filepath.Join("testdata", "tenancy-golden", kind+".txt"))
				if err != nil {
					t.Fatal(err)
				}
				got := orgClaim.ReplaceAllString(mailboxClaim.ReplaceAllString(text, ""), "")
				if got = strings.ReplaceAll(got, `"`+c.client+`"`, `"golden-app"`); got != string(want) {
					t.Errorf("%s: more than org_id, mailbox_address and the username changed:\n got %s\nwant %s", kind, got, want)
				}
			}
		})
	}
}

var exportClaim = regexp.MustCompile(`"export_only":true,`)

// An export-only session (a member after the holder's Delete everything) signs tokens with
// export_only and nothing else changed, its scope is cut to openid email profile, and the
// member's device sign-on is refused; the claim is listed in discovery.
func TestExportOnlyTokensCarryTheClaim(t *testing.T) {
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	e.SetMultiTenant(true)
	orgID, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	org := db.Org(orgID)
	holder := &store.User{ID: "golden-holder", Username: "holder", DisplayName: "Holder", Email: "holder@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	user := &store.User{ID: "golden-user", Username: "golden", DisplayName: "Golden", Email: "golden@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	for _, u := range []*store.User{holder, user} {
		if err := org.CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetAccountHolderForTest(db, orgID, holder.ID); err != nil {
		t.Fatal(err)
	}
	client := testClient(t, db, "golden-app", "public", []string{"https://golden.example/cb"}, []string{"openid", "profile", "email", "offline_access"})
	apps, _, err := db.ListAppRecords(client.ID, 1, 0)
	if err != nil || len(apps) != 1 {
		t.Fatal(apps, err)
	}
	if err := store.EnableOrgAppForTest(db, orgID, apps[0].ID, "{}"); err != nil {
		t.Fatal(err)
	}
	// A device paired before the request.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err := db.UpsertNativeDevice(&store.NativeDevice{ID: "golden-dev", UserID: user.ID, DeviceName: "phone", DeviceIdentifier: "golden-ident",
		PublicKey: base64.StdEncoding.EncodeToString(spki), IsMFAApprover: true, CanSignOn: true}); err != nil {
		t.Fatal(err)
	}
	hs := &store.Session{ID: uuid.NewString(), UserID: holder.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := db.CreateSession(hs); err != nil {
		t.Fatal(err)
	}
	grant := uuid.NewString()
	if err := db.CreateStepUpToken(&store.StepUpToken{ID: uuid.NewString(), UserID: holder.ID, SessionID: hs.ID, TokenHash: grant,
		Operation: "POST /api/user/erase", FactorMethod: "totp", ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	if out, err := org.Erase(holder.ID, hs.ID, grant, "POST /api/user/erase", nil); err != nil || out.Deleted {
		t.Fatalf("erase: %+v %v", out, err)
	}

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sess := &store.Session{ID: uuid.NewString(), UserID: user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
	if err := db.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	verifier, challenge := pkcePair()
	code, err := e.CreateAuthorizationCode(client.ID, sess.ID, "https://golden.example/cb", "openid profile email offline_access", challenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.ExchangeAuthorizationCode(code, client.ID, "", "https://golden.example/cb", verifier)
	if err != nil {
		t.Fatal(err)
	}
	if resp.RefreshToken != "" || resp.Scope != "openid profile email" {
		t.Fatalf("export-only grant: refresh %q, scope %q", resp.RefreshToken, resp.Scope)
	}
	info, err := e.GetUserinfo(resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	// Only a route that asks for it gets the token, and is told what it is.
	if _, _, _, _, ok := e.KeyringAccessToken(resp.AccessToken); ok {
		t.Error("an export-only token passed as an ordinary one")
	}
	if sub, _, _, _, exportOnly, ok := e.ReadingAccessToken(resp.AccessToken); !ok || !exportOnly || sub != user.ID {
		t.Errorf("reading with an export-only token: %q %v %v", sub, exportOnly, ok)
	}
	raw, _ := json.Marshal(info)
	for name, text := range map[string]string{"code_access": goldenJWT(t, resp.AccessToken), "code_id": goldenJWT(t, resp.IDToken), "userinfo": string(raw) + "\n"} {
		if n := len(exportClaim.FindAllString(text, -1)); n != 1 {
			t.Errorf("%s: export_only %d times: %s", name, n, text)
		}
		want, err := os.ReadFile(filepath.Join("testdata", "tenancy-golden", name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		got := plainUsername(orgClaim.ReplaceAllString(exportClaim.ReplaceAllString(text, ""), ""), "member-golden-u")
		if got != string(want) {
			t.Errorf("%s: more than org_id, export_only and the username changed:\n got %s\nwant %s", name, got, want)
		}
	}
	now := time.Now().Unix()
	assertion := signDeviceAssertionForTest(t, priv, testHeader("golden-dev"), map[string]any{
		"iss": "device:golden-dev", "sub": user.ID, "aud": e.issuerURL + "/oauth/token", "client_id": client.ID,
		"origin": "https://golden.example", "iat": now, "exp": now + 120, "jti": uuid.NewString()})
	if _, _, err := e.ExchangeDeviceAssertion(assertion, client.ID, "127.0.0.1", "test"); err == nil {
		t.Fatal("device sign-on in an org being deleted was accepted")
	}
	if supported := e.GetOIDCConfiguration().ClaimsSupported; !slices.Contains(supported, "export_only") {
		t.Fatalf("claims_supported %v", supported)
	}
}

// KyDrive's token from an export-only sign-in lasts as long as the session, since an export
// takes longer than one access token and gets no refresh token. Everybody else's token, and
// every ID token, keeps its 15 minutes, and an age set for the sign-in still ends it. None
// outlives the session or the organisation's deletion date.
func TestExportOnlyTokenLastsThroughAnExport(t *testing.T) {
	t.Parallel()
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	for name, c := range map[string]struct {
		client  string
		left    time.Duration // of the session
		age     time.Duration // since it began
		maxAge  int           // the app's password age, signed in 5 minutes ago
		going   time.Duration // until the organisation's deletion, or paused
		active  bool
		want    time.Duration
		refresh bool
	}{
		"KyDrive":                       {client: "kydrive", left: time.Hour, want: time.Hour},
		"ten minutes into the session":  {client: "kydrive", left: 50 * time.Minute, age: 10 * time.Minute, want: 50 * time.Minute},
		"a session cut short":           {client: "kydrive", left: 30 * time.Minute, want: 30 * time.Minute},
		"never past an hour":            {client: "kydrive", left: 5 * time.Hour, age: 20 * time.Minute, want: 40 * time.Minute},
		"a session about to end":        {client: "kydrive", left: 5 * time.Minute, age: 55 * time.Minute, want: 5 * time.Minute},
		"another app at minute 55":      {client: "kynotes", left: 5 * time.Minute, age: 55 * time.Minute, want: 5 * time.Minute},
		"before the deletion":           {client: "kydrive", left: time.Hour, going: 40 * time.Minute, want: 40 * time.Minute},
		"another app before it":         {client: "kynotes", left: time.Hour, going: 6 * time.Minute, want: 6 * time.Minute},
		"a password at most 40 min old": {client: "kydrive", left: time.Hour, maxAge: 2400, want: 35 * time.Minute},
		"another app":                   {client: "kynotes", left: time.Hour, want: AccessTokenTTL},
		"an ordinary sign-in":           {client: "kydrive", left: time.Hour, active: true, want: AccessTokenTTL, refresh: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRefreshFixture(t)
			if err := f.db.SetSetting(store.TenancySetting, "multi"); err != nil {
				t.Fatal(err)
			}
			f.e.SetMultiTenant(true)
			if c.client != f.client.ID {
				f.client = f.newClient(c.client, "confidential")
			}
			if c.maxAge > 0 {
				f.setPolicy(c.client, store.AppAuthenticationPolicy{Mode: "max_age", PrimaryMaxAge: int64(c.maxAge), Factor: "password"})
			}
			now := time.Now().UTC()
			f.session = f.newSession(now.Add(-5 * time.Minute))
			f.exec(`UPDATE sessions SET expires_at=?,created_at=? WHERE id=?`, now.Add(c.left), now.Add(-c.age), f.session)
			if !c.active {
				f.exec(`UPDATE sessions SET export_only=TRUE WHERE id=?`, f.session)
				f.exec(`UPDATE orgs SET status='suspended',status_reason='payment' WHERE id=?`, store.DefaultOrgID)
			}
			if c.going > 0 {
				f.exec(`UPDATE orgs SET status='deletion_scheduled',delete_after=? WHERE id=?`, now.Add(c.going).Unix(), store.DefaultOrgID)
			}
			code, err := f.e.CreateAuthorizationCodeWithNonce(c.client, f.session, "https://app.example/cb", "openid profile", base64.RawURLEncoding.EncodeToString(h[:]), "S256", "n")
			if err != nil {
				t.Fatal(err)
			}
			resp, err := f.e.ExchangeAuthorizationCode(code, c.client, f.secret, "https://app.example/cb", verifier)
			if err != nil {
				t.Fatal(err)
			}
			near := func(what string, got, want time.Duration) {
				t.Helper()
				if d := got - want; d < -20*time.Second || d > 20*time.Second {
					t.Errorf("%s lasts %v, want %v", what, got, want)
				}
			}
			if (resp.RefreshToken != "") != c.refresh {
				t.Errorf("refresh token: %v, want %v", resp.RefreshToken != "", c.refresh)
			}
			near("the token by expires_in", time.Duration(resp.ExpiresIn)*time.Second, c.want)
			for kind, token := range map[string]string{"access_token": resp.AccessToken, "id_token": resp.IDToken} {
				claims, err := f.e.keyManager.VerifyJWT(token, f.e.issuerURL, kind)
				if err != nil {
					t.Fatal(err)
				}
				want := c.want
				if kind == "id_token" {
					want = min(want, AccessTokenTTL)
				}
				near(kind, time.Unix(int64(claims["exp"].(float64)), 0).Sub(now), want)
				if kind != "access_token" {
					continue
				}
				var stored time.Time
				if err := f.raw.QueryRow(`SELECT expires_at FROM issued_tokens WHERE jti=?`, claims["jti"]).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				near("the registered token", stored.Sub(now), c.want)
			}
			if c.active {
				return
			}
			// However long it lasts, every use asks again.
			if _, err := f.e.GetUserinfo(resp.AccessToken); err != nil {
				t.Errorf("userinfo: %v", err)
			}
			f.exec(`UPDATE orgs SET status_reason='abuse' WHERE id=?`, store.DefaultOrgID)
			if _, err := f.e.GetUserinfo(resp.AccessToken); err == nil {
				t.Error("the token still works after a block for abuse")
			}
		})
	}
}

// A refreshed token names a customer's member as the first one does, so the sign-in address
// doesn't come back an hour later, and follows a mailbox address given meanwhile. The staff
// organisation's people keep their username.
func TestRefreshedTokensKeepTheAppUsername(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string][2]string{"customer": {"member-", "alice@mail.example"}, "staff": {"alice", "alice"}} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := newRefreshFixture(t)
			f.e.SetMultiTenant(true)
			if _, _, err := f.db.SetSuiteEmailDomains([]string{"mail.example"}, nil); err != nil {
				t.Fatal(err)
			}
			id, err := store.CreateOrgForTest(f.db, kind)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.EnableOrgAppForTest(f.db, id, f.appID, "{}"); err != nil {
				t.Fatal(err)
			}
			f.user = &store.User{ID: uuid.NewString(), Username: "alice", DisplayName: "Alice", Email: "alice@private.example", PasswordHash: "x", Role: "user", Status: "active"}
			f.exec(`UPDATE users SET username='somebody-else'`)
			if err := f.db.Org(id).CreateUser(f.user); err != nil {
				t.Fatal(err)
			}
			f.session = f.newSession(time.Now().UTC())
			named := func(token string, info bool) string {
				claims, err := f.e.keyManager.VerifyJWT(token, f.e.issuerURL, "id_token")
				if info {
					claims, err = f.e.GetUserinfo(token)
				}
				if err != nil {
					t.Fatal(err)
				}
				if claims["username"] != claims["preferred_username"] {
					t.Errorf("two usernames: %v", claims)
				}
				return claims["username"].(string)
			}
			first := want[0]
			if kind == "customer" {
				first += f.user.ID[:8]
			}
			resp := f.login("openid profile")
			if got := named(resp.IDToken, false); got != first {
				t.Errorf("signed in as %q, want %q", got, first)
			}
			if resp, err = f.refresh(resp.RefreshToken); err != nil {
				t.Fatal(err)
			}
			if got := named(resp.IDToken, false); got != first {
				t.Errorf("refreshed as %q, want %q", got, first)
			}
			if kind == "customer" {
				if _, _, err := f.db.Org(id).SetMailboxAddress(f.user.ID, want[1], false, nil); err != nil {
					t.Fatal(err)
				}
			}
			if resp, err = f.refresh(resp.RefreshToken); err != nil {
				t.Fatal(err)
			}
			if got := named(resp.IDToken, false); got != want[1] {
				t.Errorf("refreshed later as %q, want %q", got, want[1])
			}
			if got := named(resp.AccessToken, true); got != want[1] {
				t.Errorf("UserInfo says %q, want %q", got, want[1])
			}
		})
	}
}

// An account that is deleted while its token is made gets none: an empty username would make an
// app fall back to the email. Single-tenant servers never read the app's username.
func TestNoTokenWithoutAnAppUsername(t *testing.T) {
	t.Parallel()
	u := &store.User{ID: "u", Username: "alice@private.example", Email: "alice@private.example"}
	for _, scope := range []string{"openid", "openid profile email"} {
		if claims, err := (&Engine{multiTenant: true}).identityClaimsFor(u, store.AppClaims{}, scope); err == nil {
			t.Errorf("%s: got %v", scope, claims)
		}
		if _, err := (&Engine{}).identityClaimsFor(u, store.AppClaims{}, scope); err != nil {
			t.Errorf("single tenant, %s: %v", scope, err)
		}
	}
}
