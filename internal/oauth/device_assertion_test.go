package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func signDeviceAssertionForTest(t *testing.T, priv *ecdsa.PrivateKey, header map[string]any, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func testHeader(kid string) map[string]any {
	return map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid}
}

func testClaims() map[string]any {
	return map[string]any{
		"iss": "device:dev-1", "sub": "user-1", "aud": "https://id.example/oauth/token",
		"client_id": "kypost", "origin": "https://kypost.example", "iat": int64(1000), "exp": int64(1200), "jti": "j-1",
	}
}

// parseForTest verifies against pub at a time inside testClaims' validity window.
func parseForTest(compact string, pub any) (*deviceAssertion, error) {
	return parseDeviceAssertion(compact, "https://id.example/oauth/token", time.Unix(1100, 0), func(string, string) (any, error) { return pub, nil })
}

// withSignature replaces the signature segment of a compact JWS.
func withSignature(compact string, sig []byte) string {
	return compact[:strings.LastIndex(compact, ".")+1] + base64.RawURLEncoding.EncodeToString(sig)
}

func TestParseDeviceAssertionRoundTrip(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	compact := signDeviceAssertionForTest(t, priv, testHeader("dev-1"), testClaims())
	a, err := parseForTest(compact, &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if a.DeviceID != "dev-1" || a.Subject != "user-1" || a.ClientID != "kypost" || a.JTI != "j-1" || a.IssuedAt != 1000 || a.ExpiresAt != 1200 || a.Audience != "https://id.example/oauth/token" || a.Origin != "https://kypost.example" {
		t.Fatalf("claims: %+v", a)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := parseForTest(compact, &other.PublicKey); !errors.Is(err, errAssertionSignature) {
		t.Fatalf("sibling key: %v", err)
	}
}

// The key callback sees the kid and subject, and its refusal is the result.
func TestParseDeviceAssertionKeyLookup(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	compact := signDeviceAssertionForTest(t, priv, testHeader("dev-1"), testClaims())
	var gotKid, gotSub string
	_, err := parseDeviceAssertion(compact, "https://id.example/oauth/token", time.Unix(1100, 0), func(kid, sub string) (any, error) {
		gotKid, gotSub = kid, sub
		return nil, errUnknownDevice
	})
	if !errors.Is(err, errUnknownDevice) || gotKid != "dev-1" || gotSub != "user-1" {
		t.Fatalf("err %v kid %q sub %q", err, gotKid, gotSub)
	}
}

// exp and iat are enforced with the clock skew on each side, and aud is exact.
func TestParseDeviceAssertionTimeAndAudience(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	compact := signDeviceAssertionForTest(t, priv, testHeader("dev-1"), testClaims())
	parseAt := func(now int64, aud string) error {
		_, err := parseDeviceAssertion(compact, aud, time.Unix(now, 0), func(string, string) (any, error) { return &priv.PublicKey, nil })
		return err
	}
	const aud = "https://id.example/oauth/token"
	skew := int64(deviceAssertionSkew / time.Second)
	for now, want := range map[int64]error{
		1000 - skew - 1: errAssertionFuture,
		1000 - skew:     nil,
		1200 + skew - 1: nil,
		1200 + skew:     errAssertionExpired,
	} {
		if err := parseAt(now, aud); !errors.Is(err, want) {
			t.Errorf("now=%d: got %v, want %v", now, err, want)
		}
	}
	if err := parseAt(1100, "https://evil/oauth/token"); !errors.Is(err, errAssertionAudience) {
		t.Errorf("foreign audience: %v", err)
	}
}

func TestParseDeviceAssertionRejectsBadHeaders(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bad := []map[string]any{
		{"alg": "RS256", "typ": "JWT", "kid": "dev-1"},
		{"alg": "none", "typ": "JWT", "kid": "dev-1"},
		{"alg": "ES256", "typ": "JWT"},
		{"alg": "ES256", "typ": "JWT", "kid": "dev-1", "crit": []string{"x"}},
	}
	for _, h := range bad {
		if _, err := parseForTest(signDeviceAssertionForTest(t, priv, h, testClaims()), &priv.PublicKey); err == nil {
			t.Fatalf("header %v accepted", h)
		}
	}
	if _, err := parseForTest("a.b", &priv.PublicKey); err == nil {
		t.Fatal("two segments accepted")
	}
	c := testClaims()
	c["iss"] = "device:other"
	if _, err := parseForTest(signDeviceAssertionForTest(t, priv, testHeader("dev-1"), c), &priv.PublicKey); err == nil {
		t.Fatal("iss/kid mismatch accepted")
	}
}

func TestDeviceAssertionSignatureBoundaryAndFormat(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	compact := signDeviceAssertionForTest(t, priv, testHeader("dev-1"), testClaims())
	input := compact[:strings.LastIndex(compact, ".")]
	digest := sha256.Sum256([]byte(input))

	der, _ := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if _, err := parseForTest(withSignature(compact, der), &priv.PublicKey); !errors.Is(err, errAssertionSignature) {
		t.Fatalf("DER signature accepted as raw: %v", err)
	}
	if _, err := parseForTest(compact, &priv.PublicKey); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	// Each of r and s at 0, n, n+1 with the other at 1.
	n := elliptic.P256().Params().N
	tests := []struct {
		name string
		r, s *big.Int
	}{
		{"r=0, s=1", big.NewInt(0), big.NewInt(1)},
		{"r=1, s=0", big.NewInt(1), big.NewInt(0)},
		{"r=n, s=1", new(big.Int).Set(n), big.NewInt(1)},
		{"r=1, s=n", big.NewInt(1), new(big.Int).Set(n)},
		{"r=n+1, s=1", new(big.Int).Add(n, big.NewInt(1)), big.NewInt(1)},
		{"r=1, s=n+1", big.NewInt(1), new(big.Int).Add(n, big.NewInt(1))},
		{"r=0, s=0", big.NewInt(0), big.NewInt(0)},
	}
	for _, tt := range tests {
		sig := make([]byte, 64)
		tt.r.FillBytes(sig[:32])
		tt.s.FillBytes(sig[32:])
		if _, err := parseForTest(withSignature(compact, sig), &priv.PublicKey); !errors.Is(err, errAssertionSignature) {
			t.Fatalf("%s: %v", tt.name, err)
		}
	}
}

// alg is pinned to ES256: an HS256 MAC keyed with the public key bytes, none, RS256
// and ES384 are all refused before any key is used.
func TestDeviceAssertionAlgPinning(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	claims := jwt.MapClaims(testClaims())
	for _, m := range []struct {
		method jwt.SigningMethod
		key    any
	}{
		{jwt.SigningMethodHS256, spki},
		{jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType},
	} {
		tok := jwt.NewWithClaims(m.method, claims)
		tok.Header["kid"] = "dev-1"
		compact, err := tok.SignedString(m.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseForTest(compact, &priv.PublicKey); !errors.Is(err, errAssertionSignature) {
			t.Fatalf("%s accepted: %v", m.method.Alg(), err)
		}
	}
	for _, alg := range []string{"RS256", "ES384"} {
		h := testHeader("dev-1")
		h["alg"] = alg
		if _, err := parseForTest(signDeviceAssertionForTest(t, priv, h, testClaims()), &priv.PublicKey); !errors.Is(err, errAssertionSignature) {
			t.Fatalf("%s accepted: %v", alg, err)
		}
	}
}

func TestParseDeviceAssertionRejectsInvalidClaims(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Test each claim missing individually
	claimTests := []struct {
		name   string
		modify func(map[string]any)
	}{
		{"missing sub", func(c map[string]any) { delete(c, "sub") }},
		{"missing aud", func(c map[string]any) { delete(c, "aud") }},
		{"missing client_id", func(c map[string]any) { delete(c, "client_id") }},
		{"missing jti", func(c map[string]any) { delete(c, "jti") }},
		{"missing iat", func(c map[string]any) { delete(c, "iat") }},
		{"missing exp", func(c map[string]any) { delete(c, "exp") }},
		{"empty sub", func(c map[string]any) { c["sub"] = "" }},
		{"empty aud", func(c map[string]any) { c["aud"] = "" }},
		{"empty client_id", func(c map[string]any) { c["client_id"] = "" }},
		{"empty jti", func(c map[string]any) { c["jti"] = "" }},
		{"zero iat", func(c map[string]any) { c["iat"] = int64(0) }},
		{"zero exp", func(c map[string]any) { c["exp"] = int64(0) }},
		{"missing origin", func(c map[string]any) { delete(c, "origin") }},
		{"empty origin", func(c map[string]any) { c["origin"] = "" }},
		{"non-string origin", func(c map[string]any) { c["origin"] = 443 }},
		{"http origin", func(c map[string]any) { c["origin"] = "http://kypost.example" }},
		{"schemeless origin", func(c map[string]any) { c["origin"] = "kypost.example" }},
		{"origin with path", func(c map[string]any) { c["origin"] = "https://kypost.example/login" }},
		{"origin with query", func(c map[string]any) { c["origin"] = "https://kypost.example?x=1" }},
		{"origin with empty query", func(c map[string]any) { c["origin"] = "https://kypost.example?" }},
		{"origin with fragment", func(c map[string]any) { c["origin"] = "https://kypost.example#x" }},
		{"origin with userinfo", func(c map[string]any) { c["origin"] = "https://evil@kypost.example" }},
		{"origin without host", func(c map[string]any) { c["origin"] = "https://" }},
		{"origin with empty port", func(c map[string]any) { c["origin"] = "https://kypost.example:" }},
		{"origin with port 0", func(c map[string]any) { c["origin"] = "https://kypost.example:0" }},
		{"opaque origin", func(c map[string]any) { c["origin"] = "https:kypost.example" }},
		{"oversized origin", func(c map[string]any) { c["origin"] = "https://" + strings.Repeat("a", 250) + ".example" }},
	}
	for _, tt := range claimTests {
		c := testClaims()
		tt.modify(c)
		if _, err := parseForTest(signDeviceAssertionForTest(t, priv, testHeader("dev-1"), c), &priv.PublicKey); err == nil {
			t.Fatalf("%s accepted", tt.name)
		}
	}

	// Test header-side rules
	headerTests := []struct {
		name   string
		modify func(map[string]any)
	}{
		{"typ lowercase jwt", func(h map[string]any) { h["typ"] = "jwt" }},
		{"extra header key jku", func(h map[string]any) { h["jku"] = "https://example.com/keys" }},
	}
	for _, tt := range headerTests {
		h := testHeader("dev-1")
		tt.modify(h)
		if _, err := parseForTest(signDeviceAssertionForTest(t, priv, h, testClaims()), &priv.PublicKey); err == nil {
			t.Fatalf("%s accepted", tt.name)
		}
	}

	// Test size limit
	c := testClaims()
	c["jti"] = string(make([]byte, 4096)) // Pad to exceed limit
	if _, err := parseForTest(signDeviceAssertionForTest(t, priv, testHeader("dev-1"), c), &priv.PublicKey); err == nil {
		t.Fatal("oversized assertion accepted")
	}
}

type signOnFixture struct {
	engine *Engine
	db     *store.Store
	dbPath string
	user   *store.User
	client *store.OAuthClient
	priv   *ecdsa.PrivateKey
}

func newSignOnFixture(t *testing.T) *signOnFixture {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	db, err := store.NewTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	km, err := crypto.LoadOrCreateRSAKey(filepath.Join(dir, "jwt.key"))
	if err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(db, km, "http://localhost:5867")
	user := &store.User{ID: uuid.NewString(), Username: "alice", DisplayName: "Alice", Email: "alice@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(user); err != nil {
		t.Fatal(err)
	}
	client := &store.OAuthClient{ID: uuid.NewString(), ClientName: "KyPost", ClientType: "public",
		RedirectURIsJSON: `["https://kypost.local/callback"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}
	if err := db.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, client.ID)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	dev := &store.NativeDevice{ID: "dev-1", UserID: user.ID, DeviceName: "phone", DeviceIdentifier: "ident-1",
		PublicKey: base64.StdEncoding.EncodeToString(spki), IsMFAApprover: true, CanSignOn: true}
	if err := db.UpsertNativeDevice(dev); err != nil {
		t.Fatal(err)
	}
	return &signOnFixture{engine: engine, db: db, dbPath: dbPath, user: user, client: client, priv: priv}
}

func (f *signOnFixture) claims(mutate func(map[string]any)) map[string]any {
	now := time.Now().Unix()
	c := map[string]any{
		"iss": "device:dev-1", "sub": f.user.ID, "aud": f.engine.issuerURL + "/oauth/token",
		"client_id": f.client.ID, "origin": "https://kypost.local", "iat": now, "exp": now + 120, "jti": uuid.NewString(),
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestExchangeDeviceAssertionIssuesIDToken(t *testing.T) {
	f := newSignOnFixture(t)
	iat := time.Now().Unix() - 100
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(c map[string]any) { c["iat"], c["exp"] = iat, iat+200 }))
	resp, who, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if who.DeviceID != "dev-1" || who.UserID != f.user.ID || who.Username != "alice" || resp.IDToken == "" || resp.AccessToken == "" {
		t.Fatalf("resp %+v who %+v", resp, who)
	}
	claims, err := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
	if err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != f.client.ID || claims["sub"] != f.user.ID || claims["signon_method"] != "device" || claims["device_id"] != "dev-1" || claims["sid"] == "" || claims["iss"] != f.engine.issuerURL || claims["origin"] != "https://kypost.local" {
		t.Fatalf("claims %v", claims)
	}
	// Single factor: the device key alone must never claim MFA.
	amr, _ := claims["amr"].([]any)
	if len(amr) != 1 || amr[0] != "pop" || claims["acr"] != DeviceACR || claims["attested"] != nil {
		t.Fatalf("amr %v acr %v attested %v", claims["amr"], claims["acr"], claims["attested"])
	}
	if at, _ := claims["auth_time"].(float64); int64(at) != iat {
		t.Fatalf("auth_time %v, want assertion iat %d", claims["auth_time"], iat)
	}
}

// requireOrganizationMFA turns on the organization enrollment policy, activated by a
// compliant TOTP administrator.
func (f *signOnFixture) requireOrganizationMFA(t *testing.T, methods []string, grace int64) {
	t.Helper()
	admin := &store.User{ID: uuid.NewString(), Username: "admin", Email: "admin@example.com", PasswordHash: "x", Role: "admin", Status: "active"}
	if err := f.db.DefaultOrg().CreateUser(admin); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: admin.ID, MethodType: "totp", EncryptedSecret: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	sess := &store.Session{ID: uuid.NewString(), UserID: admin.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: at.Add(time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &at, FactorAuthenticatedAt: &at, FactorMethod: "totp"}}
	if err := f.db.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	p := store.EnrollmentPolicy{Scope: "organization", Required: true, AllowedMethods: methods, GraceSeconds: grace, Revision: 1}
	if err := f.db.SetEnrollmentPolicy(p, sess.ID, nil); err != nil {
		t.Fatal(err)
	}
}

func TestExchangeDeviceAssertionRefusedWhereMFAIsRequired(t *testing.T) {
	f := newSignOnFixture(t)
	// Push allowed: the device is a compliant factor, so grace does not apply.
	f.requireOrganizationMFA(t, []string{"totp", "push"}, 3600)
	before, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, store.ErrAppAccessDenied) || !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("MFA-required user: %v", err)
	}
	after, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("refused sign-on left %d session(s) behind", len(after)-len(before))
	}
}

func TestExchangeDeviceAssertionRefusedByFactorPolicy(t *testing.T) {
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "reuse", Factor: "mfa"}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("mfa policy: %v", err)
	}
}

// fresh and max_age mean a recently entered password, which a device sign-on never has.
func TestExchangeDeviceAssertionPasswordPolicyModes(t *testing.T) {
	cases := map[string]struct {
		policy store.AppAuthenticationPolicy
		issued bool
	}{
		"reuse":   {store.AppAuthenticationPolicy{Mode: "reuse", Factor: "password"}, true},
		"fresh":   {store.AppAuthenticationPolicy{Mode: "fresh", Factor: "password"}, false},
		"max_age": {store.AppAuthenticationPolicy{Mode: "max_age", Factor: "password", PrimaryMaxAge: 3600}, false},
	}
	for name, c := range cases {
		f := newSignOnFixture(t)
		rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
		if err != nil || len(rows) == 0 {
			t.Fatal(err)
		}
		if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, c.policy, rows[0].Revision, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
		_, _, err = f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test")
		if c.issued && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !c.issued && !errors.Is(err, ErrDeviceSignOnNotPermitted) {
			t.Errorf("%s: want ErrDeviceSignOnNotPermitted, got %v", name, err)
		}
	}
}

// Pins the enrollment grace clause: with push outside the allowed methods and no allowed
// factor enrolled, the view admits the device session like a password login until the deadline.
func TestExchangeDeviceAssertionEnrollmentGrace(t *testing.T) {
	for _, c := range []struct {
		name   string
		grace  int64
		issued bool
	}{{"inside grace", 3600, true}, {"deadline passed", 0, false}} {
		f := newSignOnFixture(t)
		f.requireOrganizationMFA(t, []string{"totp"}, c.grace)
		compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
		resp, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test")
		if !c.issued {
			if !errors.Is(err, ErrDeviceSignOnNotPermitted) {
				t.Errorf("%s: want ErrDeviceSignOnNotPermitted, got %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		claims, err := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
		if err != nil {
			t.Fatal(err)
		}
		if amr, _ := claims["amr"].([]any); len(amr) != 1 || amr[0] != "pop" || claims["acr"] != DeviceACR {
			t.Fatalf("%s: amr %v acr %v", c.name, claims["amr"], claims["acr"])
		}
	}
}

func (f *signOnFixture) secondClient(t *testing.T) *store.OAuthClient {
	t.Helper()
	c := &store.OAuthClient{ID: uuid.NewString(), ClientName: "Other", ClientType: "public",
		RedirectURIsJSON: `["https://other.local/callback"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}
	if err := f.db.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, f.db, c.ID)
	return c
}

func (f *signOnFixture) secondUser(t *testing.T) *store.User {
	t.Helper()
	u := &store.User{ID: uuid.NewString(), Username: "bob", DisplayName: "Bob", Email: "bob@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := f.db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestExchangeDeviceAssertionRefusals(t *testing.T) {
	f := newSignOnFixture(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clientB := f.secondClient(t)
	userB := f.secondUser(t)
	disabled := f.secondClient(t)
	disabled.Enabled = false
	if err := f.db.UpdateOAuthClient(disabled); err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpsertNativeDevice(&store.NativeDevice{ID: "dev-nokey", UserID: f.user.ID, DeviceName: "k", DeviceIdentifier: "ident-nokey", IsMFAApprover: true, CanSignOn: true}); err != nil {
		t.Fatal(err)
	}
	sign := func(k *ecdsa.PrivateKey, kid string, m func(map[string]any)) string {
		return signDeviceAssertionForTest(t, k, testHeader(kid), f.claims(m))
	}
	type tc struct {
		compact, clientID string
		want              error
	}
	cases := map[string]tc{
		"sibling key":         {sign(other, "dev-1", nil), f.client.ID, errAssertionSignature},
		"form client_id":      {sign(f.priv, "dev-1", nil), clientB.ID, errAssertionClient},
		"claim client_id":     {sign(f.priv, "dev-1", func(c map[string]any) { c["client_id"] = clientB.ID }), f.client.ID, errAssertionClient},
		"unregistered client": {sign(f.priv, "dev-1", func(c map[string]any) { c["client_id"] = "someone-else" }), "someone-else", errUnknownClient},
		"disabled client":     {sign(f.priv, "dev-1", func(c map[string]any) { c["client_id"] = disabled.ID }), disabled.ID, errUnknownClient},
		"wrong aud":           {sign(f.priv, "dev-1", func(c map[string]any) { c["aud"] = "https://evil/oauth/token" }), f.client.ID, errAssertionAudience},
		"wrong sub":           {sign(f.priv, "dev-1", func(c map[string]any) { c["sub"] = userB.ID }), f.client.ID, errUnknownDevice},
		"expired":             {sign(f.priv, "dev-1", func(c map[string]any) { c["iat"] = time.Now().Unix() - 400; c["exp"] = time.Now().Unix() - 100 }), f.client.ID, errAssertionExpired},
		"window too long":     {sign(f.priv, "dev-1", func(c map[string]any) { c["exp"] = time.Now().Unix() + 3600 }), f.client.ID, errAssertionWindow},
		"exp before iat":      {sign(f.priv, "dev-1", func(c map[string]any) { c["exp"] = time.Now().Unix() - 10 }), f.client.ID, errAssertionWindow},
		"future iat":          {sign(f.priv, "dev-1", func(c map[string]any) { c["iat"] = time.Now().Unix() + 300; c["exp"] = time.Now().Unix() + 400 }), f.client.ID, errAssertionFuture},
		"unknown device":      {sign(f.priv, "dev-9", func(c map[string]any) { c["iss"] = "device:dev-9" }), f.client.ID, errUnknownDevice},
		"empty public key":    {sign(f.priv, "dev-nokey", func(c map[string]any) { c["iss"] = "device:dev-nokey" }), f.client.ID, errUnknownDevice},
	}
	for name, c := range cases {
		_, who, err := f.engine.ExchangeDeviceAssertion(c.compact, c.clientID, "127.0.0.1", "test")
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if who.DeviceID != "" && c.want != errUnknownClient {
			t.Errorf("%s: unverified device id %q returned", name, who.DeviceID)
		}
	}
}

func TestExchangeDeviceAssertionReplay(t *testing.T) {
	f := newSignOnFixture(t)
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, errAssertionReplay) {
		t.Fatalf("replayed jti: %v", err)
	}
}

func TestExchangeDeviceAssertionSignOnDisabled(t *testing.T) {
	f := newSignOnFixture(t)
	if err := f.db.SetNativeDeviceCanSignOn("dev-1", f.user.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, ErrDeviceSignOnDisabled) {
		t.Fatalf("want ErrDeviceSignOnDisabled, got %v", err)
	}
}

func TestExchangeDeviceAssertionInactiveUser(t *testing.T) {
	f := newSignOnFixture(t)
	if _, err := f.db.DefaultOrg().EditUser(f.user.ID, nil, func(u *store.User) (bool, error) {
		u.Status = "disabled"
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, errUserInactive) {
		t.Fatalf("inactive user: %v", err)
	}
}

func TestExchangeDeviceAssertionDoesNotProbeFlags(t *testing.T) {
	f := newSignOnFixture(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := f.db.SetNativeDeviceCanSignOn("dev-1", f.user.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, other, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, errAssertionSignature) {
		t.Fatalf("want signature error, got %v", err)
	}
}

func TestExchangeDeviceAssertionRequiresApprover(t *testing.T) {
	f := newSignOnFixture(t)
	spki, _ := x509.MarshalPKIXPublicKey(&f.priv.PublicKey)
	dev := &store.NativeDevice{ID: "dev-2", UserID: f.user.ID, DeviceName: "p2", DeviceIdentifier: "ident-2",
		PublicKey: base64.StdEncoding.EncodeToString(spki), IsMFAApprover: false, CanSignOn: true}
	if err := f.db.UpsertNativeDevice(dev); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-2"), f.claims(func(c map[string]any) { c["iss"] = "device:dev-2" }))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, ErrDeviceSignOnDisabled) {
		t.Fatalf("non-approver: %v", err)
	}
}

func TestExchangeDeviceAssertionRefusedAfterMFAReset(t *testing.T) {
	f := newSignOnFixture(t)
	if err := f.db.DefaultOrg().ResetUserMFA(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, ErrDeviceSignOnDisabled) {
		t.Fatalf("after reset: %v", err)
	}
}

func TestExchangeDeviceAssertionHonoursAppPolicy(t *testing.T) {
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "reuse", Factor: "passkey"}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, errAppPolicy) {
		t.Fatalf("passkey policy: %v", err)
	}
}

func TestExchangeDeviceAssertionRefusesUserWithoutAppAccess(t *testing.T) {
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppPolicy(rows[0].ID, "assigned_only", true, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	before, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, store.ErrAppAccessDenied) {
		t.Fatalf("unassigned user: %v", err)
	}
	after, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("refused sign-on left %d session(s) behind", len(after)-len(before))
	}
}

func TestExchangeDeviceAssertionRequiresOpenIDScope(t *testing.T) {
	f := newSignOnFixture(t)
	c := &store.OAuthClient{ID: uuid.NewString(), ClientName: "NoOpenID", ClientType: "public",
		RedirectURIsJSON: `["https://noid.local/callback"]`, AllowedScopesJSON: `["profile","email"]`, Enabled: true}
	if err := f.db.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, f.db, c.ID)
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(m map[string]any) { m["client_id"] = c.ID; m["origin"] = "https://noid.local" }))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, c.ID, "127.0.0.1", "test"); !errors.Is(err, errNoOpenIDScope) {
		t.Fatalf("no openid scope: %v", err)
	}
}

// raceAppEdit runs edit between the engine's policy evaluation and token registration,
// then asserts the exchange is refused as app access and leaves no session behind.
func raceAppEdit(t *testing.T, edit func(f *signOnFixture, app store.AppRecord) error) {
	t.Helper()
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	beforeDeviceTokenRecord = func() {
		if err := edit(f, rows[0]); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeDeviceTokenRecord = func() {} })
	before, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, store.ErrAppAccessDenied) {
		t.Fatalf("token issued across an app edit: %v", err)
	}
	after, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("refused sign-on left %d session(s) behind", len(after)-len(before))
	}
}

func TestExchangeDeviceAssertionRefusesPolicyTightenedBeforeIssue(t *testing.T) {
	raceAppEdit(t, func(f *signOnFixture, app store.AppRecord) error {
		return f.db.SetAppAuthenticationPolicy(app.ID, store.AppAuthenticationPolicy{Mode: "reuse", Factor: "passkey"}, app.Revision, nil)
	})
}

func TestExchangeDeviceAssertionRefusesRoleRevisionBumpBeforeIssue(t *testing.T) {
	raceAppEdit(t, func(f *signOnFixture, app store.AppRecord) error {
		return f.db.SetAppClaimSettings(app.ID, !app.LegacyRoleClaim, app.GroupsClaim, app.Revision, nil)
	})
}

func TestExchangeDeviceAssertionIssuesWhenPolicyUnchanged(t *testing.T) {
	f := newSignOnFixture(t)
	ran := false
	beforeDeviceTokenRecord = func() { ran = true }
	t.Cleanup(func() { beforeDeviceTokenRecord = func() {} })
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); err != nil || !ran {
		t.Fatalf("unchanged policy: err=%v hook ran=%v", err, ran)
	}
}

// issuedTokenCount reads issued_tokens directly: the store has no listing, and the
// refusal must leave no row behind.
func (f *signOnFixture) issuedTokenCount(t *testing.T) int {
	t.Helper()
	raw, err := store.OpenRawForTest(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=?`, f.user.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// raceDeviceEdit runs edit between the engine's device validation and token
// registration, for a user without mandatory MFA, and asserts the exchange is refused
// as device_signon_disabled with no session or token left behind.
func raceDeviceEdit(t *testing.T, edit func(f *signOnFixture) error) {
	t.Helper()
	f := newSignOnFixture(t)
	beforeDeviceTokenRecord = func() {
		if err := edit(f); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeDeviceTokenRecord = func() {} })
	before, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); !errors.Is(err, ErrDeviceSignOnDisabled) || errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("token issued or misnamed across a device change: %v", err)
	}
	after, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("refused sign-on left %d session(s) behind", len(after)-len(before))
	}
	if n := f.issuedTokenCount(t); n != 0 {
		t.Fatalf("refused sign-on left %d issued token(s)", n)
	}
}

func TestExchangeDeviceAssertionRefusesMFAResetBeforeIssue(t *testing.T) {
	raceDeviceEdit(t, func(f *signOnFixture) error { return f.db.DefaultOrg().ResetUserMFA(f.user.ID, nil) })
}

func TestExchangeDeviceAssertionRefusesSignOnDisabledBeforeIssue(t *testing.T) {
	raceDeviceEdit(t, func(f *signOnFixture) error { return f.db.SetNativeDeviceCanSignOn("dev-1", f.user.ID, false, nil) })
}

func TestExchangeDeviceAssertionRefusesDeviceDeletedBeforeIssue(t *testing.T) {
	raceDeviceEdit(t, func(f *signOnFixture) error { return f.db.DeleteNativeDevice("dev-1", f.user.ID, nil) })
}

func TestExchangeDeviceAssertionRefusesKeyChangedBeforeIssue(t *testing.T) {
	raceDeviceEdit(t, func(f *signOnFixture) error {
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
		// Re-pairing the same phone keeps the device id and replaces its key.
		return f.db.UpsertNativeDevice(&store.NativeDevice{ID: "dev-1", UserID: f.user.ID, DeviceName: "phone", DeviceIdentifier: "ident-1",
			PublicKey: base64.StdEncoding.EncodeToString(spki), IsMFAApprover: true, CanSignOn: true})
	})
}

func TestExchangeDeviceAssertionIssuesWhenDeviceUnchanged(t *testing.T) {
	f := newSignOnFixture(t)
	ran := false
	beforeDeviceTokenRecord = func() { ran = true }
	t.Cleanup(func() { beforeDeviceTokenRecord = func() {} })
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil))
	if _, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "test"); err != nil || !ran {
		t.Fatalf("unchanged device: err=%v hook ran=%v", err, ran)
	}
	if n := f.issuedTokenCount(t); n != 1 {
		t.Fatalf("issued tokens: %d", n)
	}
}

func TestCanonicalOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://kypost.example":       "https://kypost.example",
		"https://kypost.example/":      "https://kypost.example",
		"https://KyPost.Example":       "https://kypost.example",
		"HTTPS://kypost.example":       "https://kypost.example",
		"https://kypost.example:443":   "https://kypost.example",
		"https://kypost.example:8443":  "https://kypost.example:8443",
		"https://kypost.example:08443": "https://kypost.example:8443",
		"https://[2001:DB8::1]:443":    "https://[2001:db8::1]",
		"https://[2001:db8::1]:8443":   "https://[2001:db8::1]:8443",
		"https://kypost.example:65535": "https://kypost.example:65535",
	} {
		if got, ok := canonicalOrigin(in); !ok || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
	if _, ok := canonicalOrigin("https://kypost.example:65536"); ok {
		t.Error("port above 65535 accepted")
	}
}

// signOrigin exchanges an assertion carrying origin against client.
func (f *signOnFixture) signOrigin(t *testing.T, client *store.OAuthClient, origin string) (*TokenResponse, error) {
	t.Helper()
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(c map[string]any) {
		c["client_id"] = client.ID
		c["origin"] = origin
	}))
	resp, _, err := f.engine.ExchangeDeviceAssertion(compact, client.ID, "127.0.0.1", "test")
	return resp, err
}

func (f *signOnFixture) clientWithRedirects(t *testing.T, redirectURIsJSON string) *store.OAuthClient {
	t.Helper()
	c := &store.OAuthClient{ID: uuid.NewString(), ClientName: "Relay", ClientType: "public",
		RedirectURIsJSON: redirectURIsJSON, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}
	if err := f.db.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, f.db, c.ID)
	return c
}

func TestExchangeDeviceAssertionBindsOrigin(t *testing.T) {
	f := newSignOnFixture(t)
	multi := f.clientWithRedirects(t, `["https://relay.example/cb","https://Mail.Example:443/oauth/callback?x=1","https://relay.example:8443/cb","http://plain.example/cb"]`)
	cases := []struct {
		name, origin string
		ok           bool
		want         string
	}{
		{"first origin", "https://relay.example", true, "https://relay.example"},
		{"second origin, registered with :443 and uppercase", "https://mail.example", true, "https://mail.example"},
		{"explicit :443 and uppercase in assertion", "https://MAIL.example:443", true, "https://mail.example"},
		{"registered non-default port", "https://relay.example:8443", true, "https://relay.example:8443"},
		{"different host", "https://evil.example", false, ""},
		{"same host, unregistered port", "https://relay.example:9443", false, ""},
		{"subdomain of registered host", "https://a.relay.example", false, ""},
		{"https form of an http-only redirect URI", "https://plain.example", false, ""},
	}
	for _, c := range cases {
		before := f.sessionCount(t)
		resp, err := f.signOrigin(t, multi, c.origin)
		if !c.ok {
			if !errors.Is(err, errAssertionOrigin) || errors.Is(err, ErrDeviceSignOnNotPermitted) || errors.Is(err, ErrDeviceSignOnDisabled) {
				t.Errorf("%s: got %v, want errAssertionOrigin", c.name, err)
			}
			if after := f.sessionCount(t); after != before {
				t.Errorf("%s: refusal left %d session(s)", c.name, after-before)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if f.sessionCount(t) != before+1 {
			t.Errorf("%s: session count does not see device sessions", c.name)
		}
		claims, err := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
		if err != nil || claims["origin"] != c.want {
			t.Errorf("%s: origin claim %v (%v)", c.name, claims["origin"], err)
		}
	}
	// The fixture client's own origin does not carry over to another client.
	if _, err := f.signOrigin(t, multi, "https://kypost.local"); !errors.Is(err, errAssertionOrigin) {
		t.Fatalf("another client's origin: %v", err)
	}
}

func TestExchangeDeviceAssertionRefusesClientWithoutHTTPSRedirect(t *testing.T) {
	f := newSignOnFixture(t)
	for name, uris := range map[string]string{
		"no redirect URIs":    `[]`,
		"only http redirects": `["http://relay.example/cb","http://other.example/cb"]`,
	} {
		c := f.clientWithRedirects(t, uris)
		before := f.sessionCount(t)
		if _, err := f.signOrigin(t, c, "https://relay.example"); !errors.Is(err, errAssertionOrigin) {
			t.Errorf("%s: got %v, want errAssertionOrigin", name, err)
		}
		if after := f.sessionCount(t); after != before {
			t.Errorf("%s: refusal left %d session(s)", name, after-before)
		}
	}
}

func (f *signOnFixture) sessionCount(t *testing.T) int {
	t.Helper()
	s, err := f.db.DefaultOrg().ListUserSessions(f.user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return len(s)
}

func (f *signOnFixture) attest(t *testing.T, level string) {
	t.Helper()
	dev, err := f.db.GetNativeDevice("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := f.db.SetNativeDeviceAttestation("dev-1", dev.PublicKey, level, "locked-verified", []string{"1"}, time.Now()); err != nil || !ok {
		t.Fatalf("attest: %v %v", ok, err)
	}
}

func TestAttestedDeviceSatisfiesMandatoryMFA(t *testing.T) {
	f := newSignOnFixture(t)
	f.requireOrganizationMFA(t, []string{"totp", "push"}, 0)
	f.attest(t, "tee")
	iat := time.Now().Unix() - 100
	resp, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(c map[string]any) { c["iat"], c["exp"] = iat, iat+200 })), f.client.ID, "127.0.0.1", "t")
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
	if at, _ := claims["auth_time"].(float64); int64(at) != iat {
		t.Fatalf("auth_time %v, want assertion iat %d", claims["auth_time"], iat)
	}
	amr, _ := claims["amr"].([]any)
	if len(amr) != 3 || amr[0] != "hwk" || amr[1] != "user" || amr[2] != "mfa" || claims["acr"] != "urn:kysignon:acr:mfa" || claims["attested"] != "tee" {
		t.Fatalf("claims %v", claims)
	}
}

// App Attest proves the app, not a Secure Enclave key or user presence: one possession
// factor, refused by mandatory MFA and fresh-password policies like an unattested device.
func TestAppAttestDeviceIsSingleFactor(t *testing.T) {
	f := newSignOnFixture(t)
	f.attest(t, "appattest")
	resp, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
	amr, _ := claims["amr"].([]any)
	if len(amr) != 1 || amr[0] != "pop" || claims["acr"] != DeviceACR || claims["attested"] != nil {
		t.Fatalf("claims %v", claims)
	}

	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "fresh", Factor: "password"}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t"); !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("fresh policy: want not permitted, got %v", err)
	}
}

func TestAppAttestDeviceRefusedUnderMandatoryMFA(t *testing.T) {
	f := newSignOnFixture(t)
	f.requireOrganizationMFA(t, []string{"totp", "push"}, 0)
	f.attest(t, "appattest")
	_, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("want not permitted, got %v", err)
	}
	if n := f.issuedTokenCount(t); n != 0 {
		t.Fatalf("issued tokens %d", n)
	}
}

func TestUnattestedDeviceStillRefusedUnderMandatoryMFA(t *testing.T) {
	f := newSignOnFixture(t)
	f.requireOrganizationMFA(t, []string{"totp", "push"}, 0)
	_, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("want not permitted, got %v", err)
	}
}

func TestAttestedDeviceRefusedWhereOrganizationDisallowsPush(t *testing.T) {
	f := newSignOnFixture(t)
	f.requireOrganizationMFA(t, []string{"totp"}, 0)
	f.attest(t, "strongbox")
	_, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("want not permitted, got %v", err)
	}
}

func TestAttestedDeviceAllowsFreshPasswordPolicy(t *testing.T) {
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "fresh", Factor: "password"}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	f.attest(t, "tee")
	resp, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if err != nil || resp == nil || resp.IDToken == "" {
		t.Fatalf("attested device under fresh policy: %v", err)
	}
}

// The user authenticated when the phone signed, so an old assertion carries old evidence.
func TestAttestedAssertionAgeCountsAgainstMaxAge(t *testing.T) {
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "max_age", Factor: "password", PrimaryMaxAge: 60}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	f.attest(t, "tee")
	signAt := func(age int64) string {
		iat := time.Now().Unix() - age
		return signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(c map[string]any) { c["iat"], c["exp"] = iat, iat+age+60 }))
	}
	_, _, err = f.engine.ExchangeDeviceAssertion(signAt(200), f.client.ID, "127.0.0.1", "t")
	if !errors.Is(err, errAppPolicy) || !errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("stale assertion: want errAppPolicy, got %v", err)
	}
	if n := f.issuedTokenCount(t); n != 0 {
		t.Fatalf("issued tokens %d", n)
	}
	if n := f.sessionCount(t); n != 0 {
		t.Fatalf("sessions %d", n)
	}
	resp, _, err := f.engine.ExchangeDeviceAssertion(signAt(10), f.client.ID, "127.0.0.1", "t")
	if err != nil || resp == nil {
		t.Fatalf("fresh assertion: %v", err)
	}
	// The deadline counts from the signature, not the exchange; seconds truncate, so allow a few.
	if resp.ExpiresIn < 45 || resp.ExpiresIn > 50 {
		t.Fatalf("expires_in %d, want 45..50", resp.ExpiresIn)
	}
}

// A phone clock up to the skew ahead must not produce future evidence.
func TestAttestedAssertionWithFutureIatIsClamped(t *testing.T) {
	f := newSignOnFixture(t)
	rows, _, err := f.db.ListAppRecords(f.client.ID, 100, 0)
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	if err := f.db.SetAppAuthenticationPolicy(rows[0].ID, store.AppAuthenticationPolicy{Mode: "max_age", Factor: "password", PrimaryMaxAge: 60}, rows[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	f.attest(t, "tee")
	iat := time.Now().Unix() + 30
	compact := signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(c map[string]any) { c["iat"], c["exp"] = iat, iat+120 }))
	resp, _, err := f.engine.ExchangeDeviceAssertion(compact, f.client.ID, "127.0.0.1", "t")
	if err != nil {
		t.Fatalf("future iat: %v", err)
	}
	claims, err := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
	if err != nil {
		t.Fatal(err)
	}
	at, _ := claims["auth_time"].(float64)
	tokIat, _ := claims["iat"].(float64)
	if at == 0 || at > tokIat {
		t.Fatalf("auth_time %v after token iat %v", at, tokIat)
	}
}

func TestDowngradeDuringExchangeRefuses(t *testing.T) {
	f := newSignOnFixture(t)
	f.attest(t, "strongbox")
	beforeDeviceTokenRecord = func() { f.attest(t, "none") }
	t.Cleanup(func() { beforeDeviceTokenRecord = func() {} })
	tokens, sessions := f.issuedTokenCount(t), f.sessionCount(t)
	_, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if !errors.Is(err, ErrDeviceSignOnDisabled) || errors.Is(err, ErrDeviceSignOnNotPermitted) {
		t.Fatalf("downgrade mid-exchange must refuse as disabled, got %v", err)
	}
	if n := f.issuedTokenCount(t); n != tokens {
		t.Fatalf("issued tokens %d -> %d", tokens, n)
	}
	if n := f.sessionCount(t); n != sessions {
		t.Fatalf("sessions %d -> %d", sessions, n)
	}
}

const testCnfThumb = "Wnp4zKSg9CDZvGK7Zpw8J1njn3I9OuENy-DwgVoH7NQ"

func TestParseDeviceAssertionCnf(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	parse := func(cnf any) (*deviceAssertion, error) {
		c := testClaims()
		c["cnf"] = cnf
		return parseForTest(signDeviceAssertionForTest(t, priv, testHeader("dev-1"), c), &priv.PublicKey)
	}
	if a, err := parse(map[string]any{"spki#S256": testCnfThumb}); err != nil || a.CnfThumb != testCnfThumb {
		t.Fatalf("valid cnf: %+v %v", a, err)
	}
	refused := map[string]any{
		"extra member":   map[string]any{"spki#S256": testCnfThumb, "jkt": testCnfThumb},
		"other member":   map[string]any{"jkt": testCnfThumb},
		"empty object":   map[string]any{},
		"short":          map[string]any{"spki#S256": testCnfThumb[:42]},
		"long":           map[string]any{"spki#S256": testCnfThumb + "A"},
		"padded":         map[string]any{"spki#S256": testCnfThumb[:42] + "="},
		"std base64":     map[string]any{"spki#S256": "+" + testCnfThumb[1:]},
		"non-string":     map[string]any{"spki#S256": 42},
		"string":         testCnfThumb,
		"array":          []any{testCnfThumb},
		"null":           nil,
		"number":         1,
		"trailing space": map[string]any{"spki#S256": testCnfThumb[:42] + " "},
	}
	for name, cnf := range refused {
		if _, err := parse(cnf); !errors.Is(err, errAssertionCnf) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExchangeDeviceAssertionCnfPassThrough(t *testing.T) {
	f := newSignOnFixture(t)
	idClaims := func(mutate func(map[string]any)) map[string]any {
		t.Helper()
		resp, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(mutate)), f.client.ID, "127.0.0.1", "test")
		if err != nil {
			t.Fatal(err)
		}
		claims, err := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
		if err != nil {
			t.Fatal(err)
		}
		return claims
	}
	cnf, _ := idClaims(func(c map[string]any) { c["cnf"] = map[string]any{"spki#S256": testCnfThumb} })["cnf"].(map[string]any)
	if len(cnf) != 1 || cnf["spki#S256"] != testCnfThumb {
		t.Fatalf("cnf %v", cnf)
	}
	if c, ok := idClaims(nil)["cnf"]; ok {
		t.Fatalf("cnf without one in the assertion: %v", c)
	}
	_, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(func(c map[string]any) {
		c["cnf"] = map[string]any{"spki#S256": testCnfThumb, "x": "y"}
	})), f.client.ID, "127.0.0.1", "test")
	if !errors.Is(err, errAssertionCnf) {
		t.Fatalf("malformed cnf: %v", err)
	}
}

// D14 / M12: hosted (multi-tenant) caps unverified attestation at none, so a Keystore
// grade earns no MFA there until the attestation plan has run on real hardware.
func TestMultiTenantCapsAttestationAtNone(t *testing.T) {
	f := newSignOnFixture(t)
	f.attest(t, "strongbox")
	f.engine.SetMultiTenant(true)
	resp, _, err := f.engine.ExchangeDeviceAssertion(signDeviceAssertionForTest(t, f.priv, testHeader("dev-1"), f.claims(nil)), f.client.ID, "127.0.0.1", "t")
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := f.engine.keyManager.VerifyJWT(resp.IDToken, f.engine.issuerURL, "id_token")
	amr, _ := claims["amr"].([]any)
	if len(amr) != 1 || amr[0] != "pop" || claims["acr"] != DeviceACR || claims["attested"] != nil {
		t.Fatalf("claims %v", claims)
	}
}
