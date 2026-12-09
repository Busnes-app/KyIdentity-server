package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// provisionFixture is a signed-in member with an initialized keyring and a live handoff
// for client "kypost", on a hosted (multi-tenant) server.
type provisionFixture struct {
	t          *testing.T
	f          *stepUpFixture
	cookies    map[string]*http.Cookie
	ring       string
	device     string
	capability string
	sealed     string
	verifier   string
}

func kb64(v byte, n int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(v), n)))
}

func newProvisionFixture(t *testing.T, tenancy string) (*provisionFixture, func()) {
	t.Helper()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = tenancy })
	f := &stepUpFixture{srv: srv, store: db}
	user := newUser(t, db, "user")
	f.user = user
	f.pass = "correct-horse-battery"
	token := newSession(t, db, user, timeIn(24))
	f.csrf = srv.middleware.IssueCSRFToken(token)
	f.cookie = &http.Cookie{Name: "kyidentity_session", Value: token}
	f.csrfCk = &http.Cookie{Name: "kyidentity_csrf", Value: f.csrf}
	p := &provisionFixture{t: t, f: f, cookies: map[string]*http.Cookie{}, ring: uuid.NewString(), device: uuid.NewString(),
		capability: kb64('c', 32), sealed: kb64('s', 60)}
	newClient(t, db, "kypost", []string{"https://mail.example/cb"}, []string{"openid"})
	return p, cleanup
}

func (p *provisionFixture) do(method, path string, body any, headers ...[2]string) *httptest.ResponseRecorder {
	p.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.AddCookie(p.f.cookie)
	req.AddCookie(p.f.csrfCk)
	for _, c := range p.cookies {
		req.AddCookie(c)
	}
	req.Header.Set("X-CSRF-Token", p.f.csrf)
	req.Header.Set("Content-Type", "application/json")
	for _, h := range headers {
		req.Header.Set(h[0], h[1])
	}
	w := httptest.NewRecorder()
	p.f.srv.httpServer.Handler.ServeHTTP(w, req)
	for _, c := range w.Result().Cookies() {
		p.cookies[c.Name] = c
	}
	return w
}

func (p *provisionFixture) initKeyring() {
	p.t.Helper()
	grant := p.f.grant(p.t, "POST "+keyringPath)
	w := p.do("POST", keyringPath, map[string]any{
		"keyring_version": p.ring, "org_id": p.f.store.DefaultOrg().ID().String(), "user_id": p.f.user.ID,
		"device":   map[string]string{"id": p.device, "kind": "device", "sealed": p.sealed, "device_hash": crypto.HashSHA256(p.capability)},
		"recovery": map[string]string{"id": uuid.NewString(), "kind": "recovery", "sealed": p.sealed},
	}, [2]string{StepUpHeader, grant})
	if w.Code != 204 {
		p.t.Fatalf("init keyring: %d %s", w.Code, w.Body.String())
	}
}

// handoff starts an authorize with keyring_pk and returns the interaction id.
func (p *provisionFixture) handoff() string {
	p.t.Helper()
	q, verifier := testHandoffQuery("kypost", "https://mail.example/cb", testHandoffPoint(p.t))
	p.verifier = verifier
	w := p.do("GET", "/oauth/authorize?"+q.Encode(), nil)
	loc, _ := url.Parse(w.Header().Get("Location"))
	id := loc.Query().Get("interaction")
	if w.Code != http.StatusFound || loc.Path != "/keyring-handoff" || id == "" {
		p.t.Fatalf("authorize: %d %s", w.Code, w.Header().Get("Location"))
	}
	return id
}

func (p *provisionFixture) provision(id string, version int, headers ...[2]string) *httptest.ResponseRecorder {
	return p.do("POST", "/api/user/keyring/handoff/"+id+"/provision-app",
		map[string]any{"keyring_version": p.ring, "key_version": version, "sealed": p.sealed}, headers...)
}

func (p *provisionFixture) appRows() int {
	p.t.Helper()
	raw, err := store.OpenRawForTest(p.f.srv.cfg.DBPath)
	if err != nil {
		p.t.Fatal(err)
	}
	defer raw.Close()
	q := `SELECT count(*) FROM keyring_app_keys WHERE client_id='kypost'`
	var n int
	if err := raw.QueryRow(q).Scan(&n); err != nil {
		p.t.Fatal(err)
	}
	return n
}

func (p *provisionFixture) audited(action string) int {
	p.t.Helper()
	raw, err := store.OpenRawForTest(p.f.srv.cfg.DBPath)
	if err != nil {
		p.t.Fatal(err)
	}
	defer raw.Close()
	q := `SELECT count(*) FROM audit_events WHERE action=?`
	if store.OnPostgresTest() {
		q = `SELECT count(*) FROM audit_events WHERE action=$1`
	}
	var n int
	if err := raw.QueryRow(q, action).Scan(&n); err != nil {
		p.t.Fatal(err)
	}
	return n
}

// Test 8 (KyIdentity half): no capability, KYT2 claim or step-up means no key row.
func TestProvisionAppNeedsDeliveryEvidence(t *testing.T) {
	t.Parallel()
	p, cleanup := newProvisionFixture(t, "multi")
	defer cleanup()
	p.initKeyring()
	id := p.handoff()
	path := "/api/user/keyring/handoff/" + id + "/provision-app"

	if w := p.provision(id, 1); w.Code != 403 || p.appRows() != 0 {
		t.Fatalf("no evidence: %d rows=%d %s", w.Code, p.appRows(), w.Body.String())
	}
	// A capability that matches no active device wrapper is not evidence.
	if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", kb64('x', 32)}); w.Code != 403 || p.appRows() != 0 {
		t.Fatalf("wrong capability: %d rows=%d", w.Code, p.appRows())
	}
	// A step-up grant for another operation is not evidence.
	other := p.f.grant(t, "POST /api/user/keyring/other")
	if w := p.provision(id, 1, [2]string{StepUpHeader, other}); w.Code != 403 || p.appRows() != 0 {
		t.Fatalf("wrong-operation grant: %d rows=%d", w.Code, p.appRows())
	}
	// Another interaction id, a bad version and a bad envelope are refused before any write.
	if w := p.provision(strings.Repeat("a", 64), 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 404 {
		t.Fatalf("unknown interaction: %d", w.Code)
	}
	if w := p.provision(id, 2, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 400 || p.appRows() != 0 {
		t.Fatalf("key_version 2: %d", w.Code)
	}
	if w := p.do("POST", path, map[string]any{"keyring_version": p.ring, "key_version": 1, "sealed": kb64('s', 10)},
		[2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 400 {
		t.Fatalf("short sealed: %d", w.Code)
	}
	if p.audited("keyring.app_key_provisioned") != 0 {
		t.Fatal("audit written without a key")
	}

	// The capability of the active device wrapper provisions v1, once.
	if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 204 || p.appRows() != 1 {
		t.Fatalf("capability: %d rows=%d %s", w.Code, p.appRows(), w.Body.String())
	}
	if p.audited("keyring.app_key_provisioned") != 1 {
		t.Fatal("keyring.app_key_provisioned not audited")
	}
	if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 409 {
		t.Fatalf("second provision: %d", w.Code)
	}
	// A step-up grant for this exact route also works, and is spent.
	revoked := p.do("PUT", keyringPath+"/apps/kypost", map[string]any{"keyring_version": p.ring, "key_version": 2, "sealed": ""},
		[2]string{StepUpHeader, p.f.grant(t, "PUT "+keyringPath+"/apps/kypost")})
	if revoked.Code != 204 {
		t.Fatalf("revoke: %d %s", revoked.Code, revoked.Body.String())
	}
	// A revoked slot is never re-provisioned.
	if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 409 {
		t.Fatalf("revoked slot: %d", w.Code)
	}
}

func TestProvisionAppAcceptsStepUpGrantOnce(t *testing.T) {
	t.Parallel()
	p, cleanup := newProvisionFixture(t, "multi")
	defer cleanup()
	p.initKeyring()
	id := p.handoff()
	grant := p.f.grant(t, "POST /api/user/keyring/handoff/"+id+"/provision-app")
	if w := p.provision(id, 1, [2]string{StepUpHeader, grant}); w.Code != 204 || p.appRows() != 1 {
		t.Fatalf("step-up: %d rows=%d %s", w.Code, p.appRows(), w.Body.String())
	}
	if w := p.provision(id, 1, [2]string{StepUpHeader, grant}); w.Code != 409 && w.Code != 403 {
		t.Fatalf("grant replay: %d", w.Code)
	}
}

func TestProvisionAppIsHostedOnly(t *testing.T) {
	t.Parallel()
	p, cleanup := newProvisionFixture(t, "")
	defer cleanup()
	p.initKeyring()
	id := p.handoff()
	if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 404 || p.appRows() != 0 {
		t.Fatalf("single-tenant provision-app: %d", w.Code)
	}
}

// delivered is derived from evidence the server checked; a client-sent value is ignored.
func TestCompleteDerivesDelivered(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		headers func(p *provisionFixture, id string) [][2]string
		want    bool
	}{
		{"no evidence", func(*provisionFixture, string) [][2]string { return nil }, false},
		{"forged header", func(*provisionFixture, string) [][2]string { return [][2]string{{"X-Ky-Delivered", "true"}} }, false},
		{"unknown capability", func(*provisionFixture, string) [][2]string {
			return [][2]string{{"X-Ky-Keyring-Device", kb64('x', 32)}}
		}, false},
		{"device capability", func(p *provisionFixture, _ string) [][2]string {
			return [][2]string{{"X-Ky-Keyring-Device", p.capability}}
		}, true},
		{"step-up for this route", func(p *provisionFixture, id string) [][2]string {
			return [][2]string{{StepUpHeader, p.f.grant(p.t, "POST /api/user/keyring/handoff/"+id+"/complete")}}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, cleanup := newProvisionFixture(t, "multi")
			defer cleanup()
			p.initKeyring()
			id := p.handoff()
			if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 204 {
				t.Fatalf("provision: %d %s", w.Code, w.Body.String())
			}
			w := p.do("POST", "/api/user/keyring/handoff/"+id+"/complete?delivered=true", map[string]any{"delivered": true}, tc.headers(p, id)...)
			if w.Code != 200 {
				t.Fatalf("complete: %d %s", w.Code, w.Body.String())
			}
			var done struct{ Code string }
			if err := json.Unmarshal(w.Body.Bytes(), &done); err != nil {
				t.Fatal(err)
			}
			tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kypost", "", "https://mail.example/cb", p.verifier)
			if err != nil {
				t.Fatal(err)
			}
			claims := idTokenClaims(t, tokens.IDToken)
			got, _ := claims["keyring_handoff"].(map[string]any)
			if got == nil || got["delivered"] != tc.want || got["key_version"] != float64(1) || got["keyring_version"] != p.ring ||
				got["org_id"] != p.f.store.DefaultOrg().ID().String() || claims["org_id"] != got["org_id"] {
				t.Fatalf("keyring_handoff = %v, want delivered=%v", got, tc.want)
			}
		})
	}
}

func idTokenClaims(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// Single-tenant tokens do not change, and a code not issued by a handoff has no claim.
func TestSingleTenantIDTokenHasNoKeyringClaim(t *testing.T) {
	t.Parallel()
	p, cleanup := newProvisionFixture(t, "")
	defer cleanup()
	p.initKeyring()
	id := p.handoff()
	w := p.do("POST", "/api/user/keyring/handoff/"+id+"/complete", nil, [2]string{"X-Ky-Keyring-Device", p.capability})
	var done struct{ Code string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil {
		t.Fatalf("complete: %d", w.Code)
	}
	tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kypost", "", "https://mail.example/cb", p.verifier)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idTokenClaims(t, tokens.IDToken)["keyring_handoff"]; ok {
		t.Fatal("single-tenant ID token carries keyring_handoff")
	}
}

// Test 10: hosted rotation is off; revocation still works; single-tenant is unchanged.
func TestHostedRotationRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tenancy string
		want    int
	}{{"multi", 409}, {"", 204}} {
		p, cleanup := newProvisionFixture(t, tc.tenancy)
		p.initKeyring()
		put := func(version int, sealed string) int {
			op := "PUT " + keyringPath + "/apps/kypost"
			return p.do("PUT", keyringPath+"/apps/kypost", map[string]any{"keyring_version": p.ring, "key_version": version, "sealed": sealed},
				[2]string{StepUpHeader, p.f.grant(t, op)}).Code
		}
		if c := put(1, p.sealed); c != 204 {
			t.Fatalf("%q v1: %d", tc.tenancy, c)
		}
		if c := put(2, p.sealed); c != tc.want {
			t.Fatalf("%q v2 with sealed: %d, want %d", tc.tenancy, c, tc.want)
		}
		if tc.tenancy == "multi" {
			if c := put(2, ""); c != 204 {
				t.Fatalf("revoke at v2: %d", c)
			}
		}
		cleanup()
	}
}

// §5.4: revoking a device wrapper signs out the user's other sessions, hosted only.
func TestWrapperRevokeSignsOutOtherSessions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tenancy string
		signOut bool
	}{{"multi", true}, {"", false}} {
		p, cleanup := newProvisionFixture(t, tc.tenancy)
		p.initKeyring()
		other := newSession(t, p.f.store, p.f.user, timeIn(24))
		w := p.do("DELETE", keyringPath+"/wrappers/"+p.device, nil,
			[2]string{StepUpHeader, p.f.grant(t, "DELETE "+keyringPath+"/wrappers/"+p.device)})
		if w.Code != 204 {
			t.Fatalf("revoke wrapper: %d %s", w.Code, w.Body.String())
		}
		if s, _ := p.f.store.GetSessionByTokenHash(crypto.HashSHA256(p.f.cookie.Value), 24*time.Hour); s == nil {
			t.Fatalf("%q: the revoking session was signed out", tc.tenancy)
		}
		s, _ := p.f.store.GetSessionByTokenHash(crypto.HashSHA256(other), 24*time.Hour)
		if (s == nil) != tc.signOut {
			t.Fatalf("%q: other session alive=%v, want signed out=%v", tc.tenancy, s != nil, tc.signOut)
		}
		if tc.signOut {
			// A passkey wrapper's revocation leaves the other sessions alone.
			prf := uuid.NewString()
			add := p.do("POST", keyringPath+"/wrappers", map[string]any{"keyring_version": p.ring,
				"wrapper": map[string]string{"id": prf, "kind": "prf", "sealed": p.sealed, "credential_id": kb64('p', 16)}},
				[2]string{StepUpHeader, p.f.grant(t, "POST "+keyringPath+"/wrappers")})
			if add.Code != 204 {
				t.Fatalf("add prf wrapper: %d %s", add.Code, add.Body.String())
			}
			keep := newSession(t, p.f.store, p.f.user, timeIn(24))
			if w := p.do("DELETE", keyringPath+"/wrappers/"+prf, nil,
				[2]string{StepUpHeader, p.f.grant(t, "DELETE "+keyringPath+"/wrappers/"+prf)}); w.Code != 204 {
				t.Fatalf("revoke prf wrapper: %d", w.Code)
			}
			if s, _ := p.f.store.GetSessionByTokenHash(crypto.HashSHA256(keep), 24*time.Hour); s == nil {
				t.Fatal("revoking a passkey wrapper signed out another session")
			}
		}
		cleanup()
	}
}

func timeIn(hours int) time.Time { return time.Now().UTC().Add(time.Duration(hours) * time.Hour) }
