package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	kysync "github.com/Busnes-app/kyidentity-server/internal/sync"
)

// Billing's deadline is up to two hours from its own clock, which may run a little ahead.
func TestGuidedDeadlineAllowsForAnotherClock(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.noMail = true
	for name, c := range map[string]struct {
		in     time.Duration
		status int
	}{"ahead": {2*time.Hour + 50*time.Second, http.StatusCreated}, "longer": {2*time.Hour + 2*time.Minute, http.StatusBadRequest}, "over": {-time.Second, http.StatusBadRequest}} {
		address := name + "@mail.example.test"
		body := orgBody(name, address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"onboarding_grant_hash":%q,"onboarding_deadline":%d`, address, crypto.HashSHA256(strings.Repeat("a", 60)+name[:4]), time.Now().Add(c.in).Unix()))
		if status, _, response := ps.call(ps.billing, http.MethodPost, "/platform/v1/orgs/onboarding", "clock-"+name, body); status != c.status {
			t.Errorf("%s: %d %s, want %d", name, status, response, c.status)
		}
	}
}

func TestGuidedHostedSetup(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.noMail = true
	const address = "guided@mail.example.test"
	grant := strings.Repeat("a", 64)
	deadline := time.Now().Add(25 * time.Minute).Unix()
	body := orgBody("guided", address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"onboarding_grant_hash":%q,"onboarding_deadline":%d`, address, crypto.HashSHA256(grant), deadline))
	const create = "/platform/v1/orgs/onboarding"
	if status, _, _ := ps.call(ps.portal, http.MethodPost, create, "not-billing", body); status != http.StatusForbidden {
		t.Fatalf("member credential: %d", status)
	}
	status, org, response := ps.call(ps.billing, http.MethodPost, create, "new-guided", body)
	if status != http.StatusCreated || org["hosted_signup_mode"] != "guided" || org["holder_activated"] != false || org["onboarding_completed_at"] != nil {
		t.Fatalf("create guided: %d %s", status, response)
	}
	if status, _, replay := ps.call(ps.billing, http.MethodPost, create, "new-guided", body); status != http.StatusCreated || replay != response {
		t.Fatalf("create replay: %d %s", status, replay)
	}
	orgPath := "/platform/v1/orgs/" + org["id"].(string)
	if status, _, _ := ps.call(ps.billing, http.MethodPost, orgPath+"/expire-hosted", "live-expiry", fmt.Sprintf(`{"revision":2,"delete_after":%d}`, deadline+60)); status != http.StatusConflict {
		t.Fatalf("live reservation expired: %d", status)
	}
	if ps.mailsTo(address) != 0 {
		t.Fatal("guided signup sent an invite")
	}
	probeGuidedPasswordRoutes(t, ps.srv, grant)

	// The credential step is OPAQUE register/start and finish under the onboarding grant.
	const chosen = "guided holder chose this"
	if w := redeemLink(t, ps.srv, "onboarding_grant", crypto.HashSHA256(grant), chosen); w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 0 {
		t.Fatalf("wrong grant: %d %s", w.Code, w.Body)
	}
	w := redeemLink(t, ps.srv, "onboarding_grant", grant, chosen)
	var setup string
	for _, c := range w.Result().Cookies() {
		if c.Name == guidedCookie && c.Secure && c.HttpOnly && c.SameSite == http.SameSiteStrictMode {
			setup = c.Value
		}
	}
	if w.Code != http.StatusOK || setup == "" {
		t.Fatalf("guided register/finish: %d %s %v", w.Code, w.Body, w.Result().Cookies())
	}
	if w := redeemLink(t, ps.srv, "onboarding_grant", grant, chosen); w.Code != http.StatusBadRequest {
		t.Fatalf("grant replay: %d %s", w.Code, w.Body)
	}
	u, err := ps.db.GetUserByEmail(address)
	if err != nil || u == nil || !u.Pending || u.Status == "active" || u.PasswordHash != "" {
		t.Fatalf("credential step did not keep a pending, password-free identity: %v", err)
	}
	if record, version, err := ps.db.OpaqueRecord(u.ID); err != nil || record == nil || version != 1 {
		t.Fatalf("the grant registered no OPAQUE record: %d %v", version, err)
	}
	if _, err := ps.db.Org(u.Org()).IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("guided holder can obtain a legacy link: %v", err)
	}
	get := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(w, r)
		return w
	}
	cookie := &http.Cookie{Name: guidedCookie, Value: setup}
	if w := get("/api/auth/me", cookie); w.Code != http.StatusUnauthorized {
		t.Fatalf("setup cookie authenticated as a login: %d", w.Code)
	}
	if w := get("/api/onboarding/status", cookie); w.Code != http.StatusOK {
		t.Fatalf("setup status: %d %s", w.Code, w.Body)
	}
	if status, org, _ := ps.call(ps.billing, http.MethodGet, orgPath, "", ""); status != http.StatusOK || org["hosted_signup_mode"] != "guided" || org["onboarding_completed_at"] != nil || org["hosted_holder_activated_at"] != nil {
		t.Fatalf("credential step changed the trial clock: %d %+v", status, org)
	}
	if err := completeFixtureGuidedSetup(t.Context(), ps.db, setup); err != nil {
		t.Fatal(err)
	}
	if err := completeFixtureGuidedSetup(t.Context(), ps.db, setup); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("setup credential survives completion: %v", err)
	}
	if w := get("/api/onboarding/status", cookie); w.Code != http.StatusUnauthorized {
		t.Fatalf("setup status after completion: %d", w.Code)
	}
	_, completed, _ := ps.call(ps.billing, http.MethodGet, orgPath, "", "")
	verifyGuidedEvent(t, ps, completed)
}

// No server ever receives a password (OPAQUE). Every guided-looking route must refuse a
// password-bearing body without spending the grant.
func probeGuidedPasswordRoutes(t *testing.T, srv *Server, grant string) {
	t.Helper()
	payload := fmt.Sprintf(`{"grant":%q,"address":"guided@mail.example.test","password":"correct-horse-battery","new_password":"correct-horse-battery","passphrase":"correct-horse-battery"}`, grant)
	for _, path := range []string{"password", "resume", "credential", "register", "setup", "status", "complete"} {
		r := httptest.NewRequest(http.MethodPost, "/api/onboarding/"+path, strings.NewReader(payload))
		r.RemoteAddr = "192.0.2.3:1234"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", srv.cfg.Origin)
		r.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: "csrf-fixture"})
		r.Header.Set("X-CSRF-Token", "csrf-fixture")
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, r)
		// No such route, or the global gate refuses the password field before routing (OPAQUE).
		refused := w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "password_not_accepted")
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed && !refused {
			t.Errorf("POST /api/onboarding/%s took a password body: %d", path, w.Code)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("POST /api/onboarding/%s set a cookie", path)
		}
	}
	if user, err := srv.store.GuidedGrantUser(t.Context(), grant); err != nil || user == "" {
		t.Fatalf("a password route spent the grant: %q %v", user, err)
	}
}

// TestGuidedRoutesTakeNoPassword fails if guided handler code names a password-like field
// or reaches the server password hashing package.
func TestGuidedRoutesTakeNoPassword(t *testing.T) {
	t.Parallel()
	f, err := parser.ParseFile(token.NewFileSet(), "guided_onboarding.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	banned := regexp.MustCompile(`(?i)pass(word|phrase)|secret|argon|verifier`)
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if banned.MatchString(n.Name) {
				t.Errorf("guided handler names %q", n.Name)
			}
		case *ast.BasicLit:
			if banned.MatchString(n.Value) {
				t.Errorf("guided handler literal %s", n.Value)
			}
		case *ast.ImportSpec:
			if strings.HasSuffix(n.Path.Value, `/internal/auth"`) {
				t.Error("guided handler imports internal/auth")
			}
		}
		return true
	})
}

func verifyGuidedEvent(t *testing.T, ps *platformSuite, org map[string]any) {
	t.Helper()
	secret := strings.Repeat("s", 40)
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 4)
	billing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		h := syncauth.FromRequest(r)
		if _, signatureErr := syncauth.Verify([]byte(secret), h, body, syncauth.Options{}); err != nil || signatureErr != nil {
			t.Error("billing refused an unsigned fixture event", errors.Join(err, signatureErr))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if h.EventType == "org.onboarding_completed" {
			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil || decoded["event_id"] != h.EventID || decoded["type"] != h.EventType {
				t.Error("wire payload disagrees with its signed fields", err)
			}
			received <- body
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer billing.Close()
	eng := kysync.NewEngine(ps.db, ps.srv.cfg.EncryptionKey)
	eng.SetPlatformEventsURL(billing.URL)
	if err := eng.DeliverPlatformEvents(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(received) != 1 {
		t.Fatalf("signed completion deliveries = %d", len(received))
	}
	var body map[string]any
	if err := json.Unmarshal(<-received, &body); err != nil || org["onboarding_completed_at"] == nil || body["at"] != org["onboarding_completed_at"] || body["onboarding_completed_at"] != body["at"] || body["org_id"] != org["id"] {
		t.Fatalf("delivery and org read disagree: %v %v", body, err)
	}
}
