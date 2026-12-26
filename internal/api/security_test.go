package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
	"github.com/google/uuid"
)

var testCSRFKey = []byte("0123456789abcdef0123456789abcdef")

func newUser(t *testing.T, db *store.Store, role string) *store.User {
	t.Helper()
	hash, err := auth.HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{
		ID: uuid.New().String(), Username: "u" + uuid.New().String()[:8],
		DisplayName: "U", Email: uuid.New().String()[:8] + "@x.test",
		PasswordHash: hash, Role: role, Status: "active",
	}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return u
}

func newSession(t *testing.T, db *store.Store, u *store.User, expires time.Time) string {
	t.Helper()
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(&store.Session{
		ID: uuid.New().String(), UserID: u.ID, SessionTokenHash: crypto.HashSHA256(raw),
		IPAddress: "1.2.3.4", UserAgent: "test", ExpiresAt: expires,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return raw
}

func newClient(t *testing.T, db *store.Store, id string, uris, scopes []string) {
	t.Helper()
	u, _ := json.Marshal(uris)
	s, _ := json.Marshal(scopes)
	if err := db.CreateOAuthClient(&store.OAuthClient{
		ID: id, ClientName: id, ClientType: "public",
		RedirectURIsJSON: string(u), AllowedScopesJSON: string(s), Enabled: true,
	}, nil); err != nil {
		t.Fatalf("CreateOAuthClient: %v", err)
	}
	allowTestAppAccess(t, db, id)
}

// An expired session must not authorise anything, including SSO. Relying on a background
// cleanup goroutine to enforce expiry means expiry is not enforced.
func TestExpiredSessionCannotMintAuthorizationCode(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(-30*24*time.Hour))
	newClient(t, db, "kypost", []string{"https://mail.example.com/callback"}, []string{"openid"})

	req := httptest.NewRequest("GET",
		"/oauth/authorize?client_id=kypost&redirect_uri=https%3A%2F%2Fmail.example.com%2Fcallback"+
			"&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256", nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	if loc := rr.Header().Get("Location"); strings.Contains(loc, "code=") {
		t.Errorf("expired session minted an authorization code: %s", loc)
	}
}

func TestLiveSessionStillMintsAuthorizationCode(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(24*time.Hour))
	newClient(t, db, "kypost", []string{"https://mail.example.com/callback"}, []string{"openid"})

	req := httptest.NewRequest("GET",
		"/oauth/authorize?client_id=kypost&redirect_uri=https%3A%2F%2Fmail.example.com%2Fcallback"+
			"&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256", nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	if loc := rr.Header().Get("Location"); !strings.Contains(loc, "code=") {
		t.Errorf("a live session failed to get an authorization code: %d %s", rr.Code, loc)
	}
}

// Confidential clients get no exemption from S256 PKCE at authorize.
func TestAuthorizeRequiresS256PKCEForConfidentialClients(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(24*time.Hour))
	newClient(t, db, "kypost", []string{"https://mail.example.com/callback"}, []string{"openid"})
	c, err := db.GetOAuthClientByID("kypost")
	if err != nil {
		t.Fatal(err)
	}
	c.ClientType, c.ClientSecretHash = "confidential", "unused"
	if err := db.UpdateOAuthClient(c); err != nil {
		t.Fatal(err)
	}

	for name, pkce := range map[string]string{
		"none":  "",
		"plain": "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=plain",
		"bare":  "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
	} {
		req := httptest.NewRequest("GET", "/oauth/authorize?client_id=kypost&redirect_uri=https%3A%2F%2Fmail.example.com%2Fcallback&response_type=code&scope=openid"+pkce, nil)
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		if loc := rr.Header().Get("Location"); strings.Contains(loc, "code=") || !strings.Contains(loc, "error=invalid_request") {
			t.Errorf("%s: confidential client without S256 PKCE: %d %s", name, rr.Code, loc)
		}
	}
}

// The limiter keys on client IP. If a peer can name its own IP, the limiter is decorative.
func TestForwardedHeadersIgnoredFromUntrustedPeers(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey) // no trusted proxies, the shipped default

	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "10.89.0.9:5555"
	req.Header.Set("CF-Connecting-IP", "203.0.113.7")
	req.Header.Set("X-Forwarded-For", "203.0.113.8")

	if got := mm.ClientIP(req); got != "10.89.0.9" {
		t.Errorf("ClientIP = %q, want the real peer 10.89.0.9; forwarding headers were believed", got)
	}
}

func TestForwardedHeadersHonouredFromTrustedProxy(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.89.0.1/32"}, config.DefaultForwardedHeader, testCSRFKey)

	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "10.89.0.1:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.8")

	if got := mm.ClientIP(req); got != "203.0.113.8" {
		t.Errorf("ClientIP = %q, want 203.0.113.8 from the configured proxy", got)
	}
}

func TestRateLimiterCannotBeBypassedByHeaderRotation(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey)
	passed := 0
	h := mm.RateLimit("login", 3, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { passed++ }))

	for i := 0; i < 50; i++ {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.89.0.9:5555"
		// Well-formed addresses, so the limiter is being asked to reject them on the
		// forwarding rule rather than on a parse failure.
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i%250+1))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if passed > 3 {
		t.Errorf("%d/50 requests passed a 3-token limiter by rotating a forwarded header", passed)
	}
}

// The deployment names one forwarding contract. Any other header is just a string a caller
// sent, and believing it is how an attacker picks their own rate-limit bucket.
func TestOnlyTheConfiguredForwardedHeaderIsHonoured(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.89.0.1/32"}, "X-Forwarded-For", testCSRFKey)

	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "10.89.0.1:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.8")
	req.Header.Set("CF-Connecting-IP", "198.51.100.1")
	req.Header.Set("X-Real-IP", "198.51.100.2")

	if got := mm.ClientIP(req); got != "203.0.113.8" {
		t.Errorf("ClientIP = %q, want 203.0.113.8; a header the deployment does not use was believed", got)
	}
}

func TestCloudflareDeploymentUsesItsOwnHeader(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.89.0.1/32"}, "CF-Connecting-IP", testCSRFKey)

	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "10.89.0.1:5555"
	req.Header.Set("CF-Connecting-IP", "203.0.113.8")
	req.Header.Set("X-Forwarded-For", "198.51.100.1")

	if got := mm.ClientIP(req); got != "203.0.113.8" {
		t.Errorf("ClientIP = %q, want the configured CF-Connecting-IP value", got)
	}
}

// A Cloudflare Tunnel trusts 0.0.0.0/0, so every IPv4 client is inside the trusted range.
// Each must still be keyed as itself, not as the tunnel: otherwise a stranger's failed
// passwords lock the admin out from every address.
func TestTunnelTrustingEverythingStillNamesTheClient(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"0.0.0.0/0"}, "CF-Connecting-IP", testCSRFKey)
	for _, client := range []string{"203.0.113.8", "198.51.100.1", "2001:db8::1"} {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "172.18.0.5:5555"
		req.Header.Set("CF-Connecting-IP", client)
		if got := mm.ClientIP(req); got != client {
			t.Errorf("ClientIP = %q, want the client %s", got, client)
		}
	}
}

// An unparseable value is not an identity. Keying a limiter or an audit row on an arbitrary
// string lets a caller mint a fresh bucket per request.
func TestMalformedForwardedValueFallsBackToPeer(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.89.0.1/32"}, config.DefaultForwardedHeader, testCSRFKey)

	for _, bad := range []string{"not-an-ip", "", "203.0.113.8, garbage, 10.89.0.1", "<script>"} {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.89.0.1:5555"
		req.Header.Set("X-Forwarded-For", bad)
		if got := mm.ClientIP(req); got != "10.89.0.1" {
			t.Errorf("ClientIP for %q = %q, want the peer 10.89.0.1", bad, got)
		}
	}
}

// With two proxies in front, the rightmost entries are ours and the client is the first hop
// we did not write. Taking the leftmost entry instead would attribute the request to
// whatever the client prepended.
func TestForwardedChainSkipsTrustedHops(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.89.0.0/24"}, config.DefaultForwardedHeader, testCSRFKey)

	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "10.89.0.1:5555"
	// The client claimed 198.51.100.9; the edge appended the address it actually saw.
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 203.0.113.8, 10.89.0.2")

	if got := mm.ClientIP(req); got != "203.0.113.8" {
		t.Errorf("ClientIP = %q, want 203.0.113.8; a client-supplied entry was attributed", got)
	}
}

// An unbounded limiter map is a memory-exhaustion primitive against the whole suite:
// each distinct client IP allocates a bucket that is never reclaimed.
func TestRateLimiterEvictsIdleEntries(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.0.0.0/8"}, config.DefaultForwardedHeader, testCSRFKey)
	clock := time.Now()
	mm.now = func() time.Time { return clock }

	h := mm.RateLimit("login", 5, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	hit := func(i int) {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:5555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.%d.%d", i/250, i%250+1))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	for i := 0; i < 500; i++ {
		hit(i)
	}
	if got := mm.TrackedLimiters(); got < 500 {
		t.Fatalf("expected 500 live buckets, got %d", got)
	}

	// Long after every bucket has refilled, they carry no state worth keeping.
	clock = clock.Add(30 * time.Minute)
	mm.sweepLimiters()

	if got := mm.TrackedLimiters(); got > 10 {
		t.Errorf("limiter map still holds %d entries 30 minutes after last use; it must be reclaimed", got)
	}
}

// An exhausted slow bucket (login pushes: 5 an hour) is live state however long idle;
// sweeping it would hand a password holder a fresh allowance every ten minutes.
func TestRateLimiterSweepKeepsExhaustedSlowBuckets(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey)
	clock := time.Now()
	mm.now = func() time.Time { return clock }
	for i := 0; i < 5; i++ {
		if !mm.allowRateLimit("login_push:u", 5, 5/3600.0) {
			t.Fatalf("push %d refused inside the allowance", i)
		}
	}
	clock = clock.Add(11 * time.Minute)
	mm.sweepLimiters()
	if mm.TrackedLimiters() != 1 {
		t.Fatal("swept a bucket that had not refilled")
	}
	allowed := 0
	for i := 0; i < 5; i++ {
		if mm.allowRateLimit("login_push:u", 5, 5/3600.0) {
			allowed++
		}
	}
	if allowed != 0 {
		t.Fatalf("%d pushes allowed 11 minutes after the hourly allowance was spent; want 0", allowed)
	}
}

func TestRateLimiterIsHardCapped(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.0.0.0/8"}, config.DefaultForwardedHeader, testCSRFKey)
	mm.maxLimiters = 50
	h := mm.RateLimit("login", 5, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	for i := 0; i < 500; i++ {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:5555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.%d.%d", i/250, i%250+1))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if got := mm.TrackedLimiters(); got > 51 {
		t.Errorf("limiter map grew to %d entries past its %d cap and the overflow bucket", got, 50)
	}
}

// Reaching the cap must not reset the clients already being throttled. Evicting live buckets
// under pressure means a botnet can hand its own members a fresh allowance on demand.
func TestRateLimiterAtCapacityDoesNotResetActiveOffenders(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.0.0.0/8"}, config.DefaultForwardedHeader, testCSRFKey)
	mm.maxLimiters = 20
	clock := time.Now()
	mm.now = func() time.Time { return clock }

	passed := 0
	h := mm.RateLimit("login", 2, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { passed++ }))

	offender := func() *http.Request {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:5555"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")
		return req
	}

	// Spend the offender's allowance.
	for i := 0; i < 5; i++ {
		h.ServeHTTP(httptest.NewRecorder(), offender())
	}
	if passed != 2 {
		t.Fatalf("offender got %d requests through a 2-token bucket", passed)
	}

	// Now flood the map with distinct clients until it is at capacity.
	for i := 1; i < 400; i++ {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:5555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.%d.%d, 10.0.0.1", i/250+1, i%250+1))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	before := passed
	for i := 0; i < 5; i++ {
		h.ServeHTTP(httptest.NewRecorder(), offender())
	}
	if passed != before {
		t.Errorf("the throttled client got %d more requests through after the map filled; "+
			"its bucket was evicted and refilled", passed-before)
	}
}

// A full map of refilled buckets carries no state, so it must not refuse a new client.
func TestRateLimiterAtCapacityReplacesRefilledBucket(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.0.0.0/8"}, config.DefaultForwardedHeader, testCSRFKey)
	mm.maxLimiters = 20
	clock := time.Now()
	mm.now = func() time.Time { return clock }
	h := mm.RateLimit("login", 1, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	hit := func(i int) int {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:5555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := range 20 {
		hit(i)
	}
	// With only spent buckets, newcomers share the overflow bucket (H8) until it is spent.
	for i := range overflowScale {
		if code := hit(100 + i); code != http.StatusOK {
			t.Fatalf("newcomer %d at capacity with only spent buckets: %d, want the overflow bucket", i, code)
		}
	}
	if code := hit(20); code != http.StatusTooManyRequests {
		t.Fatalf("new client at capacity with the overflow spent: %d, want 429", code)
	}
	if got := mm.TrackedLimiters(); got != 21 {
		t.Fatalf("map holds %d buckets, want the cap of 20 and the overflow bucket", got)
	}
	// One second refills every bucket; well inside the minute the sweep waits for.
	clock = clock.Add(time.Second)
	if code := hit(20); code != http.StatusOK {
		t.Fatalf("new client refused while every bucket was refilled: %d", code)
	}
	if got := mm.TrackedLimiters(); got != 21 {
		t.Fatalf("map holds %d buckets, want the cap of 20 and the overflow bucket", got)
	}
}

func TestRateLimiterSweeperStopsWithContext(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.0.0.0/8"}, config.DefaultForwardedHeader, testCSRFKey)
	clock := time.Now()
	mm.now = func() time.Time { return clock }
	mm.allowRateLimit("login:198.51.100.1", 5, 1)
	clock = clock.Add(30 * time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { mm.sweepLimitersEvery(ctx, time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for mm.TrackedLimiters() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("background sweep never reclaimed the idle bucket")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sweeper outlived its context")
	}
}

func TestServerHasTimeouts(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	if srv.httpServer.ReadHeaderTimeout == 0 {
		t.Error("ReadHeaderTimeout is unset; the server is open to slowloris")
	}
	if srv.httpServer.ReadTimeout == 0 {
		t.Error("ReadTimeout is unset")
	}
	if srv.httpServer.WriteTimeout == 0 {
		t.Error("WriteTimeout is unset")
	}
	if srv.httpServer.IdleTimeout == 0 {
		t.Error("IdleTimeout is unset")
	}
}

func TestSensitiveRoutesAreNoStoreAndCSPForbidsInlineScript(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self' 'unsafe-inline'") {
		t.Fatal("CSP still permits inline scripts")
	}
}

// Fonts and styles ship with the binary; nothing third-party may restyle the sign-in page.
func TestKeyringCSPAllowsWasmButNotJavaScriptEval(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/keyring-handoff", nil))
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'wasm-unsafe-eval';") || strings.Contains(csp, "'unsafe-eval'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("keyring page CSP=%q", csp)
	}
}

func TestCSPServesStylesAndFontsFromSelfOnly(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/me", nil))
	seen := 0
	for _, directive := range strings.Split(rec.Header().Get("Content-Security-Policy"), ";") {
		f := strings.Fields(directive)
		if len(f) == 0 || (f[0] != "style-src" && f[0] != "font-src") {
			continue
		}
		seen++
		for _, src := range f[1:] {
			if src != "'self'" && src != "'unsafe-inline'" && src != "data:" {
				t.Errorf("%s admits %s", f[0], src)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("want style-src and font-src, found %d of them", seen)
	}
}

func TestRegisteredURLsRejectUnsafeSchemes(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"javascript:alert(1)", "http://example.test/callback", "https://user@example.test/callback#fragment"} {
		if err := validateExternalURL(raw); err == nil {
			t.Errorf("unsafe URL %q was accepted", raw)
		}
	}
	if err := validateExternalURL("https://app.example.test/callback"); err != nil {
		t.Fatalf("HTTPS URL rejected: %v", err)
	}
	if err := validateExternalURL("http://localhost:3000/callback"); err != nil {
		t.Fatalf("loopback HTTP URL rejected: %v", err)
	}
}

// An unbounded body on an unauthenticated endpoint is a memory exhaustion primitive.
func TestOversizedRequestBodyIsRejected(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	huge := `{"username":"a","password":"` + strings.Repeat("x", 4<<20) + `"}`
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(huge))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	if rr.Code == http.StatusOK {
		t.Error("a 4 MB login body was accepted")
	}
}

// Argon2 runs at 64 MB per verification. An unbounded password is a memory amplifier.
func TestAbsurdlyLongPasswordIsRejectedBeforeHashing(t *testing.T) {
	t.Parallel()
	if _, err := auth.HashPassword(strings.Repeat("x", 100000)); err == nil {
		t.Error("HashPassword accepted a 100k-character password")
	}
}

// GET is exempt from CSRF validation by design, so no GET route may change state.
func TestAdminApplicationsGetIsARead(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	before, err := db.ListApplications()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/admin/applications", nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GET /api/admin/applications returned %d; it should list applications", rr.Code)
	}
	after, err := db.ListApplications()
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Errorf("a GET changed application count from %d to %d", len(before), len(after))
	}
}

func TestApplicationIconSelectionIsBounded(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	bad := adminRequest(t, srv, "POST", "/api/admin/applications", cookie,
		`{"name":"External","url":"https://app.example.test","iconName":"javascript"}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("unknown icon returned %d, want 400", bad.Code)
	}

	good := adminRequest(t, srv, "POST", "/api/admin/applications", cookie,
		`{"name":"External","url":"https://app.example.test"}`)
	if good.Code != http.StatusOK {
		t.Fatalf("default favicon returned %d: %s", good.Code, good.Body.String())
	}
	apps, err := db.ListApplications()
	if err != nil || len(apps) != 1 || apps[0].IconName != "favicon" {
		t.Fatalf("default icon was not favicon: %+v, %v", apps, err)
	}
}

// postLogin issues a login request that actually reaches the credential check: the CSRF
// middleware rejects a bare POST long before any password is verified.
func postLogin(t *testing.T, srv *Server, username, password, ip string) (int, time.Duration) {
	t.Helper()
	// Pre-login there is no session to bind to, which is exactly the case the server
	// issues an unbound token for.
	start := time.Now()
	rr := loginWith(t, srv, ip, username, password, "")
	return rr.Code, time.Since(start)
}

// A missing username must cost the same as a wrong password, or usernames are enumerable.
func TestLoginDoesNotRevealWhetherAUserExists(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	existing := newUser(t, db, "user")
	registerFixturePassword(t, srv, existing.ID, "correct-horse-battery")

	postLogin(t, srv, "warm-up", "definitely-wrong-password", "198.51.100.9") // first-request setup is not the account's
	// In turns, and until both have met a calm moment: a busy machine slows either name for a
	// while, but a difference in the work stays however often one asks.
	realCode, fakeCode := 0, 0
	realDur, fakeDur := time.Hour, time.Hour
	for i := 0; i < 5 || i < 40 && (fakeDur*2 < realDur || realDur*2 < fakeDur); i++ {
		var d time.Duration
		realCode, d = postLogin(t, srv, existing.Username, "definitely-wrong-password", fmt.Sprintf("198.51.100.%d", 10+i/4))
		realDur = min(realDur, d)
		fakeCode, d = postLogin(t, srv, "no-such-user-here", "definitely-wrong-password", fmt.Sprintf("198.51.100.%d", 30+i/4))
		fakeDur = min(fakeDur, d)
		if fakeCode != realCode {
			t.Fatalf("status differs by user existence: real=%d fake=%d", realCode, fakeCode)
		}
	}

	if realCode != http.StatusUnauthorized {
		t.Fatalf("a wrong password for a real user returned %d, want 401", realCode)
	}
	// A path that skips the other's work identifies valid usernames.
	if fakeDur*2 < realDur || realDur*2 < fakeDur {
		t.Errorf("unknown user answered in %v vs %v for a real user; timing reveals valid usernames",
			fakeDur, realDur)
	}
}

// Repeated failures must lock the account regardless of which IP they arrive from.
// Owner decision (login lockout): wrong passwords spread over many addresses never lock
// the owner out from a clean one; the spray is the login_failures alert's to report.
func TestFailuresFromOtherAddressesDoNotLockTheOwnerOut(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")

	for i := 0; i < store.MaxFailedLogins+2; i++ {
		postLogin(t, srv, u.Username, "wrong-password-guess", fmt.Sprintf("198.51.100.%d", 20+i))
	}

	if code, _ := postLogin(t, srv, u.Username, "correct-horse-battery", "203.0.113.99"); code != http.StatusOK {
		t.Errorf("guesses from other addresses locked the owner out: %d", code)
	}
}

// Session cookies must carry Secure whenever the operator has said so, even if the proxy
// does not forward X-Forwarded-Proto.
func TestSessionCookieIsSecureWhenConfigured(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.SecureCookies = true })
	defer cleanup()
	u := newUser(t, db, "user")

	rr := login(t, srv, u.Username, "correct-horse-battery")
	if rr.Code != http.StatusOK {
		t.Fatalf("login returned %d: %s", rr.Code, rr.Body.String())
	}
	found := false
	for _, c := range rr.Result().Cookies() {
		if c.Name == "kyidentity_session" {
			found = true
			if !c.Secure {
				t.Error("session cookie was issued without the Secure flag despite KYIDENTITY_SECURE_COOKIES")
			}
		}
	}
	if !found {
		t.Fatal("no session cookie was issued")
	}
}

// X-Forwarded-Proto from an untrusted peer must not decide cookie flags.
func TestUntrustedForwardedProtoDoesNotSetSecure(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey)
	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "203.0.113.5:1"
	req.Header.Set("X-Forwarded-Proto", "https")

	if mm.IsHTTPS(req) {
		t.Error("X-Forwarded-Proto from an untrusted peer was believed")
	}
}

func TestRevokedTokenIsRejectedAtUserinfo(t *testing.T) {
	t.Parallel()
	srv, db, _, _, oe, cleanup := setupTestServer(t)
	defer cleanup()

	u := newUser(t, db, "user")
	newClient(t, db, "kynotes", []string{"https://notes.example.com/callback"}, []string{"openid"})

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	code, err := oe.CreateAuthorizationCode("kynotes", oauthSession(t, db, u.ID), "https://notes.example.com/callback", "openid", challenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := oe.ExchangeAuthorizationCode(code, "kynotes", "", "https://notes.example.com/callback", verifier)
	if err != nil {
		t.Fatal(err)
	}

	userinfo := func() int {
		req := httptest.NewRequest("GET", "/oauth/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+resp.AccessToken)
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr.Code
	}

	if got := userinfo(); got != http.StatusOK {
		t.Fatalf("fresh access token rejected: %d", got)
	}

	form := url.Values{"token": {resp.AccessToken}, "client_id": {"kynotes"}}
	req := httptest.NewRequest("POST", "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("revocation returned %d", rr.Code)
	}

	if got := userinfo(); got == http.StatusOK {
		t.Error("a revoked access token still worked at userinfo")
	}
}

// Disabling a user must cut off tokens already in the wild, not just new logins.
func TestDisablingUserRevokesOutstandingTokens(t *testing.T) {
	t.Parallel()
	srv, db, _, _, oe, cleanup := setupTestServer(t)
	defer cleanup()

	admin := newUser(t, db, "admin")
	adminCookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	victim := newUser(t, db, "user")
	newClient(t, db, "kynotes", []string{"https://notes.example.com/callback"}, []string{"openid"})

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	code, _ := oe.CreateAuthorizationCode("kynotes", oauthSession(t, db, victim.ID), "https://notes.example.com/callback", "openid", challenge, "S256")
	resp, err := oe.ExchangeAuthorizationCode(code, "kynotes", "", "https://notes.example.com/callback", verifier)
	if err != nil {
		t.Fatal(err)
	}

	csrf := srv.middleware.IssueCSRFToken(adminCookie)
	body := `{"status":"disabled"}`
	req := httptest.NewRequest("PUT", "/api/admin/users/"+victim.ID, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set(StepUpHeader, mintStepUp(t, srv, adminCookie, "PUT /api/admin/users/"+victim.ID))
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: adminCookie})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("disabling the user returned %d: %s", rr.Code, rr.Body.String())
	}

	req = httptest.NewRequest("GET", "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+resp.AccessToken)
	rr = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	if rr.Code == http.StatusOK {
		t.Error("a disabled user's outstanding access token still worked")
	}
}

// A deletion ends access in every paired product at once, and its erasure reaches them even
// though the source user no longer exists.
func TestDeletingUserQueuesDeletionSyncEvent(t *testing.T) {
	t.Parallel()
	srv, db, syncEngine, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	victim := newUser(t, db, "user")

	ps, _, err := syncEngine.CreateSystem(&sync.CreateSystemRequest{
		Name:        "KyPost",
		SystemType:  "kypost",
		CallbackURL: "https://kypost.example.com/scim/v2",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, ps.ID)
	// The connector holds the account once its create is acknowledged.
	creates, err := db.ClaimDueSyncEvents(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range creates {
		if ok, err := db.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := db.FinishSyncDelivery(ev, "delivered", "", 1, nil); err != nil {
			t.Fatal(err)
		}
	}

	rr := adminRequest(t, srv, "DELETE", "/api/admin/users/"+victim.ID, cookie, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("deleting user returned %d: %s", rr.Code, rr.Body.String())
	}
	for _, want := range []string{"user.updated", "user.deleted"} {
		if want == "user.deleted" {
			if rr := adminRequest(t, srv, "POST", "/api/admin/users/"+victim.ID+"/erase", cookie, `{"confirm":"`+victim.Username+`"}`); rr.Code != http.StatusOK {
				t.Fatalf("erasing the user returned %d: %s", rr.Code, rr.Body.String())
			}
			if user, err := db.DefaultOrg().GetUserByID(victim.ID); err != nil || user != nil {
				t.Fatalf("erased user still present: user=%+v err=%v", user, err)
			}
		}
		pending, err := db.GetPendingSyncEvents(10)
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) != 1 || pending[0].UserID != victim.ID || pending[0].EventType != want || !strings.Contains(pending[0].PayloadJSON, `"active":false`) {
			t.Fatalf("expected one queued %s for %s, got %+v", want, victim.ID, pending)
		}
	}
}

// A matching cookie/header pair proves only that the caller set both, which any party able
// to write a cookie for this domain can do. A token that was never issued to this session
// must not pass.
func TestForgedCSRFTokenIsRejected(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	forged, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/admin/users", strings.NewReader(`{"username":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", forged)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: forged})
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("a self-chosen CSRF token was accepted (status %d); double-submit alone is not a check", rr.Code)
	}
}

func TestIssuedCSRFTokenIsAccepted(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	csrf := srv.middleware.IssueCSRFToken(cookie)

	req := httptest.NewRequest("POST", "/api/admin/users/"+admin.ID+"/revoke-sessions", nil)
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	if rr.Code == http.StatusForbidden {
		t.Errorf("a correctly issued CSRF token was rejected: %s", rr.Body.String())
	}
}

// mintStepUp issues a fresh single-use step-up grant for the session behind sessionToken,
// standing in for the operator re-entering their password and authenticator code.
func mintStepUp(t *testing.T, srv *Server, sessionToken, operation string) string {
	t.Helper()
	return mintStepUpForOrg(t, srv, sessionToken, operation, "")
}

// mintStepUpForOrg issues a fresh single-use step-up grant bound to org when non-empty.
func mintStepUpForOrg(t *testing.T, srv *Server, sessionToken, operation, org string) string {
	t.Helper()
	sess, err := srv.store.GetSessionByTokenHash(crypto.HashSHA256(sessionToken), time.Hour)
	if err != nil || sess == nil {
		t.Fatalf("no live session behind the test cookie: %v", err)
	}
	// As the real step-up: whoever has a factor proves one.
	methods, err := srv.auth.stepUpMethods(sess.UserID, operation)
	if err != nil {
		t.Fatal(err)
	}
	factor := ""
	if len(methods) > 0 {
		factor = methods[0]
	}
	return mintFactorStepUp(t, srv, sessionToken, stepUpBoundOperation(operation, org), factor)
}

// mintFactorStepUp is mintStepUp for a grant that proved factor ("" for the password alone).
func mintFactorStepUp(t *testing.T, srv *Server, sessionToken, operation, factor string) string {
	t.Helper()
	sess, err := srv.store.GetSessionByTokenHash(crypto.HashSHA256(sessionToken), time.Hour)
	if err != nil || sess == nil {
		t.Fatalf("no live session behind the test cookie: %v", err)
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	op, boundOrg := splitStepUpOperation(operation)
	if err := srv.store.CreateStepUpToken(&store.StepUpToken{
		ID: uuid.New().String(), UserID: sess.UserID, SessionID: sess.ID,
		Operation: stepUpBoundOperation(op, boundOrg), TokenHash: crypto.HashSHA256(raw), FactorMethod: factor, ExpiresAt: time.Now().UTC().Add(StepUpTTL),
	}, nil); err != nil {
		t.Fatalf("CreateStepUpToken: %v", err)
	}
	return raw
}

// adminRequest performs an authenticated admin call with a correctly issued CSRF token and a
// fresh step-up grant, which is what the destructive admin routes now require.
func adminRequest(t *testing.T, srv *Server, method, path, cookie, body string) *httptest.ResponseRecorder {
	t.Helper()
	return adminRequestWithStepUp(t, srv, method, path, cookie, body, mintStepUp(t, srv, cookie, method+" "+path))
}

// adminRequestNoStepUp is the same call without a grant, for asserting the gate exists.
func adminRequestNoStepUp(t *testing.T, srv *Server, method, path, cookie, body string) *httptest.ResponseRecorder {
	t.Helper()
	return adminRequestWithStepUp(t, srv, method, path, cookie, body, "")
}

func adminRequestWithStepUp(t *testing.T, srv *Server, method, path, cookie, body, stepUp string) *httptest.ResponseRecorder {
	t.Helper()
	if body != "" && method == http.MethodPost {
		if w, ok := legacyPassword(t, srv, path, json.RawMessage(body), func(p string, b any) *httptest.ResponseRecorder {
			raw, _ := json.Marshal(b)
			return adminRequestWithStepUp(t, srv, method, p, cookie, string(raw), stepUp)
		}); ok {
			return w
		}
	}
	csrf := srv.middleware.IssueCSRFToken(cookie)
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	if stepUp != "" {
		req.Header.Set(StepUpHeader, stepUp)
	}
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	return rr
}

// A server-side integration can hold a secret, so registration must give it one. Defaulting
// to a public client silently drops a whole authentication factor for every suite app.
func TestNewClientIsConfidentialByDefault(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	rr := adminRequest(t, srv, "POST", "/api/admin/clients", cookie,
		`{"clientId":"kypost","clientName":"KyPost","redirectUris":["https://mail.example.com/callback"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("client creation returned %d: %s", rr.Code, rr.Body.String())
	}

	var resp struct {
		ClientSecret string `json:"clientSecret"`
		Client       struct {
			ClientType string `json:"clientType"`
		} `json:"client"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Client.ClientType != "confidential" {
		t.Errorf("clientType = %q, want confidential when unspecified", resp.Client.ClientType)
	}
	if resp.ClientSecret == "" {
		t.Error("no client secret was issued; the client cannot authenticate at the token endpoint")
	}

	stored, err := db.GetOAuthClientByID("kypost")
	if err != nil || stored == nil {
		t.Fatal(err)
	}
	if stored.ClientSecretHash == "" {
		t.Error("no secret hash was stored")
	}
}

// A genuinely public client (SPA, mobile) must still be registrable, explicitly.
func TestPublicClientStillRegistrableWhenAsked(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	rr := adminRequest(t, srv, "POST", "/api/admin/clients", cookie,
		`{"clientId":"mobile","clientName":"Mobile","clientType":"public","redirectUris":["https://m.example.com/callback"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("public client creation returned %d: %s", rr.Code, rr.Body.String())
	}
	stored, _ := db.GetOAuthClientByID("mobile")
	if stored == nil || stored.ClientType != "public" {
		t.Errorf("explicit public client was not honoured: %+v", stored)
	}
}

// An existing client with no secret must be upgradeable in place. Without this the only
// route is delete-and-recreate, which breaks the integration it is meant to secure.
func TestClientSecretCanBeRotated(t *testing.T) {
	t.Parallel()
	srv, db, _, _, oe, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	user := newUser(t, db, "user")

	create := adminRequest(t, srv, "POST", "/api/admin/clients", cookie,
		`{"clientId":"kydns","clientName":"KyDNS","redirectUris":["https://dns.example.com/callback"]}`)
	if create.Code != http.StatusOK {
		t.Fatalf("create returned %d: %s", create.Code, create.Body.String())
	}
	var created struct {
		ClientSecret string `json:"clientSecret"`
	}
	_ = json.Unmarshal(create.Body.Bytes(), &created)

	rotate := adminRequest(t, srv, "PUT", "/api/admin/clients/kydns", cookie, `{"rotateSecret":true}`)
	if rotate.Code != http.StatusOK {
		t.Fatalf("rotation returned %d: %s", rotate.Code, rotate.Body.String())
	}
	var rotated struct {
		ClientSecret string `json:"clientSecret"`
	}
	_ = json.Unmarshal(rotate.Body.Bytes(), &rotated)
	if rotated.ClientSecret == "" {
		t.Fatal("rotation returned no new secret")
	}
	if rotated.ClientSecret == created.ClientSecret {
		t.Error("rotation returned the same secret")
	}

	// The old secret must stop working, and the new one must work.
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	allowTestAppAccess(t, db, "kydns")
	code, err := oe.CreateAuthorizationCode("kydns", oauthSession(t, db, user.ID), "https://dns.example.com/callback", "openid", challenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oe.ExchangeAuthorizationCode(code, "kydns", created.ClientSecret, "https://dns.example.com/callback", verifier); err == nil {
		t.Error("the superseded client secret still authenticated")
	}

	code, err = oe.CreateAuthorizationCode("kydns", oauthSession(t, db, user.ID), "https://dns.example.com/callback", "openid", challenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oe.ExchangeAuthorizationCode(code, "kydns", rotated.ClientSecret, "https://dns.example.com/callback", verifier); err != nil {
		t.Errorf("the rotated client secret did not authenticate: %v", err)
	}
}

// A client registered as public can be corrected to confidential without deleting it,
// which is what makes the mistake recoverable rather than permanent.
func TestPublicClientCanBePromotedToConfidential(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	newClient(t, db, "kypasswords", []string{"https://passwords.example.com/callback"}, []string{"openid"})

	rr := adminRequest(t, srv, "PUT", "/api/admin/clients/kypasswords", cookie,
		`{"clientType":"confidential"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("promotion returned %d: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		ClientSecret string `json:"clientSecret"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.ClientSecret == "" {
		t.Error("promoting to confidential issued no secret, leaving the client unable to authenticate")
	}

	stored, _ := db.GetOAuthClientByID("kypasswords")
	if stored == nil || stored.ClientType != "confidential" || stored.ClientSecretHash == "" {
		t.Errorf("client was not promoted: %+v", stored)
	}
}

// Redirect URIs are the control that decides who receives a code, so editing them must be
// possible without deleting the client, and must never widen silently.
func TestClientRedirectURIsCanBeUpdated(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	newClient(t, db, "kynotes", []string{"https://notes.example.com/callback"}, []string{"openid"})

	rr := adminRequest(t, srv, "PUT", "/api/admin/clients/kynotes", cookie,
		`{"redirectUris":["https://notes.example.com/callback","https://notes.example.com/oauth/callback"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("update returned %d: %s", rr.Code, rr.Body.String())
	}

	stored, _ := db.GetOAuthClientByID("kynotes")
	if stored == nil || !strings.Contains(stored.RedirectURIsJSON, "/oauth/callback") {
		t.Errorf("redirect URIs were not updated: %+v", stored)
	}
}

// The suite services are all server-side backends. Registering one as a public client
// discards the client secret factor for an application that can plainly hold one, so the
// server refuses it rather than leaving it to whoever fills in the form.
func TestSuiteClientCannotBeRegisteredPublic(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	for _, id := range []string{"kypost", "kydns", "kypasswords", "kynotes", "kybookmarks", "KyPost"} {
		body := `{"clientId":"` + id + `","clientName":"x","clientType":"public",` +
			`"redirectUris":["https://x.example.com/callback"]}`
		rr := adminRequest(t, srv, "POST", "/api/admin/clients", cookie, body)
		if rr.Code == http.StatusOK {
			t.Errorf("suite client %q was registered as public", id)
		}
		if stored, _ := db.GetOAuthClientByID(id); stored != nil {
			t.Errorf("suite client %q was persisted despite the rejection", id)
		}
	}
}

func TestSuiteClientRegistersAsConfidential(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	rr := adminRequest(t, srv, "POST", "/api/admin/clients", cookie,
		`{"clientId":"kypost","clientName":"KyPost","redirectUris":["https://mail.example.com/callback"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("suite client registration returned %d: %s", rr.Code, rr.Body.String())
	}
	stored, _ := db.GetOAuthClientByID("kypost")
	if stored == nil || stored.ClientType != "confidential" || stored.ClientSecretHash == "" {
		t.Errorf("suite client did not get a secret: %+v", stored)
	}
}

// Nor may one be demoted later; the rule has to hold on the edit path too, or it is only
// a speed bump on the create form.
func TestSuiteClientCannotBeDemotedToPublic(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	create := adminRequest(t, srv, "POST", "/api/admin/clients", cookie,
		`{"clientId":"kydns","clientName":"KyDNS","redirectUris":["https://dns.example.com/callback"]}`)
	if create.Code != http.StatusOK {
		t.Fatalf("setup failed: %s", create.Body.String())
	}

	rr := adminRequest(t, srv, "PUT", "/api/admin/clients/kydns", cookie, `{"clientType":"public"}`)
	if rr.Code == http.StatusOK {
		t.Error("a suite client was demoted to public")
	}
	stored, _ := db.GetOAuthClientByID("kydns")
	if stored == nil || stored.ClientType != "confidential" {
		t.Errorf("suite client type is now %v", stored)
	}
}

// A genuinely public client — an SPA or a native app — is still registrable. The rule is
// about the suite backends, not a ban on the public client type.
func TestNonSuiteClientMayStillBePublic(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))

	rr := adminRequest(t, srv, "POST", "/api/admin/clients", cookie,
		`{"clientId":"some-spa","clientName":"SPA","clientType":"public",`+
			`"redirectUris":["https://spa.example.com/callback"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("a non-suite public client was rejected: %s", rr.Body.String())
	}
	stored, _ := db.GetOAuthClientByID("some-spa")
	if stored == nil || stored.ClientType != "public" {
		t.Errorf("expected a public client, got %+v", stored)
	}
}

// On a cell every app pod shares the network with the edge. Trusting only the edge's own
// address means a neighbouring pod's forwarded headers name nobody but the pod itself, so
// it cannot spend another client's lockout budget or claim HTTPS.
func TestNeighbourPodCannotSpoofForwardedHeaders(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.42.0.5/32"}, config.DefaultForwardedHeader, testCSRFKey)
	for _, peer := range []string{"10.42.0.6:4000", "10.42.1.5:4000", "[fd00::5]:4000"} {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", "203.0.113.8")
		req.Header.Add("X-Forwarded-For", "10.42.0.5")
		req.Header.Set("X-Forwarded-Proto", "https")
		host, _, _ := net.SplitHostPort(peer)
		if got := mm.ClientIP(req); got != host {
			t.Errorf("peer %s: ClientIP = %q, want the peer", peer, got)
		}
		if mm.IsHTTPS(req) {
			t.Errorf("peer %s: X-Forwarded-Proto was believed", peer)
		}
	}
}

// Repeated header lines are one list. A proxy that appends its own line puts the address it
// saw last; reading only the first line would attribute whatever the client sent.
func TestForwardedHeaderLinesAreReadAsOneChain(t *testing.T) {
	t.Parallel()
	mm := NewMiddlewareManager(nil, []string{"10.42.0.5/32"}, config.DefaultForwardedHeader, testCSRFKey)
	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "10.42.0.5:4000"
	req.Header.Add("X-Forwarded-For", "198.51.100.9") // from the client
	req.Header.Add("X-Forwarded-For", "203.0.113.8")  // appended by the edge
	if got := mm.ClientIP(req); got != "203.0.113.8" {
		t.Errorf("ClientIP = %q, want 203.0.113.8 from the edge's own line", got)
	}
}

// Pages that handle keys refuse a script without its integrity hash.
func TestIntegrityPolicyBlocksUnhashedScripts(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	for _, path := range []string{"/keyring-handoff", "/onboarding", "/api/auth/me"} {
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if got := rec.Header().Get("Integrity-Policy"); got != "blocked-destinations=(script)" {
			t.Fatalf("%s Integrity-Policy=%q", path, got)
		}
	}
}

func TestSecureCookieLoopbackException(t *testing.T) {
	h := AuthHandler{middleware: NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey)}
	for _, tc := range []struct {
		origin, peer string
		secure       bool
	}{
		{"http://localhost:8000", "127.0.0.1:5555", false},
		{"http://[::1]", "[::1]:5555", false},
		{"https://localhost", "127.0.0.1:5555", true},
		{"http://localhost", "192.0.2.1:5555", true},
		{"http://id.example.org", "127.0.0.1:5555", true},
		{"http://127.0.0.1", "invalid", true},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.origin, nil)
		req.RemoteAddr = tc.peer
		if got := h.requireSecureCookie(req); got != tc.secure {
			t.Errorf("%s from %s: Secure = %v, want %v", tc.origin, tc.peer, got, tc.secure)
		}
	}
}
