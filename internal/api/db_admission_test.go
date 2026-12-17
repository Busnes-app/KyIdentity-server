package api

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestDBMetricsReportsAdmissionAndPools(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) {
		c.PostgresPools.MaxOpen = 1
	})
	defer cleanup()
	srv.admission.active <- struct{}{}
	srv.admission.waiting <- struct{}{}
	r := httptest.NewRequest("GET", "/api/auth/me", nil)
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected rejection, got %d", w.Code)
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1:9091/metrics", nil)
	w = httptest.NewRecorder()
	srv.DBMetrics().ServeHTTP(w, r)
	body := w.Body.String()
	want := []string{"kyidentity_db_admission_active 1", "kyidentity_db_admission_waiting 1", "kyidentity_db_admission_rejected_total 1"}
	if store.OnPostgresTest() {
		want = append(want, `kyidentity_db_pool_wait_total{pool="read"}`, `kyidentity_db_pool_wait_total{pool="write"}`, `kyidentity_db_pool_wait_total{pool="atomic"}`, "kyidentity_db_writer_uses_total ",
			`kyidentity_db_pool_acquisitions_total{pool="read"}`, `kyidentity_db_pool_acquisitions_total{pool="write"}`, `kyidentity_db_pool_acquisitions_total{pool="atomic"}`)
	}
	for _, line := range want {
		if !strings.Contains(body, line) {
			t.Errorf("metrics missing %q: %s", line, body)
		}
	}
	w = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), "kyidentity_db_") {
		t.Fatal("metrics exposed on the application router")
	}
	w = httptest.NewRecorder()
	r.Host = "untrusted.test:9091"
	srv.DBMetrics().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("metrics must reject a non-loopback Host, got %d", w.Code)
	}
}

func TestPublicRoutesWithoutDatabaseAdmission(t *testing.T) {
	srv, db, syncEngine, mfaEngine, engine, cleanup := setupTestServerWith(t, func(c *config.Config) {
		c.Replicated = true
		c.SecureCookies = true
		c.PostgresPools.MaxOpen = 1
	})
	defer cleanup()
	t.Chdir("../..")
	srv = NewServer(srv.cfg, db, srv.keyManager, syncEngine, mfaEngine, engine, srv.audit, os.DirFS("web/dist"))
	assets, err := fs.Glob(srv.staticFS, "assets/index-*.js")
	if err != nil || len(assets) != 1 {
		t.Fatalf("expected one built entry bundle, got %v: %v", assets, err)
	}
	// No timings or live traffic: admission is full and even a stray DB read cannot succeed.
	srv.admission.active <- struct{}{}
	srv.admission.waiting <- struct{}{}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	request := func(method, path, session string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: session})
		}
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, r)
		return w
	}
	public := func(t *testing.T, method, path, cache string) *httptest.ResponseRecorder {
		t.Helper()
		w := request(method, path, "test-session")
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != cache ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s %s: expected 200 with cache and security headers, got %d %v", method, path, w.Code, w.Header())
		}
		return w
	}
	for _, tc := range []struct{ path, file, cache string }{
		{"/", "web/dist/index.html", "no-cache"},
		{"/login", "web/dist/index.html", "no-cache"},
		{"/" + assets[0], "web/dist/" + assets[0], ""},
		{"/favicon.svg", "web/dist/favicon.svg", "public, max-age=86400"},
		{"/css/styles.css", "css/styles.css", ""},
		{"/fonts/IBM_Plex_Mono/IBMPlexMono-Regular.ttf", "fonts/IBM_Plex_Mono/IBMPlexMono-Regular.ttf", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := public(t, http.MethodGet, tc.path, tc.cache)
			want, err := os.ReadFile(tc.file)
			if err != nil || !bytes.Equal(w.Body.Bytes(), want) {
				t.Fatalf("served content differs from %s: %v", tc.file, err)
			}
		})
	}
	const oidcCache = "public, max-age=3600"
	t.Run("discovery", func(t *testing.T) {
		const path = "/.well-known/openid-configuration"
		w := public(t, http.MethodGet, path, oidcCache)
		var metadata oauth.OIDCConfiguration
		if err := json.Unmarshal(w.Body.Bytes(), &metadata); err != nil || metadata.Issuer != srv.cfg.IssuerURL || metadata.JwksURI != srv.cfg.IssuerURL+"/.well-known/jwks.json" {
			t.Fatalf("wrong discovery metadata: %+v, %v", metadata, err)
		}
		public(t, http.MethodHead, path, oidcCache)
	})
	t.Run("jwks", func(t *testing.T) {
		getKeys := func() []crypto.JWK {
			w := public(t, http.MethodGet, "/.well-known/jwks.json", oidcCache)
			var keys crypto.JWKS
			if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
				t.Fatal(err)
			}
			return keys.Keys
		}
		active := getKeys()
		if len(active) != 1 || active[0].Kid != srv.keyManager.KeyID || active[0].N == "" || active[0].E == "" {
			t.Fatal("JWKS did not publish the active RSA key")
		}
		next, err := crypto.LoadOrCreateRSAKey(filepath.Join(t.TempDir(), "next.key"))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.keyManager.AddVerificationKey(next.KeyID, crypto.AlgRS256, next.PublicKey); err != nil {
			t.Fatal(err)
		}
		if keys := getKeys(); len(keys) != 2 || keys[0] != active[0] || keys[1] != next.GetJWKS().Keys[0] {
			t.Fatal("JWKS did not publish the staged key alongside the current key")
		}
	})
	t.Run("csrf", func(t *testing.T) {
		const path = "/api/auth/csrf"
		for _, session := range []string{"", "test-session"} {
			w := request(http.MethodGet, path, session)
			var body map[string]string
			cookies := w.Result().Cookies()
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
				len(cookies) != 1 || cookies[0].Name != "kyidentity_csrf" || cookies[0].Value != body["csrfToken"] ||
				cookies[0].Path != "/" || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatalf("invalid CSRF fetch: status %d, parse error %v", w.Code, err)
			}
			if session == "" && !strings.HasPrefix(body["csrfToken"], "u.") || session != "" && !srv.middleware.csrfTokenMatchesSession(session, body["csrfToken"]) {
				t.Fatal("wrong CSRF token for the browser's session state")
			}
		}
	})
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/auth/login"},
		{http.MethodGet, "/api/branding/logo"},
		{http.MethodPost, "/api/auth/csrf"},
	} {
		w := request(tc.method, tc.path, "")
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" || w.Header().Get("Cache-Control") != "no-store" ||
			strings.TrimSpace(w.Body.String()) != `{"error":"database_busy","error_description":"The server is busy. Try again shortly."}` {
			t.Errorf("%s %s: want neutral retryable 503, got %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestDatabaseAdmissionSharedAcrossListeners(t *testing.T) {
	const budget = 5
	srv, _, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) {
		c.Tenancy = "multi"
		c.PlatformListen = "127.0.0.1:5868"
		c.PostgresPools.MaxOpen = budget
	})
	defer cleanup()
	if srv.admission == nil {
		t.Fatal("an explicit connection budget must enable admission")
	}
	synctest.Test(t, func(t *testing.T) {
		// Timer-driven waits are durable only on channels created inside the bubble.
		srv.admission.active = make(chan struct{}, cap(srv.admission.active))
		srv.admission.waiting = make(chan struct{}, cap(srv.admission.waiting))
		release := make(chan struct{})
		defer close(release)
		srv.mux.HandleFunc("GET /db-admission-test", func(w http.ResponseWriter, _ *http.Request) {
			<-release
			w.WriteHeader(http.StatusNoContent)
		})
		call := func(h http.Handler, path string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			return w
		}
		busy := func(w *httptest.ResponseRecorder) {
			t.Helper()
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), `"error":"database_busy"`) {
				t.Fatalf("want retryable 503, got %d %s", w.Code, w.Body.String())
			}
		}
		for range budget {
			go call(srv.httpServer.Handler, "/db-admission-test")
		}
		synctest.Wait()
		if w := call(srv.httpServer.Handler, "/livez"); w.Code != http.StatusOK {
			t.Fatalf("liveness is blocked by admission: %d", w.Code)
		}

		const path = "/platform/v1/orgs"
		h := srv.platformServer.Handler
		queued := make(chan *httptest.ResponseRecorder, budget)
		start := time.Now()
		for range budget {
			go func() { queued <- call(h, path) }()
		}
		synctest.Wait()
		if n := len(queued); n != 0 {
			t.Fatalf("%d platform requests bypassed the public listener's queue", n)
		}
		busy(call(h, path))
		if time.Since(start) != 0 {
			t.Fatal("queue overflow did not return immediately")
		}
		for range budget {
			busy(<-queued)
		}
		if got := time.Since(start); got != dbAdmissionWait {
			t.Fatalf("queued requests timed out after %v, want %v", got, dbAdmissionWait)
		}
	})
}

func TestDatabaseAdmissionRetainsPermitUntilHandlerReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release, exited := make(chan struct{}), make(chan struct{})
		a := newDBAdmission(1)
		mux := http.NewServeMux()
		mux.HandleFunc("GET /work", func(http.ResponseWriter, *http.Request) {
			<-release
			close(exited)
		})
		const deadline = 10 * time.Millisecond
		h := withDeadline(a.wrap(mux), mux, deadline)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/work", nil))
		held := len(a.active)
		close(release)
		if w.Code != http.StatusServiceUnavailable || held != 1 {
			t.Fatalf("after request deadline: status %d, permits in use %d", w.Code, held)
		}
		<-exited
		synctest.Wait()
		if len(a.active) != 0 {
			t.Fatal("permit was not returned")
		}
	})
}

func TestDatabaseAdmissionRetainsPermitForDetachedWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newDBAdmission(1)
		release := make(chan struct{})
		h := a.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			goDB(r.Context(), func() { <-release })
			w.WriteHeader(http.StatusAccepted)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/work", nil))
		held := len(a.active)
		close(release)
		synctest.Wait()
		if w.Code != http.StatusAccepted || held != 1 || len(a.active) != 0 {
			t.Fatalf("status %d, permits during detached work %d, after %d", w.Code, held, len(a.active))
		}
	})
}

func TestPoWAdmissionDoesNotConsumeTheGeneralQueue(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("separate challenge queue is opt-in on PostgreSQL")
	}
	f := newPoWFixture(t, func(c *config.Config) {
		c.Replicated = true
		c.PostgresPools.MaxOpen, c.PostgresPools.AtomicOpen = 9, 4
	})
	srv := f.srv
	if srv.powAdmission == nil || cap(srv.powAdmission.active) != 3 || cap(srv.powAdmission.waiting) != 3 {
		t.Fatal("challenge queue must leave an atomic connection for other requests")
	}
	fill := func(ch chan struct{}) {
		for range cap(ch) {
			ch <- struct{}{}
		}
	}
	fill(srv.admission.active)
	fill(srv.admission.waiting)
	challengeFrom(t, srv, "192.0.2.44", "login", f.user.Username)
	fill(srv.powAdmission.active)
	fill(srv.powAdmission.waiting)
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/auth/pow?purpose=login", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"error":"database_busy"`) {
		t.Fatalf("full challenge queue: %d %s", w.Code, w.Body.String())
	}
	<-srv.admission.active
	w = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/auth/me", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("full PoW queue denied a general request: %d %s", w.Code, w.Body.String())
	}
}

func TestDBAdmissionUsesMaxInflightRequests(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) {
		c.PostgresPools.MaxOpen = 10
		c.MaxInflightRequests = 48
	})
	defer cleanup()
	if srv.admission == nil || cap(srv.admission.active) != 48 || cap(srv.admission.waiting) != 48 {
		t.Fatalf("admission capacities = active:%d waiting:%d, want 48/48", cap(srv.admission.active), cap(srv.admission.waiting))
	}
}

func TestPoWAdmissionScalesWithMaxInflightRequests(t *testing.T) {
	for _, tc := range []struct {
		name        string
		atomicOpen  int
		maxInflight int
		want        int
	}{
		{"atomic disabled", 0, 128, 0},
		{"atomic one", 1, 128, 0},
		{"raw pool fallback", 4, 0, 3},
		{"production 128", 8, 128, 64},
		{"production 48", 4, 48, 24},
		{"capped at 64", 8, 256, 64},
		{"never shrinks below atomic-1", 80, 128, 79},
		{"small inflight floor", 4, 1, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := powAdmissionLimit(tc.atomicOpen, tc.maxInflight); got != tc.want {
				t.Fatalf("powAdmissionLimit(%d, %d) = %d, want %d", tc.atomicOpen, tc.maxInflight, got, tc.want)
			}
		})
	}

	if !store.OnPostgresTest() {
		return
	}
	f := newPoWFixture(t, func(c *config.Config) {
		c.Replicated = true
		c.PostgresPools.MaxOpen, c.PostgresPools.AtomicOpen = 24, 8
		c.MaxInflightRequests = 128
	})
	if f.srv.powAdmission == nil || cap(f.srv.powAdmission.active) != 64 || cap(f.srv.powAdmission.waiting) != 64 {
		t.Fatalf("powAdmission capacities = active:%d waiting:%d, want 64/64",
			cap(f.srv.powAdmission.active), cap(f.srv.powAdmission.waiting))
	}
}
