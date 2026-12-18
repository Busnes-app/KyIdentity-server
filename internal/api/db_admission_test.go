package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestPoWAdmissionReservesAtomicSlotAndBoundsWaitingQueue(t *testing.T) {
	for _, tc := range []struct {
		name        string
		atomicOpen  int
		maxInflight int
		wantActive  int
		wantWaiting int
	}{
		{"zero floor never unbounded", 0, 128, 1, 64},
		{"one floor never unbounded", 1, 128, 1, 64},
		{"one floor raw pool", 1, 0, 1, 1},
		{"atomic two", 2, 128, 1, 64},
		{"raw pool fallback", 4, 0, 3, 3},
		{"default postgres atomic 8", 8, 0, 7, 7},
		{"production 128", 8, 128, 7, 64},
		{"production 48", 4, 48, 3, 24},
		{"waiting capped at 64", 8, 256, 7, 64},
		{"waiting never shrinks below active", 80, 128, 79, 79},
		{"small inflight floor", 4, 1, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotActive, gotWaiting := powAdmissionLimits(tc.atomicOpen, tc.maxInflight)
			if gotActive != tc.wantActive || gotWaiting != tc.wantWaiting {
				t.Fatalf("powAdmissionLimits(%d, %d) = (%d, %d), want (%d, %d)",
					tc.atomicOpen, tc.maxInflight, gotActive, gotWaiting, tc.wantActive, tc.wantWaiting)
			}
		})
	}

	if !store.OnPostgresTest() {
		return
	}

	t.Run("explicit atomic and inflight", func(t *testing.T) {
		f := newPoWFixture(t, func(c *config.Config) {
			c.Replicated = true
			c.PostgresPools.MaxOpen, c.PostgresPools.AtomicOpen = 24, 8
			c.MaxInflightRequests = 128
		})
		if f.srv.powAdmission == nil || cap(f.srv.powAdmission.active) != 7 || cap(f.srv.powAdmission.waiting) != 64 {
			t.Fatalf("powAdmission capacities = active:%d waiting:%d, want 7/64",
				cap(f.srv.powAdmission.active), cap(f.srv.powAdmission.waiting))
		}
	})

	t.Run("unset PostgresPools uses default effective AtomicOpen=8", func(t *testing.T) {
		f := newPoWFixture(t, func(c *config.Config) {
			c.Replicated = true
			c.PostgresPools = config.PostgresPoolConfig{}
			c.MaxInflightRequests = 0
		})
		if f.srv.powAdmission == nil || cap(f.srv.powAdmission.active) != 7 || cap(f.srv.powAdmission.waiting) != 7 {
			t.Fatalf("default Postgres powAdmission = %v (want active:7 waiting:7)", f.srv.powAdmission)
		}
	})

	t.Run("unset AtomicOpen with MaxOpen=20 uses derived effective AtomicOpen=4", func(t *testing.T) {
		f := newPoWFixture(t, func(c *config.Config) {
			c.Replicated = true
			c.PostgresPools = config.PostgresPoolConfig{MaxOpen: 20}
			c.MaxInflightRequests = 80
		})
		if f.srv.powAdmission == nil || cap(f.srv.powAdmission.active) != 3 || cap(f.srv.powAdmission.waiting) != 40 {
			t.Fatalf("derived Postgres powAdmission = active:%d waiting:%d, want 3/40",
				cap(f.srv.powAdmission.active), cap(f.srv.powAdmission.waiting))
		}
	})

	t.Run("MaxOpen=4 degrades cleanly to AtomicOpen=2 and reserves 1 atomic slot for non-PoW work", func(t *testing.T) {
		f := newPoWFixture(t, func(c *config.Config) {
			c.Replicated = true
			c.PostgresPools = config.PostgresPoolConfig{MaxOpen: 4}
			c.MaxInflightRequests = config.DefaultMaxInflightRequests(4)
		})
		if f.srv.powAdmission == nil || cap(f.srv.powAdmission.active) != 1 || cap(f.srv.powAdmission.waiting) != 24 {
			t.Fatalf("MaxOpen=4 Postgres powAdmission = active:%d waiting:%d, want 1/24",
				cap(f.srv.powAdmission.active), cap(f.srv.powAdmission.waiting))
		}
	})

	t.Run("explicit AtomicOpen=1 is refused by NewServer", func(t *testing.T) {
		defer func() {
			r := recover()
			if r == nil {
				t.Fatal("expected NewServer to reject explicit AtomicOpen=1 on PostgreSQL")
			}
			if !strings.Contains(fmt.Sprint(r), "KYIDENTITY_DB_ATOMIC_OPEN_CONNS") {
				t.Fatalf("unexpected panic message: %v", r)
			}
		}()
		_ = newPoWFixture(t, func(c *config.Config) {
			c.Replicated = true
			c.PostgresPools.MaxOpen, c.PostgresPools.AtomicOpen = 10, 1
		})
	})
}

// TestPostgresPoWSaturationWithDefaultUnsetAtomicOpen proves that when PostgresPools.AtomicOpen
// is omitted (0, default Postgres config -> effective AtomicOpen=8, general admission nil),
// /api/auth/pow still runs behind powAdmission capped at 7 active + 7 waiting, rejects overflow
// immediately with 503, and reserves the 8th atomic connection for non-PoW work.
func TestPostgresPoWSaturationWithDefaultUnsetAtomicOpen(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("real PostgreSQL atomic pool reservation test")
	}
	f := newPoWFixture(t, func(c *config.Config) {
		c.Replicated = true
		c.PostgresPools = config.PostgresPoolConfig{}
		c.MaxInflightRequests = 0
	})
	srv := f.srv
	db := f.store
	// Effective default atomic pool size is 8 (with general admission nil).
	db.SetPoolSizesForTest(6, 4, 8)
	if srv.admission != nil {
		t.Fatalf("expected nil general admission for unset PostgresPools, got %+v", srv.admission)
	}
	if srv.powAdmission == nil || cap(srv.powAdmission.active) != 7 || cap(srv.powAdmission.waiting) != 7 {
		t.Fatalf("powAdmission capacities = active:%d waiting:%d, want 7/7",
			cap(srv.powAdmission.active), cap(srv.powAdmission.waiting))
	}

	const floodIP = "192.0.2.88"
	warmReq := httptest.NewRequest(http.MethodGet, "/api/auth/pow?purpose=login", nil)
	warmReq.RemoteAddr = floodIP + ":12345"
	warmW := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(warmW, warmReq)
	if warmW.Code != http.StatusOK {
		t.Fatalf("warmup /api/auth/pow status = %d, body = %s", warmW.Code, warmW.Body.String())
	}

	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx := context.Background()
	lockTx, err := raw.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	var lockedBucket string
	if err := lockTx.QueryRowContext(ctx, `SELECT bucket FROM rate_limits WHERE bucket LIKE 'pow:%' FOR UPDATE`).Scan(&lockedBucket); err != nil {
		t.Fatalf("lock PoW rate_limits row: %v", err)
	}

	// 20 concurrent PoW requests -> 7 active + 7 waiting + 6 immediate 503 overflow.
	var okCount, busyCount, otherCount atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/auth/pow?purpose=login", nil)
			req.RemoteAddr = floodIP + ":54321"
			w := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(w, req)
			switch w.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusServiceUnavailable:
				busyCount.Add(1)
			default:
				otherCount.Add(1)
			}
		}()
	}

	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if len(srv.powAdmission.active) == 7 && len(srv.powAdmission.waiting) == 7 && busyCount.Load() == 6 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.powAdmission.active) != 7 || len(srv.powAdmission.waiting) != 7 || busyCount.Load() != 6 {
		_ = lockTx.Rollback()
		wg.Wait()
		t.Fatalf("unexpected default-config PoW saturation state: active=%d waiting=%d busy=%d (want 7/7/6)",
			len(srv.powAdmission.active), len(srv.powAdmission.waiting), busyCount.Load())
	}

	// Non-PoW atomic work must complete promptly using the reserved 8th atomic connection.
	nonPoWStart := time.Now()
	for i := range 5 {
		spent, err := db.SpendPoW(ctx, fmt.Sprintf("default-nonpow-salt-%d", i), time.Now().UTC().Add(time.Minute))
		if err != nil || !spent {
			_ = lockTx.Rollback()
			wg.Wait()
			t.Fatalf("non-PoW SpendPoW %d failed: spent=%v err=%v", i, spent, err)
		}
	}
	if d := time.Since(nonPoWStart); d > 500*time.Millisecond {
		_ = lockTx.Rollback()
		wg.Wait()
		t.Fatalf("non-PoW atomic work starved behind default-config PoW flood: took %s", d)
	}

	if err := lockTx.Rollback(); err != nil {
		t.Fatalf("release lockTx: %v", err)
	}
	wg.Wait()
	if otherCount.Load() != 0 || okCount.Load() != 14 || busyCount.Load() != 6 {
		t.Fatalf("default-config PoW outcomes: 200=%d 503=%d other=%d, want 14/6/0",
			okCount.Load(), busyCount.Load(), otherCount.Load())
	}
}

// TestPostgresPoWSaturationPreservesAtomicPoolForNonPoWWork proves on real PostgreSQL with a
// small atomic pool (AtomicOpen=4) that saturating /api/auth/pow with 20 concurrent requests
// never consumes more than AtomicOpen-1 (3) atomic connections, bounds overflow in memory
// (returning immediate 503 database_busy past active+waiting), and leaves at least one atomic
// connection immediately available for non-PoW work (SpendPoW, leases, rate limits).
func TestPostgresPoWSaturationPreservesAtomicPoolForNonPoWWork(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("real PostgreSQL atomic pool reservation test")
	}
	const (
		atomicOpen  = 4
		maxInflight = 24 // waiting cap = min(24/2, 64) = 12; active cap = atomicOpen-1 = 3
		totalPoW    = 20 // 3 active + 12 waiting + 5 immediate 503 overflow
	)
	f := newPoWFixture(t, func(c *config.Config) {
		c.Replicated = true
		c.PostgresPools.MaxOpen, c.PostgresPools.AtomicOpen = 12, atomicOpen
		c.MaxInflightRequests = maxInflight
	})
	srv := f.srv
	db := f.store
	// Match the actual underlying PostgreSQL atomic pool to AtomicOpen=4.
	db.SetPoolSizesForTest(6, 4, atomicOpen)

	if srv.powAdmission == nil || cap(srv.powAdmission.active) != 3 || cap(srv.powAdmission.waiting) != 12 {
		t.Fatalf("powAdmission capacities = active:%d waiting:%d, want 3/12",
			cap(srv.powAdmission.active), cap(srv.powAdmission.waiting))
	}

	// Warm up one PoW challenge from 192.0.2.77 so its rate_limits bucket row exists.
	const floodIP = "192.0.2.77"
	warmReq := httptest.NewRequest(http.MethodGet, "/api/auth/pow?purpose=login", nil)
	warmReq.RemoteAddr = floodIP + ":12345"
	warmW := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(warmW, warmReq)
	if warmW.Code != http.StatusOK {
		t.Fatalf("warmup /api/auth/pow status = %d, body = %s", warmW.Code, warmW.Body.String())
	}

	// Lock that PoW rate_limits bucket row in an external PG transaction so active PoW
	// handlers genuinely block inside PostgreSQL while holding their atomic pool connections.
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx := context.Background()
	lockTx, err := raw.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	var lockedBucket string
	if err := lockTx.QueryRowContext(ctx, `SELECT bucket FROM rate_limits WHERE bucket LIKE 'pow:%' FOR UPDATE`).Scan(&lockedBucket); err != nil {
		t.Fatalf("lock PoW rate_limits row: %v", err)
	}

	// Flood /api/auth/pow with 20 concurrent requests hitting the locked bucket.
	var okCount, busyCount, otherCount atomic.Int64
	var wg sync.WaitGroup
	for range totalPoW {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/auth/pow?purpose=login", nil)
			req.RemoteAddr = floodIP + ":54321"
			w := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(w, req)
			switch w.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusServiceUnavailable:
				busyCount.Add(1)
			default:
				otherCount.Add(1)
			}
		}()
	}

	// Wait until all 3 active slots and all 12 waiting slots are occupied, and the 5 overflow
	// requests have already been rejected with 503 database_busy.
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if len(srv.powAdmission.active) == 3 && len(srv.powAdmission.waiting) == 12 && busyCount.Load() == 5 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.powAdmission.active) != 3 || len(srv.powAdmission.waiting) != 12 || busyCount.Load() != 5 {
		_ = lockTx.Rollback()
		wg.Wait()
		t.Fatalf("unexpected PoW saturation state: active=%d waiting=%d busy=%d (want 3/12/5)",
			len(srv.powAdmission.active), len(srv.powAdmission.waiting), busyCount.Load())
	}

	// While PoW is completely saturated and holding 3 of 4 atomic connections in PostgreSQL,
	// non-PoW atomic operations MUST complete promptly using the reserved 4th atomic connection.
	nonPoWStart := time.Now()
	for i := range 5 {
		spent, err := db.SpendPoW(ctx, fmt.Sprintf("nonpow-salt-%d", i), time.Now().UTC().Add(time.Minute))
		if err != nil || !spent {
			_ = lockTx.Rollback()
			wg.Wait()
			t.Fatalf("non-PoW SpendPoW %d failed while PoW saturated: spent=%v err=%v", i, spent, err)
		}
		allowed, err := db.AllowRate("nonpow:auth:192.0.2.99", 100, 10, time.Now().UTC(), true)
		if err != nil || !allowed {
			_ = lockTx.Rollback()
			wg.Wait()
			t.Fatalf("non-PoW AllowRate %d failed while PoW saturated: allowed=%v err=%v", i, allowed, err)
		}
	}
	if d := time.Since(nonPoWStart); d > 500*time.Millisecond {
		_ = lockTx.Rollback()
		wg.Wait()
		t.Fatalf("non-PoW atomic work starved behind saturated PoW route: took %s", d)
	}

	// Verify the atomic pool never exceeded AtomicOpen and PoW never took the 4th slot while waiting.
	stats := db.PostgresPoolStats()["atomic"]
	if stats.InUse > atomicOpen {
		_ = lockTx.Rollback()
		wg.Wait()
		t.Fatalf("atomic pool InUse=%d exceeded AtomicOpen=%d", stats.InUse, atomicOpen)
	}

	// Release the row lock so the 3 active + 12 queued PoW requests finish cleanly.
	if err := lockTx.Rollback(); err != nil {
		t.Fatalf("release lockTx: %v", err)
	}
	wg.Wait()

	if otherCount.Load() != 0 {
		t.Fatalf("unexpected non-200/503 PoW statuses: %d", otherCount.Load())
	}
	if okCount.Load() != 15 || busyCount.Load() != 5 {
		t.Fatalf("PoW outcomes: 200=%d 503=%d, want 15/5", okCount.Load(), busyCount.Load())
	}
}
