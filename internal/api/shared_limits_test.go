package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// replicaLimiters is n servers' middleware over one database, as replicas run.
func replicaLimiters(t *testing.T, n int) []*MiddlewareManager {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shared.db")
	out := make([]*MiddlewareManager, n)
	for i := range out {
		s, err := store.NewTest(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		out[i] = NewMiddlewareManager(s, nil, config.DefaultForwardedHeader, testCSRFKey)
		out[i].shared = true
	}
	return out
}

// The per-user cap on push-approval prompts is five an hour however many replicas the
// load balancer spreads the attempts over.
func TestSharedLimitsHoldAcrossReplicas(t *testing.T) {
	t.Parallel()
	limiters := replicaLimiters(t, 4)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for _, m := range limiters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				if m.allowRateLimit("login_push:u", loginPushesPerHour, loginPushesPerHour/3600.0) {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != loginPushesPerHour {
		t.Fatalf("%d replicas sent %d pushes in the hour, want %d", len(limiters), allowed.Load(), loginPushesPerHour)
	}

	// An address bucket binds per replica: each hashes the address under its own rotating
	// key (limiterKey), so no replica can read another's address window (#477).
	hits := 0
	login := func(m *MiddlewareManager) {
		h := m.RateLimit("login", 10, 0.2)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		r.RemoteAddr = "198.51.100.7:4000"
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	for range 12 {
		login(limiters[0])
	}
	if hits != 10 {
		t.Fatalf("12 logins from one address on one replica reached the handler %d times, want 10", hits)
	}
	for _, m := range limiters[1:] {
		login(m)
	}
	if hits != 10+len(limiters)-1 {
		t.Fatalf("other replicas refused an address only replica 0 had counted: %d hits", hits)
	}
}

// Without the replica flag nothing touches the database: the in-memory limiter is unchanged.
func TestUnsharedLimiterNeverUsesTheDatabase(t *testing.T) {
	t.Parallel()
	m := NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey)
	for i := range 6 {
		if got := m.allowRateLimit("k", 5, 0); got != (i < 5) {
			t.Fatalf("request %d: allowed=%v", i, got)
		}
	}
}

// A limiter that cannot reach its database refuses; it never waves requests through.
func TestSharedLimiterFailsClosed(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "shared.db")
	s, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMiddlewareManager(s, nil, config.DefaultForwardedHeader, testCSRFKey)
	m.shared = true
	if !m.allowRateLimit("reset:u", 3, 1.0/3600) {
		t.Fatal("first request refused")
	}
	_ = s.Close()
	if m.allowRateLimit("reset:u", 3, 1.0/3600) {
		t.Fatal("a request was allowed while the limiter's database was unreachable")
	}
}

// At the cap a new key adds no row: it spends from its limit's shared overflow bucket
// (H8), which runs out like any bucket, and a live bucket keeps counting, as in memory; the
// sweep reopens the table once buckets have refilled.
func TestSharedLimiterIsCappedAndSwept(t *testing.T) {
	t.Parallel()
	m := replicaLimiters(t, 1)[0]
	clock := time.Now()
	m.now = func() time.Time { return clock }
	m.maxLimiters = 3
	for _, k := range []string{"a", "b", "c"} {
		if !m.allowRateLimit(k, 2, 1) {
			t.Fatal("refused under the cap")
		}
	}
	m.sweepLimiters()
	m.maxLimiters = 1 << 20 // the shared table is full; only the in-memory map has room
	for i := range 2 * overflowScale {
		if !m.allowRateLimit("new:"+m.limiterKey(fmt.Sprintf("198.51.100.%d", i+1)), 2, 1) {
			t.Fatalf("newcomer %d refused while the overflow bucket had room", i)
		}
	}
	if m.allowRateLimit("new:"+m.limiterKey("198.51.100.200"), 2, 1) {
		t.Fatal("a newcomer was admitted past the overflow bucket")
	}
	if ok, err := m.store.AllowRate("new:"+m.limiterKey("198.51.100.1"), 2, 1, clock, false); !errors.Is(err, store.ErrNoBucket) || ok {
		t.Fatalf("a newcomer at the cap added its own row: %v %v", ok, err)
	}
	m.maxLimiters = 3
	if !m.allowRateLimit("a", 2, 1) || m.allowRateLimit("a", 2, 1) {
		t.Fatal("an existing bucket did not keep its count at the cap")
	}
	clock = clock.Add(2 * time.Minute)
	m.sweepLimiters()
	if !m.allowRateLimit("d", 2, 1) {
		t.Fatal("a new bucket was refused after the old ones refilled and were swept")
	}
}

// Only per-address limits share the overflow bucket at the cap; a limit keyed on an
// account (here the password-reset mail limit) keeps its own ceiling and is refused, in
// memory and in the shared table alike.
func TestOverflowNeverWidensAccountLimits(t *testing.T) {
	t.Parallel()
	m := replicaLimiters(t, 1)[0]
	clock := time.Now()
	m.now = func() time.Time { return clock }
	m.maxLimiters = 3
	for _, k := range []string{"a:1", "a:2", "a:3"} {
		m.allowRateLimit(k, 1, 0)
	}
	m.sweepLimiters() // the shared table is now full
	m.maxLimiters = 1 << 20
	if m.allowRateLimit("reset:fresh-account", 3, 1.0/3600) {
		t.Fatal("a reset for an untracked account was admitted at the shared cap")
	}
	if !m.allowRateLimit("login:"+m.limiterKey("198.51.100.7"), 3, 1) {
		t.Fatal("a per-address limit did not use the overflow bucket")
	}

	local := NewMiddlewareManager(nil, nil, config.DefaultForwardedHeader, testCSRFKey)
	local.now = m.now
	local.maxLimiters = 3
	for _, k := range []string{"a:1", "a:2", "a:3"} {
		local.allowRateLimit(k, 1, 0) // spent and never refilled: live
	}
	if local.allowRateLimit("reset:fresh-account", 3, 1.0/3600) {
		t.Fatal("a reset for an untracked account was admitted at the in-memory cap")
	}
	if !local.allowRateLimit("login:"+local.limiterKey("198.51.100.7"), 3, 1) {
		t.Fatal("a per-address limit did not use the in-memory overflow bucket")
	}
	if !local.allowRateLimit("authorize:ip:"+local.limiterKey("198.51.100.8"), 3, 1) {
		t.Fatal("a compound per-address limit did not use the in-memory overflow bucket")
	}
}

func TestOverflowKey(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{
		"login:iph_0123456789abcdef":        "login:overflow",
		"authorize:ip:iph_0123456789abcdef": "authorize:ip:overflow",
		"login:192.0.2.1":                   "", // no key holds a raw address any more
		"reset:6f1c7c2e-account":            "",
		"login_push:user-1":                 "",
		"app_client:kycalendar":             "",
	} {
		got, ok := overflowKey(key)
		if got != want || ok != (want != "") {
			t.Errorf("overflowKey(%q) = %q %v, want %q", key, got, ok, want)
		}
	}
}
