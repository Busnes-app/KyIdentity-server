package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

func TestHostedIPv6PasswordBudgetIsShared(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) {
		c.Tenancy, c.Replicated = "multi", true
	})
	defer cleanup()
	other := NewServer(srv.cfg, srv.store, srv.keyManager, srv.syncEngine, srv.mfaEngine, srv.oauthEngine, srv.audit, nil)
	now := time.Now()
	srv.middleware.now = func() time.Time { return now }
	other.middleware.now = srv.middleware.now
	paths := []string{"/api/auth/opaque/login/start", "/api/auth/opaque/login/finish", "/api/auth/opaque/register/start"}
	invalid := json.RawMessage(`[]`)
	for i := range preAuthIPv6Burst {
		ip := fmt.Sprintf("[2001:db8:42:%x::1]", i)
		rr := anonPostFrom(t, srv, ip, paths[i%len(paths)], invalid)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("request %d to %s returned %d, want input refusal", i, paths[i%len(paths)], rr.Code)
		}
	}
	for _, path := range paths {
		if rr := anonPostFrom(t, other, "[2001:db8:42:abcd::1]", path, invalid); rr.Code != http.StatusTooManyRequests {
			t.Fatalf("%s in the same /48 returned %d on the other replica, want 429", path, rr.Code)
		}
	}
	if rr := anonPostFrom(t, other, "[2001:db8:43::1]", paths[0], invalid); rr.Code != http.StatusBadRequest {
		t.Fatalf("another prefix hit the first prefix's budget: %d", rr.Code)
	}
	// Spend that /64's sign-in ceiling as Login would; requests the gate then refuses
	// must not reach the /48 budget.
	for i := range loginAddressBurst {
		srv.middleware.allowLogin(loginRequest("[2001:db8:44::1]:41000"), fmt.Sprint("account-", i))
	}
	for range preAuthIPv6Burst {
		if rr := anonPostFrom(t, srv, "[2001:db8:44::1]", paths[0], invalid); rr.Code != http.StatusTooManyRequests {
			t.Fatalf("a spent /64 reached the handler: %d", rr.Code)
		}
	}
	if rr := anonPostFrom(t, other, "[2001:db8:44:1::1]", paths[0], invalid); rr.Code != http.StatusBadRequest {
		t.Fatalf("requests refused by the /64 limiter spent the /48 budget: %d", rr.Code)
	}
}
