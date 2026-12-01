package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A replica whose pools, writer lock and admission gate are all full is busy, not unready:
// pulling every replica out of rotation at once is the outage the load test saw.
func TestReadinessIsBusyNotUnready(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("the readiness connection is PostgreSQL's")
	}
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.PostgresPools.MaxOpen = 4 })
	defer cleanup()
	for range cap(srv.admission.active) {
		srv.admission.active <- struct{}{}
	}
	for range cap(srv.admission.waiting) {
		srv.admission.waiting <- struct{}{}
	}
	release, err := db.SaturatePoolsForTest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/auth/me", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("admission was not saturated: %d", w.Code)
	}
	start := time.Now()
	w = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != http.StatusOK || time.Since(start) > time.Second {
		t.Fatalf("readiness under a full pool = %d after %s: %s", w.Code, time.Since(start), w.Body)
	}
}
