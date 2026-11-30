package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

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
