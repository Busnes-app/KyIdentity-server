package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Audit R4: an unknown or wrong-method /api/ path answers a JSON 404, not the SPA page
// with 200; pages outside /api/ still get the SPA.
func TestUnknownAPIPathIsJSONNotFound(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	for _, path := range []string{"/api/does-not-exist", "/api/admin/nope/deeper", "/api/auth/opaque/login/start"} {
		w := get(path)
		if w.Code != http.StatusNotFound || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !strings.Contains(w.Body.String(), `"not_found"`) {
			t.Errorf("GET %s: %d %q %.80s", path, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
	for _, path := range []string{"/", "/settings/security"} {
		if w := get(path); w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if w := get("/api/auth/csrf"); w.Code != http.StatusOK {
		t.Errorf("a real API route: %d", w.Code)
	}
}
