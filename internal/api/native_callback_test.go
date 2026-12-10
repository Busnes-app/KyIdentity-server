package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/xwing"
)

func TestNativeAppLinkCallbackRendersTapPageOnAllServerRedirects(t *testing.T) {
	t.Parallel()
	const nativeRedirect = "https://chat.krotri.app/auth/android/callback"
	const webRedirect = "https://chat.krotri.app/callback"

	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	u := newUser(t, db, "user")
	newClient(t, db, "kymessages", []string{nativeRedirect, webRedirect}, []string{"openid"})

	t.Run("redirectError renders strict-CSP HTML tap page for native callback and 302 for web", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			redirectURI string
			wantStatus  int
		}{
			{"native", nativeRedirect, http.StatusOK},
			{"web", webRedirect, http.StatusFound},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// Missing code_challenge triggers redirectError after ValidateRedirectURI succeeds.
				q := url.Values{
					"client_id":     {"kymessages"},
					"redirect_uri":  {tc.redirectURI},
					"response_type": {"code"},
					"scope":         {"openid"},
					"state":         {"st-err-1"},
				}
				browser := interactionBrowser(t, srv)
				rec := browser(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
				if rec.Code != tc.wantStatus {
					t.Fatalf("status=%d, want %d (loc=%q body=%q)", rec.Code, tc.wantStatus, rec.Header().Get("Location"), rec.Body.String())
				}
				if tc.wantStatus == http.StatusOK {
					if loc := rec.Header().Get("Location"); loc != "" {
						t.Fatalf("native callback must not emit Location header, got %q", loc)
					}
					if got := rec.Header().Get("Cache-Control"); got != "no-store" {
						t.Fatalf("Cache-Control=%q, want no-store", got)
					}
					if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
						t.Fatalf("Referrer-Policy=%q, want no-referrer", got)
					}
					if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe-inline") {
						t.Fatalf("unexpected CSP: %q", csp)
					}
					body := rec.Body.String()
					if !strings.Contains(body, `href="https://chat.krotri.app/auth/android/callback?`) ||
						!strings.Contains(body, "error=invalid_request") ||
						!strings.Contains(body, "state=st-err-1") {
						t.Fatalf("missing tap anchor in body: %s", body)
					}
				}
			})
		}
	})

	t.Run("direct code issuance (oauth_handlers.go:277) renders tap page for native callback", func(t *testing.T) {
		browser := interactionBrowser(t, srv)
		if r := browser("POST", "/api/auth/login", map[string]string{
			"username": u.Username, "password": "correct-horse-battery",
		}); r.Code != http.StatusOK {
			t.Fatalf("login: %d %s", r.Code, r.Body.String())
		}
		// Non-keyring flow (no keyring_pk) reaches the direct code redirect at oauth_handlers.go:277.
		q, _ := testHandoffQuery("kymessages", nativeRedirect, "")
		r := browser("GET", "/oauth/authorize?"+q.Encode(), nil)
		if r.Code != http.StatusOK {
			t.Fatalf("native direct code status=%d, want 200 (loc=%q body=%q)", r.Code, r.Header().Get("Location"), r.Body.String())
		}
		if loc := r.Header().Get("Location"); loc != "" {
			t.Fatalf("native direct code must not emit 302 Location, got %q", loc)
		}
		body := r.Body.String()
		if !strings.Contains(body, `href="https://chat.krotri.app/auth/android/callback?code=`) || !strings.Contains(body, "state=handoff-state") {
			t.Fatalf("missing code tap anchor in body: %s", body)
		}
	})

	t.Run("KeyringHandoffDetails sets native_callback true for native URI and false for web URI", func(t *testing.T) {
		key, err := xwing.Generate()
		if err != nil {
			t.Fatal(err)
		}
		pk := base64.RawURLEncoding.EncodeToString(key.Public().Bytes())

		for _, tc := range []struct {
			name        string
			redirectURI string
			wantNative  bool
		}{
			{"native", nativeRedirect, true},
			{"web", webRedirect, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				browser := interactionBrowser(t, srv)
				if r := browser("POST", "/api/auth/login", map[string]string{
					"username": u.Username, "password": "correct-horse-battery",
				}); r.Code != http.StatusOK {
					t.Fatalf("login: %d %s", r.Code, r.Body.String())
				}
				q, _ := testHandoffQuery("kymessages", tc.redirectURI, pk)
				r := browser("GET", "/oauth/authorize?"+q.Encode(), nil)
				loc, _ := url.Parse(r.Header().Get("Location"))
				raw := loc.Query().Get("interaction")
				if r.Code != http.StatusFound || loc.Path != "/keyring-handoff" || raw == "" {
					t.Fatalf("handoff redirect: %d %s", r.Code, r.Header().Get("Location"))
				}
				dResp := browser("GET", "/api/user/keyring/handoff/"+raw, nil)
				if dResp.Code != http.StatusOK {
					t.Fatalf("handoff details: %d %s", dResp.Code, dResp.Body.String())
				}
				var body struct {
					NativeCallback bool  `json:"native_callback"`
					ExpiresInMS    int64 `json:"expires_in_ms"`
				}
				if err := json.Unmarshal(dResp.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.NativeCallback != tc.wantNative {
					t.Fatalf("native_callback=%v, want %v", body.NativeCallback, tc.wantNative)
				}
				if body.ExpiresInMS <= 0 || body.ExpiresInMS > int64(keyringHandoffTTL.Milliseconds()) {
					t.Fatalf("expires_in_ms=%d out of range (0, %d]", body.ExpiresInMS, keyringHandoffTTL.Milliseconds())
				}
			})
		}
	})

	t.Run("unregistered native URI is still refused with 400 JSON before tap page", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"kymessages"},
			"redirect_uri":  {"https://evil.example/auth/android/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		browser := interactionBrowser(t, srv)
		rec := browser(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("unregistered native URI status=%d, want 400", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "evil.example") {
			t.Fatalf("unregistered URI leaked into response: %s", rec.Body.String())
		}
	})
}
