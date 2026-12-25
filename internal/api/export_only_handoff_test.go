package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// exportOnlyHandoff is a hosted member with a keyring and a live kypost key whose org is
// then scheduled for deletion, so the same session is export-only (Vault keyring design
// §5.4, test 16). Each before step runs while the session is still an ordinary one.
func exportOnlyHandoff(t *testing.T, before ...func(*provisionFixture)) *provisionFixture {
	t.Helper()
	p, cleanup := newProvisionFixture(t, "multi")
	t.Cleanup(cleanup)
	p.initKeyring()
	if w := p.provision(p.handoff(), 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 204 {
		t.Fatalf("provision: %d %s", w.Code, w.Body.String())
	}
	for _, step := range before {
		step(p)
	}
	org := p.f.store.DefaultOrg().ID()
	if err := store.SetAccountHolderForTest(p.f.store, org, p.f.user.ID); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(p.f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, q := range []string{
		`UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='` + org.String() + `'`,
		`UPDATE sessions SET export_only=TRUE WHERE user_id='` + p.f.user.ID + `'`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var sess string
	if err := p.rawScan(`SELECT id FROM sessions WHERE user_id=?`, []any{p.f.user.ID}, &sess); err != nil {
		t.Fatal(err)
	}
	if on, err := p.f.store.SessionExportOnly(sess); err != nil || !on {
		t.Fatalf("session export-only: %v %v", on, err)
	}
	return p
}

func exportOnlyRefused(w interface {
	Result() *http.Response
}, body string) bool {
	var out map[string]string
	_ = json.Unmarshal([]byte(body), &out)
	return w.Result().StatusCode == http.StatusForbidden && out["error"] == "export_only"
}

// Test 16(d): an export-only session reads and completes or cancels a handoff, and every
// keyring write stays refused. It may step up (for the org export, #426), but no grant can
// open a keyring write: those routes are refused here and the store refuses them too (16(f)).
// A trusted-device capability can still prove delivery (16(c)).
func TestExportOnlyKeyringHandoff(t *testing.T) {
	t.Parallel()
	p := exportOnlyHandoff(t)
	id := p.handoff() // a live app key: authorize shows the page
	base := "/api/user/keyring/handoff/" + id

	w := p.do("GET", base, nil)
	var details struct {
		Wrappers []struct{ ID, Kind string }
		AppKey   *struct {
			KeyVersion int `json:"key_version"`
		} `json:"app_key"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &details) != nil || details.AppKey == nil || details.AppKey.KeyVersion != 1 {
		t.Fatalf("handoff read: %d %s", w.Code, w.Body.String())
	}
	var recovery string
	for _, wr := range details.Wrappers {
		if wr.Kind == "recovery" {
			recovery = wr.ID
		}
	}
	if w := p.do("GET", keyringPath+"/wrappers/"+p.device, nil, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 200 {
		t.Fatalf("device wrapper read: %d %s", w.Code, w.Body.String())
	}
	if w := p.do("GET", keyringPath+"/wrappers/"+recovery, nil); w.Code != 200 {
		t.Fatalf("recovery wrapper read: %d %s", w.Code, w.Body.String())
	}

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", base + "/provision-app", map[string]any{"keyring_version": p.ring, "key_version": 1, "sealed": p.sealed}},
		{"POST", keyringPath + "/wrappers", map[string]any{}},
		{"POST", keyringPath, map[string]any{}},
		{"POST", keyringPath + "/transfers", map[string]any{}},
		{"PUT", keyringPath + "/apps/kypost", map[string]any{"keyring_version": p.ring, "key_version": 2, "sealed": ""}},
		{"GET", keyringPath, nil},
		{"GET", keyringPath + "/apps/kypost", nil},
	} {
		if w := p.do(c.method, c.path, c.body, [2]string{"X-Ky-Keyring-Device", p.capability}); !exportOnlyRefused(w, w.Body.String()) {
			t.Errorf("%s %s: %d %s, want 403 export_only", c.method, c.path, w.Code, w.Body.String())
		}
	}

	w = p.do("POST", base+"/complete", map[string]any{}, [2]string{"X-Ky-Keyring-Device", p.capability})
	var done struct{ Code string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil {
		t.Fatalf("complete: %d %s", w.Code, w.Body.String())
	}
	tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kypost", "", "https://mail.example/cb", p.verifier)
	if err != nil {
		t.Fatal(err)
	}
	claims := idTokenClaims(t, tokens.IDToken)
	got, _ := claims["keyring_handoff"].(map[string]any)
	if claims["export_only"] != true || got == nil || got["delivered"] != true || got["key_version"] != float64(1) || got["keyring_version"] != p.ring {
		t.Fatalf("claims = %v", claims)
	}
	if n := p.appRows(); n != 1 {
		t.Fatalf("app keys = %d", n)
	}

	if w := p.do("DELETE", "/api/user/keyring/handoff/"+p.handoff(), nil); w.Code != 200 {
		t.Fatalf("cancel: %d %s", w.Code, w.Body.String())
	}
}

// Paid again in the middle of an export: the same session is an ordinary one, so the next
// app it opens gets its key and an ordinary token, and it may write keys again.
func TestExportSessionOpensAppsAfterPaying(t *testing.T) {
	t.Parallel()
	p := exportOnlyHandoff(t)
	id := p.handoff()
	raw, err := store.OpenRawForTest(p.f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE orgs SET status='active', delete_after=NULL`); err != nil {
		t.Fatal(err)
	}
	device := [2]string{"X-Ky-Keyring-Device", p.capability}
	for name, handoff := range map[string]string{"one begun before": id, "a new one": p.handoff()} {
		w := p.do("POST", "/api/user/keyring/handoff/"+handoff+"/complete", map[string]any{}, device)
		var done struct{ Code string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil {
			t.Fatalf("%s: complete: %d %s", name, w.Code, w.Body.String())
		}
		tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kypost", "", "https://mail.example/cb", p.verifier)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		claims := idTokenClaims(t, tokens.IDToken)
		if got, _ := claims["keyring_handoff"].(map[string]any); claims["export_only"] != nil || got == nil || got["delivered"] != true {
			t.Errorf("%s: claims %v", name, claims)
		}
	}
	if w := p.do("GET", keyringPath, nil, device); w.Code != 200 {
		t.Errorf("keyring status: %d %s", w.Code, w.Body.String())
	}
	// An app that never had a key gets its first one.
	if _, err := raw.Exec(`DELETE FROM keyring_app_keys`); err != nil {
		t.Fatal(err)
	}
	if w := p.provision(p.handoff(), 1, device); w.Code != 204 {
		t.Errorf("a first key: %d %s", w.Code, w.Body.String())
	}
}

// Test 16(a): a fresh browser in an export-only session unlocks with KYR1 or a PRF passkey
// and gets its app key, all through the real handler and store: the handoff page reads
// the wrapper list and the app key's ciphertext, the browser reads the one wrapper it
// opens, and complete issues the code. No device capability is sent, nothing is written,
// and the code says delivered=false. (The unwrap itself runs in the browser; the web
// suite's 16(a) and (b) drive it.)
func TestExportOnlyFreshBrowserUnlock(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"recovery", "prf"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			prfID, prfSealed, credential := uuid.NewString(), kb64('q', 60), kb64('p', 16)
			p := exportOnlyHandoff(t, func(p *provisionFixture) {
				add := p.do("POST", keyringPath+"/wrappers", map[string]any{"keyring_version": p.ring,
					"wrapper": map[string]string{"id": prfID, "kind": "prf", "sealed": prfSealed, "credential_id": credential}},
					[2]string{StepUpHeader, p.f.grant(t, "POST "+keyringPath+"/wrappers")})
				if add.Code != 204 {
					t.Fatalf("add prf wrapper: %d %s", add.Code, add.Body.String())
				}
			})
			snapshot := func() string {
				var wrappers, apps, transfers int
				var version string
				if err := p.rawScan(`SELECT (SELECT count(*) FROM keyring_wrappers), (SELECT count(*) FROM keyring_app_keys),
 (SELECT count(*) FROM keyring_transfers), (SELECT version FROM keyrings WHERE user_id=?)`, []any{p.f.user.ID},
					&wrappers, &apps, &transfers, &version); err != nil {
					t.Fatal(err)
				}
				return fmt.Sprint(wrappers, apps, transfers, version)
			}
			before := snapshot()
			id := p.handoff()
			base := "/api/user/keyring/handoff/" + id

			// The page: the wrapper list and the app key's ciphertext.
			w := p.do("GET", base, nil)
			var details struct {
				KeyringVersion string `json:"keyring_version"`
				Wrappers       []struct {
					ID, Kind     string
					CredentialID string `json:"credential_id"`
				}
				AppKey *struct {
					KeyVersion int    `json:"key_version"`
					Sealed     string `json:"sealed"`
				} `json:"app_key"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &details) != nil || details.KeyringVersion != p.ring ||
				details.AppKey == nil || details.AppKey.KeyVersion != 1 || details.AppKey.Sealed != p.sealed {
				t.Fatalf("handoff read: %d %s", w.Code, w.Body.String())
			}
			want, sealed := "", p.sealed
			for _, wr := range details.Wrappers {
				if wr.Kind == kind {
					want = wr.ID
				}
				if wr.Kind == "prf" && (wr.ID != prfID || wr.CredentialID != credential) {
					t.Fatalf("prf wrapper listed as %+v", wr)
				}
			}
			if kind == "prf" {
				sealed = prfSealed
			}
			if want == "" {
				t.Fatalf("no %s wrapper in %s", kind, w.Body.String())
			}

			// The browser opens that one wrapper, with no device capability.
			w = p.do("GET", keyringPath+"/wrappers/"+want, nil)
			var got struct{ ID, Kind, Sealed string }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.ID != want || got.Kind != kind || got.Sealed != sealed {
				t.Fatalf("%s wrapper read: %d %s", kind, w.Code, w.Body.String())
			}
			// The same session still cannot write: adding this browser's wrapper is refused.
			if w := p.do("POST", keyringPath+"/wrappers", map[string]any{"keyring_version": p.ring,
				"wrapper": map[string]string{"id": uuid.NewString(), "kind": "prf", "sealed": prfSealed, "credential_id": kb64('r', 16)}}); !exportOnlyRefused(w, w.Body.String()) {
				t.Fatalf("wrapper write: %d %s, want 403 export_only", w.Code, w.Body.String())
			}
			// A fresh browser cannot read the device wrapper.
			if w := p.do("GET", keyringPath+"/wrappers/"+p.device, nil); w.Code == 200 {
				t.Fatalf("device wrapper without its capability: %d %s", w.Code, w.Body.String())
			}

			w = p.do("POST", base+"/complete", map[string]any{})
			var done struct{ Code string }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Code == "" {
				t.Fatalf("complete: %d %s", w.Code, w.Body.String())
			}
			tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kypost", "", "https://mail.example/cb", p.verifier)
			if err != nil {
				t.Fatal(err)
			}
			claims := idTokenClaims(t, tokens.IDToken)
			claim, _ := claims["keyring_handoff"].(map[string]any)
			if claims["export_only"] != true || claim == nil || claim["delivered"] != false || claim["key_version"] != float64(1) || claim["keyring_version"] != p.ring {
				t.Fatalf("claims = %v", claims)
			}
			if after := snapshot(); after != before {
				t.Fatalf("keyring rows changed: %s -> %s", before, after)
			}
		})
	}
}

// Test 16(d2): near misses of the allowed patterns, through the real mux.
func TestExportOnlyAllowListNearMisses(t *testing.T) {
	t.Parallel()
	p := exportOnlyHandoff(t)
	id := p.handoff()
	base := "/api/user/keyring/handoff/" + id
	for _, c := range []struct{ method, path string }{
		{"HEAD", base},
		{"HEAD", keyringPath + "/wrappers/" + p.device},
		{"HEAD", "/api/auth/me"},
		{"HEAD", "/api/user/applications"},
		{"HEAD", "/api/user/org-export/status"},
		{"POST", base},
		{"GET", base + "/provision-app"},
		{"GET", base + "/complete"},
		{"DELETE", keyringPath + "/wrappers/" + p.device},
		{"GET", keyringPath + "/wrappers"},
		{"GET", base + "/extra"},
		{"PUT", base + "/complete"},
	} {
		w := p.do(c.method, c.path, nil)
		switch {
		case exportOnlyRefused(w, w.Body.String()):
		case w.Code == http.StatusMethodNotAllowed:
		case w.Code == http.StatusNotFound && strings.Contains(w.Body.String(), `"not_found"`):
		default:
			t.Errorf("%s %s: %d %s, want 403 export_only or a mux 404/405", c.method, c.path, w.Code, w.Body.String())
		}
	}
	// A malformed ID on an allowed pattern reaches only that route, which validates it.
	if w := p.do("GET", keyringPath+"/wrappers/not-a-uuid", nil); w.Code != http.StatusBadRequest {
		t.Errorf("malformed wrapper id: %d %s", w.Code, w.Body.String())
	}
	if w := p.do("GET", "/api/user/keyring/handoff/not-hex", nil); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "export_only") {
		t.Errorf("malformed handoff id: %d %s", w.Code, w.Body.String())
	}
	// The handoff is still live after every refusal.
	if w := p.do("GET", base, nil); w.Code != 200 {
		t.Fatalf("handoff read after near misses: %d %s", w.Code, w.Body.String())
	}
}

// Without a live key for this app, an export-only session gets its code at once, never
// the page (whose setup and provisioning it could not use).
func TestExportOnlyWithoutAppKeySkipsHandoff(t *testing.T) {
	t.Parallel()
	p := exportOnlyHandoff(t)
	for _, client := range []string{"kycal", "kycalendar"} {
		newClient(t, p.f.store, client, []string{"https://cal.example/cb"}, []string{"openid"})
		q, _ := testHandoffQuery(client, "https://cal.example/cb", testHandoffPoint(t))
		w := p.do("GET", "/oauth/authorize?"+q.Encode(), nil)
		if loc := w.Header().Get("Location"); w.Code != http.StatusFound || !strings.HasPrefix(loc, "https://cal.example/cb?") || !strings.Contains(loc, "code=") {
			t.Fatalf("authorize %s: %d %s", client, w.Code, loc)
		}
	}
}

// An empty pattern (a caller outside the mux) and a method that is not the pattern's own
// match nothing.
func TestExportRouteAllowedNeedsThePattern(t *testing.T) {
	for _, c := range []struct {
		method, pattern string
		want            bool
	}{
		{"GET", "", false},
		{"", "", false},
		{"GET", "GET /api/user/keyring/handoff/{id}", true},
		{"HEAD", "GET /api/user/keyring/handoff/{id}", false},
		{"GET", "/api/user/keyring/handoff/{id}", false},
		{"GET", "GET /api/user/keyring/handoff/3f00000000000000000000000000000000000000000000000000000000000000", false},
		{"POST", "POST /api/user/keyring/handoff/{id}/provision-app", false},
		{"GET", "GET /api/auth/me", true},
	} {
		if got := exportRouteAllowed(c.method, c.pattern); got != c.want {
			t.Errorf("exportRouteAllowed(%q, %q) = %v", c.method, c.pattern, got)
		}
	}
}
