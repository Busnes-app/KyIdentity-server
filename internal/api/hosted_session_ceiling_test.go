package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestHostedSessionCeilingHTTP(t *testing.T) {
	t.Parallel()
	t.Run("multi mode clamps session settings, refresh policy, proxy apps, and cookies", func(t *testing.T) {
		t.Parallel()
		srv, db, orgA, _, cleanup := multiSuite(t)
		defer cleanup()
		if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
			t.Fatal(err)
		}
		staffOrg, err := store.CreateOrgForTest(db, "staff")
		if err != nil {
			t.Fatal(err)
		}
		admin := newSession(t, db, newOrgUser(t, db, staffOrg, "admin"), time.Now().UTC().Add(time.Hour))

		// PUT /api/admin/session-settings refuses > 24h absolute or > 8h idle in multi mode.
		for _, bad := range []string{
			`{"absolute":86401,"idle":28800}`,
			`{"absolute":604800,"idle":28800}`,
			`{"absolute":86400,"idle":28801}`,
			`{"absolute":86400,"idle":86400}`,
		} {
			if res := adminRequest(t, srv, "PUT", "/api/admin/session-settings", admin, bad); res.Code != http.StatusBadRequest {
				t.Fatalf("PUT session-settings %s: %d %s, want 400", bad, res.Code, res.Body.String())
			}
		}
		if res := adminRequest(t, srv, "PUT", "/api/admin/session-settings", admin, `{"absolute":86400,"idle":28800}`); res.Code != http.StatusOK {
			t.Fatalf("PUT session-settings 24h/8h: %d %s", res.Code, res.Body.String())
		}

		// PUT /api/admin/app-registry/{id}/authentication-policy refuses refresh > 8h idle or > 24h lifetime.
		apps, _, err := db.ListAppRecords("kycalendar", 1, 0)
		if err != nil || len(apps) != 1 {
			t.Fatal(apps, err)
		}
		appID, rev := apps[0].ID, apps[0].Revision
		for _, bad := range []string{
			fmt.Sprintf(`{"policy":{"mode":"reuse","factor":"password","refreshIdle":28801,"refreshLifetime":86400},"revision":%d}`, rev),
			fmt.Sprintf(`{"policy":{"mode":"reuse","factor":"password","refreshIdle":28800,"refreshLifetime":86401},"revision":%d}`, rev),
			fmt.Sprintf(`{"policy":{"mode":"reuse","factor":"password","refreshIdle":86400,"refreshLifetime":604800},"revision":%d}`, rev),
		} {
			if res := adminRequest(t, srv, "PUT", "/api/admin/app-registry/"+appID+"/authentication-policy", admin, bad); res.Code != http.StatusBadRequest {
				t.Fatalf("PUT auth-policy %s: %d %s, want 400", bad, res.Code, res.Body.String())
			}
		}
		if res := adminRequest(t, srv, "PUT", "/api/admin/app-registry/"+appID+"/authentication-policy", admin,
			fmt.Sprintf(`{"policy":{"mode":"reuse","factor":"password","refreshIdle":28800,"refreshLifetime":86400},"revision":%d}`, rev)); res.Code != http.StatusOK {
			t.Fatalf("PUT auth-policy 8h/24h: %d %s", res.Code, res.Body.String())
		}

		// POST/PUT /api/admin/proxy-apps refuses > 24h in multi mode.
		if res := adminRequest(t, srv, "POST", "/api/admin/proxy-apps", admin,
			`{"name":"Edge","host":"edge.example.test","sessionSeconds":86401}`); res.Code != http.StatusBadRequest {
			t.Fatalf("POST proxy-apps >24h: %d %s, want 400", res.Code, res.Body.String())
		}
		if res := adminRequest(t, srv, "POST", "/api/admin/proxy-apps", admin,
			`{"name":"Edge","host":"edge.example.test","sessionSeconds":86400}`); res.Code != http.StatusCreated {
			t.Fatalf("POST proxy-apps 24h: %d %s, want 201", res.Code, res.Body.String())
		}

		// Login cookies: normal <= 24h, export-only <= 1h, idle slide and absolute cap enforced.
		hash, err := auth.HashPassword("correct-horse-battery")
		if err != nil {
			t.Fatal(err)
		}
		mk := func(id string) *store.User {
			u := &store.User{ID: id, Username: id + "@example.test", DisplayName: id, Email: id + "@example.test", PasswordHash: hash, Role: "user", Status: "active"}
			if err := db.Org(orgA).CreateUser(u); err != nil {
				t.Fatal(err)
			}
			return u
		}
		holder, kid := mk("ceil-holder"), mk("ceil-kid")
		if err := store.SetAccountHolderForTest(db, orgA, holder.ID); err != nil {
			t.Fatal(err)
		}
		before := time.Now().UTC()
		rr := login(t, srv, kid.Username, "correct-horse-battery")
		if rr.Code != http.StatusOK {
			t.Fatalf("normal login: %d %s", rr.Code, rr.Body.String())
		}
		var normalCookie *http.Cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == "kyidentity_session" {
				normalCookie = c
			}
		}
		if normalCookie == nil || normalCookie.Expires.After(before.Add(24*time.Hour+10*time.Second)) {
			t.Fatalf("normal session cookie expires = %v, want <= +24h", normalCookie)
		}

		// Test idle slide and absolute cap on normal multi session.
		raw, err := store.OpenRawForTest(srv.cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		me := func(val string) int {
			req := httptest.NewRequest("GET", "/api/auth/me", nil)
			req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: val})
			rec := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(rec, req)
			return rec.Code
		}
		// At 7h59m idle: valid, and TouchSession slides last_active_at forward.
		now := time.Now().UTC()
		if _, err := raw.Exec(`UPDATE sessions SET last_active_at=? WHERE session_token_hash=?`, now.Add(-7*time.Hour-59*time.Minute), crypto.HashSHA256(normalCookie.Value)); err != nil {
			t.Fatal(err)
		}
		if code := me(normalCookie.Value); code != http.StatusOK {
			t.Fatalf("at 7h59m idle: %d, want 200", code)
		}
		var touched time.Time
		if err := raw.QueryRow(`SELECT last_active_at FROM sessions WHERE session_token_hash=?`, crypto.HashSHA256(normalCookie.Value)).Scan(&touched); err != nil {
			t.Fatal(err)
		}
		if time.Since(touched) > time.Minute {
			t.Fatalf("idle did not slide on active request: last_active_at=%v", touched)
		}
		// At 8h01m idle: rejected.
		if _, err := raw.Exec(`UPDATE sessions SET last_active_at=? WHERE session_token_hash=?`, now.Add(-8*time.Hour-time.Minute), crypto.HashSHA256(normalCookie.Value)); err != nil {
			t.Fatal(err)
		}
		if code := me(normalCookie.Value); code != http.StatusUnauthorized {
			t.Fatalf("at 8h01m idle: %d, want 401", code)
		}
		// At 24h01m absolute (even with fresh last_active_at): rejected.
		if _, err := raw.Exec(`UPDATE sessions SET created_at=?, last_active_at=? WHERE session_token_hash=?`, now.Add(-24*time.Hour-time.Minute), now, crypto.HashSHA256(normalCookie.Value)); err != nil {
			t.Fatal(err)
		}
		if code := me(normalCookie.Value); code != http.StatusUnauthorized {
			t.Fatalf("at 24h01m absolute: %d, want 401", code)
		}

		// Schedule deletion: export-only login cookie must be <= 1h.
		holderCookie := newSession(t, db, holder, time.Now().UTC().Add(time.Hour))
		if code, out := erasePost(t, srv, holderCookie, holder.Email, eraseGrant(t, srv, holderCookie, "totp")); code != 200 || out["deleted"] != false {
			t.Fatalf("erase: %d %v", code, out)
		}
		beforeExport := time.Now().UTC()
		rr = login(t, srv, kid.Username, "correct-horse-battery")
		if rr.Code != http.StatusOK {
			t.Fatalf("export-only login: %d %s", rr.Code, rr.Body.String())
		}
		var exportCookie *http.Cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == "kyidentity_session" {
				exportCookie = c
			}
		}
		if exportCookie == nil || exportCookie.Expires.After(beforeExport.Add(time.Hour+10*time.Second)) {
			t.Fatalf("export-only cookie expires = %v, want <= +1h from %v", exportCookie, beforeExport)
		}
	})

	t.Run("single mode keeps 7d/24h session settings and 7d proxy apps", func(t *testing.T) {
		t.Parallel()
		srv, db, _, _, _, cleanup := setupTestServer(t)
		defer cleanup()
		admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
		if res := adminRequest(t, srv, "PUT", "/api/admin/session-settings", admin, `{"absolute":604800,"idle":86400}`); res.Code != http.StatusOK {
			t.Fatalf("single PUT session-settings 7d/24h: %d %s", res.Code, res.Body.String())
		}
		if res := adminRequest(t, srv, "POST", "/api/admin/proxy-apps", admin,
			`{"name":"Edge","host":"edge.example.test","sessionSeconds":604800}`); res.Code != http.StatusCreated || !strings.Contains(res.Body.String(), `"sessionSeconds":604800`) {
			t.Fatalf("single POST proxy-apps 7d: %d %s", res.Code, res.Body.String())
		}
	})
}
