package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// editScopes sets the client's allowed scopes through the admin route and reports whether
// its audit row says tokens were revoked.
func (f *wsFixture) editScopes(scopesJSON string) bool {
	f.t.Helper()
	rr := adminRequest(f.t, f.srv, "PUT", "/api/admin/clients/"+f.clientID, f.admin, `{"allowedScopes":`+scopesJSON+`}`)
	if rr.Code != http.StatusOK {
		f.t.Fatalf("edit scopes: %d %s", rr.Code, rr.Body.String())
	}
	var details string
	if err := f.raw.QueryRow(`SELECT details_json FROM audit_events WHERE action='admin.oauth_client_updated' ORDER BY created_at DESC, id DESC LIMIT 1`).Scan(&details); err != nil {
		f.t.Fatal(err)
	}
	var d struct {
		TokensRevoked bool `json:"tokensRevoked"`
	}
	if err := json.Unmarshal([]byte(details), &d); err != nil {
		f.t.Fatal(err)
	}
	return d.TokensRevoked
}

func TestClientScopeEditAppliesToWorkstationGrants(t *testing.T) {
	t.Parallel()
	f, done := newWSFixture(t)
	defer done()
	_, cookie := f.assignedUser()
	held := f.login(cookie)
	heldRefresh, _ := held["refresh_token"].(string)

	// Reordering, repeating and adding scopes leave every grant working.
	for _, scopes := range []string{`["email","openid","profile"]`, `["openid","openid","profile","email"]`} {
		if f.editScopes(scopes) {
			t.Fatalf("%s audited as revoking tokens", scopes)
		}
	}
	if code, _ := userinfo(t, f.srv, held["access_token"].(string)); code != http.StatusOK {
		t.Fatalf("userinfo after an edit that removed nothing: %d", code)
	}
	status, rotated := f.refresh(heldRefresh)
	if status != http.StatusOK {
		t.Fatalf("refresh after an edit that removed nothing: %d %v", status, rotated)
	}
	heldRefresh, _ = rotated["refresh_token"].(string)
	heldAccess, _ := rotated["access_token"].(string)

	// A device code requested with email before the edit, approved after it.
	pendingDevice, pendingUser := f.start()

	if !f.editScopes(`["openid","profile"]`) {
		t.Fatal("removing a scope not audited as revoking tokens")
	}
	if code, _ := userinfo(t, f.srv, heldAccess); code != http.StatusUnauthorized {
		t.Fatalf("access token outlived the removed scope: %d", code)
	}
	if status, body := f.refresh(heldRefresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("workstation refresh after the removal: %d %v", status, body)
	}
	if rr := f.decide(cookie, pendingUser, true); rr.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rr.Code, rr.Body.String())
	}
	if status, body := f.poll(f.clientID, pendingDevice); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("device code carrying a removed scope redeemed: %d %v", status, body)
	}

	// Adding the scope back signs nobody out and revives nothing.
	fresh := f.login(cookie)
	if f.editScopes(`["openid","profile","email"]`) {
		t.Fatal("adding a scope audited as revoking tokens")
	}
	if code, _ := userinfo(t, f.srv, fresh["access_token"].(string)); code != http.StatusOK {
		t.Fatalf("adding a scope signed the user out: %d", code)
	}
	if status, _ := f.refresh(heldRefresh); status != http.StatusBadRequest {
		t.Fatalf("adding a scope revived a revoked family: %d", status)
	}
}

// TestOverlappingClientEdits lands a scope removal, made through a second store handle,
// between a client edit's read and its write, and also after the edit. The removal must
// survive either way, and the tokens it revoked must stay revoked.
func TestOverlappingClientEdits(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	other, err := store.NewTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	holder := newUser(t, db, "user")
	defer func() { clientEditRead = func() {} }()

	for i, tc := range []struct {
		name, path, body string
		between          bool
		want             int
	}{
		{"launcher edit, removal in between", "/launcher", `{"launcherName":"Card"}`, true, http.StatusOK},
		{"launcher edit, removal after", "/launcher", `{"launcherName":"Card"}`, false, http.StatusOK},
		{"full edit, removal in between", "", `{"clientName":"Renamed"}`, true, http.StatusConflict},
		{"full edit, removal after", "", `{"clientName":"Renamed"}`, false, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("overlap-%d", i)
			if err := db.CreateOAuthClient(&store.OAuthClient{ID: id, ClientName: id, ClientType: "confidential", ClientSecretHash: "x",
				RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}, nil); err != nil {
				t.Fatal(err)
			}
			jti := issueToken(t, db, holder.ID, id)
			remove := func() {
				c, err := other.GetOAuthClientByID(id)
				if err != nil || c == nil {
					t.Fatal(c, err)
				}
				c.AllowedScopesJSON = `["openid","profile"]`
				if err := other.UpdateOAuthClientWithAudit(c, false, nil); err != nil {
					t.Fatal(err)
				}
			}
			clientEditRead = func() {}
			if tc.between {
				clientEditRead = func() { clientEditRead = func() {}; remove() }
			}
			rr := adminRequest(t, srv, "PUT", "/api/admin/clients/"+id+tc.path, admin, tc.body)
			if rr.Code != tc.want {
				t.Fatalf("edit: %d %s", rr.Code, rr.Body.String())
			}
			if !tc.between {
				remove()
			}
			c, err := db.GetOAuthClientByID(id)
			if err != nil {
				t.Fatal(err)
			}
			if c.AllowedScopesJSON != `["openid","profile"]` {
				t.Fatalf("removed scope came back: %s", c.AllowedScopesJSON)
			}
			assertRevoked(t, db, jti, true, "token issued before the removal")
			applied := c.LauncherName == "Card" || c.ClientName == "Renamed"
			if applied != (tc.want == http.StatusOK) {
				t.Fatalf("edit applied=%v with status %d: %+v", applied, rr.Code, c)
			}
		})
	}
}

// A secret rotation whose read is overtaken by another edit answers 409 and changes
// nothing: no new secret is stored or shown, no token is revoked, and no success audit row
// is written.
func TestRotationOvertakenByAnotherEditChangesNothing(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	other, err := store.NewTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	holder := newUser(t, db, "user")
	defer func() { clientEditRead = func() {} }()

	const id = "rotation-overtaken"
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: id, ClientName: id, ClientType: "confidential", ClientSecretHash: "kept",
		RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid","profile"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	jti := issueToken(t, db, holder.ID, id)
	before := countAudit(t, db, "admin.oauth_client_updated")
	clientEditRead = func() {
		clientEditRead = func() {}
		c, err := other.GetOAuthClientByID(id)
		if err != nil || c == nil {
			t.Fatal(c, err)
		}
		c.ClientName = "Renamed elsewhere"
		if err := other.UpdateOAuthClientWithAudit(c, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	rr := adminRequest(t, srv, "PUT", "/api/admin/clients/"+id, admin, `{"rotateSecret":true}`)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"client_changed"`) {
		t.Fatalf("rotation over another edit: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "clientSecret") {
		t.Fatalf("a refused rotation showed a secret: %s", rr.Body.String())
	}
	c, err := db.GetOAuthClientByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientSecretHash != "kept" || c.ClientName != "Renamed elsewhere" {
		t.Fatalf("client after a refused rotation: %+v", c)
	}
	assertRevoked(t, db, jti, false, "token after a refused rotation")
	if after := countAudit(t, db, "admin.oauth_client_updated"); after != before {
		t.Fatalf("success audit rows %d -> %d for a refused rotation", before, after)
	}
}
