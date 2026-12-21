package api

import (
	"encoding/json"
	"net/http"
	"testing"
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
