package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// signInToApp runs authorize, token and userinfo for a public PKCE client. It answers the
// userinfo claims, or the authorize error when the redirect carries one.
func signInToApp(t *testing.T, srv *Server, client, redirect, session string) (map[string]any, string) {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	r := adminRequestNoStepUp(t, srv, "GET", "/oauth/authorize?"+q.Encode(), session, "")
	loc, err := url.Parse(r.Header().Get("Location"))
	if err != nil || r.Code != http.StatusFound {
		t.Fatalf("authorize: %d %s", r.Code, r.Body.String())
	}
	if e := loc.Query().Get("error"); e != "" {
		return nil, e
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {client}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	var tok oauth.TokenResponse
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &tok) != nil {
		t.Fatalf("token: %d %s", rr.Code, rr.Body.String())
	}
	req = httptest.NewRequest("GET", "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	rr = httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	var claims map[string]any
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &claims) != nil {
		t.Fatalf("userinfo: %d %s", rr.Code, rr.Body.String())
	}
	return claims, ""
}

// Run 6a P2: billing's platform API never reaches the staff org, so a stepped-up staff
// administrator enables an app for it here. Nobody else can, no other org is reachable,
// and each change is audited with it. Then a staff kypost.admin signs in to KyPost.
func TestStaffOrgApps(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	exp := time.Now().UTC().Add(time.Hour)
	const cb = "https://mail.example.test/cb"
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kypost", ClientName: "KyPost", ClientType: "public", RedirectURIsJSON: `["` + cb + `"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, "kypost")
	app := suiteAppRecord(t, db, "kypost")
	path := "/api/admin/app-registry/" + app + "/staff-org"
	staffOrg, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	orgA, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	admin := newSession(t, db, newOrgUser(t, db, staffOrg, "admin"), exp)
	staffUser := newOrgUser(t, db, staffOrg, "user")
	staffSession := newSession(t, db, staffUser, exp)
	helpdeskUser := newOrgUser(t, db, staffOrg, "user")
	if err := db.Org(staffOrg).SetDelegations(helpdeskUser.ID, store.Delegations{Helpdesk: true, Auditor: true}, nil); err != nil {
		t.Fatal(err)
	}
	helpdesk := newSession(t, db, helpdeskUser, exp)
	member := newSession(t, db, newOrgUser(t, db, orgA, "user"), exp)

	role := staffCall(t, srv, "POST", "/api/admin/app-registry/"+app+"/roles", admin, "", `{"name":"kypost.admin"}`)
	var out struct {
		Role struct{ ID string } `json:"role"`
	}
	if role.Code != 200 || json.Unmarshal(role.Body.Bytes(), &out) != nil {
		t.Fatalf("role: %d %s", role.Code, role.Body.String())
	}
	if r := staffCall(t, srv, "PUT", "/api/admin/app-registry/"+app+"/roles/"+out.Role.ID+"/assignments/users/"+staffUser.ID, admin, staffOrg.String(), ""); r.Code != 200 {
		t.Fatalf("assign role: %d %s", r.Code, r.Body.String())
	}
	if _, e := signInToApp(t, srv, "kypost", cb, staffSession); e != "access_denied" {
		t.Fatalf("staff signed in before the staff org had the app: %q", e)
	}

	on := `{"enabled":true}`
	for _, c := range []struct {
		name, cookie, org, body string
		stepUp                  bool
		code                    int
		err                     string
	}{
		{"no step-up", admin, staffOrg.String(), on, false, 403, "step_up_required"},
		{"helpdesk", helpdesk, staffOrg.String(), on, true, 403, "forbidden"},
		{"customer", member, staffOrg.String(), on, true, 403, "forbidden"},
		{"customer org selected", admin, orgA.String(), on, true, 403, "customer_credentials_protected"},
		{"no org", admin, "", on, true, 400, "org_required"},
		{"no enabled", admin, staffOrg.String(), `{}`, true, 400, "invalid_request"},
	} {
		r := staffRequest(t, srv, "PUT", path, c.cookie, c.org, c.body, c.stepUp)
		if r.Code != c.code || !strings.Contains(r.Body.String(), c.err) {
			t.Errorf("%s: %d %s", c.name, r.Code, r.Body.String())
		}
	}
	if n := len(staffAudit(t, db, staffOrg, "admin.staff_org_app_changed")) + len(staffAudit(t, db, orgA, "admin.staff_org_app_changed")); n != 0 {
		t.Fatalf("refused calls were audited as changes: %d", n)
	}
	if _, e := signInToApp(t, srv, "kypost", cb, staffSession); e != "access_denied" {
		t.Fatalf("a refused call enabled the app: %q", e)
	}

	if r := staffCall(t, srv, "PUT", path, admin, staffOrg.String(), on); r.Code != 200 {
		t.Fatalf("enable: %d %s", r.Code, r.Body.String())
	}
	rows := staffAudit(t, db, staffOrg, "admin.staff_org_app_changed")
	if len(rows) != 1 || rows[0].TargetID != app || !strings.Contains(rows[0].DetailsJSON, `"enabled":true`) {
		t.Fatalf("audit: %+v", rows)
	}
	claims, e := signInToApp(t, srv, "kypost", cb, staffSession)
	if e != "" || claims["org_id"] != staffOrg.String() || !slices.Contains(claims["roles"].([]any), any("kypost.admin")) {
		t.Fatalf("staff sign-in: %q %v", e, claims)
	}
	// The customer org did not get the app.
	if _, e := signInToApp(t, srv, "kypost", cb, member); e != "access_denied" {
		t.Fatalf("customer signed in: %q", e)
	}

	if r := staffCall(t, srv, "PUT", path, admin, staffOrg.String(), `{"enabled":false}`); r.Code != 200 {
		t.Fatalf("disable: %d %s", r.Code, r.Body.String())
	}
	if _, e := signInToApp(t, srv, "kypost", cb, staffSession); e != "access_denied" {
		t.Fatalf("signed in after disable: %q", e)
	}
}

// A single-tenant install has no staff org: its default org already has every app.
func TestStaffOrgAppsSingleTenant(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kypost", ClientName: "KyPost", ClientType: "public", RedirectURIsJSON: `["https://m/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	if r := adminRequest(t, srv, "PUT", "/api/admin/app-registry/"+suiteAppRecord(t, db, "kypost")+"/staff-org", admin, `{"enabled":true}`); r.Code != 404 {
		t.Fatalf("single-tenant: %d %s", r.Code, r.Body.String())
	}
}
