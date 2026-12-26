package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func answerOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	return out
}

// Delete, list, restore and erase as the Users page does them.
func TestDeletedUsersOverHTTP(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	u := newUser(t, db, "user")
	path := "/api/admin/users/" + u.ID
	call := func(want int, code, method, path, body string) map[string]any {
		t.Helper()
		w := adminRequest(t, srv, method, path, cookie, body)
		if w.Code != want || code != "" && !strings.Contains(w.Body.String(), `"`+code+`"`) {
			t.Fatalf("%s %s: %d %s, want %d %s", method, path, w.Code, w.Body, want, code)
		}
		return answerOf(t, w)
	}
	listed := func() []any {
		t.Helper()
		return call(200, "", "GET", "/api/admin/deleted-users", "")["users"].([]any)
	}
	call(409, "user_not_deleted", "POST", path+"/restore", "")
	call(409, "user_not_deleted", "POST", path+"/erase", `{"confirm":"`+u.Username+`"}`)
	call(404, "user_not_found", "POST", "/api/admin/users/"+uuid.NewString()+"/restore", "")

	at, err := time.Parse(time.RFC3339, call(200, "", "DELETE", path, "")["eraseAfter"].(string))
	if left := time.Until(at); err != nil || left < 29*24*time.Hour || left > 31*24*time.Hour {
		t.Fatalf("erased at %v (%v)", at, err)
	}
	if got := call(200, "", "GET", "/api/admin/deleted-users", "")["appsErase"]; got != false {
		t.Errorf("the page would promise an erasure in every app of a self-hosted server: %v", got)
	}
	if got := listed(); len(got) != 1 || got[0].(map[string]any)["username"] != u.Username {
		t.Fatalf("listed: %v", got)
	}
	if w := adminRequest(t, srv, "GET", "/api/admin/users", cookie, ""); strings.Contains(w.Body.String(), u.ID) {
		t.Error("still among the accounts")
	}
	for _, c := range []struct{ method, path, body string }{
		{"DELETE", path, ""},
		{"PUT", path, `{"displayName":"New","status":"active"}`},
		{"POST", path + "/reset-mfa", ""},
		{"PUT", path + "/delegations", `{"helpdesk":true}`},
		{"POST", path + "/reset-link", `{"send":false}`},
	} {
		call(409, "user_deleted", c.method, c.path, c.body)
	}
	call(409, "deleted_user_exists", "POST", "/api/admin/users", `{"username":"`+u.Username+`","displayName":"X","email":"other@x.test","role":"user"}`)

	// Each write needs a grant of its own.
	for _, p := range []string{path + "/restore", path + "/erase"} {
		if w := adminRequestNoStepUp(t, srv, "POST", p, cookie, `{}`); w.Code != 403 || !strings.Contains(w.Body.String(), "step_up_required") {
			t.Errorf("%s without a grant: %d %s", p, w.Code, w.Body)
		}
	}
	if got := call(200, "", "POST", path+"/restore", "")["user"].(map[string]any); got["status"] != "active" {
		t.Errorf("restored: %v", got)
	}
	if got := listed(); len(got) != 0 {
		t.Errorf("still listed: %v", got)
	}
	call(200, "", "DELETE", path, "")
	call(400, "confirm_mismatch", "POST", path+"/erase", `{"confirm":"somebody"}`)
	call(200, "", "POST", path+"/erase", `{"confirm":"`+u.Username+`"}`)
	if got, err := db.DefaultOrg().GetUserByID(u.ID); got != nil || err != nil || len(listed()) != 0 {
		t.Errorf("after the erasure: %v %v", got, err)
	}
	events, _, err := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Target: u.ID, Limit: 50})
	var actions []string
	for _, e := range events {
		if e.ActorID != admin.ID {
			t.Errorf("%s by %q", e.Action, e.ActorID)
		}
		actions = append(actions, e.Action)
	}
	slices.Sort(actions)
	if want := []string{"account.erased", "admin.user_deleted", "admin.user_deleted", "admin.user_restored"}; err != nil || !slices.Equal(actions, want) {
		t.Errorf("audit: %v (%v), want %v", actions, err, want)
	}
	// One who never activated the account is erased at once.
	made := call(200, "", "POST", "/api/admin/users", `{"username":"never-came","displayName":"N","email":"never@x.test","role":"user"}`)["user"].(map[string]any)
	if out := call(200, "", "DELETE", "/api/admin/users/"+made["id"].(string), ""); out["eraseAfter"] != nil {
		t.Errorf("an invitation: %v", out)
	}
}

// A directory still switches a deleted account off and on, for the time after a restore, but
// can't rename it.
func TestDirectoryUpdatesOfADeletedAccount(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	o := db.DefaultOrg()
	cookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	_, token := connectorWithToken(t, srv, db, cookie, "write")
	put := func(name, active string) string {
		return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + name + `","displayName":"` + name + `","active":` + active + `,"emails":[{"value":"` + name + `@x.test","primary":true}]}`
	}
	patch := func(name, active string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"` + name + `"},{"op":"replace","path":"displayName","value":"` + name + `"},{"op":"replace","path":"emails","value":[{"value":"` + name + `@x.test","primary":true}]},{"op":"replace","path":"active","value":` + active + `}]}`
	}
	for _, tc := range []struct {
		method string
		body   func(name, active string) string
	}{{"PUT", put}, {"PATCH", patch}} {
		for active, status := range map[string]string{"false": "disabled", "true": "active"} {
			name := strings.ToLower(tc.method) + "-" + active
			made := scimCall(t, srv, token, "POST", "/scim/v2/Users", strings.Replace(put(name, "true"), `"userName"`, `"externalId":"`+name+`","userName"`, 1))
			if made.Code != http.StatusCreated {
				t.Fatalf("create: %d %s", made.Code, made.Body)
			}
			id := scimUser(t, made.Body.Bytes())["id"].(string)
			execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+id+`'`)
			path := "/api/admin/users/" + id
			if w := adminRequest(t, srv, "DELETE", path, cookie, ""); w.Code != 200 {
				t.Fatalf("delete: %d %s", w.Code, w.Body)
			}
			check := func(when string, w *httptest.ResponseRecorder, name, status string) {
				t.Helper()
				u, err := o.GetUserByID(id)
				if err != nil || w.Code != 200 || u.Username != name || u.DisplayName != name || u.Email != name+"@x.test" || u.EmailUnsettled || u.Status != status {
					t.Errorf("%s active %s, %s: %d %s, stored %+v %v", tc.method, active, when, w.Code, w.Body, u, err)
				}
			}
			check("while it waits", scimCall(t, srv, token, tc.method, "/scim/v2/Users/"+id, tc.body("new-"+name, active)), name, "disabled")
			check("given back", adminRequest(t, srv, "POST", path+"/restore", cookie, ""), name, status)
			check("the next update", scimCall(t, srv, token, tc.method, "/scim/v2/Users/"+id, tc.body("new-"+name, "true")), "new-"+name, "active")
		}
	}
}

// While an account waits for its erasure nobody gets in or at its keys: no sign-in, no link sent
// before, no recovery, no session, no app token. The keys are still there, and giving the
// account back gives them back to its owner.
func TestDeletedAccountIsClosed(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	org, token := f.store.DefaultOrg(), f.cookie.Value
	encoded := func(v string, size int) string {
		return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(v, size)))
	}
	call := func(want int, method, path, cookie, grant string, body any, bearer string) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		if cookie != "" {
			csrf := f.srv.middleware.IssueCSRFToken(cookie)
			req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
			req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(StepUpHeader, grant)
		w := httptest.NewRecorder()
		f.srv.httpServer.Handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, w.Code, w.Body, want)
		}
		return w.Body.String()
	}
	// Keys, an app that reads its own, and a reset link from before the deletion.
	device, ring, sealed := uuid.NewString(), uuid.NewString(), encoded("w", 60)
	call(204, "POST", keyringPath, token, f.grant(t, "POST "+keyringPath), map[string]any{
		"keyring_version": ring, "org_id": org.ID().String(), "user_id": f.user.ID,
		"device":   map[string]string{"id": device, "kind": "device", "sealed": sealed, "device_hash": crypto.HashSHA256(encoded("c", 32))},
		"recovery": map[string]string{"id": uuid.NewString(), "kind": "recovery", "sealed": sealed}}, "")
	createClient(t, f.store, "app", "public", "", "", "https://app.example/callback")
	allowTestAppAccess(t, f.store, "app")
	put := keyringPath + "/apps/app"
	call(204, "PUT", put, token, f.grant(t, "PUT "+put), map[string]any{"keyring_version": ring, "key_version": 1, "sealed": sealed}, "")
	jti, expires := uuid.NewString(), time.Now().UTC().Add(time.Hour)
	if err := f.store.RecordIssuedToken(&store.IssuedToken{JTI: jti, UserID: f.user.ID, ClientID: "app", SessionID: f.session.ID, ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	access, err := f.srv.keyManager.SignJWT(map[string]any{"iss": f.srv.cfg.IssuerURL, "sub": f.user.ID, "aud": "app", "exp": expires.Unix(), "jti": jti, "token_use": "access_token"})
	if err != nil {
		t.Fatal(err)
	}
	call(200, "GET", "/api/keyring/app", "", "", nil, access)
	admin := newSession(t, f.store, newUser(t, f.store, "admin"), expires)
	link := answerOf(t, adminRequest(t, f.srv, "POST", "/api/admin/users/"+f.user.ID+"/reset-link", admin, `{"send":false}`))["link"].(string)
	reset := link[strings.LastIndex(link, "=")+1:]

	if w := adminRequest(t, f.srv, "DELETE", "/api/admin/users/"+f.user.ID, admin, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows := func(table string) (n int) {
		t.Helper()
		if err := raw.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE user_id='` + f.user.ID + `'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	links := rows("account_tokens")
	call(401, "GET", keyringPath, token, "", nil, "")
	call(401, "GET", "/api/auth/me", token, "", nil, "")
	call(403, "GET", "/api/keyring/app", "", "", nil, access)
	call(401, "GET", "/oauth/userinfo", "", "", nil, access)
	if w := login(t, f.srv, f.user.Username, f.pass); w.Code != 401 || !strings.Contains(w.Body.String(), "invalid_credentials") {
		t.Errorf("sign-in: %d %s", w.Code, w.Body)
	}
	if w := redeemLink(t, f.srv, "reset", reset, "another-long-password"); w.Code == 200 {
		t.Error("a link sent before the deletion sets a password")
	}
	if w := anonPost(t, f.srv, "/api/auth/forgot", map[string]string{"identifier": f.user.Email}); w.Code >= 500 {
		t.Errorf("forgotten password: %d %s", w.Code, w.Body)
	}
	f.srv.onboarding.background.Wait()
	if n := rows("account_tokens"); n != links {
		t.Errorf("%d links, %d before", n, links)
	}
	if n := rows("sessions"); n != 0 {
		t.Errorf("%d sessions", n)
	}
	if rows("keyrings") != 1 || rows("keyring_app_keys") != 1 {
		t.Fatal("the keys are gone")
	}

	if w := adminRequest(t, f.srv, "POST", "/api/admin/users/"+f.user.ID+"/restore", admin, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	call(401, "GET", keyringPath, token, "", nil, "") // what was signed in stays ended
	call(403, "GET", "/api/keyring/app", "", "", nil, access)
	if w := redeemLink(t, f.srv, "reset", reset, "another-long-password"); w.Code == 200 {
		t.Error("the old link works again")
	}
	w := login(t, f.srv, f.user.Username, f.pass)
	if w.Code != 200 {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "kyidentity_session" {
			token = c.Value
		}
	}
	if got := call(200, "GET", keyringPath, token, "", nil, ""); !strings.Contains(got, ring) {
		t.Errorf("the keys after the restore: %s", got)
	}
}

// The billing portal's three calls: a removed member is listed with the date, comes back into
// a free seat, or is erased when the holder proved a second factor just now and typed the
// address. The staff can restore but not erase a customer's member.
func TestPlatformDeletedMembers(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	id := ps.create("dm", "holder-dm@example.test")["id"].(string)
	holder := ps.activate("holder-dm@example.test")
	_, _, session := ps.holderToken(id, holder)
	base := "/platform/v1/orgs/" + id
	call := func(want int, code, method, path, key, body string) map[string]any {
		t.Helper()
		got, out, raw := ps.call(ps.portal, method, base+path, key, body)
		if got != want || code != "" && out["error"] != code {
			t.Fatalf("%s %s: %d %s, want %d %s", method, path, got, raw, want, code)
		}
		return out
	}
	kid := call(201, "", "POST", "/members", "a", `{"email":"kid@example.test","name":"Kid"}`)["user_id"].(string)
	ps.activate("kid@example.test")
	call(409, "member_not_deleted", "POST", "/members/"+kid+"/restore", "early", "")
	gone := call(200, "", "DELETE", "/members/"+kid, "x", "")
	at, err := time.Parse(time.RFC3339, gone["erase_after"].(string))
	if left := time.Until(at); err != nil || gone["status"] != "removed" || left < 29*24*time.Hour || left > 31*24*time.Hour {
		t.Fatalf("removed: %v", gone)
	}
	deleted := func() []any { return call(200, "", "GET", "/deleted-members", "", "")["members"].([]any) }
	if got := deleted(); len(got) != 1 || got[0].(map[string]any)["user_id"] != kid || got[0].(map[string]any)["email"] != "kid@example.test" || got[0].(map[string]any)["erase_after"] != gone["erase_after"] {
		t.Fatalf("listed: %v", got)
	}
	if got := call(200, "", "GET", "/members", "", "")["members"].([]any); len(got) != 1 {
		t.Errorf("members: %v", got)
	}
	call(409, "member_deleted", "POST", "/members", "again", `{"email":"kid@example.test","name":"Kid"}`)
	call(409, "member_deleted", "POST", "/members/"+kid+"/enable", "en", "")
	call(409, "member_deleted", "DELETE", "/members/"+kid, "x2", "")
	call(404, "", "POST", "/members/"+uuid.NewString()+"/restore", "who", "")
	if out := call(200, "", "POST", "/members/"+kid+"/restore", "r", ""); out["status"] != "active" {
		t.Errorf("restored: %v", out)
	}
	if len(deleted()) != 0 {
		t.Error("still listed as deleted")
	}
	call(200, "", "DELETE", "/members/"+kid, "x3", "")
	// Only the holder's fresh second factor erases.
	call(403, "fresh_mfa_required", "POST", "/members/"+kid+"/erase", "e1", `{"confirm":"kid@example.test"}`)
	proved := time.Now().UTC().Add(-time.Minute)
	setHolderSessionAuth(t, ps.srv.cfg.DBPath, holder.ID, session, "totp", &proved, &proved, true)
	call(400, "confirm_mismatch", "POST", "/members/"+kid+"/erase", "e2", `{"confirm":"other@example.test"}`)
	if out := call(200, "", "POST", "/members/"+kid+"/erase", "e3", `{"confirm":"Kid@example.test"}`); out["status"] != "erased" {
		t.Errorf("erased: %v", out)
	}
	if u, err := ps.db.GetUserByEmail("kid@example.test"); u != nil || err != nil {
		t.Errorf("still there: %v %v", u, err)
	}
	var changes []string
	for _, e := range ps.events(id) {
		if e["type"] == "org.member_changed" && e["user_id"] == kid {
			changes = append(changes, e["change"].(string))
		}
	}
	if got := strings.Join(changes, " "); got != "added activated removed restored removed" {
		t.Errorf("events: %s", got)
	}
	for _, r := range []struct{ method, path string }{{"GET", "/deleted-members"}, {"POST", "/members/" + kid + "/restore"}, {"POST", "/members/" + kid + "/erase"}} {
		if code, out, _ := ps.call(ps.billing, r.method, base+r.path, "scope", `{}`); code != 403 || out["error"] != "insufficient_scope" {
			t.Errorf("another token on %s: %d %v", r.path, code, out)
		}
	}
}

// Staff restore a customer's member and can't erase one; what they see is their own list.
func TestStaffAndACustomersDeletedMember(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	customer, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	staffOrg, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	staff := newSession(t, db, newOrgUser(t, db, staffOrg, "admin"), time.Now().UTC().Add(time.Hour))
	u := newOrgUser(t, db, customer, "user")
	path := "/api/admin/users/" + u.ID
	for _, c := range []struct {
		method, path, body string
		want               int
		code               string
	}{
		{"DELETE", path, "", 200, "eraseAfter"},
		{"POST", path + "/erase", `{"confirm":"` + u.Username + `"}`, 403, "account_holder_only"},
		{"GET", "/api/admin/deleted-users", "", 200, u.ID},
		{"GET", "/api/admin/deleted-users", "", 200, `"appsErase":true`},
		{"POST", path + "/restore", "", 200, "active"},
	} {
		if w := staffRequest(t, srv, c.method, c.path, staff, customer.String(), c.body, true); w.Code != c.want || !strings.Contains(w.Body.String(), c.code) {
			t.Errorf("%s %s: %d %s, want %d %s", c.method, c.path, w.Code, w.Body, c.want, c.code)
		}
	}
	if w := staffRequest(t, srv, "POST", path+"/restore", staff, staffOrg.String(), "", true); w.Code != 404 {
		t.Errorf("another org's member: %d %s", w.Code, w.Body)
	}
}
