package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// Every admin route that gives administrator rights in the staff org answers the same way
// for an account whose user name lacks the staff prefix, and renames it on request.
func TestStaffNameRoutes(t *testing.T) {
	t.Parallel()
	srv, db, staffOrg, admin, cookie, cleanup := multiMailboxServer(t)
	defer cleanup()
	newClient(t, db, "app", []string{"https://app.example/cb"}, []string{"openid"})
	apps, _, err := db.ListAppRecords("app", 1, 0)
	if err != nil || len(apps) != 1 {
		t.Fatal(apps, err)
	}
	role, err := db.CreateAppRole(apps[0].ID, "kyapp.admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	group := &store.Group{ID: uuid.NewString(), Name: "Operators"}
	if err := db.Org(staffOrg).CreateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Org(staffOrg).SetAppRoleAssignment(apps[0].ID, role.ID, "groups", group.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	carol := &store.User{ID: uuid.NewString(), Username: "carol", DisplayName: "Carol", Email: "carol@x.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := db.Org(staffOrg).CreateUser(carol); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) (int, string) {
		t.Helper()
		res := staffCall(t, srv, method, path, cookie, staffOrg.String(), body)
		return res.Code, res.Body.String()
	}
	user := "/api/admin/users/" + carol.ID
	gives := []struct{ method, path, body string }{
		{"POST", "/api/admin/users", `{"username":"dave","email":"dave@x.test","displayName":"Dave","role":"admin"}`},
		{"PUT", user, `{"role":"admin"}`},
		{"PUT", user + "/delegations", `{"helpdesk":true}`},
		{"PUT", "/api/admin/app-registry/" + apps[0].ID + "/roles/" + role.ID + "/assignments/users/" + carol.ID, ``},
		{"PUT", "/api/admin/groups/" + group.ID + "/members/" + carol.ID, ``},
	}
	for _, g := range gives {
		if code, body := call(g.method, g.path, g.body); code != http.StatusBadRequest || !strings.Contains(body, `"error":"staff_name_required"`) {
			t.Errorf("%s %s: %d %s", g.method, g.path, code, body)
		}
	}
	// A connected directory gets a refusal it can show, not a server error it would repeat.
	source, err := db.Org(staffOrg).CreateSCIMConnector("upstream", nil)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := db.Org(staffOrg).IssueSCIMToken(source.ID, "write", nil)
	if err != nil {
		t.Fatal(err)
	}
	synced := &store.Group{Name: "Synced", SourceConnectorID: source.ID}
	dora := &store.User{Username: "dora", Email: "dora@upstream.test", ExternalID: "d", SourceConnectorID: source.ID, SourceActive: true}
	if err := db.CreateUpstreamUser(dora, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateUpstreamGroup(synced, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Org(staffOrg).SetAppRoleAssignment(apps[0].ID, role.ID, "groups", synced.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if res := scimCall(t, srv, token, "PUT", "/scim/v2/Groups/"+synced.ID, `{"displayName":"Synced","members":[{"value":"`+dora.ID+`"}]}`); res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "starts with adm_") {
		t.Errorf("synced group: %d %s", res.Code, res.Body)
	}
	if code, body := call("PUT", user, `{"username":"adm_carol"}`); code != http.StatusOK {
		t.Fatalf("rename: %d %s", code, body)
	}
	if rows := staffAudit(t, db, staffOrg, "admin.user_updated"); len(rows) == 0 || !strings.Contains(rows[0].DetailsJSON, `"usernameChanged":true`) || strings.Contains(rows[0].DetailsJSON, "carol") {
		t.Errorf("audit of the rename: %+v", rows)
	}
	for _, g := range gives[1:] {
		if code, body := call(g.method, g.path, g.body); code != http.StatusOK && code != http.StatusNoContent {
			t.Errorf("%s %s as adm_carol: %d %s", g.method, g.path, code, body)
		}
	}
	if code, body := call("PUT", user, `{"username":"carol"}`); code != http.StatusBadRequest || !strings.Contains(body, `"staff_name_required"`) {
		t.Errorf("renamed away from the prefix: %d %s", code, body)
	}
	if code, body := call("PUT", user, `{"username":"`+admin.Username+`"}`); code != http.StatusConflict || !strings.Contains(body, `"user_exists"`) {
		t.Errorf("another account's name: %d %s", code, body)
	}

	// The staff list names the accounts to rename; a customer's list has no such field and
	// its user names stay as they are.
	old := &store.User{ID: uuid.NewString(), Username: "old-boss", DisplayName: "Old", Email: "old@x.test", PasswordHash: "x", Role: "admin", Status: "active"}
	if err := db.Org(staffOrg).CreateUser(old); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Change *[]string `json:"staffNamesToChange"`
	}
	if _, body := call("GET", "/api/admin/users", ""); json.Unmarshal([]byte(body), &list) != nil || list.Change == nil || len(*list.Change) != 1 || (*list.Change)[0] != old.ID {
		t.Errorf("staff list: %s", body)
	}
	customer, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	member := newOrgUser(t, db, customer, "user")
	if res := staffCall(t, srv, "GET", "/api/admin/users", cookie, customer.String(), ""); res.Code != http.StatusOK || strings.Contains(res.Body.String(), "staffNamesToChange") {
		t.Errorf("customer list: %d %s", res.Code, res.Body)
	}
	if res := staffCall(t, srv, "PUT", "/api/admin/users/"+member.ID, cookie, customer.String(), `{"username":"renamed","displayName":"New"}`); res.Code != http.StatusOK {
		t.Errorf("customer edit: %d %s", res.Code, res.Body)
	}
	if got, err := db.Org(customer).GetUserByID(member.ID); err != nil || got.Username != member.Username || got.DisplayName != "New" {
		t.Errorf("customer account after the edit: %+v %v", got, err)
	}
}

// A renamed administrator signs in under the new name with the same password and factors.
func TestRenamedAdministratorKeepsEveryFactor(t *testing.T) {
	t.Parallel()
	srv, db, staffOrg, _, cookie, cleanup := multiMailboxServer(t)
	defer cleanup()
	const password = "correct-horse-battery"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{ID: uuid.NewString(), Username: "script", DisplayName: "Script", Email: "script@x.test", PasswordHash: hash, Role: "admin", Status: "active"}
	if err := db.Org(staffOrg).CreateUser(u); err != nil {
		t.Fatal(err)
	}
	browser := interactionBrowser(t, srv)
	first := browser("POST", "/api/auth/login", map[string]string{"username": "script", "password": password})
	if sessionCookie(first) == nil {
		t.Fatalf("first sign-in: %d %s", first.Code, first.Body)
	}
	code := enrollTOTP(t, srv, browser, sessionCookie(first).Value)
	key := newTestAuthenticator(t, "Y3JlZC1yZW5hbWU")
	enrolPasskey(t, db, u.ID, key)
	codes, err := srv.mfaEngine.GenerateRecoveryCodes(u.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := staffCall(t, srv, "PUT", "/api/admin/users/"+u.ID, cookie, staffOrg.String(), `{"username":"adm_script"}`); res.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", res.Code, res.Body)
	}
	old := anonPost(t, srv, "/api/auth/login", map[string]string{"username": "script", "password": password})
	unknown := anonPost(t, srv, "/api/auth/login", map[string]string{"username": "nobody", "password": password})
	if old.Code != http.StatusUnauthorized || old.Code != unknown.Code || old.Body.String() != unknown.Body.String() {
		t.Errorf("the old name: %d %s, an unknown one: %d %s", old.Code, old.Body, unknown.Code, unknown.Body)
	}
	second := func(path string, body map[string]string) {
		t.Helper()
		if res := anonPost(t, srv, path, body); res.Code != http.StatusOK || sessionCookie(res) == nil {
			t.Errorf("%s under the new name: %d %s", path, res.Code, res.Body)
		}
	}
	second("/api/auth/mfa/totp/verify", map[string]string{"mfaToken": passwordLogin(t, srv, "adm_script", password), "code": code})
	second("/api/auth/mfa/webauthn/verify", assertionFields(t, srv, passwordLogin(t, srv, "adm_script", password), key, true))
	second("/api/auth/mfa/recovery/verify", map[string]string{"mfaToken": passwordLogin(t, srv, "adm_script", password), "code": codes[0]})
}

// An administrator renames their own account, also as the only one, and stays signed in.
// The name they left is taken for everybody else.
func TestAdministratorRenamesThemself(t *testing.T) {
	t.Parallel()
	srv, db, staffOrg, admin, cookie, cleanup := multiMailboxServer(t)
	defer cleanup()
	call := func(method, path, body string) (int, string) {
		t.Helper()
		res := staffCall(t, srv, method, path, cookie, staffOrg.String(), body)
		return res.Code, res.Body.String()
	}
	self := "/api/admin/users/" + admin.ID
	for _, name := range []string{"adm_first", "adm_second"} {
		if code, body := call("PUT", self, `{"username":"`+name+`"}`); code != http.StatusOK {
			t.Fatalf("rename to %s: %d %s", name, code, body)
		}
	}
	if got, err := db.Org(staffOrg).GetUserByID(admin.ID); err != nil || got.Username != "adm_second" {
		t.Fatalf("after the rename: %+v %v", got, err)
	}
	if code, body := call("PUT", self, `{"username":"second"}`); code != http.StatusBadRequest || !strings.Contains(body, `"staff_name_required"`) {
		t.Errorf("renamed away: %d %s", code, body)
	}
	create := func(name string) (int, string) {
		return call("POST", "/api/admin/users", `{"username":"`+name+`","email":"`+uuid.NewString()+`@x.test","displayName":"New","role":"user"}`)
	}
	kept, keptBody := create("adm_first")
	taken, takenBody := create("adm_second")
	if kept != http.StatusConflict || kept != taken || keptBody != takenBody {
		t.Errorf("the earlier name: %d %s, a taken one: %d %s", kept, keptBody, taken, takenBody)
	}
}

// Single-tenant installs keep their user names and their backup routes; a hosted server
// answers none of those routes, whoever asks.
func TestHostedServerHasNoBackupRoutes(t *testing.T) {
	t.Parallel()
	exp := time.Now().UTC().Add(time.Hour)
	for _, tenancy := range []string{"single", "multi"} {
		srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = tenancy })
		defer cleanup()
		org := db.DefaultOrg().ID()
		if tenancy == "multi" {
			var err error
			if org, err = store.CreateOrgForTest(db, "staff"); err != nil {
				t.Fatal(err)
			}
		}
		admin := newSession(t, db, newOrgUser(t, db, org, "admin"), exp)
		// A hosted server tells nobody more about these routes than that they don't exist.
		others := map[string]string{"no session": "", "an ordinary user": newSession(t, db, newOrgUser(t, db, org, "user"), exp)}
		n := 0
		for _, rt := range srv.adminRoutes {
			if !strings.HasPrefix(rt.path, "/api/admin/backup/") {
				continue
			}
			n++
			res := staffRequest(t, srv, rt.method, rt.path, admin, "", "", false)
			if got := res.Code == http.StatusNotFound; got != (tenancy == "multi") {
				t.Errorf("%s: %s %s: %d %s", tenancy, rt.method, rt.path, res.Code, res.Body)
			}
			for who, cookie := range others {
				other := staffRequest(t, srv, rt.method, rt.path, cookie, "", "", false)
				want := other.Code == http.StatusUnauthorized || other.Code == http.StatusForbidden
				if tenancy == "multi" {
					want = other.Code == res.Code && other.Body.String() == res.Body.String()
				}
				if !want {
					t.Errorf("%s, %s: %s %s: %d %s", tenancy, who, rt.method, rt.path, other.Code, other.Body)
				}
			}
		}
		if n != 8 {
			t.Errorf("%s: %d backup routes", tenancy, n)
		}
		if tenancy == "single" {
			u := newUser(t, db, "user")
			if res := staffCall(t, srv, "PUT", "/api/admin/users/"+u.ID, admin, "", `{"username":"renamed"}`); res.Code != http.StatusOK {
				t.Errorf("edit: %d %s", res.Code, res.Body)
			}
			if got, err := db.DefaultOrg().GetUserByID(u.ID); err != nil || got.Username != u.Username {
				t.Errorf("a self-hosted user name changed: %+v %v", got, err)
			}
			if res := staffCall(t, srv, "GET", "/api/admin/users", admin, "", ""); strings.Contains(res.Body.String(), "staffNamesToChange") {
				t.Errorf("self-hosted list: %s", res.Body)
			}
		}
	}
}
