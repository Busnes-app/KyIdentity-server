package api

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func execRaw(t *testing.T, srv *Server, sql string) {
	t.Helper()
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(sql); err != nil {
		t.Fatal(err)
	}
}

// Staff are told that the address stays, also after an earlier change.
func TestMailboxAddressRouteKeepsMailsAddress(t *testing.T) {
	t.Parallel()
	srv, db, _, _, cookie, cleanup := multiMailboxServer(t)
	defer cleanup()
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	stays, moved := newOrgUser(t, db, org, "user"), newOrgUser(t, db, org, "user")
	signsIn := newOrgUser(t, db, org, "user")
	if _, err := db.Org(org).EditUser(signsIn.ID, nil, func(u *store.User) (bool, error) { u.Email = "signs.in@example.com"; return false, nil }); err != nil {
		t.Fatal(err)
	}
	put := func(u *store.User, body string) (int, string) {
		t.Helper()
		res := staffCall(t, srv, "PUT", "/api/admin/users/"+u.ID+"/mailbox-address", cookie, org.String(), body)
		return res.Code, res.Body.String()
	}
	for _, step := range []struct {
		u       *store.User
		address string
	}{{stays, "stays"}, {moved, "first"}, {moved, "second"}, {signsIn, "signs.in"}} {
		if code, body := put(step.u, `{"mailboxAddress":"`+step.address+`@example.com"}`); code != http.StatusOK {
			t.Fatalf("%s: %d %s", step.address, code, body)
		}
	}
	if code, body := put(signsIn, `{"mailboxAddress":"new@example.com"}`); code != http.StatusConflict || !strings.Contains(body, `"mailbox_signs_in"`) {
		t.Errorf("the address somebody signs in with: %d %s", code, body)
	}
	execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`)
	for _, u := range []*store.User{stays, moved} {
		execRaw(t, srv, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES('`+org.String()+`','mail','`+u.ID+`','user',TRUE,TRUE,1)`)
	}
	for _, tc := range []struct {
		u    *store.User
		body string
		code int
		want string
	}{
		{stays, `{"mailboxAddress":"new@example.com"}`, http.StatusConflict, `"mail_address_in_use"`},
		{moved, `{"mailboxAddress":"first@example.com"}`, http.StatusConflict, `"mail_address_in_use"`},
		{moved, `{"mailboxAddress":"second@example.com"}`, http.StatusOK, `"second@example.com"`},
	} {
		if code, body := put(tc.u, tc.body); code != tc.code || !strings.Contains(body, tc.want) {
			t.Errorf("%s: %d %s, want %d %s", tc.body, code, body, tc.code, tc.want)
		}
	}
}

// Staff are told which app the address stays for.
func TestMailboxAddressRouteKeepsAnAppsAddress(t *testing.T) {
	t.Parallel()
	for client, refusal := range map[string]string{"kycalendar": "calendar_address_in_use", "kyvault": "vault_address_in_use"} {
		t.Run(client, func(t *testing.T) {
			t.Parallel()
			srv, db, _, _, cookie, cleanup := multiMailboxServer(t)
			defer cleanup()
			org, err := store.CreateOrgForTest(db, "customer")
			if err != nil {
				t.Fatal(err)
			}
			u := newOrgUser(t, db, org, "user")
			execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('app','App','suite_webhook','https://app.test/cb','x','active')`)
			if err := db.CreateOAuthClient(&store.OAuthClient{ID: client, ClientName: "App", ClientType: "public", RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
				t.Fatal(err)
			}
			execRaw(t, srv, `DELETE FROM app_registry WHERE system_id='app'`)
			execRaw(t, srv, `UPDATE app_registry SET system_id='app' WHERE client_id='`+client+`'`)
			execRaw(t, srv, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES('`+org.String()+`','app','`+u.ID+`','user',TRUE,TRUE,1)`)
			for _, tc := range []struct {
				address string
				code    int
				want    string
			}{{"first", http.StatusOK, `"first@example.com"`}, {"second", http.StatusConflict, `"` + refusal + `"`}} {
				res := staffCall(t, srv, "PUT", "/api/admin/users/"+u.ID+"/mailbox-address", cookie, org.String(), `{"mailboxAddress":"`+tc.address+`@example.com"}`)
				if res.Code != tc.code || !strings.Contains(res.Body.String(), tc.want) {
					t.Errorf("%s: %d %s", tc.address, res.Code, res.Body)
				}
			}
		})
	}
}

// In a single-tenant install the sign-in email is Mail's address. An administrator can change
// it knowingly; the upstream directory's change waits for that.
func TestSignInEmailRoutesKeepMailsAddress(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	now := time.Now().UTC()
	cookie := newSession(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin"), now.Add(time.Hour))
	_, token := connectorWithToken(t, srv, db, cookie, "write")
	local := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
	made := scimCall(t, srv, token, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":true,"emails":[{"value":"upstream@old.test","primary":true}]}`)
	if made.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", made.Code, made.Body)
	}
	upstream := scimUser(t, made.Body.Bytes())["id"].(string)
	execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`)
	execRaw(t, srv, `UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='mail'`)
	execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+upstream+`'`)
	if err := db.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	edit := func(id, body string) (int, string) {
		res := adminRequest(t, srv, "PUT", "/api/admin/users/"+id, cookie, body)
		return res.Code, res.Body.String()
	}
	patch := func(op string) (int, string) {
		res := scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+upstream, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+op+`]}`)
		return res.Code, res.Body.String()
	}
	const email = `{"op":"replace","path":"emails","value":[{"value":"moved@new.test","primary":true}]}`
	if code, body := edit(local.ID, `{"email":"local@new.test"}`); code != http.StatusConflict || !strings.Contains(body, `"mail_address_in_use"`) {
		t.Errorf("administrator: %d %s", code, body)
	}
	if code, body := edit(local.ID, `{"email":"local@new.test","mailAddressConfirmed":true}`); code != http.StatusOK || !strings.Contains(body, "local@new.test") {
		t.Errorf("administrator, confirmed: %d %s", code, body)
	}
	if code, body := patch(email); code != http.StatusConflict || !strings.Contains(body, "An administrator must change the email") {
		t.Errorf("upstream: %d %s", code, body)
	}
	if code, body := edit(upstream, `{"email":"moved@new.test"}`); code != http.StatusBadRequest || !strings.Contains(body, "source_owned") {
		t.Errorf("administrator on an upstream account: %d %s", code, body)
	}
	if code, body := edit(upstream, `{"email":"moved@new.test","mailAddressConfirmed":true}`); code != http.StatusOK {
		t.Errorf("administrator on an upstream account, confirmed: %d %s", code, body)
	}
	if code, body := patch(email); code != http.StatusOK {
		t.Errorf("upstream after that: %d %s", code, body)
	}
	// An offboarding goes through, also when the upstream sends it again, and the answer has the
	// email Mail has. Enabled again, the person still has it, and only then is the change refused.
	left := strings.Replace(email, "moved", "left", 1)
	off, on := `,{"op":"replace","path":"active","value":false}`, `{"op":"replace","path":"active","value":true}`
	stands := func(what string, code int, body string, active bool) {
		t.Helper()
		u, err := db.DefaultOrg().GetUserByID(upstream)
		if code != http.StatusOK || err != nil || u.Email != "moved@new.test" || (u.Status == "active") != active || !strings.Contains(body, "moved@new.test") || strings.Contains(body, "left@new.test") {
			t.Errorf("%s: %d %s, stored %+v %v", what, code, body, u, err)
		}
	}
	for _, what := range []string{"upstream offboarding", "the same again"} {
		code, body := patch(left + off)
		stands(what, code, body, false)
	}
	code, body := patch(on)
	stands("enabled again", code, body, true)
	if code, body := patch(left); code != http.StatusConflict {
		t.Errorf("upstream, enabled again: %d %s", code, body)
	}
	if code, body := edit(local.ID, `{"email":"left@new.test","status":"disabled"}`); code != http.StatusOK || !strings.Contains(body, "local@new.test") || strings.Contains(body, "left@new.test") || !strings.Contains(body, `"status":"disabled"`) {
		t.Errorf("administrator's offboarding: %d %s", code, body)
	}
}

// An upstream sends the whole account each time. The update that enables a person again still
// has the email that was left out when it disabled them, and it must not keep them out.
func TestUpstreamEnablesAnAccountWhoseEmailWasKept(t *testing.T) {
	t.Parallel()
	for name, userName := range map[string]string{"own user name": "upstream", "the email as user name": "new@new.test"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, db, _, _, _, cleanup := setupTestServer(t)
			defer cleanup()
			cookie := newSession(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin"), time.Now().UTC().Add(time.Hour))
			_, token := connectorWithToken(t, srv, db, cookie, "write")
			account := func(userName, email, active string) string {
				return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + userName + `","externalId":"ext-1","active":` + active + `,"emails":[{"value":"` + email + `","primary":true}]}`
			}
			made := scimCall(t, srv, token, "POST", "/scim/v2/Users", account("upstream", "old@old.test", "true"))
			if made.Code != http.StatusCreated {
				t.Fatalf("create: %d %s", made.Code, made.Body)
			}
			id := scimUser(t, made.Body.Bytes())["id"].(string)
			execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`)
			execRaw(t, srv, `UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='mail'`)
			execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+id+`'`)
			if err := db.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			kept := 0
			for _, step := range []struct {
				what, active string
				code         int
				status       string
			}{
				{"only the email", "true", http.StatusConflict, "active"},
				{"disabled", "false", http.StatusOK, "disabled"},
				{"disabled, repeated", "false", http.StatusOK, "disabled"},
				{"enabled again", "true", http.StatusOK, "active"},
				{"only the email, enabled again", "true", http.StatusConflict, "active"},
			} {
				res := scimCall(t, srv, token, "PUT", "/scim/v2/Users/"+id, account(userName, "new@new.test", step.active))
				if step.code == http.StatusOK {
					kept++
				}
				u, err := db.DefaultOrg().GetUserByID(id)
				if err != nil || res.Code != step.code || u.Status != step.status || u.Email != "old@old.test" {
					t.Fatalf("%s: %d %s, stored %+v %v", step.what, res.Code, res.Body, u, err)
				}
				rows, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
				if err != nil {
					t.Fatal(err)
				}
				n := 0
				for _, e := range rows {
					if strings.Contains(e.DetailsJSON, `"emailKept":true`) {
						n++
					}
				}
				if n != kept {
					t.Fatalf("%s: %d audit entries say that the email was kept, want %d", step.what, n, kept)
				}
			}
		})
	}
}

// A directory often sends the email as the user name. When both belong to somebody else, an
// update that disables the account still does so and leaves out what is refused, and nothing
// else: a new email that can be taken is. Enabled again, the account gets no reset at the old one.
func TestUpstreamOffboardingIgnoresRefusedNames(t *testing.T) {
	t.Parallel()
	const taken = "taken@new.test"
	for _, tc := range []struct {
		name, userName, email         string // the display name is refused if wantKept says so
		mail, admin                   bool
		wantUser, wantEmail, wantKept string
	}{
		{"both taken", taken, taken, false, false, "upstream", "old@old.test", "email username"},
		{"both taken, with Mail", taken, taken, true, false, "upstream", "old@old.test", "email username"},
		{"user name taken", taken, "free@new.test", false, false, "upstream", "free@new.test", "username"},
		{"email taken", "free", taken, false, false, "free", "old@old.test", "email"},
		{"an administrator's, with Mail", "free", "free@new.test", true, true, "upstream", "old@old.test", "email username"},
		{"an administrator's", "free", "free@new.test", false, true, "upstream", "old@old.test", "email username"},
		{"both free", "free", "free@new.test", false, false, "free", "free@new.test", ""},
		{"display name refused", "free", "free@new.test", false, false, "free", "free@new.test", "displayName"},
		{"display name refused, user name taken", taken, "free@new.test", false, false, "upstream", "free@new.test", "username displayName"},
		{"display name refused, email taken", "free", taken, false, false, "free", "old@old.test", "email displayName"},
		{"all refused", taken, taken, false, false, "upstream", "old@old.test", "email username displayName"},
	} {
		for _, method := range []string{"PUT", "PATCH"} {
			t.Run(tc.name+" "+method, func(t *testing.T) {
				t.Parallel()
				srv, db, _, _, _, cleanup := setupTestServer(t)
				defer cleanup()
				cookie := newSession(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin"), time.Now().UTC().Add(time.Hour))
				_, token := connectorWithToken(t, srv, db, cookie, "write")
				other := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
				execRaw(t, srv, `UPDATE users SET username='`+taken+`',email='`+taken+`' WHERE id='`+other.ID+`'`)
				displayName, wantDisplay := "Alexis", "Alexis"
				if strings.Contains(tc.wantKept, "displayName") {
					// No rule refuses a display name on a single-tenant install, so the write does.
					execRaw(t, srv, `UPDATE users SET display_name='Sam' WHERE id='`+other.ID+`'`)
					execRaw(t, srv, `CREATE UNIQUE INDEX one_sam ON users(display_name) WHERE display_name='Sam'`)
					displayName, wantDisplay = "Sam", "Alex"
				}
				account := func(userName, displayName, email, active string) string {
					return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + userName + `","displayName":"` + displayName + `","externalId":"ext-1","active":` + active + `,"emails":[{"value":"` + email + `","primary":true}]}`
				}
				made := scimCall(t, srv, token, "POST", "/scim/v2/Users", account("upstream", "Alex", "old@old.test", "true"))
				if made.Code != http.StatusCreated {
					t.Fatalf("create: %d %s", made.Code, made.Body)
				}
				id := scimUser(t, made.Body.Bytes())["id"].(string)
				execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP WHERE id='`+id+`'`)
				if tc.mail {
					execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`)
					execRaw(t, srv, `UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='mail'`)
					if err := db.ReconcileProvisioning(); err != nil {
						t.Fatal(err)
					}
				}
				if tc.admin {
					execRaw(t, srv, `UPDATE users SET role='admin' WHERE id='`+id+`'`)
				}
				send := func(active string) (int, string) {
					body := account(tc.userName, displayName, tc.email, active)
					if method == "PATCH" {
						body = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"` + tc.userName + `"},{"op":"replace","path":"displayName","value":"` + displayName + `"},{"op":"replace","path":"emails","value":[{"value":"` + tc.email + `","primary":true}]},{"op":"replace","path":"active","value":` + active + `}]}`
					}
					res := scimCall(t, srv, token, method, "/scim/v2/Users/"+id, body)
					return res.Code, res.Body.String()
				}
				if tc.wantKept != "" {
					if code, body := send("true"); code != http.StatusConflict {
						t.Fatalf("still active: %d %s", code, body)
					}
				}
				for _, what := range []string{"disabled", "the same again"} {
					code, body := send("false")
					u, err := db.DefaultOrg().GetUserByID(id)
					if err != nil || code != http.StatusOK || u.Status != "disabled" || u.SourceActive || u.Username != tc.wantUser || u.DisplayName != wantDisplay || u.Email != tc.wantEmail || u.EmailVerifiedAt != nil || u.EmailUnsettled != strings.Contains(tc.wantKept, "email") {
						t.Fatalf("%s: %d %s, stored %+v %v", what, code, body, u, err)
					}
					if answer := scimUser(t, []byte(body)); answer["userName"] != tc.wantUser || answer["active"] != false || !strings.Contains(body, tc.wantEmail) || (tc.wantEmail != tc.email && strings.Contains(body, tc.email)) {
						t.Errorf("%s: the answer isn't the stored account: %s", what, body)
					}
				}
				rows, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
				if err != nil {
					t.Fatal(err)
				}
				n, unsettled := 0, 0
				for _, e := range rows {
					if e.Action != "scim.user_updated" || e.Outcome != "success" {
						continue
					}
					if e.DetailsJSON == `{"emailUnsettled":true}` {
						unsettled++ // the refusal while still active
						continue
					}
					n++
					for _, field := range []string{"email", "username", "displayName"} {
						if want := strings.Contains(tc.wantKept, field); strings.Contains(e.DetailsJSON, `"`+field+`Kept":true`) != want {
							t.Errorf("audit %s, want %sKept %v", e.DetailsJSON, field, want)
						}
					}
				}
				if n != 2 {
					t.Errorf("%d audit entries, want 2", n)
				}
				if (unsettled == 1) != (tc.wantKept != "") || unsettled > 1 {
					t.Errorf("%d entries for the email refused while active", unsettled)
				}
				if res := scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`); res.Code != http.StatusOK {
					t.Fatalf("enabled again: %d %s", res.Code, res.Body)
				}
				if u, err := db.DefaultOrg().GetUserByID(id); err != nil || u.Status != "active" || u.Email != tc.wantEmail || u.EmailVerifiedAt != nil {
					t.Errorf("enabled again: stored %+v %v", u, err)
				}
				if _, _, err := db.DefaultOrg().IssueVerifiedResetTokenToEmail(id, "old@old.test", time.Hour, nil); err == nil {
					t.Error("a reset goes to the old email")
				}
				if tc.userName == taken || tc.email == taken {
					if code, body := send("true"); code != http.StatusConflict {
						t.Errorf("enabled with a taken name: %d %s", code, body)
					}
				}
			})
		}
	}
}

// What the account already has never holds up a switch-off either: a name another account uses
// from before the check for it, or two-step rules that share no factor.
func TestUpstreamOffboardingIgnoresWhatTheAccountHas(t *testing.T) {
	t.Parallel()
	const email = "upstream@old.test"
	account := func(active string) string {
		return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"login@old.test","displayName":"Alex","externalId":"ext-1","active":` + active + `,"emails":[{"value":"` + email + `","primary":true}]}`
	}
	patch := func(active string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":` + active + `}]}`
	}
	for name, seed := range map[string]string{
		"another's user name is the email": `UPDATE users SET username='` + email + `' WHERE id='%s'`,
		"another's email is the user name": `UPDATE users SET email='login@old.test' WHERE id='%s'`,
		"two-step rules without a common factor": `UPDATE enrollment_policies SET required=TRUE,allowed_mask=CASE scope WHEN 'organization' THEN 1 ELSE 4 END WHERE scope IN ('organization','group:keys') AND '%s'<>'';
 INSERT INTO group_memberships(org_id,group_id,user_id) SELECT org_id,'keys',id FROM users WHERE username='login@old.test'`,
	} {
		for method, off := range map[string]string{"PUT": account("false"), "PATCH": patch("false"), "DELETE": "",
			"PATCH with a taken email": strings.Replace(patch("false"), `[{`, `[{"op":"replace","path":"emails","value":[{"value":"taken@old.test"}]},{`, 1)} {
			t.Run(name+" "+method, func(t *testing.T) {
				t.Parallel()
				srv, db, _, _, _, cleanup := setupTestServer(t)
				defer cleanup()
				_, token := connectorWithToken(t, srv, db, newSessionFor(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin")), "write")
				other := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
				execRaw(t, srv, `UPDATE users SET email='taken@old.test' WHERE id='`+newOrgUser(t, db, db.DefaultOrg().ID(), "user").ID+`'`)
				made := scimCall(t, srv, token, "POST", "/scim/v2/Users", account("true"))
				if made.Code != http.StatusCreated {
					t.Fatalf("create: %d %s", made.Code, made.Body)
				}
				id := scimUser(t, made.Body.Bytes())["id"].(string)
				if err := db.DefaultOrg().CreateGroup(&store.Group{ID: "keys", Name: "Keys"}, nil); err != nil {
					t.Fatal(err)
				}
				execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+id+`'`)
				execRaw(t, srv, fmt.Sprintf(seed, other.ID))
				newSessionFor(t, db, mustUser(t, db, id))
				execRaw(t, srv, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at) VALUES('token','`+id+`','app',CURRENT_TIMESTAMP)`)

				res := scimCall(t, srv, token, strings.Fields(method)[0], "/scim/v2/Users/"+id, off)
				if res.Code != http.StatusOK && res.Code != http.StatusNoContent {
					t.Fatalf("switch off: %d %s", res.Code, res.Body)
				}
				if u := mustUser(t, db, id); u.Status != "disabled" || u.SourceActive || u.Username != "login@old.test" || u.Email != email {
					t.Fatalf("stored %+v", u)
				}
				raw, err := store.OpenRawForTest(srv.cfg.DBPath)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				var live int
				if err := raw.QueryRow(`SELECT (SELECT COUNT(*) FROM sessions WHERE user_id=?)+(SELECT COUNT(*) FROM issued_tokens WHERE user_id=? AND revoked_at IS NULL)`, id, id).Scan(&live); err != nil || live != 0 {
					t.Fatalf("%d sessions and tokens live, %v", live, err)
				}
				if strings.HasPrefix(name, "two-step") {
					return
				}
				for back, body := range map[string]string{"PUT": account("true"), "PATCH": patch("true")} {
					res := scimCall(t, srv, token, back, "/scim/v2/Users/"+id, body)
					if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "userName or email is already in use") {
						t.Errorf("switch on with %s: %d %s", back, res.Code, res.Body)
					}
				}
				if u := mustUser(t, db, id); u.Status != "disabled" || u.SourceActive {
					t.Errorf("switched on: %+v", u)
				}
			})
		}
	}
}

// A switch-off can't bring in a clash either: a user name that is another account's email, or
// the reverse, is kept out while the account is switched off.
func TestUpstreamOffboardingBringsNoClash(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	_, token := connectorWithToken(t, srv, db, newSessionFor(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin")), "write")
	execRaw(t, srv, `UPDATE users SET username='name@other.test',email='mail@other.test' WHERE id='`+newOrgUser(t, db, db.DefaultOrg().ID(), "user").ID+`'`)
	for path, value := range map[string]string{"userName": "mail@other.test", "emails.value": "name@other.test"} {
		made := scimCall(t, srv, token, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"`+path+`","externalId":"`+path+`","active":true,"emails":[{"value":"`+path+`@old.test","primary":true}]}`)
		if made.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", made.Code, made.Body)
		}
		id := scimUser(t, made.Body.Bytes())["id"].(string)
		execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+id+`'`)
		res := scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"`+path+`","value":"`+value+`"},{"op":"replace","path":"active","value":false}]}`)
		if u := mustUser(t, db, id); res.Code != http.StatusOK || u.Status != "disabled" || u.Username != path || u.Email != path+"@old.test" {
			t.Errorf("%s: %d %s, stored %+v", path, res.Code, res.Body, u)
		}
	}
}

// The one account an upstream can't switch off, and it is told why.
func TestUpstreamCannotDisableTheLastAdministrator(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newOrgUser(t, db, db.DefaultOrg().ID(), "admin")
	_, token := connectorWithToken(t, srv, db, newSession(t, db, admin, time.Now().UTC().Add(time.Hour)), "write")
	made := scimCall(t, srv, token, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":true,"emails":[{"value":"upstream@old.test","primary":true}]}`)
	if made.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", made.Code, made.Body)
	}
	id := scimUser(t, made.Body.Bytes())["id"].(string)
	execRaw(t, srv, `UPDATE users SET role='user'`)
	execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active',role='admin' WHERE id='`+id+`'`)
	const off = `{"op":"replace","path":"active","value":false}`
	for what, ops := range map[string]string{"alone": off, "with a new name": off + `,{"op":"replace","path":"userName","value":"new"}`} {
		res := scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+ops+`]}`)
		u, err := db.DefaultOrg().GetUserByID(id)
		if err != nil || res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "last active administrator") || u.Status != "active" || u.Username != "upstream" || !u.SourceActive {
			t.Errorf("%s: %d %s, stored %+v %v", what, res.Code, res.Body, u, err)
		}
	}
	rows, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	denied := 0
	for _, e := range rows {
		if e.Action == "scim.user_updated" && e.Outcome == "denied" && strings.Contains(e.DetailsJSON, "last_active_admin") {
			denied++
		}
	}
	if denied != 2 {
		t.Errorf("%d denied audit entries, want 2", denied)
	}
}

// The confirmation speaks of Mail, so it changes an upstream directory's settled email only for
// an account Mail has, and the audit log mentions it only for a change it allowed.
func TestMailConfirmationCountsOnlyWithMail(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	cookie := newSession(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin"), time.Now().UTC().Add(time.Hour))
	_, token := connectorWithToken(t, srv, db, cookie, "write")
	made := scimCall(t, srv, token, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":true,"emails":[{"value":"upstream@old.test","primary":true}]}`)
	if made.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", made.Code, made.Body)
	}
	upstream := scimUser(t, made.Body.Bytes())["id"].(string)
	execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+upstream+`'`)
	local := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
	edit := func(id, body string, want int, wantBody string) {
		t.Helper()
		if res := adminRequest(t, srv, "PUT", "/api/admin/users/"+id, cookie, body); res.Code != want || !strings.Contains(res.Body.String(), wantBody) {
			t.Errorf("%s: %d %s", body, res.Code, res.Body)
		}
	}
	noted := func(want int) {
		t.Helper()
		rows, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range rows {
			if strings.Contains(e.DetailsJSON, "mailAddressConfirmed") {
				n++
				if !strings.Contains(e.DetailsJSON, `"userId"`) {
					t.Errorf("the other details are gone: %s", e.DetailsJSON)
				}
			}
		}
		if n != want {
			t.Errorf("%d audit entries mention the confirmation, want %d", n, want)
		}
	}
	edit(upstream, `{"email":"moved@new.test","mailAddressConfirmed":true}`, http.StatusBadRequest, "source_owned")
	edit(local.ID, `{"email":"local@new.test","mailAddressConfirmed":true}`, http.StatusOK, "local@new.test")
	noted(0)
	execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`)
	execRaw(t, srv, `UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='mail'`)
	if err := db.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	edit(local.ID, `{"displayName":"New name","email":"local@new.test","mailAddressConfirmed":true}`, http.StatusOK, "New name")
	noted(0)
	edit(upstream, `{"email":"moved@new.test","mailAddressConfirmed":true}`, http.StatusOK, "moved@new.test")
	noted(1)

	// Without Mail it counts for an unsettled email: the directory named one it can't have.
	made = scimCall(t, srv, token, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"second","externalId":"ext-2","active":true,"emails":[{"value":"second@old.test","primary":true}]}`)
	second := scimUser(t, made.Body.Bytes())["id"].(string)
	execRaw(t, srv, `DELETE FROM sync_resource_state WHERE resource_id='`+second+`'`)
	execRaw(t, srv, `DELETE FROM mail_users WHERE user_id='`+second+`'`)
	if res := scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+second, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"emails","value":[{"value":"local@new.test","primary":true}]}]}`); res.Code != http.StatusConflict {
		t.Fatalf("a taken email: %d %s", res.Code, res.Body)
	}
	edit(second, `{"email":"second@new.test"}`, http.StatusBadRequest, "source_owned")
	edit(second, `{"email":"second@new.test","mailAddressConfirmed":true}`, http.StatusOK, "second@new.test")
	noted(2)
	if u, err := db.DefaultOrg().GetUserByID(second); err != nil || u.Email != "second@new.test" || u.EmailUnsettled {
		t.Errorf("settled with the right one: %+v %v", u, err)
	}
}

// An upstream that names another email says that the one kept may be somebody else's
// by now. The account can be used again, but nothing that opens it goes there until the
// upstream or an administrator settles the email.
func TestKeptEmailGetsNoLinks(t *testing.T) {
	t.Parallel()
	settled := map[string]func(srv *Server, token, id, cookie string) int{
		"by the upstream": func(srv *Server, token, id, cookie string) int {
			return scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"emails","value":[{"value":"old@old.test","primary":true}]}]}`).Code
		},
		"by the upstream's path": func(srv *Server, token, id, cookie string) int {
			return scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"emails[type eq \"work\"].value","value":"old@old.test"}]}`).Code
		},
		"by the upstream's whole account": func(srv *Server, token, id, cookie string) int {
			return scimCall(t, srv, token, "PUT", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":true,"emails":[{"value":"old@old.test","primary":true}]}`).Code
		},
		"by an administrator": func(srv *Server, token, id, cookie string) int {
			return adminRequest(t, srv, "PUT", "/api/admin/users/"+id, cookie, `{"email":"old@old.test","mailAddressConfirmed":true}`).Code
		},
	}
	for name, states := range map[string][]string{"disabled, then enabled": {"false", "true"}, "refused while enabled": {"true"}} {
		for how, settle := range settled {
			t.Run(name+", settled "+how, func(t *testing.T) {
				t.Parallel()
				srv, db, _, _, _, cleanup := setupTestServer(t)
				defer cleanup()
				cookie := newSession(t, db, newOrgUser(t, db, db.DefaultOrg().ID(), "admin"), time.Now().UTC().Add(time.Hour))
				_, token := connectorWithToken(t, srv, db, cookie, "write")
				account := func(email, active string) string {
					return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":` + active + `,"emails":[{"value":"` + email + `","primary":true}]}`
				}
				made := scimCall(t, srv, token, "POST", "/scim/v2/Users", account("old@old.test", "true"))
				if made.Code != http.StatusCreated {
					t.Fatalf("create: %d %s", made.Code, made.Body)
				}
				id := scimUser(t, made.Body.Bytes())["id"].(string)
				execRaw(t, srv, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`)
				execRaw(t, srv, `UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='mail'`)
				execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP WHERE id='`+id+`'`)
				if err := db.ReconcileProvisioning(); err != nil {
					t.Fatal(err)
				}
				if err := mail.Save(db, srv.cfg.EncryptionKey, &mail.Settings{Host: "127.0.0.1", Port: 1, From: "id@example.test", Security: "starttls"}); err != nil {
					t.Fatal(err)
				}
				o := db.DefaultOrg()
				mailed, _, err := o.IssueAccountTokenToEmail(id, "reset", time.Hour, nil)
				if err != nil {
					t.Fatal(err)
				}
				live := func() bool {
					ok, err := db.AccountTokenLive(mailed, "reset")
					if err != nil {
						t.Fatal(err)
					}
					return ok
				}
				requested := func(outcome string) int {
					rows, _, err := o.ListAuditEvents(200, 0)
					if err != nil {
						t.Fatal(err)
					}
					n := 0
					for _, e := range rows {
						if e.Action == "auth.password_reset_requested" && e.Outcome == outcome {
							n++
						}
					}
					return n
				}
				forgot := func() {
					t.Helper()
					if rec := anonPost(t, srv, "/api/auth/password/forgot", map[string]string{"identifier": "old@old.test"}); rec.Code != http.StatusOK {
						t.Fatalf("forgot: %d", rec.Code)
					}
					srv.onboarding.background.Wait()
				}
				forgot()
				if requested("success") != 1 {
					t.Fatal("no reset was issued before the change")
				}
				if mailed, _, err = o.IssueAccountTokenToEmail(id, "reset", time.Hour, nil); err != nil || !live() {
					t.Fatalf("no live link before the change: %v", err)
				}
				for _, active := range append(states, states[len(states)-1]) {
					scimCall(t, srv, token, "PUT", "/scim/v2/Users/"+id, account("new@new.test", active))
				}
				if n := auditsSaying(t, o, `"emailUnsettled":true`); n > 1 {
					t.Fatalf("%d audit entries for a refusal that repeats", n)
				}
				// Switched on without naming an email, it stays unsettled.
				scimCall(t, srv, token, "PATCH", "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)
				u, err := o.GetUserByID(id)
				if err != nil || u.Status != "active" || u.Email != "old@old.test" || u.EmailVerifiedAt != nil || !u.EmailUnsettled {
					t.Fatalf("stored %+v %v", u, err)
				}
				if res := adminRequest(t, srv, "GET", "/api/admin/users", cookie, ""); !strings.Contains(res.Body.String(), `"emailUnsettled":true`) {
					t.Fatalf("the user list does not say so: %s", res.Body)
				}
				if live() {
					t.Fatal("the link mailed before still works")
				}
				forgot()
				if requested("success") != 1 || requested("denied") != 1 {
					t.Fatal("a reset went to the address kept")
				}
				if res := adminRequest(t, srv, "POST", "/api/admin/users/"+id+"/reset-link", cookie, `{"send":true}`); res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), `"email_unsettled"`) {
					t.Fatalf("mailed by an administrator: %d %s", res.Code, res.Body)
				}
				if res := adminRequest(t, srv, "POST", "/api/admin/users/"+id+"/reset-link", cookie, `{}`); res.Code != http.StatusOK {
					t.Fatalf("handed over by an administrator: %d %s", res.Code, res.Body)
				}
				if code := settle(srv, token, id, cookie); code != http.StatusOK {
					t.Fatalf("settle: %d", code)
				}
				if u, err = o.GetUserByID(id); err != nil || u.EmailUnsettled || u.EmailVerifiedAt != nil {
					t.Fatalf("settled: %+v %v", u, err)
				}
				if _, _, err := o.IssueAccountTokenToEmail(id, "reset", time.Hour, nil); err != nil {
					t.Fatalf("mailed once settled: %v", err)
				}
			})
		}
	}
}

// Whatever an update is refused for, the upstream has named another email:
// the one kept is unsettled, nothing else of the update applies and the answer is what it always
// was. A repeat says nothing new.
func TestEveryRefusedEmailLeavesTheKeptOneUnsettled(t *testing.T) {
	t.Parallel()
	const (
		put   = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"displayName":"Sam",`
		patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`
		free  = `{"op":"replace","path":"emails","value":[{"value":"free@new.test","primary":true}]}`
		bad   = `{"op":"replace","path":"title","value":"Boss"}`
	)
	email := func(address string) string { return `"emails":[{"value":"` + address + `","primary":true}]` }
	admin := `UPDATE users SET role='admin' WHERE id='ID'`
	off := `UPDATE users SET status='disabled',source_active=FALSE WHERE id='ID'`
	for _, tc := range []struct {
		name, method, body, before, ifMatch string
		code                                int
		problem                             string
		unsettled                           bool
	}{
		{"Mail has the account", "PUT", put + `"userName":"upstream",` + email("free@new.test") + `}`, "", "", 409, "Mail already uses", true},
		{"somebody else's email", "PUT", put + `"userName":"upstream",` + email("taken@new.test") + `}`, "", "", 409, "already in use", true},
		{"somebody else's email in other letters", "PUT", put + `"userName":"upstream",` + email("Taken@New.test") + `}`, "", "", 409, "already in use", true},
		{"somebody else's user name, switched on", "PUT", put + `"active":true,"userName":"taken",` + email("free@new.test") + `}`, off, "", 409, "already in use", true},
		// A clash that no check before it sees fails the write, and on PostgreSQL the transaction.
		{"a clash that shows at the write, switched on", "PUT", put + `"active":true,"userName":"upstream",` + email("free@new.test") + `}`, off + `;CREATE UNIQUE INDEX one_sam ON users(display_name) WHERE display_name='Sam'`, "", 409, "already in use", true},
		{"somebody else's user name", "PUT", put + `"userName":"taken",` + email("free@new.test") + `}`, "", "", 409, "already in use", true},
		{"an administrator's", "PUT", put + `"userName":"upstream",` + email("free@new.test") + `}`, admin, "", 409, "managed locally", true},
		{"a delegated account's", "PUT", put + `"userName":"upstream",` + email("free@new.test") + `}`, `INSERT INTO admin_delegations(user_id,kind,created_at) VALUES('ID','helpdesk',CURRENT_TIMESTAMP)`, "", 409, "managed locally", true},
		{"the last administrator's, switched off", "PUT", put + `"active":false,"userName":"upstream",` + email("free@new.test") + `}`, `UPDATE users SET role=CASE WHEN id='ID' THEN 'admin' ELSE 'user' END`, "", 409, "last active administrator", true},
		{"no user name", "PUT", put + email("free@new.test") + `}`, "", "", 400, "userName is required", true},
		{"another external ID", "PUT", put + `"userName":"upstream","externalId":"ext-2",` + email("free@new.test") + `}`, "", "", 400, "externalId is immutable", true},
		{"an attribute it can't set, before the email", "PATCH", patch + bad + `,` + free + `]}`, "", "", 400, "title", true},
		{"an attribute it can't set, after the email", "PATCH", patch + free + `,` + bad + `]}`, "", "", 400, "title", true},
		{"an attribute it can't set, beside the email", "PATCH", patch + `{"op":"replace","value":{"title":"Boss",` + email("free@new.test") + `}}]}`, "", "", 400, "title", true},
		{"two attributes it can't set", "PATCH", patch + bad + `,` + free + `,{"op":"replace","path":"locale","value":"en"}]}`, "", "", 400, "title", true},
		{"an attribute it can't set, switched off", "PATCH", patch + `{"op":"replace","path":"active","value":false},` + free + `,` + bad + `]}`, "", "", 400, "title", true},

		{"an old version", "PUT", put + `"userName":"upstream",` + email("free@new.test") + `}`, "", `W/"old"`, 412, "", false},
		{"the same email", "PUT", put + `"userName":"taken",` + email("old@old.test") + `}`, "", "", 409, "already in use", false},
		{"the same email in other letters", "PUT", put + `"userName":"taken",` + email("Old@Old.test") + `}`, "", "", 409, "already in use", false},
		{"no email", "PUT", put + `"userName":"taken"}`, "", "", 409, "already in use", false},
		{"no Mail", "PUT", put + `"userName":"taken",` + email("free@new.test") + `}`, `DELETE FROM mail_users`, "", 409, "already in use", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, db, _, _, _, cleanup := setupTestServer(t)
			defer cleanup()
			o := db.DefaultOrg()
			cookie := newSession(t, db, newOrgUser(t, db, o.ID(), "admin"), time.Now().UTC().Add(time.Hour))
			_, token := connectorWithToken(t, srv, db, cookie, "write")
			other := newOrgUser(t, db, o.ID(), "user")
			made := scimCall(t, srv, token, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","displayName":"Alex","externalId":"ext-1","active":true,`+email("old@old.test")+`}`)
			if made.Code != http.StatusCreated {
				t.Fatalf("create: %d %s", made.Code, made.Body)
			}
			id := scimUser(t, made.Body.Bytes())["id"].(string)
			execRaw(t, srv, `UPDATE users SET username='taken',email='taken@new.test',display_name='Sam' WHERE id='`+other.ID+`'`)
			execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP WHERE id='`+id+`'`)
			execRaw(t, srv, `INSERT INTO mail_users(user_id) VALUES('`+id+`')`)
			mailed, _, err := o.IssueAccountTokenToEmail(id, "reset", time.Hour, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, sql := range strings.Split(tc.before, ";") {
				if sql != "" {
					execRaw(t, srv, strings.ReplaceAll(sql, "ID'", id+"'"))
				}
			}
			was, err := o.GetUserByID(id)
			if err != nil {
				t.Fatal(err)
			}
			for _, round := range []string{"first", "repeated"} {
				headers := []string{}
				if tc.ifMatch != "" {
					headers = []string{"If-Match", tc.ifMatch}
				}
				res := scimCall(t, srv, token, tc.method, "/scim/v2/Users/"+id, tc.body, headers...)
				if res.Code != tc.code || !strings.Contains(res.Body.String(), tc.problem) {
					t.Fatalf("%s: %d %s", round, res.Code, res.Body)
				}
				u, err := o.GetUserByID(id)
				if err != nil || u.Status != was.Status || u.SourceActive != was.SourceActive || u.Role != was.Role || u.Username != "upstream" || u.DisplayName != "Alex" || u.Email != "old@old.test" {
					t.Fatalf("%s: stored %+v %v", round, u, err)
				}
				if u.EmailUnsettled != tc.unsettled || (u.EmailVerifiedAt == nil) != tc.unsettled {
					t.Fatalf("%s: unsettled %v, verified at %v", round, u.EmailUnsettled, u.EmailVerifiedAt)
				}
				if live, err := db.AccountTokenLive(mailed, "reset"); err != nil || live == tc.unsettled {
					t.Fatalf("%s: the link mailed before is live: %v %v", round, live, err)
				}
				if n := auditsSaying(t, o, `"emailUnsettled":true`); (n == 1) != tc.unsettled || n > 1 {
					t.Fatalf("%s: %d audit entries", round, n)
				}
			}
		})
	}
}

// An update that disables the account applies without the refused email, so it is one update with
// one audit entry, which also says that the email kept is unsettled.
func TestDisablingWithARefusedEmailIsOneUpdate(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	o := db.DefaultOrg()
	cookie := newSession(t, db, newOrgUser(t, db, o.ID(), "admin"), time.Now().UTC().Add(time.Hour))
	_, token := connectorWithToken(t, srv, db, cookie, "write")
	taken := newOrgUser(t, db, o.ID(), "user").Email
	account := func(email, active string) string {
		return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":` + active + `,"emails":[{"value":"` + email + `","primary":true}]}`
	}
	made := scimCall(t, srv, token, "POST", "/scim/v2/Users", account("old@old.test", "true"))
	if made.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", made.Code, made.Body)
	}
	id := scimUser(t, made.Body.Bytes())["id"].(string)
	execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP WHERE id='`+id+`'`)
	execRaw(t, srv, `INSERT INTO mail_users(user_id) VALUES('`+id+`')`)
	res := scimCall(t, srv, token, "PUT", "/scim/v2/Users/"+id, account(taken, "false"))
	u, err := o.GetUserByID(id)
	if err != nil || res.Code != http.StatusOK || u.Status != "disabled" || u.Email != "old@old.test" || !u.EmailUnsettled || u.EmailVerifiedAt != nil {
		t.Fatalf("%d %s, stored %+v %v", res.Code, res.Body, u, err)
	}
	rows, _, err := o.ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	details := []string{}
	for _, e := range rows {
		if e.Action == "scim.user_updated" {
			details = append(details, e.DetailsJSON)
		}
	}
	if len(details) != 1 || !strings.Contains(details[0], `"emailKept":true`) {
		t.Fatalf("audit %q", details)
	}
}

// An upstream repeats its email with every full update. Once an administrator has decided, the
// repeats change nothing any more; another email is news again.
func TestAnAdministratorsDecisionOnAKeptEmailLasts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, first, confirm, email string }{
		{"refused, the kept one", "true", `{"mailAddressConfirmed":true}`, "old@old.test"},
		{"disabled, the kept one", "false", `{"mailAddressConfirmed":true}`, "old@old.test"},
		{"refused, a third one", "true", `{"email":"right@new.test","mailAddressConfirmed":true}`, "right@new.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, db, _, _, _, cleanup := setupTestServer(t)
			defer cleanup()
			o := db.DefaultOrg()
			cookie := newSession(t, db, newOrgUser(t, db, o.ID(), "admin"), time.Now().UTC().Add(time.Hour))
			_, token := connectorWithToken(t, srv, db, cookie, "write")
			account := func(email, active string) string {
				return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"upstream","externalId":"ext-1","active":` + active + `,"emails":[{"value":"` + email + `","primary":true}]}`
			}
			other := newOrgUser(t, db, o.ID(), "user")
			made := scimCall(t, srv, token, "POST", "/scim/v2/Users", account("old@old.test", "true"))
			if made.Code != http.StatusCreated {
				t.Fatalf("create: %d %s", made.Code, made.Body)
			}
			id := scimUser(t, made.Body.Bytes())["id"].(string)
			execRaw(t, srv, `INSERT INTO mail_users(user_id) VALUES('`+id+`')`)
			execRaw(t, srv, `UPDATE users SET pending=FALSE,status='active' WHERE id='`+id+`'`)
			send := func(email, active string, code int, unsettled, verified bool) {
				t.Helper()
				res := scimCall(t, srv, token, "PUT", "/scim/v2/Users/"+id, account(email, active))
				u, err := o.GetUserByID(id)
				if err != nil || res.Code != code || u.EmailUnsettled != unsettled || (u.EmailVerifiedAt != nil) != verified {
					t.Fatalf("%s, active %s: %d %s, stored %+v %v", email, active, res.Code, res.Body, u, err)
				}
			}
			first := http.StatusConflict
			if tc.first == "false" {
				first = http.StatusOK
			}
			send("new@new.test", tc.first, first, true, false)
			if res := adminRequest(t, srv, "PUT", "/api/admin/users/"+id, cookie, tc.confirm); res.Code != http.StatusOK {
				t.Fatalf("confirm: %d %s", res.Code, res.Body)
			}
			execRaw(t, srv, `UPDATE users SET email_verified_at=CURRENT_TIMESTAMP WHERE id='`+id+`'`)
			marks := auditsSaying(t, o, `"emailUnsettled":true`)
			send("NEW@new.test", "false", http.StatusOK, false, true)
			send("new@new.test", "true", http.StatusOK, false, true)
			send("new@new.test", "true", http.StatusConflict, false, true)
			send("new@new.test", "true", http.StatusConflict, false, true)
			// Nor when the repeat also disables the account and the email is somebody else's by now.
			execRaw(t, srv, `UPDATE users SET email='new@new.test' WHERE id='`+other.ID+`'`)
			send("new@new.test", "false", http.StatusOK, false, true)
			execRaw(t, srv, `UPDATE users SET email='free@new.test' WHERE id='`+other.ID+`'`)
			send("new@new.test", "true", http.StatusOK, false, true)
			if n := auditsSaying(t, o, `"emailUnsettled":true`); n != marks {
				t.Fatalf("%d audit entries for repeats of a decided email", n-marks)
			}
			if u, _ := o.GetUserByID(id); u.Email != tc.email {
				t.Fatalf("email %q", u.Email)
			}
			send("other@new.test", "true", http.StatusConflict, true, false)
			if n := auditsSaying(t, o, `"emailUnsettled":true`); n != marks+1 {
				t.Fatalf("another email: %d audit entries", n-marks)
			}
			// The upstream agrees with the email kept; what it says after that is news again.
			send(tc.email, "true", http.StatusOK, false, false)
			send("other@new.test", "true", http.StatusConflict, true, false)
			// While it is unsettled, the last email named is the one the decision is about.
			send("third@new.test", "true", http.StatusConflict, true, false)
			if res := adminRequest(t, srv, "PUT", "/api/admin/users/"+id, cookie, `{"mailAddressConfirmed":true}`); res.Code != http.StatusOK {
				t.Fatalf("confirm again: %d %s", res.Code, res.Body)
			}
			send("third@new.test", "true", http.StatusConflict, false, false)
		})
	}
}

func auditsSaying(t *testing.T, o *store.OrgStore, detail string) (n int) {
	t.Helper()
	rows, _, err := o.ListAuditEvents(200, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rows {
		if strings.Contains(e.DetailsJSON, detail) {
			n++
		}
	}
	return n
}

// Other mail to the person stays away from an unsettled address too, and is sent later.
func TestUnsettledEmailGetsNoAccessRequestNotice(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var dialed atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			c.Close()
		}
	}()
	h := &AccessRequestHandler{store: db, mailSource: func() (*mail.Settings, error) {
		return &mail.Settings{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, From: "id@example.test", Security: "starttls"}, nil
	}}
	notify := func() int32 {
		h.notify(db.DefaultOrg(), &store.AccessRequest{UserID: u.ID, AppName: "Drive", Status: "approved"})
		return dialed.Load()
	}
	if n := notify(); n != 1 {
		t.Fatalf("%d connections to the relay before", n)
	}
	execRaw(t, srv, `UPDATE users SET email_unsettled=TRUE`)
	if n := notify(); n != 1 {
		t.Fatalf("%d connections to the relay with an unsettled email", n)
	}
	wantHeld(t, srv, db, u.Email, "KyIdentity access request approved", "Your request for access to Drive was approved.")
}

// wantHeld settles every email and wants exactly this one notice sent then.
func wantHeld(t *testing.T, srv *Server, db *store.Store, address, subject, text string) {
	t.Helper()
	execRaw(t, srv, `UPDATE users SET email_unsettled=FALSE`)
	n := 0
	if err := db.DeliverHeldNotices(t.Context(), time.Now().UTC(), func(to, about, body string) error {
		if n++; to != address || about != subject || !strings.HasPrefix(body, text) {
			t.Errorf("%s: %q %q", to, about, body)
		}
		return nil
	}); err != nil || n != 1 {
		t.Fatalf("%d held notices: %v", n, err)
	}
}

// The notice after a sign-in upgrade and the mail test stay away from it too.
func TestUnsettledEmailGetsNoOtherMail(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newOrgUser(t, db, db.DefaultOrg().ID(), "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	if err := mail.Save(db, srv.cfg.EncryptionKey, &mail.Settings{Host: "127.0.0.1", Port: 1, From: "id@example.test", Security: "starttls"}); err != nil {
		t.Fatal(err)
	}
	asked := 0
	h := &AuthHandler{store: db, audit: srv.audit, middleware: srv.middleware, legacy: &legacyUpgrades{mailer: func() (func(to, subject, body string) error, error) {
		asked++
		return nil, nil
	}}}
	check := func(what string, notices, code int) {
		t.Helper()
		u, err := db.DefaultOrg().GetUserByID(admin.ID)
		if err != nil {
			t.Fatal(err)
		}
		asked = 0
		h.legacyUpgraded(httptest.NewRequest("POST", "/", nil), u)
		if asked != notices {
			t.Errorf("%s: %d notices, want %d", what, asked, notices)
		}
		if res := adminRequest(t, srv, "POST", "/api/admin/mail/test", cookie, "{}"); res.Code != code {
			t.Errorf("%s: mail test %d %s, want %d", what, res.Code, res.Body, code)
		}
	}
	check("settled", 1, http.StatusBadGateway) // no relay listens
	execRaw(t, srv, `UPDATE users SET email_unsettled=TRUE`)
	check("unsettled", 0, http.StatusConflict)
	settings := `{"loginFailureThreshold":10,"loginFailureWindowSeconds":600,"recipients":["` + admin.Username + `"]}`
	if res := adminRequest(t, srv, "PUT", "/api/admin/alerts/settings", cookie, settings); res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "email_unsettled") {
		t.Errorf("as a new alert recipient: %d %s", res.Code, res.Body)
	}
	wantHeld(t, srv, db, admin.Email, "Your sign-in was upgraded", "Your password now signs you in")
}

// Mail to an account goes to User.MailTo, so that a new sender can't forget the mark. The
// others below mail a notice whose address the store chose, and only a hosted service has them.
func TestMailToAnAccountAsksForItsAddress(t *testing.T) {
	t.Parallel()
	send := regexp.MustCompile(`(?i)\bsend\((\w+)\.Email\b`)
	for _, dir := range []string{".", "../sync", "../store", "../../cmd/kyidentity"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal(dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			source, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range send.FindAllStringSubmatch(string(source), -1) {
				if m[1] != "n" && m[1] != "inv" && m[1] != "grant" {
					t.Errorf("%s: %s: use MailTo()", file, m[0])
				}
			}
		}
	}
}
