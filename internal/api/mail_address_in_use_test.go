package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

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

// Staff are told that the address stays, and are offered the way back only after an earlier
// change.
func TestMailboxAddressRouteKeepsMailsAddress(t *testing.T) {
	t.Parallel()
	srv, db, _, _, cookie, cleanup := multiMailboxServer(t)
	defer cleanup()
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	stays, moved := newOrgUser(t, db, org, "user"), newOrgUser(t, db, org, "user")
	put := func(u *store.User, body string) (int, string) {
		t.Helper()
		res := staffCall(t, srv, "PUT", "/api/admin/users/"+u.ID+"/mailbox-address", cookie, org.String(), body)
		return res.Code, res.Body.String()
	}
	for _, step := range []struct {
		u       *store.User
		address string
	}{{stays, "stays"}, {moved, "first"}, {moved, "second"}} {
		if code, body := put(step.u, `{"mailboxAddress":"`+step.address+`@example.com"}`); code != http.StatusOK {
			t.Fatalf("%s: %d %s", step.address, code, body)
		}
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
		{stays, `{"mailboxAddress":"new@example.com","putBack":true}`, http.StatusConflict, `"mail_address_not_previous"`},
		{moved, `{"mailboxAddress":"first@example.com"}`, http.StatusConflict, `"mail_address_moved"`},
		{moved, `{"mailboxAddress":"frist@example.com","putBack":true}`, http.StatusConflict, `"mail_address_not_previous"`},
		{moved, `{"mailboxAddress":"first@example.com","putBack":true}`, http.StatusOK, `"first@example.com"`},
	} {
		if code, body := put(tc.u, tc.body); code != tc.code || !strings.Contains(body, tc.want) {
			t.Errorf("%s: %d %s, want %d %s", tc.body, code, body, tc.code, tc.want)
		}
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

// The confirmation speaks of Mail, so it changes an upstream directory's email only for an
// account Mail has, and the audit log mentions it only for a change it allowed.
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
}
