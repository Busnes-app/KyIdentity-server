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
		{stays, `{"mailboxAddress":"new@example.com","putBack":true}`, http.StatusConflict, `"mail_address_in_use"`},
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
	if code, body := patch(strings.Replace(email, "moved", "left", 1) + `,{"op":"replace","path":"active","value":false}`); code != http.StatusOK {
		t.Errorf("upstream offboarding: %d %s", code, body)
	}
}
