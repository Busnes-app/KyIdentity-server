package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestReservedPlatformClaims(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	const endpoint = "/platform/v1/orgs"
	const shared = "@mail.example.test"
	org := ps.create("ordinary", "holder"+shared)["id"].(string)
	holder := ps.activate("holder" + shared)
	ps.holderToken(org, holder)
	secret := strings.Repeat("x", 40)
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	checkEmail := func(email string) (int, string) {
		code, _, body := ps.call(ps.billing, "GET", "/platform/v1/emails/"+sealEmail(t, secret, email)+"/available", "", "")
		return code, body
	}
	status, occupied := checkEmail("holder" + shared)
	if code, body := checkEmail("support+case" + shared); status != 200 || code != status || body != occupied || !strings.Contains(body, `"available":false`) {
		t.Fatalf("preflight reserved=%d %s; occupied=%d %s", code, body, status, occupied)
	}
	if code, body := checkEmail("support@outside.example"); code != 200 || !strings.Contains(body, `"available":true`) {
		t.Fatalf("off-suite signup contact: %d %s", code, body)
	}
	_, _, occupied = ps.call(ps.billing, "POST", endpoint, "conflict", orgBody("conflict", "holder"+shared, 1, ""))
	for _, tc := range []struct{ key, email, path, body, problem string }{
		{"reserved-email", "micr0soft" + shared, endpoint, orgBody("r1", "micr0soft"+shared, 1, ""), "email_in_use"},
		{"reserved-org", "org-holder" + shared, endpoint, strings.Replace(orgBody("r2", "org-holder"+shared, 1, ""), "Org r2", "microsoft123", 1), "name_unavailable"},
		{"reserved-holder", "new-holder" + shared, endpoint, strings.Replace(orgBody("r3", "new-holder"+shared, 1, ""), "Holder r3", "myStripeSupport", 1), "name_unavailable"},
		{"reserved-mailbox", "box-holder" + shared, endpoint, orgBody("r4", "box-holder"+shared, 1, `,"holder_mailbox_address":"google-help`+shared+`"`), "email_in_use"},
		{"reserved-passkey", "postmaster" + shared, endpoint + "/passkey", orgBody("r5", "postmaster"+shared, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"passkey_grant_hash":%q`, "postmaster"+shared, crypto.HashSHA256(uuid.NewString()))), "email_in_use"},
		// The staff prefix, too, answers like a taken address.
		{"staff-email", "adm.smith" + shared, endpoint, orgBody("r6", "adm.smith"+shared, 1, ""), "email_in_use"},
		{"staff-email-elsewhere", "adm_smith@outside.example", endpoint, orgBody("r7", "adm_smith@outside.example", 1, ""), "email_in_use"},
		{"staff-mailbox", "box2-holder" + shared, endpoint, orgBody("r8", "box2-holder"+shared, 1, `,"holder_mailbox_address":"adm-box`+shared+`"`), "email_in_use"},
		{"staff-org", "org2-holder" + shared, endpoint, strings.Replace(orgBody("r9", "org2-holder"+shared, 1, ""), "Org r9", "adm_ GmbH", 1), "name_unavailable"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			code, out, body := ps.call(ps.billing, "POST", tc.path, tc.key, tc.body)
			if code != 409 || out["error"] != tc.problem || tc.problem == "email_in_use" && body != occupied {
				t.Fatalf("got %d %s; occupied body %s", code, body, occupied)
			}
			if u, err := ps.db.GetUserByEmail(tc.email); err != nil || u != nil || ps.mailsTo(tc.email) != 0 || ps.countOrgs() != 1 {
				t.Fatalf("denial created claim or invite: user=%v err=%v orgs=%d", u, err, ps.countOrgs())
			}
		})
	}
	if code, _, body := ps.call(ps.billing, "PATCH", endpoint+"/"+org, "rename", `{"revision":2,"name":"Ｇｏｏｇｌｅ"}`); code != 409 || !strings.Contains(body, unavailableName) {
		t.Fatalf("org rename: %d %s", code, body)
	}
	members := endpoint + "/" + org + "/members"
	if code, _, body := ps.call(ps.portal, "POST", members, "new-member", `{"email":"new@outside.example","name":"Ｚｅｎｔｒｉ"}`); code != 409 || !strings.Contains(body, unavailableName) || ps.mailsTo("new@outside.example") != 0 {
		t.Fatalf("member invite: %d %s", code, body)
	}
	if code, _, body := ps.call(ps.portal, "POST", members, "staff-member", `{"email":"adm_ann@outside.example","name":"Ann"}`); code != 409 || body != occupied || !strings.Contains(body, "email_in_use") {
		t.Fatalf("member with a staff address: %d %s; taken: %s", code, body, occupied)
	}
	if code, _, body := ps.call(ps.portal, "POST", members, "new-member-ok", `{"email":"support@outside.example","name":"Acme Support"}`); code != 201 {
		t.Fatalf("external signup address and unrelated role label: %d %s", code, body)
	}
}

func TestReservedStaffClaims(t *testing.T) {
	t.Parallel()
	srv, db, staffOrg, staff, session, cleanup := multiMailboxServer(t)
	defer cleanup()
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	u := newOrgUser(t, db, org, "user")
	other := newOrgUser(t, db, org, "user")
	userPath := "/api/admin/users/" + u.ID
	if rr := staffCall(t, srv, "POST", "/api/admin/users", session, staffOrg.String(), `{"username":"ordinary-name","email":"ordinary@example.org","displayName":"Administrator"}`); rr.Code != 409 {
		t.Fatalf("normal staff write borrowed the bootstrap exemption: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "POST", "/api/admin/users", session, org.String(), `{"username":"bad-name","email":"bad@example.org","displayName":"Meta Support"}`); rr.Code != 409 || !strings.Contains(rr.Body.String(), unavailableName) {
		t.Fatalf("staff create: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "PUT", userPath, session, org.String(), `{"displayName":"Pinstripe"}`); rr.Code != 409 {
		t.Fatalf("profile: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "PUT", "/api/admin/users/"+other.ID+"/mailbox-address", session, org.String(), `{"mailboxAddress":"occupied@example.com"}`); rr.Code != 200 {
		t.Fatalf("seed mailbox: %d %s", rr.Code, rr.Body)
	}
	occupied := staffCall(t, srv, "PUT", userPath+"/mailbox-address", session, org.String(), `{"mailboxAddress":"occupied@example.com"}`)
	reserved := staffCall(t, srv, "PUT", userPath+"/mailbox-address", session, org.String(), `{"mailboxAddress":"postmaster@example.com"}`)
	if reserved.Code != 409 || occupied.Code != reserved.Code || reserved.Body.String() != occupied.Body.String() {
		t.Fatalf("reserved %d %s; occupied %d %s", reserved.Code, reserved.Body, occupied.Code, occupied.Body)
	}
	const grants = "/api/admin/reserved-names/exceptions"
	grant := fmt.Sprintf(`{"org_id":%q,"target":%q,"claim":{"field":"display_name","value":"Pinstripe"},"reason":"Verified family name","case_reference":"case-1"}`, org.String(), u.ID)
	if rr := staffRequest(t, srv, "POST", grants, session, "", grant, false); rr.Code != 403 || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("non-stepped staff: %d %s", rr.Code, rr.Body)
	}
	member := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if rr := staffRequest(t, srv, "POST", grants, member, "", grant, false); rr.Code != 403 || strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("customer authority: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "POST", grants, session, "", strings.Replace(grant, "case-1", "asked by Pinstripe", 1)); rr.Code != 400 {
		t.Fatalf("a case reference that is no ticket number: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "POST", grants, session, "", grant); rr.Code != 200 {
		t.Fatalf("staff grant: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "PUT", userPath, session, org.String(), `{"displayName":"Pinstripe"}`); rr.Code != 200 {
		t.Fatalf("approved surname: %d %s", rr.Code, rr.Body)
	}
	for _, action := range []string{"reserved_name.exception_granted", "reserved_name.exception_used"} {
		where := org
		if strings.HasSuffix(action, "granted") {
			where = staff.Org()
		}
		events := staffAudit(t, db, where, action)
		if len(events) != 1 || events[0].ActorID != staff.ID || strings.Contains(events[0].DetailsJSON, "Pinstripe") || strings.Contains(events[0].DetailsJSON, "reason") {
			t.Fatalf("restricted audit %s: %+v", action, events)
		}
	}
	const report = "/api/admin/reserved-names/report"
	if rr := staffRequest(t, srv, "GET", report, member, org.String(), "", false); rr.Code != 403 {
		t.Fatalf("customer report: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "GET", report, session, org.String(), ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), u.ID) || strings.Contains(rr.Body.String(), "Pinstripe") {
		t.Fatalf("staff report: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "PUT", userPath, session, org.String(), `{"displayName":"Pinstripe"}`); rr.Code != 200 {
		t.Fatalf("unchanged legacy claim: %d %s", rr.Code, rr.Body)
	}
}

func regionAudit() *store.AuditEvent {
	return &store.AuditEvent{ID: uuid.NewString(), Action: "test.client_region", Outcome: "success", CreatedAt: time.Now().UTC()}
}

func TestReservedSCIMClaims(t *testing.T) {
	t.Parallel()
	srv, db, staff, _, _, cleanup := multiMailboxServer(t)
	defer cleanup()
	conn, err := db.Org(staff).CreateSCIMConnector("Test directory", nil)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := db.Org(staff).IssueSCIMToken(conn.ID, "write", nil)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/scim/v2/Users"
	const seed = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"ext-1","userName":"alicia","displayName":"Alice Nguyen","emails":[{"value":"alicia@example.org","type":"work","primary":true}]}`
	blocked := scimCall(t, srv, token, "POST", path, strings.Replace(seed, "Alice Nguyen", "Apple Support", 1))
	if blocked.Code != 409 || strings.Contains(blocked.Body.String(), "Apple Support") {
		t.Fatalf("SCIM create: %d %s", blocked.Code, blocked.Body)
	}
	created := scimCall(t, srv, token, "POST", path, seed)
	if created.Code != 201 {
		t.Fatalf("SCIM allowed create: %d %s", created.Code, created.Body)
	}
	id, _ := scimUser(t, created.Body.Bytes())["id"].(string)
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"m1crosoft"}]}`
	if rr := scimCall(t, srv, token, "PATCH", path+"/"+id, patch); rr.Code != 409 || strings.Contains(rr.Body.String(), "m1crosoft") {
		t.Fatalf("SCIM rename: %d %s", rr.Code, rr.Body)
	}
	if u := mustOrgUser(t, db, staff, id); u.Username != "alicia" {
		t.Fatalf("denied rename persisted: %q", u.Username)
	}
	// A refused name never holds up switching the account off.
	const op = `{"op":"replace","path":"%s","value":"%s"}`
	for _, tc := range []struct{ path, value, kept string }{{"userName", "m1crosoft", "usernameKept"}, {"displayName", "Apple Support", "displayNameKept"}} {
		same := "" // the stored email in other letters is no other email
		if tc.path == "displayName" {
			same = `{"op":"replace","path":"emails","value":[{"value":"ALICIA@example.org","primary":true}]},`
		}
		body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + same + fmt.Sprintf(op, tc.path, tc.value) + `,{"op":"replace","path":"active","value":false}]}`
		rr := scimCall(t, srv, token, "PATCH", path+"/"+id, body)
		if u := mustOrgUser(t, db, staff, id); rr.Code != 200 || strings.Contains(rr.Body.String(), tc.value) || u.SourceActive || u.Username != "alicia" || u.DisplayName != "Alice Nguyen" || u.EmailUnsettled {
			t.Fatalf("%s: %d %s, stored %+v", tc.path, rr.Code, rr.Body, u)
		}
		if events := staffAudit(t, db, staff, "scim.user_updated"); len(events) == 0 || !strings.Contains(events[0].DetailsJSON, `"`+tc.kept+`":true`) {
			t.Fatalf("%s: audit %+v", tc.path, events)
		}
	}
	// It doesn't cost the account its new email either.
	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"emails","value":[{"value":"alice.new@example.org","primary":true}]},` + fmt.Sprintf(op, "displayName", "Apple Support") + `,{"op":"replace","path":"active","value":false}]}`
	if rr := scimCall(t, srv, token, "PATCH", path+"/"+id, body); rr.Code != 200 {
		t.Fatalf("a new email: %d %s", rr.Code, rr.Body)
	}
	if u := mustOrgUser(t, db, staff, id); u.Email != "alice.new@example.org" || u.DisplayName != "Alice Nguyen" || u.EmailUnsettled || u.EmailVerifiedAt != nil {
		t.Fatalf("a new email: stored %+v", u)
	}
}

func reservedSuiteFixture(t *testing.T) (*platformSuite, string) {
	t.Helper()
	ps := newPlatformSuite(t)
	for _, app := range []string{"kypost", "kymessage", "kycalendar"} {
		createClient(t, ps.db, app, "confidential", crypto.HashSHA256(app+"-secret"), "", "https://suite.example.test/cb")
		if err := ps.db.SetClientRegionOrigins(app, map[string]string{"us-east-2": "https://suite.example.test"}, regionAudit()); err != nil {
			t.Fatal(err)
		}
	}
	org := ps.create("service", "holder@example.test")["id"].(string)
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id IN ('kypost','kymessage')`, org); err != nil {
		t.Fatal(err)
	}
	return ps, org
}

func reservedSuiteCall(srv *Server, client, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", nameCheckPath, strings.NewReader(body))
	if client != "" {
		req.SetBasicAuth(client, client+"-secret")
	}
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	return rr
}

func reservationBody(org, cell string, claim ...store.NameClaim) string {
	b, _ := json.Marshal(map[string]any{"org_id": org, "home_region": cell, "target": uuid.NewString(), "claims": claim})
	return string(b)
}

func TestReservedSuiteAdmission(t *testing.T) {
	t.Parallel()
	ps, org := reservedSuiteFixture(t)
	const cell = "us-east-2"
	name := store.NameClaim{Field: "sender_label", Value: "Acme Support", Address: "staff@outside.example"}
	sendAs := store.NameClaim{Field: "send_as_address", Value: "staff@outside.example"}
	alias := store.NameClaim{Field: "native_address", Value: "microsoft123@mail.example.test"}
	claim := reservationBody(org, cell, name, sendAs)
	noEntitlement := ps.create("not-enabled", "not-enabled@example.test")["id"].(string)
	check := func(client, request string, code int) string {
		t.Helper()
		rr := reservedSuiteCall(ps.srv, client, request)
		if rr.Code != code || rr.Header().Get("Cache-Control") != "no-store" || strings.Contains(rr.Body.String(), name.Value) || strings.Contains(rr.Body.String(), alias.Value) {
			t.Fatalf("%s: %d %q (want %d), Cache-Control=%q", client, rr.Code, rr.Body, code, rr.Header().Get("Cache-Control"))
		}
		return rr.Body.String()
	}
	check("", claim, 401)
	check("kycalendar", claim, 404)
	check("kymessage", claim, 404)
	check("kypost", reservationBody(org, "us-west-1", alias), 404)
	check("kypost", reservationBody(noEntitlement, cell, alias), 404)
	if err := ps.db.SetClientRegionOrigins("kypost", map[string]string{"us-west-1": "https://suite.example.test"}, regionAudit()); err != nil {
		t.Fatal(err)
	}
	check("kypost", claim, 404)
	if err := ps.db.SetClientRegionOrigins("kypost", map[string]string{cell: "https://suite.example.test"}, regionAudit()); err != nil {
		t.Fatal(err)
	}
	check("kypost", strings.TrimSuffix(claim, "}")+`,"verified_custom_domain":true}`, 400)
	check("kypost", reservationBody(org, cell, name, alias), 400)
	if body := check("kypost", claim, 200); !strings.Contains(body, "policy_revision") || !strings.Contains(body, "decision_id") {
		t.Fatal(body)
	}
	rs := check("kypost", reservationBody(org, cell, alias), 409)
	for _, claims := range [][]store.NameClaim{
		{{Field: "send_as_address", Value: "abuse@mail.example.test"}, {Field: name.Field, Value: name.Value, Address: "abuse@mail.example.test"}},
		{sendAs, {Field: "sender_label", Value: "mystripesupport", Address: sendAs.Value}},
	} {
		if body := check("kypost", reservationBody(org, cell, claims...), 409); body != rs || !strings.Contains(body, unavailableName) {
			t.Fatalf("address and label denial differ: %q vs %q", body, rs)
		}
	}
	check("kymessage", reservationBody(org, cell, store.NameClaim{Field: "guest_label", Value: "Google Help"}), 409)

	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE app_registry SET enabled=FALSE WHERE client_id='kypost'`); err != nil {
		t.Fatal(err)
	}
	check("kypost", claim, 404)
	if _, err := raw.Exec(`UPDATE app_registry SET enabled=TRUE WHERE client_id='kypost'`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM reserved_name_policy`); err != nil {
		t.Fatal(err)
	}
	check("kypost", claim, 503)
	if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs", "unavailable", orgBody("unavailable", "fresh@example.test", 1, "")); code != 503 || strings.Contains(body, "reserved_name_policy") {
		t.Fatalf("signup checker failure: %d %s", code, body)
	}
}

func TestReservedSuiteEnumerationBudget(t *testing.T) {
	t.Parallel()
	ps, org := reservedSuiteFixture(t)
	now := time.Now().UTC()
	ps.srv.middleware.now = func() time.Time { return now }
	for i := range 31 {
		body := reservationBody(org, "us-east-2", store.NameClaim{Field: "native_address", Value: fmt.Sprintf("ordinary-%d@mail.example.test", i)})
		rr := reservedSuiteCall(ps.srv, "kypost", body)
		want := 200
		if i == 30 {
			want = 429
		}
		if rr.Code != want {
			t.Fatalf("attempt %d: %d %s; want %d", i+1, rr.Code, rr.Body, want)
		}
	}
}

func TestReservedNamesSingleTenantUnchanged(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newOrgUser(t, db, db.DefaultOrg().ID(), "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	if rr := adminRequest(t, srv, "POST", "/api/admin/users", cookie, `{"username":"support","email":"microsoft@example.com","displayName":"Meta Support"}`); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"displayName":"Meta Support"`) {
		t.Fatalf("single-tenant identity: %d %s", rr.Code, rr.Body)
	}
	if rr := reservedSuiteCall(srv, "kypost", "{}"); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("single-tenant check route: %d %s", rr.Code, rr.Body)
	}
	unknown := adminRequest(t, srv, "GET", "/api/admin/not-a-route", cookie, "")
	if rr := adminRequest(t, srv, "GET", "/api/admin/reserved-names/report", cookie, ""); rr.Code != unknown.Code || rr.Body.String() != unknown.Body.String() {
		t.Fatalf("single-tenant staff report differs from absent route: %d %s", rr.Code, rr.Body)
	}
}
