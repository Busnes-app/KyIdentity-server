package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func TestStaffAuditByActorAndOrgLimits(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	other, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	adminUser := newOrgUser(t, db, staff, "admin")
	admin := newSession(t, db, adminUser, time.Now().UTC().Add(time.Hour))
	ordinary := newSession(t, db, newOrgUser(t, db, customer, "user"), time.Now().UTC().Add(time.Hour))
	for _, org := range []store.OrgID{customer, other} {
		if err := db.Org(org).RecordStaffRead(&store.AuditEvent{ID: uuid.NewString(), ActorID: adminUser.ID, ActorUsername: adminUser.Username, Action: "test.staff", Outcome: "success", DetailsJSON: `{"password":"never-return"}`}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/admin/audit-by-actor?actor=" + adminUser.ID + "&action=test.staff"
	res := staffCall(t, srv, "GET", path, admin, "", "")
	var result struct {
		Events []store.PlatformAuditEvent `json:"auditEvents"`
		Total  int                        `json:"total"`
	}
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &result) != nil || result.Total != 2 || len(result.Events) != 2 || result.Events[0].OrgID == nil || result.Events[1].OrgID == nil || *result.Events[0].OrgID == *result.Events[1].OrgID || strings.Contains(res.Body.String(), "never-return") {
		t.Fatal(res.Code, res.Body.String())
	}
	// Querying one's own actor without an action filter must not shift pages or grow totals from staff.audit_read.
	unfiltered := "/api/admin/audit-by-actor?actor=" + adminUser.ID
	var page1, page2 struct {
		Events []store.PlatformAuditEvent `json:"auditEvents"`
		Total  int                        `json:"total"`
	}
	r1 := staffCall(t, srv, "GET", unfiltered, admin, "", "")
	r2 := staffCall(t, srv, "GET", unfiltered, admin, "", "")
	if r1.Code != 200 || r2.Code != 200 || json.Unmarshal(r1.Body.Bytes(), &page1) != nil || json.Unmarshal(r2.Body.Bytes(), &page2) != nil {
		t.Fatal(r1.Code, r2.Code)
	}
	if page1.Total != page2.Total || len(page1.Events) != len(page2.Events) || strings.Contains(r2.Body.String(), "staff.audit_read") {
		t.Fatalf("unstable audit-by-actor pagination: first=%d (%d) second=%d (%d)", page1.Total, len(page1.Events), page2.Total, len(page2.Events))
	}
	if len(staffAudit(t, db, staff, "staff.audit_read")) < 3 {
		t.Fatal("staff.audit_read rows were not recorded")
	}
	if res := staffCall(t, srv, "GET", "/api/admin/audit-by-actor", admin, "", ""); res.Code != 400 {
		t.Fatal(res.Code)
	}
	for _, role := range []string{"auditor", "helpdesk"} {
		u := newOrgUser(t, db, staff, "user")
		if err := db.Org(staff).SetDelegations(u.ID, store.Delegations{Auditor: role == "auditor", Helpdesk: role == "helpdesk"}, nil); err != nil {
			t.Fatal(err)
		}
		cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
		if res := staffCall(t, srv, "GET", path, cookie, "", ""); res.Code != 403 {
			t.Fatal(role, res.Code)
		}
	}
	for _, p := range []string{path, "/api/admin/org/limits", "/api/admin/org/enrollment-policies"} {
		if res := staffCall(t, srv, "GET", p, ordinary, customer.String(), ""); res.Code != 403 {
			t.Fatal(p, res.Code)
		}
	}
	// The org export hands over a customer's directory and audit log: it spends a step-up
	// grant (gap 9).
	if res := staffRequest(t, srv, "GET", "/api/admin/org/export", admin, customer.String(), "", false); res.Code != 403 || !strings.Contains(res.Body.String(), "step_up_required") {
		t.Fatal("org export without a grant", res.Code, res.Body.String())
	}
	if res := staffRequest(t, srv, "GET", "/api/admin/org/export", admin, customer.String(), "", true); res.Code != 200 {
		t.Fatal("org export with a grant", res.Code, res.Body.String())
	}
	body := `{"max_seats":2,"storage_bytes":1073741824,"storage_per_seat_bytes":1073741824}`
	res = staffRequest(t, srv, "PUT", "/api/admin/org/limits", admin, customer.String(), body, false)
	if res.Code != 403 || !strings.Contains(res.Body.String(), "step_up_required") {
		t.Fatal(res.Code, res.Body.String())
	}
	for _, extra := range []string{`,"plan":"business"}`, `,"memberSendPerHour":9999}`, `,"memberRecipientsPerDay":9999}`} {
		res = staffCall(t, srv, "PUT", "/api/admin/org/limits", admin, customer.String(), strings.TrimSuffix(body, "}")+extra)
		if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "invalid_request") {
			t.Fatal(res.Code, res.Body.String())
		}
	}
	res = staffCall(t, srv, "PUT", "/api/admin/org/limits", admin, customer.String(), body)
	if res.Code != 200 {
		t.Fatal(res.Code, res.Body.String())
	}
	res = staffCall(t, srv, "GET", "/api/admin/org/limits", admin, customer.String(), "")
	var limits store.PlatformOrg
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &limits) != nil || limits.MaxSeats != 2 || limits.PoolBytes != 3<<30 {
		t.Fatal(res.Code, res.Body.String())
	}
	if len(staffAudit(t, db, customer, "org.limits_changed")) != 1 {
		t.Fatal("no atomic org limits audit")
	}
	// A body cannot select a foreign MFA org; the route's selected org owns the scope.
	policy := fmt.Sprintf(`{"scope":"org:%s","required":true,"allowedMethods":["totp"],"graceSeconds":60,"revision":1}`, other)
	res = staffCall(t, srv, "POST", "/api/admin/org/enrollment-policies/preview", admin, customer.String(), policy)
	if res.Code != 404 {
		t.Fatal(res.Code, res.Body.String())
	}
	res = staffCall(t, srv, "GET", "/api/admin/org/enrollment-policies", admin, customer.String(), "")
	if res.Code != 200 || !strings.Contains(res.Body.String(), "org:"+customer.String()) || strings.Contains(res.Body.String(), other.String()) {
		t.Fatal(res.Code, res.Body.String())
	}
}

func TestRestoreGenerationRejectsIncrementalCache(t *testing.T) {
	t.Parallel()
	srv, db, _, _, cleanup := multiSuite(t)
	defer cleanup()
	if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	// Before the restore is applied, an app that has read further than the directory goes is
	// the only sign of it.
	rewound := func() (n int) {
		t.Helper()
		alerts, _, err := db.DefaultOrg().ListAlerts("all", 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range alerts {
			if a.Rule == "database_rewound" && a.Key == "kycalendar" && a.Status == "open" && a.Count == 1 {
				n++
			}
		}
		return n
	}
	for _, since := range []string{"0", "1", "999999", "999999"} {
		if rr := suiteGet(t, srv, "/api/suite/orgs?since="+since, "kycalendar", "cal-secret"); rr.Code != 200 {
			t.Fatal(rr.Code, rr.Body.String())
		}
		if want := map[string]int{"999999": 1}[since]; rewound() != want {
			t.Fatalf("since %s: %d alerts, want %d", since, rewound(), want)
		}
	}
	if _, err := db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	generation, err := db.Platform().OrgRestoreGeneration()
	if err != nil || generation == "" {
		t.Fatal(generation, err)
	}
	for _, suffix := range []string{"?since=1&restore_generation=old", "?cursor=1.a&restore_generation="} {
		rr := suiteGet(t, srv, "/api/suite/orgs"+suffix, "kycalendar", "cal-secret")
		if rr.Code != 409 || !strings.Contains(rr.Body.String(), "org_resync_required") {
			t.Fatal(rr.Code, rr.Body.String())
		}
	}
	// An app that doesn't know of generations reads every organisation again with the position
	// it has, though the restored directory had not got there: the restore renumbered them.
	all := suiteGet(t, srv, "/api/suite/orgs", "kycalendar", "cal-secret")
	again := suiteGet(t, srv, "/api/suite/orgs?since=999999", "kycalendar", "cal-secret")
	if again.Code != 200 || again.Body.String() != all.Body.String() || !strings.Contains(all.Body.String(), `"revision":`) {
		t.Fatal(again.Code, again.Body.String(), all.Body.String())
	}
	rr := suiteGet(t, srv, "/api/suite/orgs", "kycalendar", "cal-secret")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), generation) {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = suiteGet(t, srv, "/api/suite/orgs?since=1&restore_generation="+generation, "kycalendar", "cal-secret")
	if rr.Code != 200 {
		t.Fatal(rr.Code, rr.Body.String())
	}
}

func TestPlatformOrgReportsAppUsage(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	code, out, body := ps.call(ps.billing, "POST", "/platform/v1/orgs", "usage-create", orgBody("usage", "usage@example.test", 1, `,"apps":{"kydrive":{"enabled":true}}`))
	// App clients must exist before enabling them.
	if code == 400 { // Create the suite app using the real registry path and retry the refused key.
		if err := ps.db.CreateOAuthClient(&store.OAuthClient{ID: "kydrive", ClientName: "Drive", ClientType: "confidential", RedirectURIsJSON: `["https://drive.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		code, out, body = ps.call(ps.billing, "POST", "/platform/v1/orgs", "usage-create", orgBody("usage", "usage@example.test", 1, `,"apps":{"kydrive":{"enabled":true}}`))
	}
	if code != 201 {
		t.Fatal(code, body)
	}
	id, _ := out["id"].(string)
	reports, err := ps.db.Platform().ReportStorage(context.Background(), "kydrive", []store.StorageReport{{OrgID: id, UsedBytes: 47, Seq: 3, WantBytes: 10}}, time.Now().UTC())
	if err != nil || reports[0].Result != "ok" {
		t.Fatal(reports, err)
	}
	code, out, body = ps.call(ps.billing, "GET", "/platform/v1/orgs/"+id, "", "")
	var org store.PlatformOrg
	if code != 200 || json.Unmarshal([]byte(body), &org) != nil || org.StorageUsage["kydrive"].UsedBytes != 47 || org.UsedBytes != 47 {
		t.Fatal(code, out)
	}
}

func TestHolderDirectoryExportOverHTTP(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	code, out, body := ps.call(ps.billing, "POST", "/platform/v1/orgs", "exp-create", orgBody("exp", "exp@example.test", 1, ""))
	if code != 201 {
		t.Fatal(code, body)
	}
	id := out["id"].(string)
	holder := out["account_holder_user_id"].(string)
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	q := `UPDATE users SET pending=FALSE,status='active' WHERE id=?`
	if store.OnPostgresTest() {
		q = `UPDATE users SET pending=FALSE,status='active' WHERE id=$1`
	}
	if _, err := raw.Exec(q, holder); err != nil {
		t.Fatal(err)
	}
	u, err := ps.db.GetUserByEmail("exp@example.test")
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, ps.db, u, time.Now().UTC().Add(time.Hour))
	if rr := adminRequestWithStepUp(t, ps.srv, "GET", "/api/user/org-export", cookie, "", mintFactorStepUp(t, ps.srv, cookie, "GET /api/user/org-export", "totp")); rr.Code != 404 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	code, _, body = ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/schedule-deletion", "exp-delete", `{"revision":2,"grace_days":7}`)
	if code != 200 {
		t.Fatal(code, body)
	}
	cookie = newSession(t, ps.db, u, time.Now().UTC().Add(time.Hour))
	// The export spends a grant that proved a factor (gap 10): the password alone is refused
	// (recovery codes too: TestFactorStepUpGrant). The route allows five calls in a burst.
	if rr := adminRequestWithStepUp(t, ps.srv, "GET", "/api/user/org-export", cookie, "", mintFactorStepUp(t, ps.srv, cookie, "GET /api/user/org-export", "")); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("org export on the password alone: %d %s", rr.Code, rr.Body.String())
	}
	for i, path := range []string{"/api/user/org-export/status", "/api/user/org-export?audit_offset=0"} {
		grant := ""
		if i > 0 {
			grant = mintFactorStepUp(t, ps.srv, cookie, "GET /api/user/org-export", "webauthn")
		}
		rr := adminRequestWithStepUp(t, ps.srv, "GET", path, cookie, "", grant)
		if rr.Code != http.StatusOK {
			t.Fatal(path, rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), "password_hash") {
			t.Fatal("credential in export")
		}
	}
	for _, bad := range []string{"/api/user/org-export?audit_offset=-1", "/api/user/org-export?audit_offset=10000001"} {
		if rr := adminRequestNoStepUp(t, ps.srv, "GET", bad, cookie, ""); rr.Code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d %s", bad, rr.Code, rr.Body.String())
		}
	}
	for raw, wantErr := range map[string]bool{"": false, "0": false, "42": false, "-1": true, "nope": true, "10000001": true} {
		req := httptest.NewRequest("GET", "/api/user/org-export?audit_offset="+raw, nil)
		_, err := parseOrgExportOffset(req)
		if (err != nil) != wantErr {
			t.Fatalf("parseOrgExportOffset(%q): err=%v wantErr=%v", raw, err, wantErr)
		}
	}
}

// A held organisation answers every changing platform call with one code and stays as it is,
// billing's number included, whatever the call and however high its revision,
// until staff settle it on their page.
func TestHeldOrgRefusesEveryPlatformWrite(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	id := ps.create("restore-resume", "restore-holder@example.test")["id"].(string)
	holder := ps.activate("restore-holder@example.test")
	held, _, _ := ps.holderToken(id, holder)
	if err := ps.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	base := "/platform/v1/orgs/" + id
	code, before, out := ps.call(ps.billing, "GET", base, "", "")
	generation, _ := before["restore_hold"].(string)
	if code != 200 || generation == "" || generation != before["restore_generation"] || before["status"] != "suspended" {
		t.Fatal(code, out)
	}
	orgs, members := ps.token(store.ScopeOrgsWrite, store.ScopeOrgsDelete), ps.token(store.ScopeMembersWrite)
	routes := 0
	for _, c := range [][2]string{
		{"PATCH ", `{"revision":999,"max_seats":9}`},
		{"POST /suspend", `{"revision":999,"reason":"payment"}`},
		{"POST /resume", `{"revision":999}`},
		{"POST /resume", fmt.Sprintf(`{"revision":999,"restore_generation":%q}`, generation)},
		{"POST /schedule-deletion", `{"revision":999,"grace_days":30}`},
		{"POST /expire-hosted", `{"revision":999,"delete_after":9999999999}`},
		{"POST /resume-hosted", `{"revision":999,"delete_after":9999999999}`},
		{"DELETE ", ""},
		{"POST /terminate", ""},
		{"POST /members", `{"email":"new@example.test","name":"New"}`},
		{"POST /members/" + holder.ID + "/resend-invite", ""},
		{"POST /members/" + holder.ID + "/disable", ""},
		{"POST /members/" + holder.ID + "/enable", ""},
		{"DELETE /members/" + holder.ID, ""},
		{"POST /members/" + holder.ID + "/restore", ""},
		{"POST /members/" + holder.ID + "/erase", `{"confirm":"x"}`},
	} {
		method, path, _ := strings.Cut(c[0], " ")
		routes++
		token := orgs
		if strings.HasPrefix(path, "/members") {
			token = members
		}
		code, _, out := ps.callHolder(token, method, base+path, fmt.Sprintf("held-%d", routes), c[1], held)
		if code != 409 || !strings.Contains(out, `"restore_reconciliation_required"`) {
			t.Errorf("%s: %d %s", c[0], code, out)
		}
	}
	// This one changes nothing here; it only hands out no grant.
	if code, _, out := ps.callHolder(ps.token(store.ScopeKyPostOrgBlocks), "POST", base+"/kypost/org-blocks-grant", "", "", held); code != 403 {
		t.Error(code, out)
	}
	if _, after, out := ps.call(ps.billing, "GET", base, "", ""); after["revision"] != before["revision"] || after["org_revision"] != before["org_revision"] || after["restore_hold"] != generation {
		t.Fatal(out)
	}

	if code, _, out := ps.call(ps.billing, "POST", base+"/settle-restore", "gone", `{}`); code != 404 {
		t.Fatal(code, out)
	}
	staffOrg, err := store.CreateOrgForTest(ps.db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	admin := newSession(t, ps.db, newOrgUser(t, ps.db, staffOrg, "admin"), time.Now().UTC().Add(time.Hour))
	settle := func(body string) (int, map[string]any, string) {
		res := staffCall(t, ps.srv, "POST", "/api/admin/org/restore-hold", admin, id, body)
		var o map[string]any
		_ = json.Unmarshal(res.Body.Bytes(), &o)
		return res.Code, o, res.Body.String()
	}
	revision := int64(before["org_revision"].(float64))
	for body, want := range map[string]string{
		fmt.Sprintf(`{"restore_generation":"older","org_revision":%d,"status":"active"}`, revision):                      "restore_reconciliation_required",
		fmt.Sprintf(`{"restore_generation":%q,"org_revision":0,"status":"active"}`, generation):                          "stale_revision",
		fmt.Sprintf(`{"restore_generation":%q,"org_revision":%d,"status":"deletion_scheduled"}`, generation, revision):   "org_state",
		fmt.Sprintf(`{"restore_generation":%q,"org_revision":%d,"status":"suspended"}`, generation, revision):            "invalid_request",
		fmt.Sprintf(`{"restore_generation":%q,"org_revision":%d,"status":"active","max_seats":9}`, generation, revision): "invalid_request",
	} {
		if code, _, out := settle(body); code < 400 || !strings.Contains(out, want) {
			t.Fatal(body, code, out)
		}
	}
	open := fmt.Sprintf(`{"restore_generation":%q,"org_revision":%d,"status":"active"}`, generation, revision)
	if res := staffRequest(t, ps.srv, "POST", "/api/admin/org/restore-hold", admin, id, open, false); res.Code != 403 {
		t.Fatal("without a step-up", res.Code, res.Body.String())
	}
	for range 2 { // staff pressing again
		code, o, out := settle(open)
		if code != 200 || o["status"] != "active" || o["restore_hold"] != nil || o["revision"] != before["revision"] {
			t.Fatal(code, out)
		}
	}
	// From here on the ordinary calls work again, whatever restore a caller still names.
	if code, _, out := ps.call(ps.billing, "POST", base+"/suspend", "after", `{"revision":1000,"reason":"payment"}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, o, out := ps.call(ps.billing, "POST", base+"/resume", "after-old", `{"revision":1001,"restore_generation":"older"}`); code != 200 || o["status"] != "active" {
		t.Fatal(code, out)
	}
	// Created after the restore, and never held.
	later := ps.create("after-restore", "after-restore@example.test")["id"].(string)
	if code, _, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+later+"/resume-hosted", "later", `{"revision":2,"delete_after":9999999999}`); strings.Contains(out, "restore_reconciliation_required") {
		t.Fatal(code, out)
	}
}

func TestStaffResumeRefusesBillingSuspensionAndPreservesBillingRevision(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	if err := ps.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	staffOrg, err := store.CreateOrgForTest(ps.db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	adminUser := newOrgUser(t, ps.db, staffOrg, "admin")
	admin := newSession(t, ps.db, adminUser, time.Now().UTC().Add(time.Hour))

	// Create a customer org and suspend it through billing with reason=payment, with no restore.
	org := ps.create("billing-payment", "pay-holder@example.test")
	id := org["id"].(string)
	code, suspended, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/suspend", "pay-suspend", `{"revision":2,"reason":"payment"}`)
	if code != 200 || suspended["status"] != "suspended" {
		t.Fatal(code, out)
	}
	orgRev := int64(suspended["org_revision"].(float64))

	// Staff admin cannot lift a billing-owned payment suspension.
	res := staffCall(t, ps.srv, "POST", "/api/admin/org/restore-hold", admin, id, fmt.Sprintf(`{"org_revision":%d,"status":"active"}`, orgRev))
	if res.Code != 409 {
		t.Fatalf("expected 409 for payment suspension, got %d: %s", res.Code, res.Body.String())
	}
	code, read, out := ps.call(ps.billing, "GET", "/platform/v1/orgs/"+id, "", "")
	if code != 200 || read["status"] != "suspended" || read["status_reason"] != "payment" {
		t.Fatal(code, out)
	}

	// Billing's own next resume at revision 3 still succeeds.
	code, resumed, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/resume", "pay-resume", `{"revision":3}`)
	if code != 200 || resumed["status"] != "active" {
		t.Fatal(code, out)
	}

	// After a restore staff open a held org via org_revision, without advancing billing_revision.
	other := ps.create("billing-payment-after-restore", "pay2-holder@example.test")
	otherID := other["id"].(string)
	code, otherSusp, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+otherID+"/suspend", "pay2-suspend", `{"revision":2,"reason":"payment"}`)
	if code != 200 || otherSusp["status"] != "suspended" {
		t.Fatal(code, out)
	}
	if _, err := ps.db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	admin = newSession(t, ps.db, adminUser, time.Now().UTC().Add(time.Hour))
	code, read, out = ps.call(ps.billing, "GET", "/platform/v1/orgs/"+id, "", "")
	if code != 200 || read["status"] != "suspended" || read["status_reason"] != "restore_reconciliation" {
		t.Fatal(code, out)
	}
	generation := read["restore_generation"].(string)
	heldOrgRev := int64(read["org_revision"].(float64))

	// The page says what can be opened, and an unpaid one can: billing may have been paid since.
	res = staffCall(t, ps.srv, "GET", "/api/admin/org/limits", admin, otherID, "")
	if res.Code != 200 || !strings.Contains(res.Body.String(), `"can_open":true`) {
		t.Fatal(res.Code, res.Body.String())
	}
	var otherHeld store.PlatformOrg
	if err := json.Unmarshal(res.Body.Bytes(), &otherHeld); err != nil || otherHeld.StatusReason != "payment" {
		t.Fatal(otherHeld, err)
	}
	res = staffCall(t, ps.srv, "POST", "/api/admin/org/restore-hold", admin, otherID, fmt.Sprintf(`{"org_revision":%d,"restore_generation":%q,"status":"active"}`, otherHeld.OrgRevision, generation))
	if res.Code != 200 || !strings.Contains(res.Body.String(), `"status":"active"`) || strings.Contains(res.Body.String(), "can_open") {
		t.Fatal(res.Code, res.Body.String())
	}

	// Stale org_revision is rejected with 409.
	res = staffCall(t, ps.srv, "POST", "/api/admin/org/restore-hold", admin, id, fmt.Sprintf(`{"org_revision":%d,"restore_generation":%q,"status":"active"}`, heldOrgRev-1, generation))
	if res.Code != 409 {
		t.Fatalf("expected 409 for stale org_revision, got %d: %s", res.Code, res.Body.String())
	}

	// Matching org_revision + restore_generation resumes the restore-held org without touching billing_revision (still 3).
	res = staffCall(t, ps.srv, "POST", "/api/admin/org/restore-hold", admin, id, fmt.Sprintf(`{"org_revision":%d,"restore_generation":%q,"status":"active"}`, heldOrgRev, generation))
	if res.Code != 200 {
		t.Fatalf("expected 200 for restore-held org, got %d: %s", res.Code, res.Body.String())
	}
	var staffResumed store.PlatformOrg
	if err := json.Unmarshal(res.Body.Bytes(), &staffResumed); err != nil || staffResumed.Status != "active" || staffResumed.Revision != 3 || staffResumed.OrgRevision <= heldOrgRev {
		t.Fatalf("unexpected staff resume result: %+v err=%v", staffResumed, err)
	}

	// Billing's next lifecycle write at revision 4 still succeeds.
	code, afterBilling, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/suspend", "post-staff-suspend", `{"revision":4,"reason":"payment"}`)
	if code != 200 || afterBilling["status"] != "suspended" {
		t.Fatal(code, out)
	}
}

// The holder of an org scheduled for deletion signs in to an export-only session, steps up
// with the password and a TOTP code there, and downloads the org export with that grant.
func TestHolderExportStepUpInExportOnlySession(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	id := ps.create("xs", "xs@example.test")["id"].(string)
	u := ps.activate("xs@example.test")
	secret, _, err := ps.srv.mfaEngine.GenerateTOTPSecret(u.Username, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.srv.mfaEngine.SaveUserTOTP(u.ID, secret, nil); err != nil {
		t.Fatal(err)
	}
	if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/schedule-deletion", "xs-delete", `{"revision":2,"grace_days":7}`); code != 200 {
		t.Fatal(code, body)
	}
	cookie := newSession(t, ps.db, u, time.Now().UTC().Add(time.Hour))
	if rr := adminRequestNoStepUp(t, ps.srv, "GET", "/api/auth/me", cookie, ""); !strings.Contains(rr.Body.String(), `"exportOnly":true`) {
		t.Fatalf("not an export-only session: %s", rr.Body.String())
	}
	body, _ := json.Marshal(map[string]string{"password": "correct-horse-battery", "method": "totp", "code": testTOTPCode(t, secret), "operation": "GET /api/user/org-export"})
	rr := adminRequestNoStepUp(t, ps.srv, "POST", "/api/auth/step-up", cookie, string(body))
	var grant struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &grant) != nil || grant.StepUpToken == "" {
		t.Fatalf("step-up in an export-only session: %d %s", rr.Code, rr.Body.String())
	}
	// One step-up covers every page of the download.
	for _, page := range []string{"/api/user/org-export", "/api/user/org-export?audit_offset=1"} {
		if rr := adminRequestWithStepUp(t, ps.srv, "GET", page, cookie, "", grant.StepUpToken); rr.Code != 200 {
			t.Fatalf("%s with the grant: %d %s", page, rr.Code, rr.Body.String())
		}
	}
}
