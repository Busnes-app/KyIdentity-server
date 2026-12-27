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

	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func TestCustomDomainsSingleTenantHasNoRoutes(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if rr := staffRequest(t, srv, "POST", "/api/user/org-domains/x/check-records", cookie, "", "", false); rr.Code != http.StatusNotFound {
		t.Fatalf("single-tenant records check: %d %s", rr.Code, rr.Body)
	}
	if rr := adminRequestNoStepUp(t, srv, "GET", "/api/auth/me", cookie, ""); strings.Contains(rr.Body.String(), "customDomains") {
		t.Fatalf("single-tenant me names the domains flag: %s", rr.Body)
	}
	if rr := adminRequestNoStepUp(t, srv, "GET", "/api/user/org-domains", cookie, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("single-tenant list: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "POST", "/api/user/org-domains", cookie, "", `{"domain":"acme.com"}`, true); rr.Code != http.StatusNotFound {
		t.Fatalf("single-tenant add: %d %s", rr.Code, rr.Body)
	}
}

// recordsDNS answers TXT from the test's map and nothing else.
type recordsDNS struct{ txt store.TXTLookup }

func (d recordsDNS) TXT(ctx context.Context, name string) ([]string, dnscheck.Result) {
	return d.txt(ctx, name)
}

func (recordsDNS) MX(context.Context, string) ([]dnscheck.MX, dnscheck.Result) {
	return nil, dnscheck.Absent
}

func (recordsDNS) CNAME(context.Context, string) (string, dnscheck.Result) {
	return "", dnscheck.Absent
}

func TestCustomDomainsOverHTTP(t *testing.T) {
	t.Parallel()
	srv, db, staffOrg, _, staffSession, cleanup := multiMailboxServer(t)
	defer cleanup()
	records := map[string][]string{}
	srv.domains.lookup = func(_ context.Context, name string) ([]string, dnscheck.Result) {
		if v, ok := records[name]; ok {
			return v, dnscheck.Found
		}
		return nil, dnscheck.Absent
	}
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	holder, member := newOrgUser(t, db, org, "user"), newOrgUser(t, db, org, "user")
	if err := store.SetAccountHolderForTest(db, org, holder.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgPlanForTest(db, org, "family"); err != nil {
		t.Fatal(err)
	}
	hc := newSession(t, db, holder, time.Now().UTC().Add(time.Hour))
	mc := newSession(t, db, member, time.Now().UTC().Add(time.Hour))
	const list, settings, overrides = "/api/user/org-domains", "/api/admin/custom-domains/settings", "/api/admin/custom-domains/overrides"

	// Off by default: the holder's routes are not there.
	if rr := staffRequest(t, srv, "GET", list, hc, "", "", false); rr.Code != http.StatusNotFound {
		t.Fatalf("switch off: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "PUT", settings, staffSession, "", `{"enabled":true}`, false); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("switch without step-up: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "PUT", settings, hc, "", `{"enabled":true}`, true); rr.Code != http.StatusForbidden {
		t.Fatalf("customer flipped the switch: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "PUT", settings, staffSession, "", `{"enabled":true}`); rr.Code != http.StatusOK {
		t.Fatalf("switch on: %d %s", rr.Code, rr.Body)
	}

	add := func(cookie, domain string, stepUp bool) (int, map[string]any) {
		rr := staffRequest(t, srv, "POST", list, cookie, "", fmt.Sprintf(`{"domain":%q}`, domain), stepUp)
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return rr.Code, out
	}
	if code, out := add(hc, "acme.com", false); code != http.StatusForbidden || out["error"] != "step_up_required" {
		t.Fatalf("add without step-up: %d %v", code, out)
	}
	if code, _ := add(mc, "acme.com", true); code != http.StatusNotFound {
		t.Fatalf("member added a domain: %d", code)
	}
	code, d := add(hc, "acme.com", true)
	if code != http.StatusCreated || d["state"] != "pending" || d["record_name"] != "_kcdx.acme.com" {
		t.Fatalf("add: %d %v", code, d)
	}
	// One refusal for every rule: a platform domain and a lookalike read the same.
	_, platform := add(hc, "mail.krotrimail.com", true)
	_, lookalike := add(hc, "paypal-billing.com", true)
	if platform["error"] != "domain_unavailable" || fmt.Sprint(platform) != fmt.Sprint(lookalike) {
		t.Fatalf("refusals differ: %v %v", platform, lookalike)
	}
	// The app host and the Krotri Private Address alias domain are platform domains too.
	for _, own := range []string{"drive.krotri.app", "kpamail.com"} {
		if _, out := add(hc, own, true); fmt.Sprint(out) != fmt.Sprint(lookalike) {
			t.Fatalf("%s was not refused like a lookalike: %v", own, out)
		}
	}

	id := d["id"].(string)
	verify := "/api/user/org-domains/" + id + "/verify"
	records["_kcdx.acme.com"] = []string{d["record_value"].(string)}
	// Another organisation asking for this ID finds nothing and spends nothing of this one.
	otherOrg, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	other := newSession(t, db, newOrgUser(t, db, otherOrg, "user"), time.Now().UTC().Add(time.Hour))
	if rr := staffRequest(t, srv, "POST", verify, other, "", "", false); rr.Code != http.StatusNotFound {
		t.Fatalf("another organisation's check: %d %s", rr.Code, rr.Body)
	}
	rr := staffRequest(t, srv, "POST", verify, hc, "", "", false)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"state":"verified"`) {
		t.Fatalf("verify: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "POST", verify, hc, "", "", false); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("second check within 10 s: %d", rr.Code)
	}
	if rr := staffRequest(t, srv, "POST", "/api/user/org-domains/"+id+"x/verify", mc, "", "", false); rr.Code != http.StatusNotFound {
		t.Fatalf("member verify: %d %s", rr.Code, rr.Body)
	}

	// The records check is the holder's, needs no step-up and has its own 10 s pause.
	srv.domains.dns = recordsDNS{srv.domains.lookup}
	checkRecords := "/api/user/org-domains/" + id + "/check-records"
	for _, c := range []string{mc, other} {
		if rr := staffRequest(t, srv, "POST", checkRecords, c, "", "", false); rr.Code != http.StatusNotFound {
			t.Fatalf("records check by somebody else: %d %s", rr.Code, rr.Body)
		}
		// Their refused checks use up their own budgets, one per route and never the holder's.
		// Every request names another ID, so only the budget for the person can refuse it.
		for _, route := range []string{"verify", "check-records"} {
			spent := 0
			for ; spent < 200; spent++ {
				if rr := staffRequest(t, srv, "POST", fmt.Sprintf("/api/user/org-domains/%s-%d/%s", id, spent, route), c, "", "", false); rr.Code == http.StatusTooManyRequests {
					break
				}
			}
			if spent < 50 || spent == 200 {
				t.Fatalf("%s: refused after %d checks", route, spent)
			}
		}
	}
	if rr := staffRequest(t, srv, "POST", "/api/user/org-domains/"+id+"-h/verify", hc, "", "", false); rr.Code != http.StatusNotFound {
		t.Fatalf("the holder's check after other people's: %d %s", rr.Code, rr.Body)
	}
	rr = staffRequest(t, srv, "POST", checkRecords, hc, "", "", false)
	if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rr.Body.String(), `{"kind":"ownership","status":"ok"}`) || !strings.Contains(rr.Body.String(), `"checked_at":`) {
		t.Fatalf("records check: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "POST", checkRecords, hc, "", "", false); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("second records check within 10 s: %d", rr.Code)
	}
	for cookie, want := range map[string]bool{hc: true, mc: false} {
		rr := staffRequest(t, srv, "GET", "/api/auth/me", cookie, "", "", false)
		if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), `"customDomains":true`) != want {
			t.Fatalf("me: %d %s", rr.Code, rr.Body)
		}
	}

	// Staff see bindings; a customer does not.
	if rr := staffRequest(t, srv, "GET", "/api/admin/custom-domains", hc, "", "", false); rr.Code != http.StatusForbidden {
		t.Fatalf("customer staff list: %d", rr.Code)
	}
	if rr := staffCall(t, srv, "GET", "/api/admin/custom-domains?domain=ACME.com", staffSession, "", ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), id) {
		t.Fatalf("staff list: %d %s", rr.Code, rr.Body)
	}

	// A stepped-up staff override admits exactly the lookalike it names.
	grant := fmt.Sprintf(`{"org_id":%q,"domain":"paypal-billing.com","reason":"Registered trading name","case_reference":"case-7"}`, org.String())
	if rr := staffRequest(t, srv, "POST", overrides, staffSession, "", grant, false); rr.Code != http.StatusForbidden {
		t.Fatalf("override without step-up: %d", rr.Code)
	}
	if rr := staffCall(t, srv, "POST", overrides, staffSession, "", grant); rr.Code != http.StatusOK {
		t.Fatalf("override: %d %s", rr.Code, rr.Body)
	}
	rr = staffCall(t, srv, "GET", "/api/admin/custom-domains?domain=nothing-here.com", staffSession, "", "")
	var work struct {
		Domains, Reviews, Overrides []map[string]any
		Enabled                     bool
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &work); err != nil || rr.Header().Get("Cache-Control") != "no-store" || len(work.Domains) != 0 || work.Reviews == nil || len(work.Overrides) != 1 || work.Overrides[0]["org_id"] != org.String() || !work.Enabled {
		t.Fatalf("staff work: %v %s", err, rr.Body)
	}
	code, d2 := add(hc, "paypal-billing.com", true)
	if code != http.StatusCreated {
		t.Fatalf("add with override: %d %v", code, d2)
	}
	withdraw := overrides + "/" + work.Overrides[0]["id"].(string)
	for query, want := range map[string]int{"": http.StatusBadRequest, "?in_use=false": http.StatusConflict} {
		if rr := staffCall(t, srv, "DELETE", withdraw+query, staffSession, "", ""); rr.Code != want {
			t.Fatalf("withdraw %q: %d %s", query, rr.Code, rr.Body)
		}
	}
	end := "/api/admin/custom-domains/" + d2["id"].(string) + "/end"
	if rr := staffCall(t, srv, "POST", end, staffSession, "", `{"state":"verified","case_reference":"case-8"}`); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "domain_changed") {
		t.Fatalf("staff end from a stale state: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "POST", end, staffSession, "", `{"case_reference":"case-8"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("staff end without a state: %d %s", rr.Code, rr.Body)
	}
	if rr := staffCall(t, srv, "POST", end, staffSession, "", `{"reason":"customer asked","state":"pending","case_reference":"case-8"}`); rr.Code != http.StatusNoContent {
		t.Fatalf("staff end: %d %s", rr.Code, rr.Body)
	}

	// Only the ticket number reaches a log: a reason is accepted from older callers and dropped.
	for _, action := range []string{"custom_domain.override_granted", "custom_domain.ended_by_staff"} {
		for _, o := range []store.OrgID{org, staffOrg} {
			events := staffAudit(t, db, o, action)
			if len(events) != 1 || !strings.Contains(events[0].DetailsJSON, `"case_reference":"case-`) || strings.Contains(events[0].DetailsJSON, "reason") {
				t.Fatalf("%s: %+v", action, events)
			}
		}
	}

	// Removal needs step-up and is the holder's alone.
	del := "/api/user/org-domains/" + id
	if rr := staffRequest(t, srv, "DELETE", del, hc, "", "", false); rr.Code != http.StatusForbidden {
		t.Fatalf("remove without step-up: %d", rr.Code)
	}
	if rr := staffRequest(t, srv, "DELETE", del, mc, "", "", true); rr.Code != http.StatusNotFound {
		t.Fatalf("member removed: %d", rr.Code)
	}
	if rr := staffRequest(t, srv, "DELETE", del, hc, "", "", true); rr.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "GET", list, hc, "", "", false); rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != `{"domains":[]}` {
		t.Fatalf("list after removal: %d %s", rr.Code, rr.Body)
	}
	_ = staffOrg
}

func TestCustomDomainRotateKeyOverHTTP(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	if err := db.SetClientRegionOrigins("kypost", map[string]string{"local": "https://mail.example.test"}, regionAudit()); err != nil {
		t.Fatal(err)
	}
	session := func(org store.OrgID, holds bool) (string, string) {
		u := newOrgUser(t, db, org, "user")
		if holds {
			if err := store.SetAccountHolderForTest(db, org, u.ID); err != nil {
				t.Fatal(err)
			}
			if err := store.SetOrgPlanForTest(db, org, "family"); err != nil {
				t.Fatal(err)
			}
		}
		return u.ID, newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	}
	holderID, holder := session(orgB, true)
	_, member := session(orgB, false)
	_, other := session(orgA, true)
	setSwitch := func(v string) {
		if err := db.SetSetting(store.CustomDomainsSetting, v); err != nil {
			t.Fatal(err)
		}
	}
	setSwitch("true")
	d, err := db.AddOrgDomain(context.Background(), orgB.String(), holderID, "b-post.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(context.Context, string) ([]string, dnscheck.Result) {
		return []string{d.RecordText}, dnscheck.Found
	}
	rotate := func(what, id, cookie string, stepUp bool, code int, answer string) {
		t.Helper()
		rr := staffRequest(t, srv, "POST", "/api/user/org-domains/"+id+"/rotate-key", cookie, "", "", stepUp)
		if rr.Code != code || !strings.Contains(rr.Body.String(), answer) {
			t.Fatalf("%s: %d %s, want %d %s", what, rr.Code, rr.Body, code, answer)
		}
	}
	suite := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/suite/v1/org-domains/"+path, strings.NewReader(body))
		req.SetBasicAuth("kypost", "post-secret")
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}
	rotate("pending domain", d.ID, holder, true, http.StatusConflict, "rotation_unavailable")
	if _, _, err := db.VerifyOrgDomain(context.Background(), orgB.String(), holderID, d.ID, lookup, nil); err != nil {
		t.Fatal(err)
	}
	rotate("no label", d.ID, holder, true, http.StatusConflict, "rotation_unavailable")
	feed, err := db.Platform().SuiteDomains("kypost", orgB.String(), 0, "", 10)
	if err != nil || len(feed) != 1 {
		t.Fatalf("feed: %v %v", feed, err)
	}
	if rr := suite("PUT", d.ID+"/dkim-label", fmt.Sprintf(`{"binding_revision":%d,"label":%q}`, feed[0].Revision, strings.Repeat("a", 52))); rr.Code != http.StatusNoContent {
		t.Fatalf("label: %d %s", rr.Code, rr.Body)
	}
	// More refused tries than the holder's own budget: they must not use it up.
	for range 6 {
		staffRequest(t, srv, "POST", "/api/user/org-domains/"+d.ID+"/rotate-key", member, "", "", true)
	}
	setSwitch("false")
	rotate("feature off", d.ID, holder, true, http.StatusNotFound, "not_found")
	setSwitch("true")
	rotate("no step-up", d.ID, holder, false, http.StatusForbidden, "step_up_required")
	rotate("another organisation", d.ID, other, true, http.StatusNotFound, "not_found")
	if rr := suite("GET", "rotations", ""); !strings.Contains(rr.Body.String(), `"rotations":[]`) {
		t.Fatalf("a refused request reached KyPost: %s", rr.Body)
	}
	rotate("holder", d.ID, holder, true, http.StatusNoContent, "")
	rotate("second request", d.ID, holder, true, http.StatusConflict, "rotation_open")
	rotate("unknown domain", d.ID+"x", other, true, http.StatusNotFound, "not_found")
	if rr := suite("GET", "rotations?cell=local", ""); !strings.Contains(rr.Body.String(), d.ID) {
		t.Fatalf("KyPost does not see the request: %s", rr.Body)
	}
	rotate("over the budget", d.ID, holder, true, http.StatusTooManyRequests, "rate_limit_exceeded")
}

func TestCustomDomainFeedOverHTTP(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	if err := db.SetSetting(store.CustomDomainsSetting, "true"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetClientRegionOrigins("kypost", map[string]string{"local": "https://mail.example.test"}, regionAudit()); err != nil {
		t.Fatal(err)
	}
	records := map[string][]string{}
	lookup := func(_ context.Context, name string) ([]string, dnscheck.Result) {
		if v, ok := records[name]; ok {
			return v, dnscheck.Found
		}
		return nil, dnscheck.Absent
	}
	bind := func(org store.OrgID, domain string) string {
		holder := newOrgUser(t, db, org, "user")
		if err := store.SetAccountHolderForTest(db, org, holder.ID); err != nil {
			t.Fatal(err)
		}
		if err := store.SetOrgPlanForTest(db, org, "family"); err != nil {
			t.Fatal(err)
		}
		d, err := db.AddOrgDomain(context.Background(), org.String(), holder.ID, domain, nil)
		if err != nil {
			t.Fatal(err)
		}
		records[d.RecordName] = []string{d.RecordText}
		if got, _, err := db.VerifyOrgDomain(context.Background(), org.String(), holder.ID, d.ID, lookup, nil); err != nil || got.State != store.DomainVerified {
			t.Fatalf("bind %s: %v", domain, err)
		}
		return d.ID
	}
	idA, idB := bind(orgA, "a-only.com"), bind(orgB, "b-post.com")
	call := func(method, path, client, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.SetBasicAuth(client, map[string]string{"kypost": "post-secret", "kycalendar": "cal-secret"}[client])
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}
	if rr := call("GET", "/api/suite/v1/org-domains", "kycalendar", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("kycalendar read the feed: %d", rr.Code)
	}
	rr := call("GET", "/api/suite/v1/org-domains", "kypost", "")
	var feed struct {
		Domains []store.SuiteDomain `json:"domains"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &feed) != nil || len(feed.Domains) != 1 {
		t.Fatalf("feed: %d %s", rr.Code, rr.Body)
	}
	got := feed.Domains[0]
	if got.ID != idB || got.Org != orgB.String() || got.State != "verified" || got.HomeRegion != "local" || got.Proof != records["_kcdx.b-post.com"][0] {
		t.Fatalf("feed row %+v", got)
	}
	if rr := call("GET", fmt.Sprintf("/api/suite/v1/org-domains?since=%d", got.Revision), "kypost", ""); !strings.Contains(rr.Body.String(), `"domains":[]`) {
		t.Fatalf("since: %s", rr.Body)
	}
	// Org a gets KyPost after the cursor passed its binding: the per-org read finds it.
	if err := store.EnableOrgAppForTest(db, orgA, suiteAppRecord(t, db, "kypost"), `{}`); err != nil {
		t.Fatal(err)
	}
	if rr := call("GET", fmt.Sprintf("/api/suite/v1/org-domains?since=%d", got.Revision), "kypost", ""); strings.Contains(rr.Body.String(), idA) {
		t.Fatalf("unexpectedly in the incremental feed: %s", rr.Body)
	}
	if rr := call("GET", "/api/suite/v1/org-domains?org_id="+orgA.String(), "kypost", ""); !strings.Contains(rr.Body.String(), idA) || strings.Contains(rr.Body.String(), idB) {
		t.Fatalf("per-org bootstrap: %s", rr.Body)
	}
	if rr := call("GET", "/api/suite/v1/org-domains?org_id=not-a-uuid", "kypost", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad org_id: %d", rr.Code)
	}
	at := "/api/suite/v1/org-domains/" + idB
	label, now := strings.Repeat("a", 52), time.Now().Unix()
	report := func(seq int) string {
		return customDomainReport("b-post.com", label, got.Revision, seq, now)
	}
	status := report(1)
	expect := func(what, method, path, body string, code int, answer string) {
		t.Helper()
		if rr := call(method, path, "kypost", body); rr.Code != code || !strings.Contains(rr.Body.String(), answer) {
			t.Fatalf("%s: %d %s, want %d %s", what, rr.Code, rr.Body, code, answer)
		}
	}
	setLabel := fmt.Sprintf(`{"binding_revision":%d,"label":%q}`, got.Revision, label)
	expect("report before a label", "PUT", at+"/mail-status", status, http.StatusConflict, "label_missing")
	expect("bad label", "PUT", at+"/dkim-label", `{"binding_revision":1,"label":"x"}`, http.StatusBadRequest, "invalid_request")
	expect("stale label", "PUT", at+"/dkim-label", fmt.Sprintf(`{"binding_revision":%d,"label":%q}`, got.Revision+1, label), http.StatusConflict, "stale_binding")
	expect("label", "PUT", at+"/dkim-label", setLabel, http.StatusNoContent, "")
	expect("label again", "PUT", at+"/dkim-label", setLabel, http.StatusNoContent, "")
	expect("another label", "PUT", at+"/dkim-label", strings.Replace(setLabel, "aaa", "bbb", 1), http.StatusConflict, "label_conflict")
	expect("label in the feed", "GET", "/api/suite/v1/org-domains", "", http.StatusOK, `"dkim_label":"`+label+`"`)
	for what, body := range map[string]string{
		"version 1":     `{"dkim_tokens":["abc123","def456","ghi789"],"identity":"success","dkim":"success","mail_from":"success","receiving_ready":true}`,
		"unknown field": strings.Replace(status, `{`, `{"private_key":"x",`, 1),
		"oversized":     strings.Replace(status, `{`, `{"signing":"`+strings.Repeat("x", 9000)+`",`, 1),
		"no receiving":  strings.Replace(status, `"receiving_ready":true,`, "", 1),
		"empty":         `{}`,
	} {
		expect(what, "PUT", at+"/mail-status", body, http.StatusBadRequest, "")
	}
	expect("report", "PUT", at+"/mail-status", report(2), http.StatusNoContent, "")
	expect("report again", "PUT", at+"/mail-status", report(2), http.StatusNoContent, "")
	expect("older report", "PUT", at+"/mail-status", status, http.StatusConflict, `"report_seq":2`)
	expect("rotations", "GET", "/api/suite/v1/org-domains/rotations?cell=local", "", http.StatusOK, `"rotations":[]`)
	expect("bad cell", "GET", "/api/suite/v1/org-domains/rotations?cell=A!", "", http.StatusBadRequest, "invalid_request")
	expect("unknown request", "POST", at+"/rotation", `{"request_id":"x","outcome":"started"}`, http.StatusNotFound, "not_found")
	for _, c := range [][2]string{{"PUT", at + "/dkim-label"}, {"PUT", at + "/mail-status"}, {"POST", at + "/rotation"}, {"GET", "/api/suite/v1/org-domains/rotations"}} {
		if rr := call(c[0], c[1], "kycalendar", "{}"); rr.Code != http.StatusNotFound {
			t.Fatalf("kycalendar: %s %s: %d", c[0], c[1], rr.Code)
		}
	}
	if rr := call("POST", "/api/suite/v1/org-domains/"+idB+"/miss", "kypost", ""); rr.Code != http.StatusNoContent {
		t.Fatalf("miss: %d %s", rr.Code, rr.Body)
	}
	if rr := call("POST", "/api/suite/v1/org-domains/"+idB+"/miss", "kycalendar", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("kycalendar reported: %d", rr.Code)
	}
	// An org without KyPost is not KyPost's to report on.
	noPost, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	if rr := call("PUT", "/api/suite/v1/org-domains/"+bind(noPost, "no-post.com")+"/mail-status", "kypost", status); rr.Code != http.StatusNotFound {
		t.Fatalf("report on an org kypost does not serve: %d", rr.Code)
	}
	// An org with KyPost in a cell not registered for it is not KyPost's to report on.
	far, err := store.CreateOrgInRegionForTest(db, "customer", "far-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnableOrgAppForTest(db, far, suiteAppRecord(t, db, "kypost"), `{}`); err != nil {
		t.Fatal(err)
	}
	idFar := bind(far, "far-away.com")
	if rr := call("PUT", "/api/suite/v1/org-domains/"+idFar+"/mail-status", "kypost", status); rr.Code != http.StatusNotFound {
		t.Fatalf("report on an unregistered cell: %d", rr.Code)
	}

	// The reserved-name check: org b's own domain is its namespace; send-as on any bound
	// domain is refused, and another org's domain is not a native namespace.
	check := func(field, value string) int {
		body, _ := json.Marshal(map[string]any{"org_id": orgB.String(), "home_region": "local", "target": uuid.NewString(),
			"claims": []store.NameClaim{{Field: field, Value: value}}})
		req := httptest.NewRequest("POST", nameCheckPath, strings.NewReader(string(body)))
		req.SetBasicAuth("kypost", "post-secret")
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr.Code
	}
	for _, c := range []struct {
		field, value string
		want         int
	}{
		{"native_address", "support@b-post.com", http.StatusOK},
		{"native_address", "postmaster@b-post.com", http.StatusOK},
		{"native_address", "support@a-only.com", http.StatusBadRequest},
		{"send_as_address", "ceo@a-only.com", http.StatusConflict},
		{"send_as_address", "ceo@mail.b-post.com", http.StatusConflict},
		{"send_as_address", "ceo@outside.example", http.StatusOK},
	} {
		if got := check(c.field, c.value); got != c.want {
			t.Errorf("%s %s: %d, want %d", c.field, c.value, got, c.want)
		}
	}
	// A cache rebuilt from since=0 sees when a binding lapsed.
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE org_domains SET state='lapsed',lapsed_at=1234 WHERE id=?`, idB); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	if rr := call("GET", "/api/suite/v1/org-domains?org_id="+orgB.String(), "kypost", ""); !strings.Contains(rr.Body.String(), `"lapsed_at":1234`) || strings.Contains(rr.Body.String(), `"proof":`) {
		t.Fatalf("a cache rebuilt from since=0 must show lapsed_at without proof: %s", rr.Body)
	}
	// A pending claim carries no proof in the feed and refuses mail-status reports.
	holderB, err := db.Org(orgB).ListUsers()
	if err != nil || len(holderB) == 0 {
		t.Fatalf("orgB holder: %v", err)
	}
	pend, err := db.AddOrgDomain(context.Background(), orgB.String(), holderB[0].ID, "pending-only.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rr := call("GET", "/api/suite/v1/org-domains?org_id="+orgB.String(), "kypost", ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), pend.ID) || strings.Contains(rr.Body.String(), pend.RecordText) {
		t.Fatalf("pending feed row exposed proof: %d %s", rr.Code, rr.Body)
	}
	if rr := call("PUT", "/api/suite/v1/org-domains/"+pend.ID+"/mail-status", "kypost", status); rr.Code != http.StatusNotFound {
		t.Fatalf("mail-status on pending claim: %d %s", rr.Code, rr.Body)
	}
}

// customDomainReport is a version 2 report with no active key yet.
func customDomainReport(domain, label string, revision int64, seq int, at int64) string {
	records := []string{}
	for _, sel := range []string{"k1", "k2", "k3"} {
		records = append(records, fmt.Sprintf(`{"selector":%q,"state":"removable","key_generation":0,"record_name":"%s._domainkey.%s","record_type":"CNAME","record_value":"%s.%s.dkim.krotrimail.com","public_key":null,"delegation_check":"missing","key_check":"standby","checked_at":%d}`,
			sel, sel, domain, sel, label, at))
	}
	return fmt.Sprintf(`{"version":2,"binding_revision":%d,"report_seq":%d,"key_generation":0,"checked_at":%d,"signing":"preparing","receiving_ready":true,"records":[%s]}`,
		revision, seq, at, strings.Join(records, ","))
}

// A reset never goes to an address on a domain a customer org has bound.
func TestForgotPasswordSkipsCustomDomainAddress(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	domain := u.Email[strings.LastIndexByte(u.Email, '@')+1:]
	// A domain some org proved once; its binding may be long gone.
	if _, err := raw.Exec(`INSERT INTO proved_domains(domain,first_proved_at) VALUES(?,1)`, domain); err != nil {
		t.Fatal(err)
	}
	if rr := anonPostFrom(t, srv, "198.51.100.40", "/api/auth/password/forgot", map[string]string{"identifier": u.Username}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"success":true`) {
		t.Fatalf("forgot: %d %s", rr.Code, rr.Body)
	}
	srv.onboarding.background.Wait()
	found := false
	for _, e := range auditRows(t, db, "auth.password_reset_requested") {
		if e.TargetID == u.ID && e.Outcome == "denied" && strings.Contains(e.DetailsJSON, "custom_domain") {
			found = true
		}
	}
	if !found {
		t.Fatal("a reset went toward a custom-domain address")
	}
}
