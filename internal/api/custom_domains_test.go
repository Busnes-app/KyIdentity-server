package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestCustomDomainsSingleTenantHasNoRoutes(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if rr := adminRequestNoStepUp(t, srv, "GET", "/api/user/org-domains", cookie, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("single-tenant list: %d %s", rr.Code, rr.Body)
	}
	if rr := staffRequest(t, srv, "POST", "/api/user/org-domains", cookie, "", `{"domain":"acme.com"}`, true); rr.Code != http.StatusNotFound {
		t.Fatalf("single-tenant add: %d %s", rr.Code, rr.Body)
	}
}

func TestCustomDomainsOverHTTP(t *testing.T) {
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
	if code != http.StatusCreated || d["state"] != "pending" || d["record_name"] != "_krotri-domain.acme.com" {
		t.Fatalf("add: %d %v", code, d)
	}
	// One refusal for every rule: a platform domain and a lookalike read the same.
	_, platform := add(hc, "mail.krotrimail.com", true)
	_, lookalike := add(hc, "paypal-billing.com", true)
	if platform["error"] != "domain_unavailable" || fmt.Sprint(platform) != fmt.Sprint(lookalike) {
		t.Fatalf("refusals differ: %v %v", platform, lookalike)
	}

	id := d["id"].(string)
	verify := "/api/user/org-domains/" + id + "/verify"
	records["_krotri-domain.acme.com"] = []string{d["record_value"].(string)}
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
	code, d2 := add(hc, "paypal-billing.com", true)
	if code != http.StatusCreated {
		t.Fatalf("add with override: %d %v", code, d2)
	}
	if rr := staffCall(t, srv, "POST", "/api/admin/custom-domains/"+d2["id"].(string)+"/end", staffSession, "", `{"reason":"customer asked","case_reference":"case-8"}`); rr.Code != http.StatusNoContent {
		t.Fatalf("staff end: %d %s", rr.Code, rr.Body)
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
