package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

func TestKyPostSendEntitlements(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	for _, id := range []string{"kypost", "kycalendar"} {
		createClient(t, ps.db, id, "confidential", crypto.HashSHA256(id+"-secret"), "", "https://"+id+".example.test/cb")
	}
	ids := map[string]string{}
	for _, plan := range []string{"personal", "couple", "family", "business", "future"} {
		body := orgBody(plan, plan+"@example.test", 1, `,"apps":{"kypost":{"enabled":true},"kycalendar":{"enabled":true}}`)
		body = strings.Replace(body, `"plan":"family"`, fmt.Sprintf(`"plan":%q`, plan), 1)
		code, out, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "create-"+plan, body)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", plan, code, raw)
		}
		ids[plan] = out["id"].(string)
	}
	srv := httptest.NewServer(ps.srv.httpServer.Handler)
	t.Cleanup(srv.Close)
	client := &suitedir.Client{Issuer: srv.URL, ClientID: "kypost", ClientSecret: "kypost-secret"}
	feed := func(since int64) ([]suitedir.Org, int64) {
		t.Helper()
		orgs, next, err := client.Orgs(t.Context(), since)
		if err != nil {
			t.Fatal(err)
		}
		return orgs, next
	}
	check := func(org suitedir.Org, hourly, daily int) {
		t.Helper()
		if org.MemberSendPerHour != hourly || org.MemberRecipientsPerDay != daily {
			t.Errorf("entitlements for %s = %d/hour and %d/day, want %d/hour and %d/day", org.ID, org.MemberSendPerHour, org.MemberRecipientsPerDay, hourly, daily)
		}
	}
	orgs, last := feed(0)
	if len(orgs) != len(ids) {
		t.Fatalf("KyPost orgs: %v", orgs)
	}
	for _, o := range orgs {
		if o.ID == ids["business"] {
			check(o, 60, 1000)
		} else {
			check(o, 20, 100)
		}
	}
	for _, id := range []string{"kypost", "kycalendar"} {
		rr := suiteGet(t, ps.srv, "/api/suite/orgs?app=kypost", id, id+"-secret")
		var body struct {
			Orgs []map[string]json.RawMessage `json:"orgs"`
		}
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil || len(body.Orgs) != len(ids) {
			t.Fatalf("feed for %s: %d %s", id, rr.Code, rr.Body.String())
		}
		for _, o := range body.Orgs {
			if o["plan"] != nil || id != "kypost" && (len(o) != 7 || o["memberSendPerHour"] != nil || o["memberRecipientsPerDay"] != nil) {
				t.Errorf("unexpected fields for %s: %s", id, rr.Body.String())
			}
		}
	}

	patch := func(key, body string, after int64) suitedir.Org {
		t.Helper()
		code, _, raw := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+ids["family"], key, body)
		if code != http.StatusOK {
			t.Fatalf("patch %s: %d %s", key, code, raw)
		}
		changes, next := feed(after)
		if len(changes) != 1 || changes[0].ID != ids["family"] || next <= after {
			t.Fatalf("changes since %d: %v", after, changes)
		}
		return changes[0]
	}
	// Even a billing token's writable app quotas cannot change the published limits.
	override := patch("quota", `{"revision":2,"apps":{"kypost":{"enabled":true,"quotas":{"memberSendPerHour":9999,"memberRecipientsPerDay":9999}}}}`, last)
	if string(override.Quotas) != `{"memberRecipientsPerDay":9999,"memberSendPerHour":9999}` {
		t.Fatalf("override was not applied to opaque quotas: %s", override.Quotas)
	}
	check(override, 20, 100)
	upgrade := patch("upgrade", `{"revision":3,"plan":"business"}`, override.Revision)
	check(upgrade, 60, 1000)
	downgrade := patch("downgrade", `{"revision":4,"plan":"couple"}`, upgrade.Revision)
	check(downgrade, 20, 100)
}
