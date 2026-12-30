package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

func TestExternalSendBillingAuthority(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	others := []string{"kycalendar", "kymessage", "kymessage-chat", "kyvault"}
	for _, id := range append([]string{"kypost", "kydrive", "kynotes"}, others...) {
		createClient(t, ps.db, id, "confidential", crypto.HashSHA256(id+"-secret"), "", "https://"+id+".example.test/cb")
	}
	created := func(ref, extra string) string {
		t.Helper()
		body := orgBody(ref, ref+"@example.test", 1, `,"apps":{"kypost":{"enabled":true},"kydrive":{"enabled":true,"quotas":{"external_send":"plan"}},"kynotes":{"enabled":true,"quotas":{"external_send":"plan"}},"kycalendar":{"enabled":true},"kymessage":{"enabled":true},"kymessage-chat":{"enabled":true},"kyvault":{"enabled":true}}`+extra)
		code, out, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", ref, body)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", ref, code, raw)
		}
		return out["id"].(string)
	}
	unpaid := created("unpaid", "")
	at := time.Now().Add(-time.Hour).Unix()
	paid := created("paid", fmt.Sprintf(`,"first_payment_completed_at":%d`, at))
	feed := func(client, org string) map[string]json.RawMessage {
		t.Helper()
		rr := suiteGet(t, ps.srv, "/api/suite/orgs?external_send=plan", client, client+"-secret")
		var body struct {
			Orgs []map[string]json.RawMessage `json:"orgs"`
		}
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil {
			t.Fatalf("feed: %d %s", rr.Code, rr.Body.String())
		}
		for _, o := range body.Orgs {
			if string(o["id"]) == fmt.Sprintf("%q", org) {
				return o
			}
		}
		t.Fatal("missing org", org)
		return nil
	}
	assertState := func(org, state string, since *int64) {
		t.Helper()
		o := feed("kypost", org)
		hourly, daily := "10", "50"
		if string(o["memberSendPerHour"]) == "60" {
			hourly, daily = "30", "200"
		}
		if string(o["externalSendPerHour"]) != hourly || string(o["externalRecipientsPerDay"]) != daily {
			t.Fatalf("outside limits: %+v, want %s/%s", o, hourly, daily)
		}
		if string(o["external_send"]) != fmt.Sprintf("%q", state) {
			t.Fatalf("state: %+v, want %s", o, state)
		}
		if since == nil && o["external_send_since"] != nil || since != nil && string(o["external_send_since"]) != fmt.Sprint(*since) {
			t.Fatalf("payment timestamp: %+v", o)
		}
		// KyDrive and KyNotes hear the same, without the mail limits.
		for _, client := range []string{"kydrive", "kynotes"} {
			d := feed(client, org)
			if string(d["external_send"]) != string(o["external_send"]) || string(d["external_send_since"]) != string(o["external_send_since"]) {
				t.Fatalf("%s reads %+v, KyPost %+v", client, d, o)
			}
			for _, field := range []string{"memberSendPerHour", "memberRecipientsPerDay", "externalSendPerHour", "externalRecipientsPerDay", "first_payment_completed_at"} {
				if d[field] != nil {
					t.Fatalf("%s on %s: %+v", field, client, d)
				}
			}
		}
	}
	assertState(unpaid, "none", nil)
	assertState(paid, "ramp", &at)
	for _, org := range []string{unpaid, paid} {
		for _, client := range others {
			o := feed(client, org)
			if o["external_send"] != nil || o["external_send_since"] != nil || o["first_payment_completed_at"] != nil || o["externalSendPerHour"] != nil || o["externalRecipientsPerDay"] != nil {
				t.Fatal("payment state disclosed to unrelated app", client, o)
			}
		}
	}
	patch := func(token, key, body string, want int) {
		t.Helper()
		code, _, raw := ps.call(token, "PATCH", "/platform/v1/orgs/"+unpaid, key, body)
		if code != want {
			t.Fatalf("%s: %d %s, want %d", key, code, raw, want)
		}
	}
	patch(ps.portal, "portal", fmt.Sprintf(`{"revision":2,"first_payment_completed_at":%d}`, at), http.StatusForbidden)
	patch(ps.billing, "invalid", `{"revision":2,"first_payment_completed_at":0}`, http.StatusBadRequest)
	patch(ps.billing, "future", fmt.Sprintf(`{"revision":2,"first_payment_completed_at":%d}`, time.Now().Add(time.Hour).Unix()), http.StatusBadRequest)
	patch(ps.billing, "state-forgery", `{"revision":2,"external_send":"plan"}`, http.StatusBadRequest)
	patch(ps.billing, "quota-forgery", `{"revision":2,"apps":{"kypost":{"enabled":true,"quotas":{"external_send":"plan","external_send_since":1,"externalSendPerHour":9999,"externalRecipientsPerDay":9999}}}}`, http.StatusOK)
	assertState(unpaid, "none", nil)
	patch(ps.billing, "pay", fmt.Sprintf(`{"revision":3,"first_payment_completed_at":%d}`, at), http.StatusOK)
	assertState(unpaid, "ramp", &at)
	patch(ps.billing, "pay", fmt.Sprintf(`{"revision":3,"first_payment_completed_at":%d}`, at), http.StatusOK)
	patch(ps.billing, "late", `{"revision":2,"first_payment_completed_at":1}`, http.StatusConflict)
	patch(ps.billing, "renewal", `{"revision":4,"plan":"business","first_payment_completed_at":1}`, http.StatusOK)
	assertState(unpaid, "ramp", &at)
	old := time.Now().Add(-7*24*time.Hour - time.Second).Unix()
	past := created("past", fmt.Sprintf(`,"first_payment_completed_at":%d`, old))
	assertState(past, "plan", &old)
	code, _, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "bad-create", orgBody("invalid", "bad@example.test", 1, `,"first_payment_completed_at":-1`))
	if code != http.StatusBadRequest || !strings.Contains(raw, "first_payment_completed_at") {
		t.Fatalf("invalid create: %d %s", code, raw)
	}
}
