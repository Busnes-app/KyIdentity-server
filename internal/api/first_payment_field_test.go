package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Audit U9-2, inverted: billing adds first_payment_completed_at to POST /orgs and every
// PATCH (zentri-billing worker queueCall). Both must be accepted, or a paid checkout
// never gets its org and later plan changes fail.
func TestBillingFirstPaymentFieldIsAccepted(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	if code, _, raw := ps.call(ps.billing, http.MethodPost, "/platform/v1/orgs", "fp-create",
		orgBody("fp1", "fp1@example.test", 1, `,"first_payment_completed_at":1764800000`)); code != http.StatusCreated {
		t.Fatalf("POST /orgs with first_payment_completed_at: %d %s", code, raw)
	}
	id := ps.create("fp2", "fp2@example.test")["id"].(string)
	if code, _, raw := ps.call(ps.billing, http.MethodPatch, "/platform/v1/orgs/"+id, "fp-patch",
		`{"revision":2,"plan":"family","first_payment_completed_at":1764800000}`); code != http.StatusOK {
		t.Fatalf("PATCH with first_payment_completed_at: %d %s", code, raw)
	}
	if code, _, raw := ps.call(ps.billing, http.MethodPatch, "/platform/v1/orgs/"+id, "fp-patch-ctl",
		`{"revision":3,"plan":"business"}`); code != http.StatusOK {
		t.Fatalf("PATCH without the field: %d %s", code, raw)
	}
}

// Billing sends external_send_until after the account has started, never when it creates the org.
func TestBillingExternalSendUntil(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	id := ps.create("until", "until@example.test")["id"].(string)
	until := time.Now().Add(180 * 24 * time.Hour).Unix()
	patch := func(token, key, body string, want int) string {
		t.Helper()
		code, _, raw := ps.call(token, http.MethodPatch, "/platform/v1/orgs/"+id, key, body)
		if code != want {
			t.Fatalf("%s: %d %s, want %d", key, code, raw, want)
		}
		return raw
	}
	stored := func(want any) {
		t.Helper()
		code, out, raw := ps.call(ps.billing, http.MethodGet, "/platform/v1/orgs/"+id, "", "")
		if code != http.StatusOK || out["external_send_until"] != want || out["first_payment_completed_at"] != nil {
			t.Fatalf("GET: %d %s, want %v", code, raw, want)
		}
	}
	stored(nil)
	patch(ps.portal, "portal", fmt.Sprintf(`{"revision":2,"external_send_until":%d}`, until), http.StatusForbidden)
	for i, bad := range []string{"-1", fmt.Sprint(time.Now().Add(401 * 24 * time.Hour).Unix()), `"soon"`, "1.5"} {
		if raw := patch(ps.billing, fmt.Sprint("bad-", i), `{"revision":2,"plan":"business","external_send_until":`+bad+`}`, http.StatusBadRequest); !strings.Contains(raw, "invalid_request") {
			t.Fatalf("%s: %s", bad, raw)
		}
	}
	stored(nil)
	patch(ps.billing, "grant", fmt.Sprintf(`{"revision":2,"external_send_until":%d}`, until), http.StatusOK)
	stored(float64(until))
	patch(ps.billing, "null", `{"revision":3,"external_send_until":null}`, http.StatusOK)
	stored(float64(until))
	patch(ps.billing, "off", `{"revision":4,"external_send_until":0}`, http.StatusOK)
	stored(nil)
	if code, _, raw := ps.call(ps.billing, http.MethodPost, "/platform/v1/orgs", "create-until",
		orgBody("until2", "until2@example.test", 1, fmt.Sprintf(`,"external_send_until":%d`, until))); code != http.StatusBadRequest {
		t.Fatalf("POST /orgs took the field: %d %s", code, raw)
	}
}
