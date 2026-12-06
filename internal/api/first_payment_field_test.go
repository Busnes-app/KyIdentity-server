package api

import (
	"net/http"
	"testing"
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
