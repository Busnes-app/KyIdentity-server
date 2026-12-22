package api

import (
	"net/http"
	"testing"
)

// The holder's rights are read when a portal token is used, so a portal token the new
// holder signed in for before the change would gain them, and the old holder's would keep
// trying. Moving the holder ends both holders' sign-ins; a pending new holder still
// activates with the link they were sent and takes over.
func TestHolderChangeEndsBothHoldersPortalTokens(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	id := ps.create("hc2", "old2@example.test")["id"].(string)
	old := ps.activate("old2@example.test")
	oldToken, oldJTI, _ := ps.holderToken(id, old)
	add := func(key, email, holder string) int {
		t.Helper()
		code, _, raw := ps.callHolder(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members", key, `{"email":"`+email+`","name":"Member"}`, holder)
		if code != http.StatusCreated && code != http.StatusForbidden {
			t.Fatalf("add %s: %d %s", email, code, raw)
		}
		return code
	}
	add("m1", "next2@example.test", oldToken)
	add("m2", "pending2@example.test", oldToken)
	next := ps.activate("next2@example.test")
	nextToken, nextJTI, _ := ps.holderToken(id, next) // signed in to the portal as a member

	if code, _, raw := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p1", `{"revision":2,"account_holder_user_id":"`+next.ID+`"}`); code != http.StatusOK {
		t.Fatalf("holder change: %d %s", code, raw)
	}
	assertRevoked(t, ps.db, oldJTI, true, "the old holder's portal token")
	assertRevoked(t, ps.db, nextJTI, true, "the new holder's portal token from before the change")
	if code := add("m3", "late2@example.test", nextToken); code != http.StatusForbidden {
		t.Fatalf("the new holder's earlier portal token wrote: %d", code)
	}
	if code := add("m4", "late2@example.test", oldToken); code != http.StatusForbidden {
		t.Fatalf("the old holder's portal token wrote: %d", code)
	}
	fresh, _, _ := ps.holderToken(id, next)
	if code := add("m5", "late2@example.test", fresh); code != http.StatusCreated {
		t.Fatalf("the new holder's next sign-in: %d", code)
	}

	// A pending member made holder keeps their activation link and finishes the hand-over.
	pending, err := ps.db.GetUserByEmail("pending2@example.test")
	if err != nil || pending == nil || !pending.Pending {
		t.Fatalf("pending member: %+v %v", pending, err)
	}
	if code, _, raw := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p2", `{"revision":3,"account_holder_user_id":"`+pending.ID+`"}`); code != http.StatusOK {
		t.Fatalf("holder change to a pending member: %d %s", code, raw)
	}
	taker := ps.activate("pending2@example.test")
	token, _, _ := ps.holderToken(id, taker)
	if code := add("m6", "after2@example.test", token); code != http.StatusCreated {
		t.Fatalf("the activated new holder: %d", code)
	}
}
