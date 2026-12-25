package api

import (
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An org billing creates requires a second factor with no grace, whatever its plan (owner,
// 10 Dec 2026): the suite's family org included.
func TestPlatformOrgRequiresTwoStep(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.create("mfa1", "mfa1@example.test")
	u, err := ps.db.GetUserByEmail("mfa1@example.test")
	if err != nil || u == nil {
		t.Fatal(err)
	}
	p, err := ps.db.Org(u.Org()).OrgEnrollmentPolicies()
	if err != nil || len(p) != 1 || !p[0].Required || p[0].GraceSeconds != 0 {
		t.Fatalf("org policy: %+v %v", p, err)
	}
}

// H4: billing moving the account holder mails the previous holder, who is a member like any other
// from now on: the mail names the new holder as colleagues know them, not by the sign-in address.
func TestPlatformHolderChangeMailsTheOldHolder(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	id := ps.create("hc1", "old@example.test")["id"].(string)
	ps.holderToken(id, ps.activate("old@example.test"))
	code, out, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members", "m1", `{"email":"new@example.test","name":"New"}`)
	if code != 201 {
		t.Fatalf("add member: %d %s", code, raw)
	}
	code, _, raw = ps.call(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members", "m2", `{"email":"third@example.test","name":"Third","mailbox_address":"third@mail.example.test"}`)
	if code != 201 {
		t.Fatalf("add member: %d %s", code, raw)
	}
	next := ps.activate("new@example.test")
	before := ps.mailsTo("old@example.test")
	code, _, raw = ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p1", `{"revision":2,"account_holder_user_id":"`+next.ID+`"}`)
	if code != 200 {
		t.Fatalf("patch: %d %s %v", code, raw, out)
	}
	if ps.mailsTo("old@example.test") != before+1 {
		t.Fatal("the previous holder was not told")
	}
	ps.mu.Lock()
	last := ps.mail[len(ps.mail)-1]
	ps.mu.Unlock()
	if last.to != "old@example.test" || !strings.Contains(last.body, "New was made the account holder in your place") || strings.Contains(last.body, "new@") {
		t.Fatalf("notice: %+v", last)
	}
	// A replay sends nothing again.
	if code, _, _ := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p1", `{"revision":2,"account_holder_user_id":"`+next.ID+`"}`); code != 200 || ps.mailsTo("old@example.test") != before+1 {
		t.Fatal("a replay mailed again")
	}
	// A new holder with a mailbox address is named by that.
	third := ps.activate("third@example.test")
	if code, _, raw = ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p2", `{"revision":3,"account_holder_user_id":"`+third.ID+`"}`); code != 200 {
		t.Fatalf("patch: %d %s", code, raw)
	}
	ps.mu.Lock()
	last = ps.mail[len(ps.mail)-1]
	ps.mu.Unlock()
	if last.to != "new@example.test" || !strings.Contains(last.body, "third@mail.example.test was made the account holder in your place") || strings.Contains(last.body, "third@example.test") {
		t.Fatalf("notice: %+v", last)
	}
	// One with neither a mailbox address nor a name isn't named at all.
	if _, err := ps.db.Org(next.Org()).EditUser(next.ID, nil, func(u *store.User) (bool, error) { u.DisplayName = ""; return false, nil }); err != nil {
		t.Fatal(err)
	}
	if code, _, raw = ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p3", `{"revision":4,"account_holder_user_id":"`+next.ID+`"}`); code != 200 {
		t.Fatalf("patch: %d %s", code, raw)
	}
	ps.mu.Lock()
	last = ps.mail[len(ps.mail)-1]
	ps.mu.Unlock()
	if last.to != "third@example.test" || !strings.Contains(last.body, "changed: another member was made the account holder in your place") || strings.Contains(last.body, "new@") {
		t.Fatalf("notice: %+v", last)
	}
}
