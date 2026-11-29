package api

import (
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// D14 / M11: an org billing creates requires MFA, with a 14-day grace to enroll.
func TestPlatformOrgRequiresMFAWithGrace(t *testing.T) {
	ps := newPlatformSuite(t)
	ps.create("mfa1", "mfa1@example.test")
	u, err := ps.db.GetUserByEmail("mfa1@example.test")
	if err != nil || u == nil {
		t.Fatal(err)
	}
	p, err := ps.db.Org(u.Org()).OrgEnrollmentPolicies()
	if err != nil || len(p) != 1 || !p[0].Required || p[0].GraceSeconds != int64(store.HostedMFAGrace.Seconds()) {
		t.Fatalf("org policy: %+v %v", p, err)
	}
}

// H4: billing moving the account holder mails the previous holder.
func TestPlatformHolderChangeMailsTheOldHolder(t *testing.T) {
	ps := newPlatformSuite(t)
	id := ps.create("hc1", "old@example.test")["id"].(string)
	ps.holderToken(id, ps.activate("old@example.test"))
	code, out, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members", "m1", `{"email":"new@example.test","name":"New"}`)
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
	if last.to != "old@example.test" || !strings.Contains(last.body, "new@example.test was made the account holder in your place") {
		t.Fatalf("notice: %+v", last)
	}
	// A replay sends nothing again.
	if code, _, _ := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+id, "p1", `{"revision":2,"account_holder_user_id":"`+next.ID+`"}`); code != 200 || ps.mailsTo("old@example.test") != before+1 {
		t.Fatal("a replay mailed again")
	}
}
