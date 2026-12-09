package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// sinkCall is one platform write that also returns the activation-link header.
func sinkCall(ps *platformSuite, token, path, key, body string) (int, string) {
	ps.t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", key)
	org, _, _ := strings.Cut(strings.TrimPrefix(path, "/platform/v1/orgs/"), "/")
	if h := ps.holders[org]; h != "" {
		req.Header.Set("KyIdentity-Holder-Token", h)
	}
	rr := httptest.NewRecorder()
	ps.h.ServeHTTP(rr, req)
	return rr.Code, rr.Header().Get(activationURLHeader)
}

// With the sink on, a .test recipient's link comes back on the answer and is never
// mailed; every other recipient is mailed as before and gets no header.
func TestActivationSink(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuiteWithMail(t, "", func(c *config.Config) { c.ActivationSink = true })

	code, link := sinkCall(ps, ps.billing, "/platform/v1/orgs", "o1", orgBody("s1", "Load1@Load.TEST", 1, ""))
	if code != http.StatusCreated || !strings.HasPrefix(link, ps.srv.cfg.IssuerURL+"/activate?token=") {
		t.Fatalf("org create: %d %q", code, link)
	}
	if rr := redeemLink(t, ps.srv, "activation", strings.TrimPrefix(link, ps.srv.cfg.IssuerURL+"/activate?token="), "correct-horse-battery"); rr.Code != 200 {
		t.Fatalf("the returned link does not activate: %d", rr.Code)
	}
	if n := len(ps.mail); n != 0 {
		t.Fatalf("captured mail reached the sender: %d", n)
	}
	// A replay answers without the link.
	if code, link := sinkCall(ps, ps.billing, "/platform/v1/orgs", "o1", orgBody("s1", "Load1@Load.TEST", 1, "")); code != http.StatusCreated || link != "" {
		t.Fatalf("replay: %d %q", code, link)
	}
	// A real address is mailed and gets no link.
	if code, link := sinkCall(ps, ps.billing, "/platform/v1/orgs", "o2", orgBody("s2", "owner@example.org", 1, "")); code != http.StatusCreated || link != "" {
		t.Fatalf("real address: %d %q", code, link)
	}
	if ps.mailsTo("owner@example.org") != 1 {
		t.Fatal("a real address was not mailed")
	}
	// A lookalike domain is not the namespace.
	if code, link := sinkCall(ps, ps.billing, "/platform/v1/orgs", "o3", orgBody("s3", "a@test.example.org", 1, "")); code != http.StatusCreated || link != "" {
		t.Fatalf("lookalike: %d %q", code, link)
	}
	if ps.mailsTo("a@test.example.org") != 1 {
		t.Fatal("a lookalike was not mailed")
	}
	// The audit trail records the capture.
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='platform.activation_link_captured'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("capture audit rows: %d, %v", n, err)
	}
}

// Off by default: the same .test recipient is mailed and no header appears.
func TestActivationSinkOffMailsEveryone(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	if code, link := sinkCall(ps, ps.billing, "/platform/v1/orgs", "o1", orgBody("s1", "load@load.test", 1, "")); code != http.StatusCreated || link != "" || ps.mailsTo("load@load.test") != 1 {
		t.Fatalf("sink off: %d %q, %d mails", code, link, ps.mailsTo("load@load.test"))
	}
}

// Member add and resend-invite carry the link for a sink recipient too.
func TestActivationSinkMembers(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuiteWithMail(t, "", func(c *config.Config) { c.ActivationSink = true })
	org := ps.create("m1", "holder@example.org")
	holder := ps.activate("holder@example.org")
	id := org["id"].(string)
	ps.holderToken(id, holder)
	base := "/platform/v1/orgs/" + id + "/members"
	code, link := sinkCall(ps, ps.portal, base, "a1", `{"email":"kid@load.test","name":"Kid"}`)
	if code != http.StatusCreated || link == "" || ps.mailsTo("kid@load.test") != 0 {
		t.Fatalf("add: %d %q, %d mails", code, link, ps.mailsTo("kid@load.test"))
	}
	_, kidOut, _ := ps.call(ps.portal, "GET", base, "", "")
	var kid string
	for _, m := range kidOut["members"].([]any) {
		if m.(map[string]any)["email"] == "kid@load.test" {
			kid = m.(map[string]any)["user_id"].(string)
		}
	}
	code, again := sinkCall(ps, ps.portal, base+"/"+kid+"/resend-invite", "r1", "")
	if code != http.StatusOK || again == "" || again == link || ps.mailsTo("kid@load.test") != 0 {
		t.Fatalf("resend: %d %q", code, again)
	}
	if code, link := sinkCall(ps, ps.portal, base, "a2", `{"email":"real@example.org","name":"Real"}`); code != http.StatusCreated || link != "" || ps.mailsTo("real@example.org") != 1 {
		t.Fatalf("real member: %d %q", code, link)
	}
}
