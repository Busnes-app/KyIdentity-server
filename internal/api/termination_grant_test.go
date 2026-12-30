package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const terminationRequestPath = "/api/auth/termination/request"

func newTerminationGrantSuite(t *testing.T) *platformSuite {
	t.Helper()
	return newPlatformSuiteWithMail(t, "", func(c *config.Config) {
		c.TerminationGrantsEnabled = true
	})
}

func TestTerminationGrantRequestLimitAndAudit(t *testing.T) {
	t.Parallel()
	ps := newTerminationGrantSuite(t)
	ps.create("request", "holder-request@example.test")
	var body string
	for i, email := range []string{"nobody@example.test", "holder-request@example.test", "", "a@example.test", "b@example.test", "c@example.test"} {
		rec := anonPostFrom(t, ps.srv, "192.0.2.8", terminationRequestPath, map[string]string{"email": email})
		switch i {
		case 0:
			body = rec.Body.String()
			if rec.Code != 200 || body != "{\"success\":true}\n" || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("generic response: %d %s", rec.Code, body)
			}
		case 2:
			if rec.Code != 400 {
				t.Fatalf("empty address: %d %s", rec.Code, rec.Body)
			}
		case 5:
			if rec.Code != 429 {
				t.Fatalf("per-IP limit: %d %s", rec.Code, rec.Body)
			}
		default:
			if rec.Code != 200 || rec.Body.String() != body {
				t.Fatalf("response for %s: %d %s", email, rec.Code, rec.Body)
			}
		}
	}
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n, denied int
	if err := raw.QueryRow(`SELECT COUNT(*),COUNT(CASE WHEN outcome='denied' THEN 1 END) FROM audit_events WHERE action='account.termination_grant_requested' AND org_id IS NULL`).Scan(&n, &denied); err != nil || n != 6 || denied != 2 {
		t.Fatalf("request audits: %d total, %d denied, %v", n, denied, err)
	}
	req := httptest.NewRequest("POST", terminationRequestPath, strings.NewReader(`{"email":"a@example.test"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	ps.srv.httpServer.Handler.ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("no CSRF token: %d %s", rr.Code, rr.Body)
	}
}

func TestTerminationGrantSingleTenantIsUnchanged(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	if rr := anonPost(t, srv, terminationRequestPath, map[string]string{"email": "a@example.test"}); rr.Code != 404 {
		t.Fatalf("single tenant: %d %s", rr.Code, rr.Body)
	}
}

func TestSuspendedTerminationGrantOnlyDeletesOnce(t *testing.T) {
	t.Parallel()
	ps := newTerminationGrantSuite(t)
	const holderEmail = "holder-grant@example.test"
	org := ps.create("grant", holderEmail)["id"].(string)
	holder := ps.activate(holderEmail)
	ps.holderToken(org, holder)
	base := "/platform/v1/orgs/" + org
	memberEmail := "member-grant@example.test"
	if code, _, body := ps.call(ps.portal, "POST", base+"/members", "add", `{"email":"`+memberEmail+`","name":"Member"}`); code != 201 {
		t.Fatalf("add member: %d %s", code, body)
	}
	other := ps.create("other", "other-grant@example.test")["id"].(string)
	for _, id := range []string{org, other} {
		if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/suspend", "s-"+id, `{"reason":"payment","revision":2}`); code != 200 {
			t.Fatalf("suspend: %d %s", code, body)
		}
	}

	staff, err := store.CreateOrgForTest(ps.db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	admin1, admin2 := newOrgUser(t, ps.db, staff, "admin"), newOrgUser(t, ps.db, staff, "admin")
	newOrgUser(t, ps.db, staff, "user")
	h := NewOnboardingHandler(ps.db, ps.srv.audit, ps.srv.middleware, ps.srv.cfg.IssuerURL, ps.srv.cfg.EncryptionKey)
	h.multiTenant = true
	h.terminationGrantsEnabled = true
	h.portalClient = ps.srv.cfg.PlatformPortalClientID
	mail := make(chan sentMail, 1)
	proceed := make(chan struct{})
	defer func() {
		select {
		case <-proceed:
		default:
			close(proceed)
		}
	}()
	request := h.requestTerminationGrant(func() func(string, string, string, string) error {
		<-proceed
		return func(_, to, subject, body string) error {
			mail <- sentMail{to, subject, body}
			return nil
		}
	})
	res := httptest.NewRecorder()
	request.ServeHTTP(res, httptest.NewRequest("POST", terminationRequestPath, strings.NewReader(`{"email":"  HOLDER-GRANT@example.test "}`)))
	if res.Code != 200 || strings.Contains(res.Body.String(), store.TerminationGrantPrefix) {
		t.Fatalf("request response: %d %s", res.Code, res.Body)
	}
	close(proceed)
	var grant string
	select {
	case m := <-mail:
		if !strings.HasPrefix(m.body, "This code deletes your organisation and its data. This can't be undone. Your own access ends at once. Other members who can still sign in have up to 7 days to take their data out. If there are none, everything is deleted at once. The code cannot sign you in.\r\n\r\nEnter it only in the billing portal ") {
			t.Fatalf("the mail says %q", m.body)
		}
		fields := strings.Fields(m.body)
		grant = fields[len(fields)-1]
		if m.to != holderEmail || !strings.HasPrefix(grant, store.TerminationGrantPrefix) || strings.Contains(m.body, "?token=") {
			t.Fatal("mail did not deliver a purpose-bound code to the sign-in address")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no grant mailed")
	}

	// A grant cannot act as platform authorization, or as the holder proof for member writes.
	for i, op := range []struct{ method, path string }{
		{"POST", "/platform/v1/orgs"}, {"GET", "/platform/v1/orgs"}, {"GET", base}, {"PATCH", base},
		{"POST", base + "/suspend"}, {"POST", base + "/resume"}, {"POST", base + "/schedule-deletion"}, {"DELETE", base},
		{"GET", "/platform/v1/emails/hash/available"}, {"GET", base + "/members"}, {"POST", base + "/terminate"},
	} {
		if i == 8 {
			ps.remote = "203.0.113.42"
		}
		if code, _, _ := ps.callHolder(grant, op.method, op.path, "other-op", "", ""); code != 401 {
			t.Errorf("grant as bearer on %s %s: %d", op.method, op.path, code)
		}
	}
	for _, op := range []struct{ method, path string }{
		{"POST", ""}, {"POST", "/id/resend-invite"}, {"POST", "/id/disable"}, {"POST", "/id/enable"}, {"DELETE", "/id"},
	} {
		if code, out, _ := ps.callHolder(ps.portal, op.method, base+"/members"+op.path, "member-op", "", grant); code != 403 || out["error"] != "holder_token_invalid" {
			t.Errorf("grant on member operation %s %s: %d %v", op.method, op.path, code, out)
		}
	}
	for _, path := range []string{"/api/auth/me", "/api/user/applications", "/oauth/userinfo"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+grant)
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: grant})
		rr := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(rr, req)
		if rr.Code != 401 {
			t.Errorf("grant as sign-in on %s: %d", path, rr.Code)
		}
	}
	for _, kind := range []string{"activation", "reset"} {
		if rr := redeemLink(t, ps.srv, kind, grant, "correct-horse-battery"); rr.Code != 400 {
			t.Errorf("grant as %s link: %d", kind, rr.Code)
		}
	}
	if code, out, _ := ps.callHolder(ps.billing, "POST", "/platform/v1/orgs/"+other+"/terminate", "wrong-org", "", grant); code != 403 || out["error"] != "holder_token_invalid" {
		t.Fatalf("grant for another suspended org: %d %v", code, out)
	}
	if code, out, _ := ps.callHolder(ps.portal, "POST", base+"/terminate", "wrong-scope", "", grant); code != 403 || out["error"] != "insufficient_scope" {
		t.Fatalf("grant with wrong scope: %d %v", code, out)
	}

	type result struct {
		key, body string
		code      int
	}
	results := make(chan result, 2)
	for _, key := range []string{"first", "second"} {
		go func() {
			code, _, body := ps.callHolder(ps.billing, "POST", base+"/terminate", key, "", grant)
			results <- result{key, body, code}
		}()
	}
	win, lose := <-results, <-results
	if win.code != 200 {
		win, lose = lose, win
	}
	if win.code != 200 || !strings.Contains(win.body, `"status":"deleted"`) || lose.code != 403 {
		t.Fatalf("two concurrent redemptions: %d %s and %d %s", win.code, win.body, lose.code, lose.body)
	}
	if code, _, again := ps.callHolder(ps.billing, "POST", base+"/terminate", win.key, "", grant); code != 200 || again != win.body {
		t.Fatalf("same-key receipt: %d %s", code, again)
	}
	if code, _, _ := ps.callHolder(ps.billing, "POST", base+"/terminate", win.key, "", store.TerminationGrantPrefix+strings.Repeat("0", 64)); code == 200 {
		t.Fatal("wrong grant replayed a receipt")
	}
	for _, email := range []string{holderEmail, memberEmail} {
		if u, err := ps.db.GetUserByEmail(email); err != nil || u != nil {
			t.Fatalf("account survived deletion: %s, %v", email, err)
		}
	}
	var deleted int
	for _, event := range ps.events(org) {
		if event["type"] == "org.deleted" {
			deleted++
		}
		if event["type"] == "org.resumed" {
			t.Fatal("termination resumed the org")
		}
	}
	if deleted != 1 {
		t.Fatalf("org.deleted events: %d", deleted)
	}
	if o, err := ps.db.Platform().PlatformOrg(other); err != nil || o.Status != "suspended" {
		t.Fatalf("other org changed: %+v, %v", o, err)
	}

	got := map[string]bool{}
	_, err = ps.db.DeliverAlerts(context.Background(), time.Now().UTC(), func(to, subject, body string) error {
		if strings.Contains(subject, "termination requested") {
			got[to] = true
			if strings.Contains(body, grant) || strings.Contains(body, holderEmail) || !strings.Contains(body, org) {
				t.Error("staff notice must include the org and omit the grant and address")
			}
		}
		return nil
	})
	if err != nil || len(got) != 2 || !got[admin1.Email] || !got[admin2.Email] {
		t.Fatalf("staff notices: %v, %v", got, err)
	}

	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, action := range []string{"account.termination_grant_issued", "platform.org_terminated"} {
		var n int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action=? AND target_id=? AND org_id IS NULL`, action, org).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s audit: %d, %v", action, n, err)
		}
	}
}

func TestTerminationGrantHolderQuota(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	const email = "quota-grant@example.test"
	org := ps.create("quota", email)["id"].(string)
	if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/suspend", "s", `{"reason":"abuse","revision":2}`); code != 200 {
		t.Fatalf("suspend: %d %s", code, body)
	}
	h := NewOnboardingHandler(ps.db, ps.srv.audit, ps.srv.middleware, ps.srv.cfg.IssuerURL, ps.srv.cfg.EncryptionKey)
	h.terminationGrantsEnabled = true
	h.portalClient = ps.srv.cfg.PlatformPortalClientID
	var mailed int
	send := func(_, to, _, _ string) error {
		if to != email {
			t.Errorf("grant went to %s", to)
		}
		mailed++
		return nil
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		if m := h.terminationGrantMail(email, ip, "", send); m != nil {
			_ = m.send()
		}
	}
	if mailed != 3 {
		t.Fatalf("grant mail across four IPs: %d, want 3", mailed)
	}
}

func TestTerminationGrantDisabledByDefault(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	const email = "disabled-grant@example.test"
	org := ps.create("disabled", email)["id"].(string)
	ps.activate(email)
	if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/suspend", "s", `{"reason":"payment","revision":2}`); code != 200 {
		t.Fatalf("suspend: %d %s", code, body)
	}
	if rr := anonPost(t, ps.srv, terminationRequestPath, map[string]string{"email": email}); rr.Code != http.StatusNotFound {
		t.Fatalf("termination request while disabled: got %d %s, want 404", rr.Code, rr.Body.String())
	}
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var grants, alerts int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM termination_grants WHERE org_id=?`, org).Scan(&grants); err != nil || grants != 0 {
		t.Fatalf("termination_grants rows: %d, %v", grants, err)
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM alerts WHERE rule='termination_grant_issued'`).Scan(&alerts); err != nil || alerts != 0 {
		t.Fatalf("termination_grant_issued alerts: %d, %v", alerts, err)
	}
	// Even if a kyt_ grant exists in storage, /terminate refuses it while disabled.
	g, err := ps.db.Platform().IssueTerminationGrant(email, "", "", func(string) bool { return true })
	if err != nil || g == nil {
		t.Fatalf("seed grant: %v %v", g, err)
	}
	if code, out, _ := ps.callHolder(ps.billing, "POST", "/platform/v1/orgs/"+org+"/terminate", "disabled-redeem", "", g.Raw); code != http.StatusForbidden || out["error"] != "holder_token_invalid" {
		t.Fatalf("redeem kyt_ grant while disabled: got %d %v, want 403 holder_token_invalid", code, out)
	}
	if o, err := ps.db.Platform().PlatformOrg(org); err != nil || o.Status != "suspended" {
		t.Fatalf("org after disabled redemption refusal: %+v %v", o, err)
	}
}

func TestTerminationGrantRefusedWithoutRedemptionPath(t *testing.T) {
	t.Parallel()
	t.Run("no portal client", func(t *testing.T) {
		t.Parallel()
		ps := newPlatformSuiteWithMail(t, "", func(c *config.Config) {
			c.TerminationGrantsEnabled = true
			c.PlatformPortalClientID = ""
		})
		const email = "noportal-grant@example.test"
		org := ps.create("noportal", email)["id"].(string)
		if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/suspend", "s", `{"reason":"payment","revision":2}`); code != 200 {
			t.Fatalf("suspend: %d %s", code, body)
		}
		if rr := anonPost(t, ps.srv, terminationRequestPath, map[string]string{"email": email}); rr.Code != http.StatusNotFound {
			t.Fatalf("without portal client: got %d %s, want 404", rr.Code, rr.Body.String())
		}
	})
	t.Run("no active orgs:delete platform token", func(t *testing.T) {
		t.Parallel()
		ps := newTerminationGrantSuite(t)
		const email = "notoken-grant@example.test"
		org := ps.create("notoken", email)["id"].(string)
		if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/suspend", "s", `{"reason":"payment","revision":2}`); code != 200 {
			t.Fatalf("suspend: %d %s", code, body)
		}
		tokens, err := ps.db.Platform().ListPlatformTokens()
		if err != nil {
			t.Fatal(err)
		}
		for _, tok := range tokens {
			if tok.Has(store.ScopeOrgsDelete) {
				if err := ps.db.Platform().RevokePlatformToken(tok.ID, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, _, err := ps.db.Platform().CreatePlatformToken("write-only", []string{store.ScopeOrgsRead, store.ScopeOrgsWrite}, time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		if rr := anonPost(t, ps.srv, terminationRequestPath, map[string]string{"email": email}); rr.Code != http.StatusNotFound {
			t.Fatalf("without active orgs:delete token: got %d %s, want 404", rr.Code, rr.Body.String())
		}
		raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		var grants int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM termination_grants WHERE org_id=?`, org).Scan(&grants); err != nil || grants != 0 {
			t.Fatalf("termination_grants rows: %d, %v", grants, err)
		}
	})
}

// The code goes out the way every other mail of the server does: hosted, the database holds
// no mail settings.
func TestTerminationCodeUsesTheServersMail(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	if srv.onboarding.loadTerminationMailer() != nil {
		t.Fatal("a mailer without any mail settings")
	}
	sent := make(chan string, 1)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent <- string(body)
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"operationId":%q}`, emailOperationForTest)
	}))
	defer fake.Close()
	target, _ := url.Parse(fake.URL)
	sender, err := mail.NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", twilioFake{target: target})
	if err != nil {
		t.Fatal(err)
	}
	srv.onboarding.mailSource = mail.RuntimeSource(nil, nil, true, "", sender)
	if err := srv.onboarding.loadTerminationMailer()("", "holder@example.test", "Code", "code-1"); err != nil {
		t.Fatal(err)
	}
	if body := <-sent; !strings.Contains(body, "holder@example.test") || !strings.Contains(body, "code-1") {
		t.Fatalf("sent %s", body)
	}
}
