package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// An invited member has no separate recovery contact: the verified email they sign in with
// gets the ordinary reset link, under the same caps and by the same queue as everybody else's.
// Everybody gets the same answer, and nobody waits for the account's work.
func TestRecoveryStartMailsAnInvitedMember(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	ps.noMail = false
	org := ps.create("invited", "holder-invited@example.test")["id"].(string)
	ps.holderToken(org, ps.activate("holder-invited@example.test"))
	add := func(email string) {
		t.Helper()
		if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", email, `{"email":"`+email+`","name":"Member"}`); code != http.StatusCreated {
			t.Fatalf("add %s: %d %s", email, code, raw)
		}
	}
	add("member@example.test")
	ps.activate("member@example.test")
	add("waiting@example.test") // never activated
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := rawDB(t, ps).Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	release := make(chan struct{})
	send := ps.srv.recoveryMail
	ps.srv.recoveryMail = func() (func(to, subject, body string) error, error) {
		<-release
		return send()
	}
	already := ps.mailsTo("member@example.test")
	mails := func() int { return ps.mailsTo("member@example.test") - already }
	resets := func() int {
		return count(t, ps, `SELECT COUNT(*) FROM account_tokens WHERE kind='reset' AND expires_at>?`, time.Now().UTC())
	}
	asked := 0
	ask := func(address, kind, contact string) {
		t.Helper()
		asked++
		ip := fmt.Sprintf("192.0.2.%d", 80+asked) // the caps of one source are not the subject
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- anonPostFrom(t, ps.srv, ip, "/api/auth/recovery/start", map[string]string{"address": address, "kind": kind, "contact": contact})
		}()
		select {
		case w := <-done:
			if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != recoveryStartAnswer {
				t.Fatalf("%s: %d %s", address, w.Code, w.Body)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the answer waited for the account's work", address)
		}
	}
	member := func() {
		t.Helper()
		ask("Member@example.test", "email", "member@example.test")
		ps.srv.onboarding.background.Wait()
	}
	ask("Member@example.test", "email", "member@example.test")
	close(release)
	ps.srv.onboarding.background.Wait()
	if resets() != 1 || mails() != 1 {
		t.Fatalf("%d reset links, %d messages for the member, want 1", resets(), mails())
	}
	body := waitMessage(t, ps, nil, "member@example.test")
	already--
	if !strings.Contains(body, "within 15 minutes") || !strings.Contains(body, recoveryDataCopy) {
		t.Fatalf("the message: %s", body)
	}
	_, token, _ := strings.Cut(body, "/reset?token=")
	token = strings.Fields(token)[0]
	if n := count(t, ps, `SELECT COUNT(*) FROM account_tokens WHERE kind='reset' AND expires_at>?`, time.Now().UTC().Add(recoveryLinkTTL)); n != 0 {
		t.Fatal("the link lives longer than the page says")
	}
	member() // within a minute: the first link stays the live one
	if resets() != 1 || mails() != 1 {
		t.Fatalf("a second request within a minute: %d links, %d messages", resets(), mails())
	}

	cooldown(t, ps)
	refused := func(name, address, kind, contact string) {
		t.Helper()
		before := count(t, ps, `SELECT COUNT(*) FROM account_tokens WHERE kind='reset'`)
		ask(address, kind, contact)
		ps.srv.onboarding.background.Wait()
		if n := count(t, ps, `SELECT COUNT(*) FROM account_tokens WHERE kind='reset'`); n != before || mails() != 1 {
			t.Fatalf("%s: %d new links, %d messages", name, n-before, mails())
		}
	}
	refused("not the member's own", "member@example.test", "email", "somebody@else.example.org")
	refused("a text", "member@example.test", "sms", "+1 202 555 0143")
	refused("never activated", "waiting@example.test", "email", "waiting@example.test")
	refused("nobody", "nobody@example.test", "email", "nobody@example.test")
	exec(`UPDATE orgs SET status='suspended',status_reason='abuse' WHERE id=?`, org)
	refused("an organisation blocked for abuse", "member@example.test", "email", "member@example.test")
	exec(`UPDATE orgs SET status='active',status_reason='' WHERE id=?`, org)
	exec(`UPDATE users SET email_verified_at=NULL WHERE email='member@example.test'`)
	refused("an unproved address", "member@example.test", "email", "member@example.test")
	exec(`UPDATE users SET email_verified_at=? WHERE email='member@example.test'`, time.Now().UTC())

	// Three messages a day, like every other contact. A plan that ended for non-payment is one
	// more reason to sign in, for the export.
	for want := 2; want <= 4; want++ {
		if want == 2 {
			exec(`UPDATE orgs SET status='suspended',status_reason='payment' WHERE id=?`, org)
		}
		cooldown(t, ps)
		member()
		exec(`UPDATE orgs SET status='active',status_reason='' WHERE id=?`, org)
		if got := min(want, 3); mails() != got {
			t.Fatalf("request %d: %d messages, want %d", want, mails(), got)
		}
	}
	if w := redeemLink(t, ps.srv, "reset", token, "another long phrase"); w.Code == http.StatusOK {
		t.Fatal("a replaced link still works")
	}
	_, token, _ = strings.Cut(waitMessage(t, ps, nil, "member@example.test"), "/reset?token=")
	if w := redeemLink(t, ps.srv, "reset", strings.Fields(token)[0], "another long phrase"); w.Code != http.StatusOK {
		t.Fatalf("the newest link: %d %s", w.Code, w.Body)
	}
}

// Requests for one name beyond its shared window need a proof of the largest size, whatever
// the name: this way in has the brake the self-hosted form has.
func TestRecoveryStartHasTheBrakePerName(t *testing.T) {
	f := newPoWFixture(t, func(c *config.Config) { c.Tenancy = "multi" })
	for _, name := range []string{f.user.Email, "nobody@example.test"} {
		proofs := make([]string, 2)
		for i := range proofs {
			proofs[i] = powProof(t, f.srv, "198.51.100.40", "forgot", name)
		}
		post := func(i int) *httptest.ResponseRecorder {
			return powPostFrom(t, f.srv, "198.51.100.40", "/api/auth/recovery/start", map[string]string{"address": strings.ToUpper(name), "kind": "email", "contact": name}, proofs[i])
		}
		if w := post(0); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		for range forgotTargetBurst {
			f.srv.middleware.allowRateLimit(forgotTargetKey(name), forgotTargetBurst, forgotTargetRate)
		}
		if w := post(1); !isPoWRequired(w) {
			t.Fatalf("%s past its window: %d %s", name, w.Code, w.Body)
		}
	}
	f.srv.onboarding.background.Wait()
}

// A passkey ceremony begun for an unknown address writes one row, as for a known one, and
// no account's.
func TestPasskeyBeginWritesForEveryAddress(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	for _, path := range []string{"/api/auth/recovery/passkey/begin", "/api/auth/hosted-passkey/login/begin"} {
		decoys := func() int { return count(t, ps, `SELECT COUNT(*) FROM login_decoys WHERE source='passkey'`) }
		before := decoys()
		w := anonPostFrom(t, ps.srv, "192.0.2.81", path, map[string]string{"address": "nobody@example.test"})
		var options beginLoginResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &options) != nil || len(options.Challenge) != 43 || len(options.AllowCredentials) != 0 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if n := decoys() - before; n != 1 {
			t.Errorf("%s wrote %d rows for an unknown address", path, n)
		}
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM webauthn_challenges`); n != 0 {
		t.Errorf("%d challenges of an account", n)
	}
}

// Stopping waits for a reset that was answered and is still being worked on.
func TestWaitResets(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	srv.onboarding.background.Add(1)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if srv.WaitResets(ended) {
		t.Fatal("did not wait for the work")
	}
	srv.onboarding.background.Done()
	if !srv.WaitResets(t.Context()) {
		t.Fatal("still waiting after the work")
	}
}

// The reset page takes the link's token from the address: it is never cached and names no
// referrer. Its options are the server's, the same for everybody; without tenancy neither exists.
func TestRecoveryPageAndOptions(t *testing.T) {
	get := func(srv *Server, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	ps, _ := newGuidedSuite(t)
	if w := get(ps.srv, "/recover"); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "text/html") ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("the page: %d %v", w.Code, w.Header())
	}
	var options struct {
		SMS, Voice bool
		Countries  []string
	}
	if w := get(ps.srv, "/api/auth/recovery/options"); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &options) != nil ||
		!options.SMS || options.Voice || len(options.Countries) != 1 || options.Countries[0] != "US" {
		t.Errorf("options: %d %s", w.Code, w.Body)
	}
	ps.srv.sms = nil
	if w := get(ps.srv, "/api/auth/recovery/options"); !strings.Contains(w.Body.String(), `"sms":false`) {
		t.Errorf("options without texts: %s", w.Body)
	}
	single, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	for _, path := range []string{"/recover", "/api/auth/recovery/options"} {
		if w := get(single, path); w.Code != http.StatusNotFound {
			t.Errorf("%s on a server for one organisation: %d", path, w.Code)
		}
	}
}
