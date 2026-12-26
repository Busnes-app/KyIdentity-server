package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const addressNoticeText = "The person who manages your organization's account can see this email address."

// lastMail is the newest mail to addr.
func (ps *platformSuite) lastMail(addr string) string {
	ps.t.Helper()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := len(ps.mail) - 1; i >= 0; i-- {
		if ps.mail[i].to == addr {
			return ps.mail[i].body
		}
	}
	ps.t.Fatalf("no mail to %s", addr)
	return ""
}

func wantNotice(t *testing.T, what, body string, want bool) {
	t.Helper()
	if !strings.Contains(body, "/activate?token=") {
		t.Fatalf("%s: not an activation mail: %q", what, body)
	}
	if got := strings.Count(body, addressNoticeText); (got == 1) != want || got > 1 {
		t.Errorf("%s: address notice %d times, want it %v: %q", what, got, want, body)
	}
}

// An invited member learns that the account holder can see the address, first invite and
// resend alike; the account holder's own mails say nothing of it.
func TestMemberInviteNamesWhoSeesTheAddress(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	org := ps.create("in", "holder-in@example.test")["id"].(string)
	wantNotice(t, "the holder's first mail", ps.lastMail("holder-in@example.test"), false)
	ps.holderToken(org, ps.activate("holder-in@example.test"))
	base := "/platform/v1/orgs/" + org + "/members"
	code, out, raw := ps.call(ps.portal, "POST", base, "a", `{"email":"kid-in@example.test","name":"Kid"}`)
	if code != http.StatusCreated {
		t.Fatalf("add: %d %s", code, raw)
	}
	wantNotice(t, "the first invite", ps.lastMail("kid-in@example.test"), true)
	kid := out["user_id"].(string)
	resend := func(key string, mails int) {
		t.Helper()
		if code, _, raw := ps.call(ps.portal, "POST", base+"/"+kid+"/resend-invite", key, ""); code != http.StatusOK {
			t.Fatalf("resend %s: %d %s", key, code, raw)
		}
		if n := ps.mailsTo("kid-in@example.test"); n != mails {
			t.Fatalf("resend %s: %d mails, want %d", key, n, mails)
		}
	}
	resend("r1", 2)
	wantNotice(t, "the resent invite", ps.lastMail("kid-in@example.test"), true)

	// Made account holder while still pending, they ask for a new link themselves: a holder's mail.
	bodies := captureOnboardingMail(t, ps.srv)
	if code, _, raw := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+org, "p", `{"revision":2,"account_holder_user_id":"`+kid+`"}`); code != http.StatusOK {
		t.Fatalf("holder change: %d %s", code, raw)
	}
	if res := anonPost(t, ps.srv, "/api/auth/activation/resend", map[string]string{"email": "kid-in@example.test"}); res.Code != http.StatusOK {
		t.Fatalf("self-service resend: %d %s", res.Code, res.Body)
	}
	wantNotice(t, "the account holder's own resend", sentBody(t, bodies), false)
}

// captureOnboardingMail delivers the onboarding handler's mails to the returned channel.
func captureOnboardingMail(t *testing.T, srv *Server) <-chan string {
	t.Helper()
	bodies := make(chan string, 8)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			To []struct {
				Variables map[string]string `json:"variables"`
			} `json:"to"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.To) != 1 {
			t.Error("invalid mail submission")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		bodies <- body.To[0].Variables["ky_text"]
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"operationId":%q}`, emailOperationForTest)
	}))
	t.Cleanup(fake.Close)
	target, _ := url.Parse(fake.URL)
	sender, err := mail.NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", twilioFake{target: target})
	if err != nil {
		t.Fatal(err)
	}
	srv.onboarding.mailSource = mail.RuntimeSource(nil, nil, true, "", sender)
	return bodies
}

// sentBody waits for the next mail: the self-service resend sends after its answer.
func sentBody(t *testing.T, bodies <-chan string) string {
	t.Helper()
	select {
	case b := <-bodies:
		return b
	case <-time.After(10 * time.Second):
		t.Fatal("no mail was sent")
		return ""
	}
}

// Staff can send a customer's member the activation link too; it carries the same sentence.
func TestStaffActivationMailAddressNotice(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgsWithMail(t, "")
	bodies := captureOnboardingMail(t, srv)
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), time.Now().UTC().Add(time.Hour))
	invite := func(name string) string {
		t.Helper()
		res := staffCall(t, srv, http.MethodPost, "/api/admin/users", admin, customer.String(), `{"username":"`+name+`","displayName":"N","email":"`+name+`@example.test","role":"user"}`)
		var out struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil || out.User.ID == "" {
			t.Fatalf("create %s: %d %s", name, res.Code, res.Body)
		}
		return out.User.ID
	}
	send := func(id, kind string) string {
		t.Helper()
		if res := staffCall(t, srv, http.MethodPost, "/api/admin/users/"+id+"/"+kind+"-link", admin, customer.String(), `{}`); res.Code != http.StatusOK {
			t.Fatalf("%s link: %d %s", kind, res.Code, res.Body)
		}
		return sentBody(t, bodies)
	}
	member, holder := invite("member"), invite("holder")
	if err := store.SetAccountHolderForTest(db, customer, holder); err != nil {
		t.Fatal(err)
	}
	wantNotice(t, "a member", send(member, "activation"), true)
	wantNotice(t, "a member again", send(member, "activation"), true)
	wantNotice(t, "the pending account holder", send(holder, "activation"), false)
	if body := send(newOrgUser(t, db, customer, "user").ID, "reset"); strings.Contains(body, addressNoticeText) {
		t.Errorf("a reset mail has the notice: %q", body)
	}
}

// A self-hosted server has no account holder, so its mail stays as it was.
func TestSelfHostedActivationMailHasNoAddressNotice(t *testing.T) {
	t.Parallel()
	srv, db, admin, _, cleanup := covAdmin(t)
	defer cleanup()
	bodies := captureOnboardingMail(t, srv)
	pending := covUserWith(t, db, "user", func(u *store.User) { u.Pending, u.Status, u.PasswordHash = true, "disabled", "" })
	if res := adminRequest(t, srv, "POST", "/api/admin/users/"+pending.ID+"/activation-link", admin, `{"send":true}`); res.Code != http.StatusOK {
		t.Fatalf("activation link: %d %s", res.Code, res.Body)
	}
	wantNotice(t, "a self-hosted invite", sentBody(t, bodies), false)
}
