package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
)

// An invited member has no separate recovery contact: the verified email they sign in with
// gets the ordinary reset link. Everybody gets the same answer, and nobody waits for the
// account's work.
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
	release := make(chan struct{})
	ps.srv.onboarding.mailSource = func() (*mail.Settings, error) {
		<-release
		return &mail.Settings{Host: "127.0.0.1", Port: 1, From: "id@example.test", Security: "starttls"}, nil
	}
	resets := func() int {
		return count(t, ps, `SELECT COUNT(*) FROM account_tokens WHERE kind='reset'`)
	}
	ask := func(address, kind, contact string) {
		t.Helper()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- anonPostFrom(t, ps.srv, "192.0.2.80", "/api/auth/recovery/start", map[string]string{"address": address, "kind": kind, "contact": contact})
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
	ask("Member@example.test", "email", "member@example.test")
	close(release)
	ps.srv.onboarding.background.Wait()
	if n := resets(); n != 1 {
		t.Fatalf("%d reset links for the member, want 1", n)
	}
	for _, c := range [][3]string{
		{"member@example.test", "email", "somebody@else.example.org"}, // not the member's own
		{"member@example.test", "sms", "+1 202 555 0143"},
		{"waiting@example.test", "email", "waiting@example.test"},
		{"nobody@example.test", "email", "nobody@example.test"},
	} {
		ask(c[0], c[1], c[2])
		ps.srv.onboarding.background.Wait()
		if n := resets(); n != 1 {
			t.Fatalf("%v: %d reset links, want still 1", c, n)
		}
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
