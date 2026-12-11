package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// staffInvite creates a pending member of the customer org as staff and asks for the
// activation link, returning the link request's answer.
func staffInvite(t *testing.T, srv *Server, db *store.Store, customer, staff store.OrgID, email string) *httpAnswer {
	t.Helper()
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), time.Now().Add(time.Hour))
	rr := staffCall(t, srv, http.MethodPost, "/api/admin/users", admin, customer.String(), `{"username":"inv-`+strings.ReplaceAll(strings.Split(email, "@")[0], ".", "")+`","email":"`+email+`"}`)
	var created struct{ User store.User }
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &created) != nil {
		t.Fatalf("create %s: %d %s", email, rr.Code, rr.Body)
	}
	link := staffCall(t, srv, http.MethodPost, "/api/admin/users/"+created.User.ID+"/activation-link", admin, customer.String(), `{}`)
	return &httpAnswer{link.Code, link.Header().Get(activationURLHeader), link.Body.String()}
}

type httpAnswer struct {
	code         int
	header, body string
}

// sinkOrgs builds the server from a config with ActivationSink on, so the tests cross the
// config-to-handler wiring in routes.
func sinkOrgs(t *testing.T) (*Server, *store.Store, store.OrgID, store.OrgID) {
	t.Helper()
	return staffCredentialOrgsWithMail(t, "", func(c *config.Config) { c.ActivationSink = true })
}

// With the sink on, a staff invite to a .test address answers the link in the header, mails
// nothing (the relay is unreachable, so any send would fail) and the link activates.
func TestStaffInviteSink(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := sinkOrgs(t)
	a := staffInvite(t, srv, db, customer, staff, "load.one@load.test")
	prefix := srv.cfg.IssuerURL + "/activate?token="
	if a.code != http.StatusOK || !strings.HasPrefix(a.header, prefix) || strings.Contains(a.body, "token=") || !strings.Contains(a.body, `"delivery":"sink"`) {
		t.Fatalf("sink invite: %d %q %s", a.code, a.header, a.body)
	}
	if rr := redeemLink(t, srv, "activation", strings.TrimPrefix(a.header, prefix), "correct-horse-battery"); rr.Code != http.StatusOK {
		t.Fatalf("the sunk link does not activate: %d", rr.Code)
	}
	// A real address and a lookalike domain are still mailed: unconfigured mail refuses.
	for _, email := range []string{"owner@example.org", "a@test.example.org"} {
		if a := staffInvite(t, srv, db, customer, staff, email); a.code != http.StatusBadRequest || a.header != "" || !strings.Contains(a.body, "mail_not_configured") {
			t.Fatalf("%s was not mailed: %d %q %s", email, a.code, a.header, a.body)
		}
	}
}

// A server whose config has no sink (every production build: config refuses the setting
// outside staging and e2e) mails a .test address as before and exposes no link.
func TestStaffInviteSinkOffMails(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	if srv.cfg.ActivationSink || srv.onboarding.activationSink {
		t.Fatal("the sink is on by default")
	}
	if a := staffInvite(t, srv, db, customer, staff, "load.two@load.test"); a.code != http.StatusBadRequest || a.header != "" || !strings.Contains(a.body, "mail_not_configured") {
		t.Fatalf("sink off: %d %q %s", a.code, a.header, a.body)
	}
}

// The sink never answers a reset link.
func TestStaffResetIgnoresSink(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := sinkOrgs(t)
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), time.Now().Add(time.Hour))
	member := newOrgUser(t, db, customer, "user")
	rr := staffCall(t, srv, http.MethodPost, "/api/admin/users/"+member.ID+"/reset-link", admin, customer.String(), `{}`)
	if rr.Code != http.StatusBadRequest || rr.Header().Get(activationURLHeader) != "" {
		t.Fatalf("reset: %d %s", rr.Code, rr.Body)
	}
}

// Inviting into an org with no free seat is a 409 seat_limit, not a 500.
func TestAdminCreateUserNoFreeSeat(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	customer, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	staff, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), time.Now().Add(time.Hour))
	newOrgUser(t, db, customer, "user")
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE orgs SET max_seats=1 WHERE id=?`, customer.String()); err != nil {
		t.Fatal(err)
	}
	rr := staffCall(t, srv, http.MethodPost, "/api/admin/users", admin, customer.String(), `{"username":"extra","email":"extra@example.org"}`)
	body := covRefused(t, rr, http.StatusConflict, "seat_limit")
	if body["error_description"] == "" {
		t.Fatal("no message")
	}
}

// The address is re-read in the issuing transaction: a SCIM change to a real address after
// the handler's read gets no sink token, only the mail path (unconfigured here, so refused).
func TestStaffInviteSinkRaceRealAddress(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := sinkOrgs(t)
	admin := newOrgUser(t, db, staff, "admin")
	stale := newOrgUser(t, db, customer, "user")
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE users SET pending=TRUE, email='load.race@load.test' WHERE id=?`, stale.ID); err != nil {
		t.Fatal(err)
	}
	stale.Email, stale.Pending = "load.race@load.test", true // what the handler read
	if _, err := raw.Exec(`UPDATE users SET email='owner@example.org' WHERE id=?`, stale.ID); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	out, err := srv.onboarding.issue(req, admin, stale, "activation", true)
	if !errors.Is(err, errMailNotConfigured) || out != nil {
		t.Fatalf("a token for a real address came back: %v %v", out, err)
	}
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM account_tokens WHERE user_id=?`, stale.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("tokens written: %d %v", n, err)
	}
}
