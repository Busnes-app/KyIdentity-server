package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestForgotRechecksTheLookupAddressBeforeIssuing(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	// mailSource runs after the initial user/admission lookup, before issuance.
	srv.onboarding.mailSource = func() (*mail.Settings, error) {
		if _, err := db.Org(u.Org()).EditUser(u.ID, nil, func(next *store.User) (bool, error) {
			next.Email = "changed@example.test"
			return false, nil
		}); err != nil {
			return nil, err
		}
		return &mail.Settings{Host: "127.0.0.1", Port: 1, From: "id@example.test", Security: "tls"}, nil
	}
	got := anonPost(t, srv, "/api/auth/password/forgot", map[string]string{"identifier": u.Username})
	if got.Code != http.StatusOK {
		t.Fatalf("forgot: %d %s", got.Code, got.Body)
	}
	srv.onboarding.background.Wait()
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var tokens int
	if err := raw.QueryRow(`SELECT count(*) FROM account_tokens WHERE user_id=?`, u.ID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 || countAudit(t, db, "auth.password_reset_delivery") != 0 || countAudit(t, db, "auth.password_reset_requested") != 0 {
		t.Fatal("stale lookup issued or attempted to send a reset")
	}
}

func TestForgotSendsOnlyTheTransactionRecipient(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	if _, err := db.Org(u.Org()).EditUser(u.ID, nil, func(next *store.User) (bool, error) {
		next.Email = "Mixed+Tag@Example.TEST"
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	verifyEmail(t, srv, u)
	recipients := make(chan string, 1)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			To []struct {
				Address string `json:"address"`
			} `json:"to"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.To) != 1 {
			t.Error("invalid mail submission")
			w.WriteHeader(400)
			return
		}
		recipients <- body.To[0].Address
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
	got := anonPost(t, srv, "/api/auth/password/forgot", map[string]string{"identifier": u.Username})
	if got.Code != http.StatusOK {
		t.Fatalf("forgot: %d %s", got.Code, got.Body)
	}
	srv.onboarding.background.Wait()
	select {
	case recipient := <-recipients:
		if recipient != "Mixed+Tag@example.test" {
			t.Fatalf("sent to stale/noncanonical address %q", recipient)
		}
	default:
		t.Fatal("normal reset was not sent")
	}
}
