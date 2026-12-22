package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A sign-in reads the account with its proof and starts its session (or second-factor
// step) a moment later. A promotion landing in between ends the account's sessions; the
// sign-in must not then start one with the new rights from the older proof. It answers
// sign_in_again, and the next sign-in works. Not parallel: it sets a package hook.
func TestSignInRacingAnAuthorityChange(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	actor := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	promote := func(t *testing.T, u *store.User) {
		t.Helper()
		if rr := adminRequest(t, srv, "PUT", "/api/admin/users/"+u.ID, actor, `{"role":"admin"}`); rr.Code != http.StatusOK {
			t.Errorf("promotion: %d %s", rr.Code, rr.Body.String())
		}
	}
	// promoteDuringSignIn promotes u once, between the sign-in's read and its write.
	promoteDuringSignIn := func(t *testing.T, u *store.User) {
		fired := false
		beforeSignInWrite = func(id string) {
			if id == u.ID && !fired {
				fired = true
				promote(t, u)
			}
		}
		t.Cleanup(func() { beforeSignInWrite = func(string) {} })
	}
	signInAgain := func(t *testing.T, rr *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"error":"sign_in_again"`) || sessionCookie(rr) != nil {
			t.Fatalf("%s: %d %s", what, rr.Code, rr.Body.String())
		}
	}
	sessions := func(t *testing.T, u *store.User) int {
		t.Helper()
		list, err := db.DefaultOrg().ListUserSessions(u.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	signsInAsAdmin := func(t *testing.T, rr *httptest.ResponseRecorder) {
		t.Helper()
		fresh := sessionCookie(rr)
		if rr.Code != http.StatusOK || fresh == nil {
			t.Fatalf("the next sign-in: %d %s", rr.Code, rr.Body.String())
		}
		if rr := call(t, srv, fresh.Value, "GET", "/api/admin/users"); rr.Code != http.StatusOK {
			t.Fatalf("the next session lacks the new rights: %d", rr.Code)
		}
	}

	t.Run("password", func(t *testing.T) {
		u := newUser(t, db, "user")
		promoteDuringSignIn(t, u)
		signInAgain(t, login(t, srv, u.Username, "correct-horse-battery"), "password sign-in across a promotion")
		if n := sessions(t, u); n != 0 {
			t.Fatalf("%d sessions after the refused sign-in", n)
		}
		signsInAsAdmin(t, login(t, srv, u.Username, "correct-horse-battery"))
	})

	t.Run("passkey", func(t *testing.T) {
		u := newUser(t, db, "user")
		key := newTestAuthenticator(t, "cmFjZS1wYXNza2V5")
		enrolPasskey(t, db, u.ID, key)
		token := passwordLogin(t, srv, u.Username, "correct-horse-battery")
		promoteDuringSignIn(t, u)
		signInAgain(t, anonPost(t, srv, "/api/auth/mfa/webauthn/verify", assertionFields(t, srv, token, key, true)), "passkey step across a promotion")
		if n := sessions(t, u); n != 0 {
			t.Fatalf("%d sessions after the refused passkey step", n)
		}
	})

	t.Run("mfa step", func(t *testing.T) {
		u := newUser(t, db, "user")
		secret, _, err := srv.mfaEngine.GenerateTOTPSecret(u.Username, "test")
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.mfaEngine.SaveUserTOTP(u.ID, secret, nil); err != nil {
			t.Fatal(err)
		}
		// Between the password check and the second-factor token: no token.
		promoteDuringSignIn(t, u)
		signInAgain(t, login(t, srv, u.Username, "correct-horse-battery"), "password step across a promotion")

		// A token issued before a change is spent by it: the code finishes nothing.
		beforeSignInWrite = func(string) {}
		token := passwordLogin(t, srv, u.Username, "correct-horse-battery")
		if rr := adminRequest(t, srv, "PUT", "/api/admin/users/"+u.ID, actor, `{"role":"user"}`); rr.Code != http.StatusOK {
			t.Fatalf("demotion: %d %s", rr.Code, rr.Body.String())
		}
		rr := anonPost(t, srv, "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": token, "code": testTOTPCode(t, secret)})
		if rr.Code != http.StatusUnauthorized || sessionCookie(rr) != nil {
			t.Fatalf("a second factor after the change: %d %s", rr.Code, rr.Body.String())
		}
		if n := sessions(t, u); n != 0 {
			t.Fatalf("%d sessions after the spent step", n)
		}
	})
}

// Device codes and refresh tokens hang on the browser session that approved them, which a
// promotion ends: an approval given before it redeems nothing, and a refresh token minted
// before it refreshes nothing.
func TestAuthorityChangeEndsWorkstationGrants(t *testing.T) {
	t.Parallel()
	f, done := newWSFixture(t)
	defer done()
	promote := func(u *store.User) {
		t.Helper()
		if rr := adminRequest(t, f.srv, "PUT", "/api/admin/users/"+u.ID, f.admin, `{"role":"admin"}`); rr.Code != http.StatusOK {
			t.Fatalf("promotion: %d %s", rr.Code, rr.Body.String())
		}
	}

	u, cookie := f.assignedUser()
	device, userCode := f.start()
	if rr := f.decide(cookie, userCode, true); rr.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rr.Code, rr.Body.String())
	}
	promote(u)
	if status, body := f.poll(f.clientID, device); status == http.StatusOK || body["error"] != "access_denied" {
		t.Fatalf("an approval given before the promotion: %d %v", status, body)
	}
	if n := f.workstationSessions(u.ID); n != 0 {
		t.Fatalf("%d workstation sessions after the promotion", n)
	}

	v, cookie := f.assignedUser()
	refresh, _ := f.login(cookie)["refresh_token"].(string)
	if refresh == "" {
		t.Fatal("no refresh token")
	}
	promote(v)
	if status, body := f.refresh(refresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a refresh token minted before the promotion: %d %v", status, body)
	}
}
