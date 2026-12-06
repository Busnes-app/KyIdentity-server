package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A sign-in proof is for the credential the account held at start. A password reset or change
// between start and finish ends it: the old password must not get a session that outlives
// the new one.
func TestProofForAReplacedPasswordDoesNotSignIn(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	registerFixturePassword(t, srv, u.ID, "the-old-password")
	var handle string
	ke3, err := testOpaque.Login([]byte("the-old-password"), func(ke1 []byte) ([]byte, error) {
		w := anonPost(t, srv, "/api/auth/opaque/login/start", map[string]string{"username": u.Username, "ke1": opaqueB64.EncodeToString(ke1)})
		var out struct{ Handle, KE2 string }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("start: %d %s", w.Code, w.Body.String())
		}
		handle = out.Handle
		// The password changes while this sign-in is between its two requests.
		registerFixturePassword(t, srv, u.ID, "the-new-password")
		return opaqueB64.DecodeString(out.KE2)
	})
	if err != nil {
		t.Fatalf("the old password did not open its envelope: %v", err)
	}
	w := anonPost(t, srv, "/api/auth/opaque/login/finish", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3)})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a proof for the replaced password signed in: %d %s", w.Code, w.Body.String())
	}
	if w := login(t, srv, u.Username, "the-new-password"); w.Code != http.StatusOK {
		t.Fatalf("the new password: %d %s", w.Code, w.Body.String())
	}
}

// password/start answers under the next credential's OPRF key, never the live record's:
// otherwise a session could evaluate the sign-in key for every guess without the lockout.
func TestRegistrationIsNoOracleForTheCurrentPassword(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	registerFixturePassword(t, srv, u.ID, "correct-horse-battery")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	current, err := db.CredentialVersion(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = testOpaque.Register([]byte("a-guess-at-it"), func(req []byte) ([]byte, error) {
		w := adminRequestNoStepUp(t, srv, http.MethodPost, "/api/user/password/start", cookie, `{"registrationRequest":"`+opaqueB64.EncodeToString(req)+`"}`)
		var out struct{ RegistrationResponse string }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("password/start: %d %s", w.Code, w.Body.String())
		}
		got, _ := opaqueB64.DecodeString(out.RegistrationResponse)
		live, _ := srv.opaque.RegistrationResponse(store.OpaqueCredentialID(u.ID, current), req)
		next, _ := srv.opaque.RegistrationResponse(store.OpaqueCredentialID(u.ID, current+1), req)
		if bytes.Equal(got, live) || !bytes.Equal(got, next) {
			t.Fatal("password/start answered under the live record's key")
		}
		return got, nil
	})
}

// Two registrations racing for one account: the one that finishes second gets 409
// credential_changed instead of replacing the record under a key it was not started for.
func TestRacingRegistrationsCannotStrandTheAccount(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	registerFixturePassword(t, srv, u.ID, "correct-horse-battery")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	first := changePasswordBody(t, srv, cookie, "first-new-password")
	second := changePasswordBody(t, srv, cookie, "second-new-password")
	if w := adminRequest(t, srv, http.MethodPost, "/api/user/password", cookie, first); w.Code != http.StatusOK {
		t.Fatalf("first: %d %s", w.Code, w.Body.String())
	}
	if w := adminRequest(t, srv, http.MethodPost, "/api/user/password", cookie, second); w.Code != http.StatusConflict {
		t.Fatalf("second, started before the first finished: %d %s", w.Code, w.Body.String())
	}
	if w := login(t, srv, u.Username, "first-new-password"); w.Code != http.StatusOK {
		t.Fatalf("the winning password: %d %s", w.Code, w.Body.String())
	}
}

// A password step-up proof is for the operation named at its start: it cannot finish a
// step-up for another operation, which may carry other rules.
func TestStepUpProofIsBoundToItsOperation(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	registerFixturePassword(t, f.srv, f.user.ID, f.pass)
	var handle string
	ke3, err := testOpaque.Login([]byte(f.pass), func(ke1 []byte) ([]byte, error) {
		w := f.post(t, "/api/auth/step-up/start", map[string]string{"ke1": opaqueB64.EncodeToString(ke1), "operation": "POST /api/user/recovery-codes"}, "")
		var out struct{ Handle, KE2 string }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("start: %d %s", w.Code, w.Body.String())
		}
		handle = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if err != nil {
		t.Fatal(err)
	}
	w := f.post(t, "/api/auth/step-up", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3), "operation": "DELETE /api/user/account"}, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a proof for one operation granted another: %d %s", w.Code, w.Body.String())
	}
}

// Changing a password replaces one the account holds; it never gives a first password to
// an account without one, such as a hosted passkey-only account (whose step-up is a passkey
// alone) or one whose legacy hash was wiped. A link sets a first password.
func TestPasswordChangeNeedsAPassword(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE users SET password_hash='' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, u, time.Now().Add(time.Hour))
	var context string
	record, err := testOpaque.Register([]byte("a-first-password-1"), func(req []byte) ([]byte, error) {
		w := adminRequestNoStepUp(t, srv, http.MethodPost, "/api/user/password/start", cookie, `{"registrationRequest":"`+opaqueB64.EncodeToString(req)+`"}`)
		if w.Code != http.StatusConflict || !bytes.Contains(w.Body.Bytes(), []byte("no_password")) {
			t.Errorf("password/start without a password: %d %s", w.Code, w.Body)
		}
		ctx, err := registrationContext(srv.cfg.EncryptionKey, u.ID, 1)
		context = ctx
		if err != nil {
			return nil, err
		}
		return srv.opaque.RegistrationResponse(store.OpaqueCredentialID(u.ID, 1), req)
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"registrationRecord": opaqueB64.EncodeToString(record), "registrationContext": context})
	if w := adminRequest(t, srv, http.MethodPost, "/api/user/password", cookie, string(body)); w.Code != http.StatusConflict || !bytes.Contains(w.Body.Bytes(), []byte("no_password")) {
		t.Errorf("password change without a password: %d %s", w.Code, w.Body)
	}
	// The store refuses it too, whatever a handler decides.
	sess := &store.Session{ID: "no-password-session", UserID: u.ID, SessionTokenHash: "no-password-hash", ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	if err := db.Org(u.Org()).ChangePassword(u.ID, sess.ID, 1, 1, record, nil); err != store.ErrNotFound {
		t.Errorf("store change without a password: %v", err)
	}
	if got, _, _ := db.OpaqueRecord(u.ID); got != nil {
		t.Fatal("an account without a password got one through the change route")
	}
	// A hosted passkey-only account's step-up is a passkey alone: never for a password change.
	if _, err := raw.Exec(`UPDATE users SET hosted_passkey=TRUE WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	stepUp := func(op string) *httptest.ResponseRecorder {
		return adminRequestNoStepUp(t, srv, http.MethodPost, "/api/auth/step-up", cookie, `{"method":"webauthn","operation":"`+op+`"}`)
	}
	if w := stepUp("POST /api/user/password"); w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte("invalid_request")) {
		t.Errorf("passkey step-up for a password change: %d %s", w.Code, w.Body)
	}
	if w := stepUp("POST /api/user/passkeys/register/finish"); bytes.Contains(w.Body.Bytes(), []byte("invalid_request")) {
		t.Errorf("passkey step-up for another operation refused as malformed: %d %s", w.Code, w.Body)
	}
}

// A step-up handle opened before the account locked must not fund a second-factor guess
// after it: RequestStepUp checks the lockout itself, as it did before OPAQUE.
func TestStepUpFinishHonoursALaterLockout(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	secret := enrolTOTP(t, f)
	upgradeFixturePassword(t, f.srv, f.user.Username, f.pass)
	const op = "DELETE /api/user/passkeys/x"
	var handle string
	ke3, err := testOpaque.Login([]byte(f.pass), func(ke1 []byte) ([]byte, error) {
		w := f.post(t, "/api/auth/step-up/start", map[string]string{"ke1": opaqueB64.EncodeToString(ke1), "operation": op}, "")
		var out struct{ Handle, KE2 string }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("step-up/start: %d %s", w.Code, w.Body)
		}
		handle = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if err != nil {
		t.Fatal(err)
	}
	recordFailures(t, f, store.MaxFailedLogins) // wrong second factors lock the account everywhere
	w := f.post(t, "/api/auth/step-up", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3), "method": "totp", "code": testTOTPCode(t, secret), "operation": op}, "")
	if w.Code != http.StatusTooManyRequests || bytes.Contains(w.Body.Bytes(), []byte("stepUpToken")) {
		t.Fatalf("a pre-lock handle after the lockout: %d %s", w.Code, w.Body)
	}
}

// The last attempt the lockout allows still succeeds with the right password: its own
// reservation at start must not lock it out at finish.
func TestStepUpLastAllowedAttemptSucceeds(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	upgradeFixturePassword(t, f.srv, f.user.Username, f.pass)
	for range store.MaxFailedLogins - 1 {
		if _, err := f.store.RecordFailedLogin(f.user.ID, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	w := f.post(t, "/api/auth/step-up", map[string]string{"password": f.pass, "operation": "DELETE /api/user/passkeys/x"}, "")
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("stepUpToken")) {
		t.Fatalf("the last allowed step-up: %d %s", w.Code, w.Body)
	}
}

// On 3a alone, an account that still holds only a password hash from before OPAQUE can't
// sign in (it gets the fake record), and its way back is a reset link: the new password is
// registered over OPAQUE and signs in. No fixture shortcut installs a record here.
func TestLegacyOnlyAccountRecoversThroughAReset(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	u := newUser(t, db, "user") // an Argon2id hash only, as an earlier release left it
	signIn := func(password string) int {
		var handle string
		ke3, err := testOpaque.Login([]byte(password), func(ke1 []byte) ([]byte, error) {
			w := anonPost(t, srv, "/api/auth/opaque/login/start", map[string]string{"username": u.Username, "ke1": opaqueB64.EncodeToString(ke1)})
			var out struct{ Handle, KE2 string }
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatalf("login/start: %d %s", w.Code, w.Body)
			}
			handle = out.Handle
			return opaqueB64.DecodeString(out.KE2)
		})
		if err != nil {
			ke3 = make([]byte, 64) // the envelope did not open: finish fails as a wrong password
		}
		return anonPost(t, srv, "/api/auth/opaque/login/finish", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3)}).Code
	}
	if code := signIn("correct-horse-battery"); code != http.StatusUnauthorized {
		t.Fatalf("a hash-only account signed in on 3a: %d", code)
	}
	issued := adminRequest(t, srv, http.MethodPost, "/api/admin/users/"+u.ID+"/reset-link", admin, "{}")
	if issued.Code != http.StatusOK {
		t.Fatalf("reset link: %d %s", issued.Code, issued.Body)
	}
	if w := redeemLink(t, srv, "reset", tokenFromLink(t, issued.Body.Bytes()), "a-new-password-12"); w.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if got, _ := db.DefaultOrg().GetUserByID(u.ID); got.PasswordHash != "" {
		t.Fatal("the old hash survived the reset")
	}
	if code := signIn("a-new-password-12"); code != http.StatusOK {
		t.Fatalf("the reset password does not sign in: %d", code)
	}
	if code := signIn("correct-horse-battery"); code != http.StatusUnauthorized {
		t.Fatalf("the old password still signs in: %d", code)
	}
}
