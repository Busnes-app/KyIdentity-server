package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A sign-in proof is for the credential the account held at start. A password reset or change
// between start and finish ends it: the old password must not get a session that outlives
// the new one.
func TestProofForAReplacedPasswordDoesNotSignIn(t *testing.T) {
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
