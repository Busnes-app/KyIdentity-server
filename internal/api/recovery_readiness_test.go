package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// passkeySession is a session whose sign-in used a passkey, so it is not held to enrolling one.
func passkeySession(t *testing.T, db *store.Store, u *store.User) string {
	t.Helper()
	raw, now := uuid.NewString(), time.Now().UTC()
	if err := db.CreateSession(&store.Session{
		ID: uuid.NewString(), UserID: u.ID, SessionTokenHash: crypto.HashSHA256(raw), IPAddress: "1.2.3.4", UserAgent: "test", ExpiresAt: now.Add(time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "webauthn"},
	}); err != nil {
		t.Fatal(err)
	}
	return raw
}

// passwordlessHolder is a hosted customer who signs in with these passkeys and nothing else.
func passwordlessHolder(t *testing.T, ps *platformSuite, ref string, keys ...*testAuthenticator) (*store.User, string) {
	t.Helper()
	u, err := ps.db.GetUserByUsername(ps.planHolder(ref, "family"))
	if err != nil || u == nil {
		t.Fatal(u, err)
	}
	for _, a := range keys {
		enrolPasskey(t, ps.db, u.ID, a)
	}
	raw := rawDB(t, ps)
	for _, q := range []string{`UPDATE users SET password_hash='',hosted_passkey=TRUE WHERE id=?`, `DELETE FROM opaque_records WHERE user_id=?`} {
		if _, err := raw.Exec(q, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	return u, passkeySession(t, ps.db, u)
}

func passkeyRecord(t *testing.T, ps *platformSuite, userID string, a *testAuthenticator) string {
	t.Helper()
	keys, err := ps.db.ListUserWebAuthnCredentials(userID)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.CredentialID == a.credID {
			return k.ID
		}
	}
	t.Fatalf("no passkey %s", a.credID)
	return ""
}

// provePasskey answers a step-up for operation with this passkey and returns the finish reply.
func provePasskey(t *testing.T, ps *platformSuite, cookie, operation string, a *testAuthenticator) (stepUpReply, *httptest.ResponseRecorder) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"method": "webauthn", "operation": operation})
	begun := readStepUpReply(t, adminRequestNoStepUp(t, ps.srv, "POST", "/api/auth/step-up", cookie, string(body)))
	a.signCount++
	ad := a.authData(begun.Passkey.RPID, 0x01|0x04)
	cdj := a.clientData(t, "webauthn.get", begun.Passkey.Challenge, ps.srv.cfg.Origin)
	body, _ = json.Marshal(map[string]any{"challengeToken": begun.ChallengeToken, "assertion": map[string]string{
		"credentialId": a.credID, "authenticatorData": b64(ad), "clientDataJSON": b64(cdj), "signature": a.sign(t, ad, cdj),
	}})
	return begun, adminRequestNoStepUp(t, ps.srv, "POST", "/api/auth/step-up/finish", cookie, string(body))
}

func audited(t *testing.T, ps *platformSuite, action string) int {
	t.Helper()
	return count(t, ps, `SELECT COUNT(*) FROM audit_events WHERE action=? AND outcome='success'`, action)
}

func meReadiness(t *testing.T, srv *Server, cookie string) (state string, present bool) {
	t.Helper()
	r := adminRequestNoStepUp(t, srv, "GET", "/api/auth/me", cookie, "")
	var me map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &me) != nil {
		t.Fatal("me", r.Code, r.Body.String())
	}
	v, present := me["recoveryReadiness"]
	state, _ = v.(string)
	return state, present
}

// Without a password, a passkey goes only when a different one has just proved itself and two
// ways to sign in are left.
func TestPasswordlessPasskeyDeletion(t *testing.T) {
	t.Parallel()
	ps := planSuite(t)
	first, second, third := newTestAuthenticator(t, "Zmlyc3Qta2V5"), newTestAuthenticator(t, "c2Vjb25kLWtleQ"), newTestAuthenticator(t, "dGhpcmQta2V5")

	u, cookie := passwordlessHolder(t, ps, "one-key", newTestAuthenticator(t, "b25seS1rZXk"))
	keys, err := ps.db.ListUserWebAuthnCredentials(u.ID)
	if err != nil || len(keys) != 1 {
		t.Fatal(keys, err)
	}
	covRefused(t, adminRequestNoStepUp(t, ps.srv, "POST", "/api/auth/step-up", cookie, `{"method":"webauthn","operation":"DELETE /api/user/passkeys/`+keys[0].ID+`"}`), 409, "required_factor")
	if state, _ := meReadiness(t, ps.srv, cookie); state != store.RecoveryPasskeys {
		t.Fatalf("one passkey: %q", state)
	}

	u, cookie = passwordlessHolder(t, ps, "more-keys", first, second)
	if state, _ := meReadiness(t, ps.srv, cookie); state != store.RecoveryReady {
		t.Fatalf("two passkeys: %q", state)
	}
	path := "/api/user/passkeys/" + passkeyRecord(t, ps, u.ID, first)
	remove := func(prover *testAuthenticator) *httptest.ResponseRecorder {
		t.Helper()
		begun, r := provePasskey(t, ps, cookie, "DELETE "+path, prover)
		for _, id := range begun.Passkey.AllowCredentials {
			if id == first.credID {
				t.Fatal("the step-up offers the passkey that is being removed")
			}
		}
		return adminRequestWithStepUp(t, ps.srv, "DELETE", path, cookie, "", readStepUpReply(t, r).StepUpToken)
	}
	covRefused(t, remove(second), 409, "recovery_not_ready")

	enrolPasskey(t, ps.db, u.ID, third)
	covRefused(t, remove(first), 409, "other_passkey_required") // its browser ignored the list
	if n := audited(t, ps, "mfa.passkey_removed"); n != 0 {
		t.Fatalf("refused deletions left %d audit rows", n)
	}
	if r := remove(second); r.Code != 200 {
		t.Fatal("three passkeys, proved by another", r.Code, r.Body.String())
	}
	if n := audited(t, ps, "mfa.passkey_removed"); n != 1 {
		t.Fatalf("%d audit rows for one deletion", n)
	}
	if keys, err := ps.db.ListUserWebAuthnCredentials(u.ID); err != nil || len(keys) != 2 {
		t.Fatal(keys, err)
	}
}

// A hosted customer shows that the codes are saved by typing one. It stays unused.
func TestConfirmRecoveryCodesRoute(t *testing.T) {
	t.Parallel()
	ps := planSuite(t)
	u, err := ps.db.GetUserByUsername(ps.planHolder("codes", "family"))
	if err != nil || u == nil {
		t.Fatal(u, err)
	}
	enrolPasskey(t, ps.db, u.ID, newTestAuthenticator(t, "Y29kZXMta2V5"))
	cookie := passkeySession(t, ps.db, u)
	if state, _ := meReadiness(t, ps.srv, cookie); state != store.RecoveryCodes {
		t.Fatalf("before the codes: %q", state)
	}
	r := adminRequestWithStepUp(t, ps.srv, "POST", "/api/user/recovery-codes", cookie, "", mintStepUp(t, ps.srv, cookie, "POST /api/user/recovery-codes"))
	var made struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &made) != nil || len(made.RecoveryCodes) == 0 {
		t.Fatal("codes", r.Code, r.Body.String())
	}
	confirm := func(code string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"code": code})
		return adminRequestNoStepUp(t, ps.srv, "POST", "/api/user/recovery-codes/confirm", cookie, string(body))
	}
	covRefused(t, confirm(""), 400, "invalid_request")
	covRefused(t, confirm(uuid.NewString()), 400, "invalid_code")
	if state, _ := meReadiness(t, ps.srv, cookie); state != store.RecoveryCodes {
		t.Fatalf("after a wrong code: %q", state)
	}
	if r := confirm(made.RecoveryCodes[0]); r.Code != 200 {
		t.Fatal("confirm", r.Code, r.Body.String())
	}
	if state, _ := meReadiness(t, ps.srv, cookie); state != store.RecoveryReady {
		t.Fatalf("after the confirmation: %q", state)
	}
	if n := audited(t, ps, "mfa.recovery_codes_confirmed"); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL`, u.ID); n != len(made.RecoveryCodes) {
		t.Fatalf("%d of %d codes left", n, len(made.RecoveryCodes))
	}
	limited := false
	for i := 0; i < 12 && !limited; i++ {
		limited = strings.Contains(confirm("wrong-code").Body.String(), "rate_limit_exceeded")
	}
	if !limited {
		t.Fatal("guessing codes is not limited")
	}
}

// Self-hosted: no readiness in /me and no such route.
func TestRecoveryReadinessIsHostedOnly(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	enrolPasskey(t, db, u.ID, newTestAuthenticator(t, "c2VsZi1rZXk"))
	cookie := newSessionFor(t, db, u)
	if state, present := meReadiness(t, srv, cookie); present {
		t.Fatalf("me carries %q", state)
	}
	if r := adminRequestNoStepUp(t, srv, "POST", "/api/user/recovery-codes/confirm", cookie, `{"code":"x"}`); r.Code != 404 {
		t.Fatal(r.Code, r.Body.String())
	}
}
