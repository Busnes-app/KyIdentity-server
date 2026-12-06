package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func assertHostedOrgBlocksGrant(t *testing.T, ps *platformSuite, org, address string, cookies []*http.Cookie) {
	t.Helper()
	holder, err := ps.db.GetUserByEmail(address)
	if err != nil || holder == nil || holder.EmailVerifiedAt != nil {
		t.Fatal("expected a passkey holder without email verification", err)
	}
	db, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id='portal'`, org); err != nil {
		t.Fatal(err)
	}
	var sessionID string
	for _, c := range cookies {
		if c.Name == "kyidentity_session" {
			sess, err := ps.db.GetSessionByTokenHash(crypto.HashSHA256(c.Value), time.Hour)
			if err != nil || sess == nil {
				t.Fatal("missing live passkey session", err)
			}
			sessionID = sess.ID
		}
	}
	const redirect = "https://billing.example.test/cb"
	code, err := ps.srv.oauthEngine.CreateAuthorizationCode("portal", sessionID, redirect, "openid", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := ps.srv.oauthEngine.ExchangeAuthorizationCode(code, "portal", "portal-secret", redirect, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if err != nil {
		t.Fatal(err)
	}
	status, out, _ := ps.callHolder(ps.token(store.ScopeKyPostOrgBlocks), "POST", "/platform/v1/orgs/"+org+"/kypost/org-blocks-grant", "", "", tokens.AccessToken)
	if grant, _ := out["grant"].(string); status != 201 || grant == "" {
		t.Fatalf("verified passkey holder could not obtain grant: %d", status)
	}
}

func TestHostedHolderPasskeySignupAndLogin(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.noMail = true
	const address = "trial@mail.example.test"
	grant, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	body := orgBody("trial", address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"passkey_grant_hash":%q`, address, crypto.HashSHA256(grant)))
	if status, _, output := ps.call(ps.billing, "POST", "/platform/v1/orgs", "wrong-route", body); status != http.StatusBadRequest {
		t.Fatalf("ordinary create: %d %s", status, output)
	}
	var orgID string
	for range 2 {
		if status, org, output := ps.call(ps.billing, "POST", "/platform/v1/orgs/passkey", "trial", body); status != http.StatusCreated {
			t.Fatalf("passkey create: %d %s", status, output)
		} else {
			orgID, _ = org["id"].(string)
		}
	}
	deadline := time.Now().Add(30 * 24 * time.Hour).Unix()
	expire := "/platform/v1/orgs/" + orgID + "/expire-hosted"
	if status, _, output := ps.call(ps.billing, "POST", expire, "abandon-live-grant", fmt.Sprintf(`{"revision":2,"delete_after":%d}`, deadline)); status != http.StatusConflict {
		t.Fatalf("expired an ongoing enrolment: %d %s", status, output)
	}
	if ps.mailsTo(address) != 0 {
		t.Fatal("signup delivered an activation email")
	}
	const route = "/api/auth/hosted-passkey/"
	a := newTestAuthenticator(t, "Y3JlZC1ob3N0ZWQ")
	if rec := anonPost(t, ps.srv, route+"enroll/begin", map[string]string{"grant": crypto.HashSHA256(grant)}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("grant digest authenticated: %d %s", rec.Code, rec.Body)
	}
	rec := anonPost(t, ps.srv, route+"enroll/begin", map[string]string{"grant": grant})
	var started beginRegistrationResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &started) != nil || started.Username != address {
		t.Fatalf("registration begin: %d %s", rec.Code, rec.Body)
	}
	register := map[string]string{
		"grant": grant, "credentialId": a.credID, "attestationObject": a.attestationObject(t, started.RPID, 0x41|0x04),
		"clientDataJSON": b64(a.clientData(t, "webauthn.create", started.Challenge, ps.srv.cfg.Origin)),
	}
	if rec := anonPost(t, ps.srv, route+"enroll/finish", register); rec.Code != http.StatusOK {
		t.Fatalf("registration finish: %d %s", rec.Code, rec.Body)
	}
	if rec := anonPost(t, ps.srv, route+"enroll/finish", register); rec.Code != http.StatusUnauthorized {
		t.Fatalf("registration replay: %d %s", rec.Code, rec.Body)
	}
	rec = anonPost(t, ps.srv, route+"login/begin", map[string]string{"address": address})
	var login beginLoginResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &login) != nil {
		t.Fatalf("login begin: %d %s", rec.Code, rec.Body)
	}
	a.signCount++
	data := a.authData(login.RPID, 0x01|0x04)
	client := a.clientData(t, "webauthn.get", login.Challenge, ps.srv.cfg.Origin)
	assertion := map[string]string{
		"address": address, "userHandle": started.UserHandle, "credentialId": a.credID,
		"authenticatorData": b64(data), "clientDataJSON": b64(client), "signature": a.sign(t, data, client),
	}
	rec = anonPost(t, ps.srv, route+"login/finish", assertion)
	if rec.Code != http.StatusOK {
		t.Fatalf("login finish: %d %s", rec.Code, rec.Body)
	}
	assertFactorEvidence(t, ps.db, rec, "webauthn")
	assertHostedOrgBlocksGrant(t, ps, orgID, address, rec.Result().Cookies())
	step := httptest.NewRequest(http.MethodPost, "/api/auth/step-up", strings.NewReader(`{"method":"webauthn","operation":"POST /api/user/passkeys/register/finish"}`))
	for _, cookie := range rec.Result().Cookies() {
		step.AddCookie(cookie)
		if cookie.Name == "kyidentity_csrf" {
			step.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	challenge := httptest.NewRecorder()
	ps.srv.httpServer.Handler.ServeHTTP(challenge, step)
	if challenge.Code != http.StatusOK || !strings.Contains(challenge.Body.String(), `"kind":"challenge"`) {
		t.Fatalf("passkey step-up: %d %s", challenge.Code, challenge.Body)
	}
	if rec := anonPost(t, ps.srv, route+"login/finish", assertion); rec.Code != http.StatusUnauthorized {
		t.Fatalf("login replay: %d %s", rec.Code, rec.Body)
	}
	_, created, _ := ps.call(ps.billing, "GET", "/platform/v1/orgs/"+orgID, "", "")
	startedAt, ok := created["hosted_holder_activated_at"].(float64)
	if !ok {
		t.Fatal("activation time missing from the org")
	}
	if status, _, output := ps.call(ps.billing, "POST", expire, "expire", fmt.Sprintf(`{"revision":2,"activated_at":%d,"delete_after":%d}`, int64(startedAt), deadline)); status != http.StatusOK {
		t.Fatalf("expire: %d %s", status, output)
	}
	resume := "/platform/v1/orgs/" + orgID + "/resume-hosted"
	if status, _, output := ps.call(ps.billing, "POST", resume, "wrong-deadline", fmt.Sprintf(`{"revision":3,"delete_after":%d}`, deadline+1)); status != http.StatusConflict {
		t.Fatalf("resume with wrong deadline: %d %s", status, output)
	}
	if status, _, output := ps.call(ps.billing, "POST", resume, "right-deadline", fmt.Sprintf(`{"revision":3,"delete_after":%d}`, deadline)); status != http.StatusOK {
		t.Fatalf("resume: %d %s", status, output)
	}
}
