package api

import (
	"encoding/base64"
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
	if err != nil || holder == nil || holder.EmailVerifiedAt == nil {
		t.Fatal("expected an allocated suite-primary address to be verified", err)
	}
	db, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id='portal'`, org); err != nil {
		t.Fatal(err)
	}
	// The code below asks for email, so the client must allow it, as /oauth/authorize requires.
	if _, err := db.Exec(`UPDATE oauth_clients SET allowed_scopes_json='["openid","email"]' WHERE id='portal'`); err != nil {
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
	code, err := ps.srv.oauthEngine.CreateAuthorizationCode("portal", sessionID, redirect, "openid email", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := ps.srv.oauthEngine.ExchangeAuthorizationCode(code, "portal", "portal-secret", redirect, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if err != nil {
		t.Fatal(err)
	}
	// Inspect the genuinely minted ID token; this exercises the wire claim the Vault
	// relying party receives, not a profile flag patched by a test.
	parts := strings.Split(tokens.IDToken, ".")
	if len(parts) != 3 {
		t.Fatal("missing ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Email != address || !claims.Verified {
		t.Fatal("allocated suite primary is not verified in OIDC claim", err)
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
	offered := func() bool {
		rec := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route+"enabled", nil))
		var answer struct{ Success, InUse bool }
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || !answer.Success {
			t.Fatalf("hosted passkeys: %d %s", rec.Code, rec.Body)
		}
		return answer.InUse
	}
	if offered() {
		t.Fatal("sign-in by passkey alone offered before an account has it")
	}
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
	if !offered() {
		t.Fatal("sign-in by passkey alone not offered to the account that has just got it")
	}
	// Another server learns of it within seconds, and one that can't read offers the button.
	var other passkeyOnlyCache
	at := time.Now()
	other.set(false, at)
	m := &MiddlewareManager{store: ps.db, now: func() time.Time { return at }}
	if other.inUse(m) {
		t.Fatal("a fresh answer was read again")
	}
	at = at.Add(6 * time.Second)
	if !other.inUse(m) {
		t.Fatal("a no was kept for longer than seconds")
	}
	_, closed, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	closed.Close()
	if !new(passkeyOnlyCache).inUse(&MiddlewareManager{store: closed, now: time.Now}) {
		t.Fatal("a failed read hid the button")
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
	// One ceremony proves both steps, which is what oauth.passkeyOnly keys on.
	if e := assertFactorEvidence(t, ps.db, rec, "webauthn"); !e.FactorAuthenticatedAt.Equal(*e.PrimaryAuthenticatedAt) {
		t.Fatalf("passkey-only sign-in recorded two times: %+v", e.AuthenticationEvidence)
	}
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
	// After a restore billing names the present generation, as in every other resume.
	if err := ps.db.SetSetting(store.RestoreGenerationSetting, "now"); err != nil {
		t.Fatal(err)
	}
	for key, generation := range map[string]string{"no-generation": "", "old-generation": `,"restore_generation":"old"`} {
		if status, _, output := ps.call(ps.billing, "POST", resume, key, fmt.Sprintf(`{"revision":3,"delete_after":%d%s}`, deadline, generation)); status != http.StatusConflict || !strings.Contains(output, "restore_reconciliation_required") {
			t.Fatalf("resume with %s: %d %s", key, status, output)
		}
	}
	if status, _, output := ps.call(ps.billing, "POST", resume, "right-deadline", fmt.Sprintf(`{"revision":3,"delete_after":%d,"restore_generation":"now"}`, deadline)); status != http.StatusOK {
		t.Fatalf("resume: %d %s", status, output)
	}
}

func TestExpireHostedHTTPBounds(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.noMail = true

	// 1. Activated passkey org.
	pkAddr := "pk-bounds@mail.example.test"
	pkGrant, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	status, org, output := ps.call(ps.billing, "POST", "/platform/v1/orgs/passkey", "pk-create",
		orgBody("pk-bounds", pkAddr, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"passkey_grant_hash":%q`, pkAddr, crypto.HashSHA256(pkGrant))))
	if status != http.StatusCreated {
		t.Fatalf("passkey create: %d %s", status, output)
	}
	pkOrgID := org["id"].(string)
	const route = "/api/auth/hosted-passkey/"
	a := newTestAuthenticator(t, "Y3JlZC1ob3N0ZWQtYm91bmRz")
	rec := anonPost(t, ps.srv, route+"enroll/begin", map[string]string{"grant": pkGrant})
	var started beginRegistrationResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &started) != nil {
		t.Fatalf("registration begin: %d %s", rec.Code, rec.Body)
	}
	if rec := anonPost(t, ps.srv, route+"enroll/finish", map[string]string{
		"grant": pkGrant, "credentialId": a.credID, "attestationObject": a.attestationObject(t, started.RPID, 0x41|0x04),
		"clientDataJSON": b64(a.clientData(t, "webauthn.create", started.Challenge, ps.srv.cfg.Origin)),
	}); rec.Code != http.StatusOK {
		t.Fatalf("registration finish: %d %s", rec.Code, rec.Body)
	}
	// Backdate activation 2h so a past delete_after (now-1h) is strictly after activation.
	pastActivated := time.Now().UTC().Add(-2 * time.Hour).Unix()
	rawDB, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`UPDATE users SET hosted_passkey_activated_at=? WHERE org_id=?`, pastActivated, pkOrgID); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	pkExpire := "/platform/v1/orgs/" + pkOrgID + "/expire-hosted"
	for _, tc := range []struct {
		key         string
		deleteAfter int64
	}{
		{"pk-past", now.Add(-time.Hour).Unix()},
		{"pk-short", now.Add(7*24*time.Hour - time.Minute).Unix()},
		{"pk-over", now.Add(90*24*time.Hour + time.Minute).Unix()},
	} {
		status, out, body := ps.call(ps.billing, "POST", pkExpire, tc.key, fmt.Sprintf(`{"revision":2,"activated_at":%d,"delete_after":%d}`, pastActivated, tc.deleteAfter))
		if status != http.StatusBadRequest || out["error"] != "invalid_request" {
			t.Fatalf("%s: status=%d body=%s", tc.key, status, body)
		}
	}
	validDeadline := now.Add(7*24*time.Hour + time.Minute).Unix()
	if status, _, body := ps.call(ps.billing, "POST", pkExpire, "pk-ok", fmt.Sprintf(`{"revision":2,"activated_at":%d,"delete_after":%d}`, pastActivated, validDeadline)); status != http.StatusOK {
		t.Fatalf("pk-ok: %d %s", status, body)
	}
	if status, _, body := ps.call(ps.billing, "DELETE", "/platform/v1/orgs/"+pkOrgID, "pk-del-early", ""); status != http.StatusConflict {
		t.Fatalf("pk early delete: %d %s", status, body)
	}

	// 2. Completed guided org.
	gdAddr := "gd-bounds@mail.example.test"
	gdGrant := strings.Repeat("e", 64)
	status, gdOrg, output := ps.call(ps.billing, "POST", "/platform/v1/orgs/onboarding", "gd-create",
		orgBody("gd-bounds", gdAddr, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"onboarding_grant_hash":%q,"onboarding_deadline":%d`, gdAddr, crypto.HashSHA256(gdGrant), now.Add(25*time.Minute).Unix())))
	if status != http.StatusCreated {
		t.Fatalf("guided create: %d %s", status, output)
	}
	gdOrgID := gdOrg["id"].(string)
	w := redeemLink(t, ps.srv, "onboarding_grant", gdGrant, "guided bounds password")
	var setup string
	for _, c := range w.Result().Cookies() {
		if c.Name == guidedCookie {
			setup = c.Value
		}
	}
	if w.Code != http.StatusOK || setup == "" {
		t.Fatalf("guided register: %d %s", w.Code, w.Body)
	}
	if err := completeFixtureGuidedSetup(t.Context(), ps.db, setup); err != nil {
		t.Fatal(err)
	}
	_, completed, _ := ps.call(ps.billing, "GET", "/platform/v1/orgs/"+gdOrgID, "", "")
	completedAt := int64(completed["onboarding_completed_at"].(float64))
	gdExpire := "/platform/v1/orgs/" + gdOrgID + "/expire-hosted"
	for _, tc := range []struct {
		key         string
		deleteAfter int64
	}{
		{"gd-past", now.Add(-time.Hour).Unix()},
		{"gd-soon", now.Add(time.Hour).Unix()},
		{"gd-short", now.Add(7*24*time.Hour - time.Minute).Unix()},
		{"gd-over", now.Add(90*24*time.Hour + time.Minute).Unix()},
	} {
		status, out, body := ps.call(ps.billing, "POST", gdExpire, tc.key, fmt.Sprintf(`{"revision":2,"onboarding_completed_at":%d,"delete_after":%d}`, completedAt, tc.deleteAfter))
		if status != http.StatusBadRequest || out["error"] != "invalid_request" {
			t.Fatalf("%s: status=%d body=%s", tc.key, status, body)
		}
	}
	if status, _, body := ps.call(ps.billing, "POST", gdExpire, "gd-ok", fmt.Sprintf(`{"revision":2,"onboarding_completed_at":%d,"delete_after":%d}`, completedAt, validDeadline)); status != http.StatusOK {
		t.Fatalf("gd-ok: %d %s", status, body)
	}
	if status, _, body := ps.call(ps.billing, "DELETE", "/platform/v1/orgs/"+gdOrgID, "gd-del-early", ""); status != http.StatusConflict {
		t.Fatalf("gd early delete: %d %s", status, body)
	}
}
