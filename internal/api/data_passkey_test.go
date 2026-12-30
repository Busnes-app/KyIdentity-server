package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const (
	registerPath = "/api/user/passkeys/register/finish"
	userPresent  = byte(0x01)
	userVerified = byte(0x01 | 0x04)
)

func withDataPasskeys(c *config.Config) { c.DataPasskeysEnabled = true }

// dataPasskeyBrowser is a member's browser with a keyring on a hosted server. prf is what
// the member's passkeys give this page: the capability it sends is never a device's.
type dataPasskeyBrowser struct {
	*provisionFixture
	prf string
	by  *testAuthenticator // proves step-ups, once the account has a passkey
}

func newDataPasskeyBrowser(t *testing.T, on bool) *dataPasskeyBrowser {
	t.Helper()
	var opts []func(*config.Config)
	if on {
		opts = append(opts, withDataPasskeys)
	}
	p, cleanup := newProvisionFixture(t, "multi", opts...)
	t.Cleanup(cleanup)
	p.initKeyring()
	return &dataPasskeyBrowser{provisionFixture: p, prf: kb64('p', 32)}
}

func (b *dataPasskeyBrowser) exec(q string, args ...any) {
	b.t.Helper()
	raw, err := store.OpenRawForTest(b.f.srv.cfg.DBPath)
	if err != nil {
		b.t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(q, args...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *dataPasskeyBrowser) count(q string, args ...any) (n int) {
	b.t.Helper()
	if err := b.rawScan(q, args, &n); err != nil {
		b.t.Fatal(err)
	}
	return n
}

func (b *dataPasskeyBrowser) want(what string, w *httptest.ResponseRecorder, status int, code string) {
	b.t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), code) {
		b.t.Fatalf("%s: %d %s, want %d %s", what, w.Code, w.Body, status, code)
	}
}

func (b *dataPasskeyBrowser) wrapper(a *testAuthenticator) map[string]any {
	return map[string]any{"id": uuid.NewString(), "kind": "prf", "credential_id": a.credID, "sealed": b.sealed,
		"capability_hash": crypto.HashSHA256(b.prf)}
}

func (b *dataPasskeyBrowser) keyring(a *testAuthenticator) map[string]any {
	return map[string]any{"keyring_version": b.ring, "wrapper": b.wrapper(a)}
}

func (b *dataPasskeyBrowser) assertion(a *testAuthenticator, challenge, rpID string, flags byte) map[string]string {
	b.t.Helper()
	a.signCount++
	data, client := a.authData(rpID, flags), a.clientData(b.t, "webauthn.get", challenge, b.f.srv.cfg.Origin)
	return map[string]string{"credentialId": a.credID, "authenticatorData": b64(data), "clientDataJSON": b64(client), "signature": a.sign(b.t, data, client)}
}

// freshLimits forgets what this server counted: these tests ask for more than people do.
func (b *dataPasskeyBrowser) freshLimits() {
	m := b.f.srv.middleware
	m.rateLimitersMutex.Lock()
	defer m.rateLimitersMutex.Unlock()
	clear(m.rateLimiters)
}

// stepUp proves op with the password and passkey a.
func (b *dataPasskeyBrowser) stepUp(op string, a *testAuthenticator, flags byte) *httptest.ResponseRecorder {
	b.t.Helper()
	b.freshLimits()
	c := readStepUpReply(b.t, b.f.post(b.t, "/api/auth/step-up", map[string]string{"password": b.f.pass, "method": "webauthn", "operation": op}, ""))
	return b.f.post(b.t, "/api/auth/step-up/finish", map[string]any{"challengeToken": c.ChallengeToken,
		"assertion": b.assertion(a, c.Passkey.Challenge, c.Passkey.RPID, flags)}, "")
}

func (b *dataPasskeyBrowser) grant(op string) [2]string {
	b.t.Helper()
	b.freshLimits()
	if b.by == nil {
		return [2]string{StepUpHeader, b.f.grant(b.t, op)}
	}
	return [2]string{StepUpHeader, readStepUpReply(b.t, b.stepUp(op, b.by, userVerified)).StepUpToken}
}

func (b *dataPasskeyBrowser) register(a *testAuthenticator, flags byte, keyring any, headers ...[2]string) *httptest.ResponseRecorder {
	b.t.Helper()
	w := b.do("POST", "/api/user/passkeys/register/begin", map[string]string{"name": "Key"}, b.grant("POST "+registerPath))
	var begun beginRegistrationResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &begun) != nil {
		b.t.Fatalf("register/begin: %d %s", w.Code, w.Body)
	}
	body := map[string]any{"credentialId": a.credID, "attestationObject": a.attestationObject(b.t, begun.RPID, flags|0x40),
		"clientDataJSON": b64(a.clientData(b.t, "webauthn.create", begun.Challenge, b.f.srv.cfg.Origin)), "name": "Key"}
	if keyring != nil {
		body["keyring"] = keyring
	}
	return b.do("POST", registerPath, body, headers...)
}

// enrol registers a without a wrapper and returns its record ID.
func (b *dataPasskeyBrowser) enrol(a *testAuthenticator) string {
	b.t.Helper()
	b.want("plain registration", b.register(a, userVerified, nil, b.grant("POST "+registerPath)), 200, "")
	if b.by == nil {
		b.by = a
	}
	return b.id(a)
}

func (b *dataPasskeyBrowser) id(a *testAuthenticator) (id string) {
	b.t.Helper()
	if err := b.rawScan(`SELECT id FROM webauthn_credentials WHERE credential_id=?`, []any{a.credID}, &id); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// signIn starts a new session with the password and passkey a, in the same browser.
func (b *dataPasskeyBrowser) signIn(a *testAuthenticator, flags byte) *httptest.ResponseRecorder {
	b.t.Helper()
	token := passwordLogin(b.t, b.f.srv, b.f.user.Username, b.f.pass)
	w := anonPost(b.t, b.f.srv, "/api/auth/mfa/webauthn/begin", map[string]string{"mfaToken": token})
	var begun beginLoginResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &begun) != nil {
		b.t.Fatalf("webauthn/begin: %d %s", w.Code, w.Body)
	}
	body := b.assertion(a, begun.Challenge, begun.RPID, flags)
	body["mfaToken"] = token
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/auth/mfa/webauthn/verify", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", b.f.csrf)
	req.AddCookie(b.f.csrfCk)
	if c := b.cookies[passkeyBrowserCookie]; c != nil {
		req.AddCookie(c)
	}
	w = httptest.NewRecorder()
	b.f.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		b.t.Fatalf("webauthn/verify: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case "kyidentity_session":
			b.f.cookie = c
		case "kyidentity_csrf":
			b.f.csrfCk, b.f.csrf = c, c.Value
		default:
			b.cookies[c.Name] = c
		}
	}
	return w
}

func (b *dataPasskeyBrowser) sessionRecord() (cred string) {
	b.t.Helper()
	if err := b.rawScan(`SELECT COALESCE(passkey_credential,'') FROM sessions WHERE session_token_hash=?`, []any{crypto.HashSHA256(b.f.cookie.Value)}, &cred); err != nil {
		b.t.Fatal(err)
	}
	return cred
}

func (b *dataPasskeyBrowser) opens() [2]string { return [2]string{"X-Ky-Keyring-Passkey", b.prf} }

// complete ends a handoff and reports whether its code says that the key was delivered.
func (b *dataPasskeyBrowser) complete(id string, headers ...[2]string) bool {
	b.t.Helper()
	w := b.do("POST", "/api/user/keyring/handoff/"+id+"/complete", nil, headers...)
	var done struct{ Code string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil {
		b.t.Fatalf("complete: %d %s", w.Code, w.Body)
	}
	tokens, err := b.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kypost", "", "https://mail.example/cb", b.verifier)
	if err != nil {
		b.t.Fatal(err)
	}
	handoff, _ := idTokenClaims(b.t, tokens.IDToken)["keyring_handoff"].(map[string]any)
	delivered, _ := handoff["delivered"].(bool)
	return delivered
}

func browserCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == passkeyBrowserCookie {
			return c
		}
	}
	return nil
}

const linkedWrappers = `SELECT count(*) FROM keyring_wrappers WHERE sign_in_credential IS NOT NULL AND sign_in_credential<>''`

// While the setting is off a passkey opens nothing, whatever the database already holds.
func TestDataPasskeysOff(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, false)
	a := newTestAuthenticator(t, "ZGF0YS1vZmY")
	b.want("registration with a wrapper", b.register(a, userVerified, b.keyring(a), b.grant("POST "+registerPath)), 400, "")
	if n := b.count(`SELECT count(*) FROM webauthn_credentials`); n != 0 {
		t.Fatalf("%d passkeys after a refused registration", n)
	}
	id := b.enrol(a)
	b.want("challenge", b.do("POST", dataPasskeyPath+id+"/challenge", nil), 404, "")
	b.want("confirm", b.do("POST", dataPasskeyPath+id, b.keyring(a), b.grant("POST "+dataPasskeyPath+id)), 404, "")

	if w := b.signIn(a, userVerified); browserCookie(w) != nil || b.sessionRecord() != "" {
		t.Fatal("a sign-in was recorded")
	}
	// As after switching it off again: a linked wrapper and a recorded sign-in are there.
	b.exec(`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id,sign_in_credential,capability_hash)
 VALUES(?,?,?,'prf',?,'',?,?,?)`, b.f.store.DefaultOrg().ID().String(), b.f.user.ID, uuid.NewString(), b.sealed, a.credID, id, crypto.HashSHA256(b.prf))
	b.exec(`UPDATE sessions SET passkey_credential=?, passkey_token_hash=session_token_hash WHERE session_token_hash=?`, id, crypto.HashSHA256(b.f.cookie.Value))
	handoff := b.handoff()
	b.want("first key", b.provision(handoff, 1, b.opens()), 403, "step_up_required")
	if w := b.provision(handoff, 1, [2]string{"X-Ky-Keyring-Device", b.capability}); w.Code != 204 {
		t.Fatalf("a trusted browser: %d %s", w.Code, w.Body)
	}
	if b.complete(handoff, b.opens()) {
		t.Fatal("the capability delivered a key")
	}
	if n := b.count(`SELECT count(*) FROM passkey_browsers`); n != 0 {
		t.Fatalf("%d browsers recorded", n)
	}
}

func TestRegisterDataPasskey(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, true)
	a := newTestAuthenticator(t, "ZGF0YS1uZXc")
	op := "POST " + registerPath
	with := func(change func(ring, wrapper map[string]any)) any {
		k := b.keyring(a)
		change(k, k["wrapper"].(map[string]any))
		return k
	}
	for name, tc := range map[string]struct {
		flags   byte
		keyring any
		grant   bool
		status  int
		code    string
	}{
		"no step-up":             {userVerified, b.keyring(a), false, 403, "step_up_required"},
		"no user verification":   {userPresent, b.keyring(a), true, 400, "invalid_credential"},
		"another passkey's name": {userVerified, with(func(_, w map[string]any) { w["credential_id"] = "b3RoZXI" }), true, 400, ""},
		"no capability":          {userVerified, with(func(_, w map[string]any) { delete(w, "capability_hash") }), true, 400, ""},
		"a device wrapper":       {userVerified, with(func(_, w map[string]any) { w["kind"] = "device" }), true, 400, ""},
		"a link of its own":      {userVerified, with(func(_, w map[string]any) { w["sign_in_credential"] = uuid.NewString() }), true, 400, ""},
		"an older keyring":       {userVerified, with(func(k, _ map[string]any) { k["keyring_version"] = uuid.NewString() }), true, 409, ""},
	} {
		var headers [][2]string
		if tc.grant {
			headers = append(headers, b.grant(op))
		}
		w := b.register(a, tc.flags, tc.keyring, headers...)
		b.want(name, w, tc.status, tc.code)
		if browserCookie(w) != nil || b.count(`SELECT count(*) FROM webauthn_credentials`) != 0 || b.count(linkedWrappers) != 0 {
			t.Fatalf("%s: left something behind", name)
		}
	}

	g := b.grant(op)
	w := b.register(a, userVerified, b.keyring(a), g)
	b.want("registration", w, 200, "")
	b.by = a
	if n := b.count(linkedWrappers+` AND sign_in_credential=? AND capability_hash=?`, b.id(a), crypto.HashSHA256(b.prf)); n != 1 {
		t.Fatalf("%d linked wrappers", n)
	}
	c := browserCookie(w)
	if c == nil || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode || !keyringHash(c.Value) {
		t.Fatalf("browser cookie: %v", c)
	}
	if n := b.count(`SELECT count(*) FROM audit_events WHERE action='mfa.passkey_enrol' AND outcome='success' AND details_json LIKE '%"opensData":true%'`); n != 1 {
		t.Fatalf("%d audit rows say that it opens data", n)
	}
	next := newTestAuthenticator(t, "ZGF0YS1uZXh0")
	b.want("a spent grant", b.register(next, userVerified, b.keyring(next), g), 403, "")
	// A passkey without a wrapper is what it always was, and does not name the browser.
	if w := b.register(next, userPresent, nil, b.grant(op)); w.Code != 200 || browserCookie(w) != nil {
		t.Fatalf("plain registration: %d %s", w.Code, w.Body)
	}
	if b.count(linkedWrappers) != 1 {
		t.Fatal("a plain registration linked a wrapper")
	}
}

// A session that may only enrol a factor registers one, but never writes to the keyring.
func TestRestrictedSessionRegistersNoDataPasskey(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, true)
	a := newTestAuthenticator(t, "ZGF0YS1yZXN0cmljdGVk")
	b.exec(`UPDATE enrollment_policies SET required=TRUE, allowed_mask=7, grace_seconds=0, revision=revision+1 WHERE scope='organization'`)
	b.exec(`UPDATE sessions SET enrollment_only=? WHERE user_id=?`, true, b.f.user.ID)
	b.want("the keyring", b.do("GET", keyringPath, nil), 403, "enrollment_required")
	b.want("with a wrapper", b.register(a, userVerified, b.keyring(a), b.grant("POST "+registerPath)), 403, "keyring_access_denied")
	if n := b.count(`SELECT count(*) FROM webauthn_credentials`); n != 0 {
		t.Fatalf("%d passkeys", n)
	}
	b.want("without", b.register(a, userVerified, nil, b.grant("POST "+registerPath)), 200, "")
}

func TestAdministratorRegistersNoDataPasskey(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, true)
	a := newTestAuthenticator(t, "ZGF0YS1hZG1pbg")
	b.exec(`UPDATE users SET role='admin' WHERE id=?`, b.f.user.ID)
	b.f.cookie = &http.Cookie{Name: "kyidentity_session", Value: newSession(t, b.f.store, b.f.user, timeIn(24))} // the change ended the old one
	b.f.csrf = b.f.srv.middleware.IssueCSRFToken(b.f.cookie.Value)
	b.f.csrfCk = &http.Cookie{Name: "kyidentity_csrf", Value: b.f.csrf}
	b.want("with a wrapper", b.register(a, userVerified, b.keyring(a), b.grant("POST "+registerPath)), 403, "keyring_access_denied")
	if n := b.count(`SELECT count(*) FROM webauthn_credentials`); n != 0 {
		t.Fatalf("%d passkeys", n)
	}
	b.want("without", b.register(a, userVerified, nil, b.grant("POST "+registerPath)), 200, "")
}

func TestConfirmDataPasskeyOverHTTP(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, true)
	own, other := newTestAuthenticator(t, "ZGF0YS1vd24"), newTestAuthenticator(t, "ZGF0YS1vdGhlcg")
	id := b.enrol(own)
	b.enrol(other)
	path := dataPasskeyPath + id
	op := "POST " + path
	challenge := func() beginLoginResponse {
		t.Helper()
		w := b.do("POST", path+"/challenge", nil)
		var begun beginLoginResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &begun) != nil || !slices.Equal(begun.AllowCredentials, []string{own.credID}) {
			t.Fatalf("challenge: %d %s", w.Code, w.Body)
		}
		return begun
	}
	proved := func(a *testAuthenticator, flags byte) map[string]any {
		c, k := challenge(), b.keyring(own)
		k["assertion"] = b.assertion(a, c.Challenge, c.RPID, flags)
		return k
	}
	refused := func(what string, w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		b.want(what, w, status, code)
		if browserCookie(w) != nil || b.count(linkedWrappers) != 0 {
			t.Fatalf("%s: left something behind", what)
		}
	}
	b.by = other // every step-up here is made with the other passkey
	refused("no step-up", b.do("POST", path, proved(own, userVerified)), 403, "step_up_required")
	refused("no assertion", b.do("POST", path, b.keyring(own), b.grant(op)), 403, "passkey_not_verified")
	refused("the other passkey's assertion", b.do("POST", path, proved(other, userVerified), b.grant(op)), 403, "passkey_not_verified")
	refused("no user verification", b.do("POST", path, proved(own, userPresent), b.grant(op)), 403, "passkey_not_verified")
	refused("a wrapper for the other passkey", b.do("POST", path, b.keyring(other), b.grant(op)), 400, "")
	refused("a grant for another passkey", b.do("POST", path, proved(own, userVerified), b.grant("POST "+dataPasskeyPath+b.id(other))), 403, "")
	// A step-up with this passkey counts as its assertion, so it must verify its holder.
	refused("a step-up that verified nobody", b.stepUp(op, own, userPresent), 401, "")

	stranger := newUser(t, b.f.store, "user")
	theirs := newTestAuthenticator(t, "ZGF0YS10aGVpcnM")
	enrolPasskey(t, b.f.store, stranger.ID, theirs)
	for _, foreign := range []string{b.id(theirs), uuid.NewString()} {
		refused("challenge for another person's", b.do("POST", dataPasskeyPath+foreign+"/challenge", nil), 404, "not_found")
		refused("another person's", b.do("POST", dataPasskeyPath+foreign, b.keyring(theirs), b.grant("POST "+dataPasskeyPath+foreign)), 404, "not_found")
	}

	body := proved(own, userVerified)
	w := b.do("POST", path, body, b.grant(op))
	b.want("confirm", w, 204, "")
	if browserCookie(w) == nil || b.count(linkedWrappers+` AND sign_in_credential=?`, id) != 1 || b.audited("keyring.passkey_confirmed") != 1 {
		t.Fatal("confirm left no wrapper, browser or audit row")
	}
	b.exec(`DELETE FROM keyring_wrappers WHERE sign_in_credential=?`, id)
	refused("a spent assertion", b.do("POST", path, body, b.grant(op)), 403, "passkey_not_verified")

	b.by = own
	b.want("a step-up with this very passkey", b.do("POST", path, b.keyring(own), b.grant(op)), 204, "")
	if b.count(linkedWrappers) != 1 {
		t.Fatal("not linked")
	}
}

// The capability brings an app its key while the passkey sign-in stands, and nothing else.
func TestPasskeyCapabilityOverHTTP(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, true)
	a, plain := newTestAuthenticator(t, "ZGF0YS1jYXA"), newTestAuthenticator(t, "ZGF0YS1wbGFpbg")
	b.want("registration", b.register(a, userVerified, b.keyring(a), b.grant("POST "+registerPath)), 200, "")
	b.by = a
	id := b.id(a)
	b.enrol(plain)

	handoff := b.handoff()
	b.want("before a sign-in with it", b.provision(handoff, 1, b.opens()), 403, "step_up_required")
	// The browser is noted for the notice mail, but the session may not open anything.
	if w := b.signIn(a, userPresent); browserCookie(w) == nil || b.sessionRecord() != "" {
		t.Fatal("a sign-in without user verification")
	}
	handoff = b.handoff()
	b.want("without user verification", b.provision(handoff, 1, b.opens()), 403, "step_up_required")
	b.signIn(plain, userVerified)
	handoff = b.handoff()
	b.want("with a passkey that opens nothing", b.provision(handoff, 1, b.opens()), 403, "step_up_required")

	if w := b.signIn(a, userVerified); browserCookie(w) == nil || b.sessionRecord() != id {
		t.Fatal("the sign-in was not recorded")
	}
	handoff = b.handoff()
	b.want("no capability", b.provision(handoff, 1), 403, "step_up_required")
	b.want("another capability", b.provision(handoff, 1, [2]string{"X-Ky-Keyring-Passkey", kb64('q', 32)}), 403, "step_up_required")
	b.want("sent as a trusted browser's", b.provision(handoff, 1, [2]string{"X-Ky-Keyring-Device", b.prf}), 403, "step_up_required")
	b.want("a trusted browser's sent as a passkey's", b.provision(handoff, 1, [2]string{"X-Ky-Keyring-Passkey", b.capability}), 403, "step_up_required")

	// Whatever else asks for a step-up or a trusted browser still does.
	both := [][2]string{b.opens(), {"X-Ky-Keyring-Device", b.prf}}
	device := map[string]string{"id": uuid.NewString(), "kind": "device", "sealed": b.sealed, "device_hash": strings.Repeat("ab", 32)}
	for what, w := range map[string]*httptest.ResponseRecorder{
		"a new wrapper":  b.do("POST", keyringPath+"/wrappers", map[string]any{"keyring_version": b.ring, "wrapper": device}, both...),
		"a new link":     b.do("POST", dataPasskeyPath+b.id(plain), b.keyring(plain), both...),
		"revoking":       b.do("DELETE", keyringPath+"/wrappers/"+b.device, map[string]any{"keyring_version": b.ring}, both...),
		"an app's key":   b.do("PUT", keyringPath+"/apps/kypost", map[string]any{"keyring_version": b.ring, "key_version": 1, "sealed": b.sealed}, both...),
		"recovery codes": b.do("POST", "/api/user/recovery-codes", nil, both...),
	} {
		b.want(what, w, 403, "step_up_required")
	}
	if b.appRows() != 0 || b.audited("keyring.opened_with_passkey") != 0 {
		t.Fatal("a refused request left something behind")
	}

	if w := b.provision(handoff, 1, b.opens()); w.Code != 204 {
		t.Fatalf("first key: %d %s", w.Code, w.Body)
	}
	if !b.complete(handoff, b.opens()) {
		t.Fatal("not delivered")
	}
	if b.complete(b.handoff()) {
		t.Fatal("delivered without the capability")
	}
	if n := b.audited("keyring.opened_with_passkey"); n != 1 {
		t.Fatalf("%d audit rows, want one for the one that opened it", n)
	}
	if n := b.count(`SELECT count(*) FROM audit_events WHERE action='keyring.opened_with_passkey' AND (ip_address<>'' OR user_agent<>'')`); n != 0 {
		t.Fatal("the audit row names an address or a browser")
	}
	if !b.complete(b.handoff(), [2]string{"X-Ky-Keyring-Device", b.capability}, b.opens()) || b.audited("keyring.opened_with_passkey") != 2 {
		t.Fatal("beside a trusted browser")
	}

	b.want("removing the passkey", b.do("DELETE", "/api/user/passkeys/"+id, nil, b.grant("DELETE /api/user/passkeys/"+id)), 200, "")
	if b.count(linkedWrappers) != 0 {
		t.Fatal("the wrapper outlived its passkey")
	}
}

// One browser keeps its name between sign-ins, and two accounts in it cannot be matched.
func TestPasskeyBrowserCookie(t *testing.T) {
	t.Parallel()
	b := newDataPasskeyBrowser(t, true)
	a := newTestAuthenticator(t, "ZGF0YS1icm93c2Vy")
	first := browserCookie(b.register(a, userVerified, b.keyring(a), b.grant("POST "+registerPath)))
	b.by = a
	again := browserCookie(b.signIn(a, userVerified))
	if first == nil || again == nil || first.Value != again.Value || b.count(`SELECT count(*) FROM passkey_browsers`) != 1 {
		t.Fatalf("the same browser: %v, then %v", first, again)
	}
	delete(b.cookies, passkeyBrowserCookie)
	if c := browserCookie(b.signIn(a, userVerified)); c == nil || c.Value == first.Value || b.count(`SELECT count(*) FROM passkey_browsers`) != 2 {
		t.Fatalf("a new browser: %v", c)
	}
	for _, bad := range []string{"", "x", strings.ToUpper(first.Value), first.Value + "00"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: passkeyBrowserCookie, Value: bad})
		if got, err := passkeyBrowserFrom(r); err != nil || got.value == bad || !keyringHash(got.value) {
			t.Fatalf("cookie %q gave %q, %v", bad, got.value, err)
		}
	}
	name := passkeyBrowser{first.Value}
	if name.hash("a") == name.hash("b") || name.hash("a") == crypto.HashSHA256(first.Value) {
		t.Fatal("two accounts' hashes of one browser can be matched")
	}
	if n := b.count(`SELECT count(*) FROM passkey_browsers WHERE browser_hash=?`, name.hash(b.f.user.ID)); n != 1 {
		t.Fatal("stored something else than the account's own hash")
	}
}

// Guided setup stores the trusted browser, the Emergency Kit and the passkey, or none.
func TestGuidedSetupDataPasskey(t *testing.T) {
	t.Parallel()
	for name, on := range map[string]bool{"on": true, "off": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ps, sink := newGuidedSuite(t, func(c *config.Config) { c.DataPasskeysEnabled = on })
			b := startGuided(t, ps, "onepasskey"+name)
			u := b.holder()
			b.verifyContact(sink, "email", "alt@outside.example.org", "alt@outside.example.org")
			a := newTestAuthenticator(t, "Z3VpZGVkLWRhdGEtcGFzc2tleQ")
			b.enrolPasskey(a)
			body := func(credential string) map[string]any {
				k := keyringBody(u.ID, b.org["id"].(string))
				k["passkey"] = map[string]any{"id": uuid.NewString(), "kind": "prf", "credential_id": credential, "sealed": kb64('s', 60),
					"capability_hash": strings.Repeat("cd", 32)}
				return k
			}
			wrappers := func() int { return count(t, ps, `SELECT COUNT(*) FROM keyring_wrappers WHERE user_id=?`, u.ID) }
			if w := b.post("keyring", body("bm90LXRoaXMtb25l")); w.Code < 400 || w.Code >= 500 || wrappers() != 0 {
				t.Fatalf("a passkey the account does not have: %d %s, %d wrappers", w.Code, w.Body, wrappers())
			}
			if !on {
				if w := b.post("keyring", body(a.credID)); w.Code != 400 || wrappers() != 0 {
					t.Fatalf("while off: %d %s", w.Code, w.Body)
				}
				b.must("keyring", keyringBody(u.ID, b.org["id"].(string)))
				if wrappers() != 2 {
					t.Fatalf("%d wrappers", wrappers())
				}
				return
			}
			w := b.post("keyring", body(a.credID))
			if w.Code != 200 || browserCookie(w) == nil || wrappers() != 3 {
				t.Fatalf("setup: %d %s, %d wrappers", w.Code, w.Body, wrappers())
			}
			if n := count(t, ps, `SELECT COUNT(*) FROM keyring_wrappers w JOIN webauthn_credentials c ON c.id=w.sign_in_credential WHERE c.credential_id=?`, a.credID); n != 1 {
				t.Fatal("the passkey's wrapper is not linked")
			}
			if n := count(t, ps, `SELECT COUNT(*) FROM passkey_browsers WHERE user_id=?`, u.ID); n != 1 {
				t.Fatalf("%d browsers", n)
			}
		})
	}
}
