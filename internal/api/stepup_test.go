package api

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type stepUpFixture struct {
	srv     *Server
	store   *store.Store
	user    *store.User
	session *store.Session
	cookie  *http.Cookie
	csrf    string
	csrfCk  *http.Cookie
	pass    string
}

func newStepUpFixture(t *testing.T, opts ...func(*config.Config)) (*stepUpFixture, func()) {
	t.Helper()
	srv, dbStore, _, _, _, cleanup := setupTestServerWith(t, opts...)

	pass := "CorrectHorseBattery1!"
	hash, _ := auth.HashPassword(pass)
	user := &store.User{
		ID: uuid.New().String(), Username: "stepup-" + uuid.New().String()[:8],
		DisplayName: "Step Up", Email: uuid.New().String()[:8] + "@stepup.test",
		PasswordHash: hash, Role: "user", Status: "active",
	}
	if err := dbStore.DefaultOrg().CreateUser(user); err != nil {
		t.Fatal(err)
	}

	token, _ := crypto.GenerateRandomHex(32)
	sess := &store.Session{
		ID: uuid.New().String(), UserID: user.ID,
		SessionTokenHash: crypto.HashSHA256(token),
		IPAddress:        "127.0.0.1", UserAgent: "Go-Test",
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	if err := dbStore.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	csrf := srv.middleware.IssueCSRFToken(token)

	return &stepUpFixture{
		srv: srv, store: dbStore, user: user, session: sess, pass: pass, csrf: csrf,
		cookie: &http.Cookie{Name: "kyidentity_session", Value: token},
		csrfCk: &http.Cookie{Name: "kyidentity_csrf", Value: csrf},
	}, cleanup
}

// signInAgain replaces the fixture's session with a new one, as after a role change.
func (f *stepUpFixture) signInAgain(t *testing.T) {
	t.Helper()
	token, _ := crypto.GenerateRandomHex(32)
	f.session = &store.Session{
		ID: uuid.New().String(), UserID: f.user.ID,
		SessionTokenHash: crypto.HashSHA256(token),
		IPAddress:        "127.0.0.1", UserAgent: "Go-Test",
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	if err := f.store.CreateSession(f.session); err != nil {
		t.Fatal(err)
	}
	f.csrf = f.srv.middleware.IssueCSRFToken(token)
	f.cookie = &http.Cookie{Name: "kyidentity_session", Value: token}
	f.csrfCk = &http.Cookie{Name: "kyidentity_csrf", Value: f.csrf}
}

func (f *stepUpFixture) post(t *testing.T, path string, body any, stepUp string) *httptest.ResponseRecorder {
	t.Helper()
	if w, ok := legacyPassword(t, f.srv, path, body, func(p string, b any) *httptest.ResponseRecorder { return f.post(t, p, b, stepUp) }); ok {
		return w
	}
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest("POST", path, reader)
	req.AddCookie(f.cookie)
	req.AddCookie(f.csrfCk)
	req.Header.Set("X-CSRF-Token", f.csrf)
	req.Header.Set("Content-Type", "application/json")
	if stepUp != "" {
		req.Header.Set(StepUpHeader, stepUp)
	}
	w := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(w, req)
	return w
}

func (f *stepUpFixture) grant(t *testing.T, operation string) string {
	t.Helper()
	return f.grantWith(t, operation, nil)
}

// grantWith adds a second factor to the password: its method and code.
func (f *stepUpFixture) grantWith(t *testing.T, operation string, factor map[string]string) string {
	t.Helper()
	proof := map[string]string{"password": f.pass, "operation": operation}
	maps.Copy(proof, factor)
	w := f.post(t, "/api/auth/step-up", proof, "")
	if w.Code != http.StatusOK {
		t.Fatalf("step-up request failed: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil || resp.StepUpToken == "" {
		t.Fatalf("step-up returned no token: %v", err)
	}
	return resp.StepUpToken
}

// A live session is not entitlement to replace the account's authentication factors. Without
// this, a stolen cookie that cannot pass the victim's MFA simply installs its own.
func TestMFAChangesRequireStepUp(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	for _, path := range []string{
		"/api/user/mfa/totp/setup",
		"/api/user/recovery-codes",
	} {
		w := f.post(t, path, nil, "")
		if w.Code != http.StatusForbidden {
			t.Errorf("%s allowed a session with no step-up grant (status %d)", path, w.Code)
		}
	}

	// A forged grant is not a grant.
	forged, _ := crypto.GenerateRandomHex(32)
	if w := f.post(t, "/api/user/recovery-codes", nil, forged); w.Code != http.StatusForbidden {
		t.Errorf("a fabricated step-up token was accepted (status %d)", w.Code)
	}
}

// The grant authorizes exactly one change.
func TestStepUpGrantIsSingleUse(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	token := f.grant(t, "POST /api/user/recovery-codes")
	if w := f.post(t, "/api/user/recovery-codes", nil, token); w.Code != http.StatusOK {
		t.Fatalf("first use of the grant failed: %d %s", w.Code, w.Body.String())
	}
	if w := f.post(t, "/api/user/recovery-codes", nil, token); w.Code != http.StatusForbidden {
		t.Errorf("the same step-up grant authorized a second change (status %d)", w.Code)
	}
}

// A wrong password must not produce a grant.
func TestStepUpRejectsWrongPassword(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	w := f.post(t, "/api/auth/step-up", map[string]string{"password": "not-the-password", "operation": "POST /api/user/recovery-codes"}, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a wrong password, got %d: %s", w.Code, w.Body.String())
	}
}

// The grant belongs to the session that earned it, so a second stolen session cannot ride it.
func TestStepUpGrantIsBoundToItsSession(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	token := f.grant(t, "POST /api/user/recovery-codes")

	otherRaw, _ := crypto.GenerateRandomHex(32)
	if err := f.store.CreateSession(&store.Session{
		ID: uuid.New().String(), UserID: f.user.ID,
		SessionTokenHash: crypto.HashSHA256(otherRaw),
		IPAddress:        "10.0.0.9", UserAgent: "Thief",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	otherCSRF := f.srv.middleware.IssueCSRFToken(otherRaw)

	req := httptest.NewRequest("POST", "/api/user/recovery-codes", nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: otherRaw})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: otherCSRF})
	req.Header.Set("X-CSRF-Token", otherCSRF)
	req.Header.Set(StepUpHeader, token)
	w := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("a different session replayed another session's step-up grant (status %d)", w.Code)
	}
}

// Revoking access must burn unspent step-up grants along with everything else.
func TestRevokeUserAccessBurnsStepUpGrants(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	token := f.grant(t, "POST /api/user/recovery-codes")
	if err := f.store.DefaultOrg().RevokeUserAccess(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	spent, err := f.store.ConsumeStepUpToken(crypto.HashSHA256(token), f.user.ID, f.session.ID, "POST /api/user/recovery-codes")
	if err != nil {
		t.Fatal(err)
	}
	if spent {
		t.Error("a step-up grant survived a full access revocation")
	}
}

// Revocation must be all-or-nothing and must never report a success it did not achieve.
func TestAdminRevocationIsTransactional(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	// A second live session and an issued access token stand in for what an attacker holds.
	otherRaw, _ := crypto.GenerateRandomHex(32)
	if err := f.store.CreateSession(&store.Session{
		ID: uuid.New().String(), UserID: f.user.ID,
		SessionTokenHash: crypto.HashSHA256(otherRaw),
		IPAddress:        "10.0.0.9", UserAgent: "Thief",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	jti := uuid.New().String()
	newClient(t, f.store, "spa", []string{"https://example.com/cb"}, []string{"openid"})
	if err := f.store.RecordIssuedToken(&store.IssuedToken{
		JTI: jti, UserID: f.user.ID, ClientID: "spa", SessionID: oauthSession(t, f.store, f.user.ID),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if err := f.store.DefaultOrg().RevokeUserAccess(f.user.ID, nil); err != nil {
		t.Fatalf("RevokeUserAccess: %v", err)
	}

	sess, err := f.store.GetSessionByTokenHash(crypto.HashSHA256(otherRaw), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if sess != nil {
		t.Error("a session survived revocation")
	}
	revoked, err := f.store.IsTokenRevoked(jti)
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("an issued access token survived revocation")
	}
}

// Resetting MFA must remove the factors, cut every session, and revoke every token together.
func TestResetUserMFAIsAtomic(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()

	secret, _, err := f.srv.mfaEngine.GenerateTOTPSecret(f.user.Username, "KyIdentity")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.mfaEngine.SaveUserTOTP(f.user.ID, secret, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.mfaEngine.GenerateRecoveryCodes(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	jti := uuid.New().String()
	newClient(t, f.store, "spa", []string{"https://example.com/cb"}, []string{"openid"})
	if err := f.store.RecordIssuedToken(&store.IssuedToken{
		JTI: jti, UserID: f.user.ID, ClientID: "spa", SessionID: oauthSession(t, f.store, f.user.ID),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if err := f.srv.syncEngine.ResetUserMFAAndRevoke(f.srv.store.DefaultOrg(), f.user.ID, nil); err != nil {
		t.Fatalf("ResetUserMFAAndRevoke: %v", err)
	}

	methods, err := f.store.ListUserMFAMethods(f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(methods) != 0 {
		t.Errorf("%d MFA method(s) survived the reset", len(methods))
	}
	codes, err := f.store.GetValidRecoveryCodes(f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 0 {
		t.Errorf("%d recovery code(s) survived the reset", len(codes))
	}
	if revoked, err := f.store.IsTokenRevoked(jti); err != nil || !revoked {
		t.Errorf("an access token survived the MFA reset (revoked=%v err=%v)", revoked, err)
	}
	sess, err := f.store.GetSessionByTokenHash(f.session.SessionTokenHash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if sess != nil {
		t.Error("a session survived the MFA reset")
	}
}

// In multi-tenant mode, a staff step-up grant for an org-scoped admin route is bound to
// the selected X-Ky-Org: it cannot be spent against a different organisation, requires
// X-Ky-Org when minted, and platform routes remain unaffected.
func TestStaffStepUpBoundToSelectedOrg(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	mk := func(kind string) store.OrgID {
		id, err := store.CreateOrgForTest(db, kind)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	orgA, orgB, staffOrg := mk("customer"), mk("customer"), mk("staff")
	const pass = "StaffStepUpPass1!"
	hash, _ := auth.HashPassword(pass)
	staffUser := &store.User{
		ID: uuid.New().String(), Username: "staff-stepup-" + uuid.New().String()[:8],
		DisplayName: "Staff Admin", Email: uuid.New().String()[:8] + "@staff.test",
		PasswordHash: hash, Role: "admin", Status: "active",
	}
	if err := db.Org(staffOrg).CreateUser(staffUser); err != nil {
		t.Fatal(err)
	}
	upgradeFixturePassword(t, srv, staffUser.Username, pass)
	admin := newSession(t, db, staffUser, time.Now().UTC().Add(time.Hour))

	postAuth := func(path, org string, body any) *httptest.ResponseRecorder {
		t.Helper()
		csrf := srv.middleware.IssueCSRFToken(admin)
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		if org != "" {
			req.Header.Set(OrgHeader, org)
		}
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: admin})
		req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}
	stepUpOverHTTP := func(operation, startOrg, finishOrg string) *httptest.ResponseRecorder {
		t.Helper()
		var handle string
		var startErr *httptest.ResponseRecorder
		ke3, err := testOpaque.Login([]byte(pass), func(ke1 []byte) ([]byte, error) {
			w := postAuth("/api/auth/step-up/start", startOrg, map[string]string{
				"ke1": opaqueB64.EncodeToString(ke1), "operation": operation,
			})
			if w.Code != http.StatusOK {
				startErr = w
				return nil, errStopExchange
			}
			var out struct{ Handle, KE2 string }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("step-up/start decode: %v", err)
			}
			handle = out.Handle
			return opaqueB64.DecodeString(out.KE2)
		})
		if startErr != nil {
			return startErr
		}
		if err != nil {
			t.Fatalf("opaque login: %v", err)
		}
		return postAuth("/api/auth/step-up", finishOrg, map[string]string{
			"handle": handle, "ke3": opaqueB64.EncodeToString(ke3), "operation": operation,
		})
	}
	callAdmin := func(method, path, org, grant, body string) *httptest.ResponseRecorder {
		t.Helper()
		csrf := srv.middleware.IssueCSRFToken(admin)
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		if grant != "" {
			req.Header.Set(StepUpHeader, grant)
		}
		if org != "" {
			req.Header.Set(OrgHeader, org)
		}
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: admin})
		req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}

	// Minting for an org-scoped route without X-Ky-Org is refused.
	if w := stepUpOverHTTP("POST /api/admin/groups", "", ""); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "org_required") {
		t.Fatalf("org-scoped step-up without X-Ky-Org: %d %s", w.Code, w.Body.String())
	}
	// Starting in org A and finishing in org B is refused because the OPAQUE purpose binds the org.
	if w := stepUpOverHTTP("POST /api/admin/groups", orgA.String(), orgB.String()); w.Code != http.StatusUnauthorized {
		t.Fatalf("cross-org step-up finish: %d %s", w.Code, w.Body.String())
	}
	// A staff-only org route refuses step-up when a customer org is selected.
	if w := stepUpOverHTTP("PUT /api/admin/app-registry/any/staff-org", orgA.String(), orgA.String()); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "customer_credentials_protected") {
		t.Fatalf("staffOrgRoute step-up with customer org: %d %s", w.Code, w.Body.String())
	}

	// Mint a grant for org A.
	w := stepUpOverHTTP("POST /api/admin/groups", orgA.String(), orgA.String())
	if w.Code != http.StatusOK {
		t.Fatalf("step-up for org A: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.StepUpToken == "" {
		t.Fatalf("step-up token: %v %s", err, w.Body.String())
	}

	// Spending org A's grant against org B is refused, leaving org B untouched.
	if rr := callAdmin("POST", "/api/admin/groups", orgB.String(), resp.StepUpToken, `{"name":"wrong-org"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("org A grant accepted for org B: %d %s", rr.Code, rr.Body.String())
	}
	if _, nb, err := db.Org(orgB).ListGroups("wrong-org", "", 50, 0); err != nil || nb != 0 {
		t.Fatalf("org B received group: %d %v", nb, err)
	}

	// Spending the same grant against org A succeeds once, then is consumed.
	if rr := callAdmin("POST", "/api/admin/groups", orgA.String(), resp.StepUpToken, `{"name":"right-org"}`); rr.Code != http.StatusOK {
		t.Fatalf("org A grant refused for org A: %d %s", rr.Code, rr.Body.String())
	}
	if rr := callAdmin("POST", "/api/admin/groups", orgA.String(), resp.StepUpToken, `{"name":"second-use"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("second use of grant accepted: %d %s", rr.Code, rr.Body.String())
	}

	// An unbound grant (no org) is refused on an org-scoped route in multi-tenant mode.
	unbound := mintStepUp(t, srv, admin, "POST /api/admin/groups")
	if rr := callAdmin("POST", "/api/admin/groups", orgA.String(), unbound, `{"name":"unbound"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("unbound grant accepted on org route: %d %s", rr.Code, rr.Body.String())
	}

	// Platform routes stay spendable whether or not the caller sends X-Ky-Org.
	pw := stepUpOverHTTP("PUT /api/admin/custom-domains/settings", orgA.String(), orgA.String())
	if pw.Code != http.StatusOK {
		t.Fatalf("platform route step-up: %d %s", pw.Code, pw.Body.String())
	}
	var presp struct {
		StepUpToken string `json:"stepUpToken"`
	}
	_ = json.Unmarshal(pw.Body.Bytes(), &presp)
	if rr := callAdmin("PUT", "/api/admin/custom-domains/settings", "", presp.StepUpToken, `{"enabled":true}`); rr.Code != http.StatusOK {
		t.Fatalf("platform route with grant: %d %s", rr.Code, rr.Body.String())
	}
}

// Two people sign in with one password before there is a second factor. Once the owner sets up an
// authenticator app, nothing the other opened with the password alone goes on: no new app, no
// passkey, no phone. The other's session itself stays.
func TestFirstAuthenticatorAppShutsOutThePasswordAlone(t *testing.T) {
	t.Parallel()
	owner, cleanup := newStepUpFixture(t)
	defer cleanup()
	second := *owner
	second.signInAgain(t)
	const enable, passkey, phone = "/api/user/mfa/totp/enable", "/api/user/passkeys/register/finish", "/api/user/devices/pairing-token"
	totp := func() map[string]string {
		secret, _, err := owner.srv.mfaEngine.GenerateTOTPSecret(owner.user.Username, "test")
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"secret": secret, "code": testTOTPCode(t, secret)}
	}
	bodies := map[string]any{enable: totp(), passkey: map[string]string{"credentialId": "x", "attestationObject": "x", "clientDataJSON": "x"}, phone: map[string]bool{"signOn": false}, "/api/user/passkeys/register/begin": map[string]string{}}
	grants := map[string]string{}
	for path := range bodies {
		grants[path] = second.grant(t, "POST "+path)
	}
	if w := second.post(t, phone, bodies[phone], second.grant(t, "POST "+phone)); w.Code != http.StatusOK {
		t.Fatalf("pairing code: %d %s", w.Code, w.Body.String())
	}

	if w := owner.post(t, enable, totp(), owner.grant(t, "POST "+enable)); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body.String())
	}
	before, err := owner.store.GetMFAMethod(owner.user.ID, "totp")
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range bodies {
		if w := second.post(t, path, body, grants[path]); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "step_up_required") {
			t.Errorf("%s with an earlier grant: %d %s", path, w.Code, w.Body.String())
		}
	}
	if after, err := owner.store.GetMFAMethod(owner.user.ID, "totp"); err != nil || after.EncryptedSecret != before.EncryptedSecret {
		t.Errorf("the authenticator app was replaced: %v", err)
	}
	if codes, err := owner.store.ListValidDevicePairingTokens(owner.user.ID); err != nil || len(codes) != 0 {
		t.Errorf("%d pairing codes left, %v", len(codes), err)
	}
	if w := second.post(t, "/api/auth/step-up", map[string]string{"password": second.pass, "operation": "POST " + enable}, ""); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "mfa_required") {
		t.Errorf("a new step-up with the password alone: %d %s", w.Code, w.Body.String())
	}
}
