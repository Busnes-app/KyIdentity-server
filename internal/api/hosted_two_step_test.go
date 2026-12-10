package api

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// planSuite is a hosted platform suite whose database records multi-tenant mode, as a
// hosted install's does, so org enrollment policies apply.
func planSuite(t *testing.T) *platformSuite {
	t.Helper()
	ps := newPlatformSuite(t)
	if err := ps.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	return ps
}

// planHolder creates an org on plan and returns its activated holder's address.
func (ps *platformSuite) planHolder(ref, plan string) string {
	ps.t.Helper()
	addr := ref + "@example.test"
	body := strings.Replace(orgBody(ref, addr, 1, ""), `"plan":"family"`, `"plan":"`+plan+`"`, 1)
	if code, _, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "create-"+ref, body); code != 201 {
		ps.t.Fatalf("create %s: %d %s", ref, code, raw)
	}
	ps.activate(addr)
	return addr
}

// enrollTOTP enrolls a TOTP factor through the real step-up and enable routes and returns
// a current code.
func enrollTOTP(t *testing.T, srv *Server, browser func(string, string, any) *httptest.ResponseRecorder, session string) string {
	t.Helper()
	r := browser("POST", "/api/auth/step-up", map[string]string{"password": "correct-horse-battery", "operation": "POST /api/user/mfa/totp/enable"})
	var grant struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &grant) != nil || grant.StepUpToken == "" {
		t.Fatal("enrollment step-up", r.Code, r.Body.String())
	}
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	proof := testTOTPCode(t, secret)
	body, _ := json.Marshal(map[string]string{"secret": secret, "code": proof})
	if r := adminRequestWithStepUp(t, srv, "POST", "/api/user/mfa/totp/enable", session, string(body), grant.StepUpToken); r.Code != 200 {
		t.Fatal("enrollment failed", r.Code, r.Body.String())
	}
	return proof
}

// Owner, 10 Dec 2026: a hosted member on any plan without a second factor signs in only
// to the enrollment session, straight after signing up: no apps, no OAuth, nothing but
// enrolling. After enrolling, a sign-in with the factor is a normal session.
func TestHostedEveryPlanRequiresSecondFactorAtSignIn(t *testing.T) {
	t.Parallel()
	ps := planSuite(t)
	newClient(t, ps.db, "app", []string{"https://app.example/cb"}, []string{"openid"})
	for _, plan := range []string{"business", "personal", "couple", "family"} {
		addr := ps.planHolder("p-"+plan, plan) // signup: the activation link sets the password
		browser := interactionBrowser(t, ps.srv)
		r := browser("POST", "/api/auth/login", map[string]string{"username": addr, "password": "correct-horse-battery"})
		if r.Code != 200 || !strings.Contains(r.Body.String(), `"restricted":true`) {
			t.Fatal(plan, "sign-in without a factor was not restricted", r.Code, r.Body.String())
		}
		cookie := sessionCookie(r)
		if cookie == nil {
			t.Fatal(plan, "missing enrollment session")
		}
		for _, route := range []struct{ method, path string }{{"GET", "/api/user/applications"}, {"POST", "/api/user/recovery-codes"}, {"GET", "/api/user/keyring"}} {
			if r := browser(route.method, route.path, nil); r.Code != 403 || !strings.Contains(r.Body.String(), "enrollment_required") {
				t.Fatal(plan, "restricted route escaped", route, r.Code, r.Body.String())
			}
		}
		q := appAuthQuery("app")
		q.Set("prompt", "none")
		r = browser("GET", "/oauth/authorize?"+q.Encode(), nil)
		if target, _ := url.Parse(r.Header().Get("Location")); target == nil || target.Query().Get("error") != "interaction_required" {
			t.Fatal(plan, "restricted OAuth escaped", r.Header().Get("Location"))
		}
		if r := browser("GET", "/api/auth/me", nil); r.Code != 200 || strings.Contains(r.Body.String(), "twoStepPrompt") {
			t.Fatal(plan, "me", r.Code, r.Body.String())
		}
		proof := enrollTOTP(t, ps.srv, browser, cookie.Value)
		r = browser("POST", "/api/auth/login", map[string]string{"username": addr, "password": "correct-horse-battery"})
		var step LoginResponse
		if err := json.Unmarshal(r.Body.Bytes(), &step); err != nil || !step.MFARequired {
			t.Fatal(plan, r.Body.String())
		}
		r = browser("POST", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": step.MFAToken, "code": proof})
		if r.Code != 200 || !strings.Contains(r.Body.String(), `"restricted":false`) {
			t.Fatal(plan, "compliant sign-in failed", r.Code, r.Body.String())
		}
		if r := browser("GET", "/api/user/applications", nil); r.Code != 200 {
			t.Fatal(plan, "enrolled member denied", r.Code, r.Body.String())
		}
	}
}

// An app asking for password assurance (acr_values=…password) with a fresh sign-in
// (prompt=login or max_age=0) never gets a session, or a code, without the account's
// second factor.
func TestPasswordACRNeverSkipsTheFactor(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	newClient(t, db, "notes", []string{"https://app.example/cb"}, []string{"openid"})
	browser := interactionBrowser(t, srv)
	r := browser("POST", "/api/auth/login", map[string]string{"username": u.Username, "password": "correct-horse-battery"})
	enrollTOTP(t, srv, browser, sessionCookie(r).Value)
	for _, fresh := range [][2]string{{"prompt", "login"}, {"max_age", "0"}} {
		q := appAuthQuery("notes")
		q.Set("acr_values", oauth.PasswordACR)
		q.Set(fresh[0], fresh[1])
		r := browser("GET", "/oauth/authorize?"+q.Encode(), nil)
		location, _ := url.Parse(r.Header().Get("Location"))
		raw := location.Query().Get("interaction")
		if raw == "" {
			t.Fatal(fresh, "fresh sign-in reused the session", location)
		}
		r = browser("POST", "/api/auth/login", map[string]string{"username": u.Username, "password": "correct-horse-battery", "interaction": raw})
		var step LoginResponse
		if err := json.Unmarshal(r.Body.Bytes(), &step); err != nil || !step.MFARequired || sessionCookie(r) != nil {
			t.Fatal(fresh, "password alone finished the sign-in", r.Code, r.Body.String())
		}
		r = browser("GET", "/oauth/authorize?interaction="+raw, nil)
		if location, _ := url.Parse(r.Header().Get("Location")); location != nil && location.Query().Get("code") != "" {
			t.Fatal(fresh, "a code was issued on the password alone", location)
		}
	}
}

// Self-hosted: no requirement, the same /me keys as before.
func TestSelfHostedTwoStepUnchanged(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	browser := interactionBrowser(t, srv)
	r := browser("POST", "/api/auth/login", map[string]string{"username": u.Username, "password": "correct-horse-battery"})
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"restricted":false`) {
		t.Fatal("sign-in", r.Code, r.Body.String())
	}
	r = browser("GET", "/api/auth/me", nil)
	var me map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &me) != nil {
		t.Fatal(r.Code, r.Body.String())
	}
	keys := []string{}
	for k := range me {
		keys = append(keys, k)
	}
	want := "access createdAt displayName email enrollment id mfaMethods passwordChangeRequired recoveryCodesNeedRegeneration role status username version"
	if got := strings.Join(slices.Sorted(slices.Values(keys)), " "); got != want {
		t.Fatalf("self-hosted /me keys changed:\n got %s\nwant %s", got, want)
	}
}
