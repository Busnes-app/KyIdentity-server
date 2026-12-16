package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var nativePageTarget = regexp.MustCompile(`href="([^"]+)"`)

// nativeTarget reads the tap-to-continue link a native App Link callback gets instead of a 302.
func nativeTarget(t *testing.T, r *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if r.Code != 200 || r.Header().Get("Location") != "" {
		t.Fatalf("native callback answered %d, Location %q", r.Code, r.Header().Get("Location"))
	}
	var target *url.URL
	for _, m := range nativePageTarget.FindAllStringSubmatch(r.Body.String(), -1) {
		u, err := url.Parse(html.UnescapeString(m[1]))
		if err == nil && u.Path == nativeAndroidCallbackPath {
			target = u
		}
	}
	if target == nil {
		t.Fatalf("no callback link in the native page: %s", r.Body.String())
	}
	return target
}

// TestNativeResetAssuranceContract pins the sign-in contract that KyCalendar's native reset
// relies on (Calendar Android design §4.3 step 1, §4.4 check 1, work item K-0). The phone asks
// for prompt=login, max_age=0 and acr_values=urn:kysignon:acr:mfa on its App Link callback.
// KyIdentity must then issue a code only after a fresh interaction completed with a real
// second factor, and the ID token must say so: acr urn:kysignon:acr:mfa, an amr naming the
// factor and "mfa", and auth_time from this sign-in. A recovery code or a password alone never
// yields a code, and an earlier MFA session never skips the fresh interaction.
func TestNativeResetAssuranceContract(t *testing.T) {
	t.Parallel()
	const callback = "https://calendar.staging.krotri.app" + nativeAndroidCallbackPath
	for _, method := range []string{"totp", "recovery", "password"} {
		t.Run(method, func(t *testing.T) {
			srv, db, _, _, engine, cleanup := setupTestServer(t)
			defer cleanup()
			u := newUser(t, db, "user")
			newClient(t, db, "kycalendar", []string{callback}, []string{"openid"})
			var secret string
			var recovery []string
			if method != "password" {
				var err error
				if secret, _, err = srv.mfaEngine.GenerateTOTPSecret(u.Username, "KyIdentity"); err != nil {
					t.Fatal(err)
				}
				if err := srv.mfaEngine.SaveUserTOTP(u.ID, secret, nil); err != nil {
					t.Fatal(err)
				}
				if recovery, err = srv.mfaEngine.GenerateRecoveryCodes(u.ID, nil); err != nil {
					t.Fatal(err)
				}
			}
			verifier := strings.Repeat("n", 43)
			sum := sha256.Sum256([]byte(verifier))
			q := url.Values{"client_id": {"kycalendar"}, "redirect_uri": {callback}, "response_type": {"code"}, "scope": {"openid"},
				"state": {"st"}, "nonce": {"nc"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
				"prompt": {"login"}, "max_age": {"0"}, "acr_values": {"urn:kysignon:acr:mfa"}}
			browser := interactionBrowser(t, srv)
			begin := func() string {
				t.Helper()
				r := browser("GET", "/oauth/authorize?"+q.Encode(), nil)
				location, _ := url.Parse(r.Header().Get("Location"))
				raw := location.Query().Get("interaction")
				if location.Path != "/login" || raw == "" {
					t.Fatalf("no fresh interaction: %d %s", r.Code, r.Header().Get("Location"))
				}
				return raw
			}
			raw := begin()
			r := browser("POST", "/api/auth/login", map[string]string{"username": u.Username, "password": "correct-horse-battery", "interaction": raw})
			if method == "password" {
				// No second factor enrolled: the MFA request is refused, never downgraded.
				if r.Code != 403 || !strings.Contains(r.Body.String(), "factor_enrollment_required") {
					t.Fatalf("password-only login under acr mfa: %d %s", r.Code, r.Body.String())
				}
				if code := nativeTargetOrNone(t, browser("GET", "/oauth/authorize?interaction="+raw, nil)); code != "" {
					t.Fatal("password-only sign-in got a code")
				}
				return
			}
			var begun LoginResponse
			if err := json.Unmarshal(r.Body.Bytes(), &begun); err != nil || !begun.MFARequired {
				t.Fatalf("MFA begin: %s", r.Body.String())
			}
			path, code := "/api/auth/mfa/totp/verify", testTOTPCode(t, secret)
			if method == "recovery" {
				path, code = "/api/auth/mfa/recovery/verify", recovery[0]
			}
			if r := browser("POST", path, map[string]string{"mfaToken": begun.MFAToken, "code": code}); r.Code != 200 {
				t.Fatalf("factor: %d %s", r.Code, r.Body.String())
			}
			target := nativeTarget(t, browser("GET", "/oauth/authorize?interaction="+raw, nil))
			if method == "recovery" {
				if target.Query().Get("code") != "" || target.Query().Get("error") != "login_required" {
					t.Fatalf("recovery satisfied the reset contract: %s", target)
				}
				return
			}
			got := target.Query().Get("code")
			if got == "" || target.Query().Get("state") != "st" {
				t.Fatalf("TOTP did not satisfy the reset contract: %s", target)
			}
			tokens, err := engine.ExchangeAuthorizationCode(got, "kycalendar", "", callback, verifier)
			if err != nil {
				t.Fatal(err)
			}
			claims, err := srv.keyManager.VerifyJWT(tokens.IDToken, srv.cfg.IssuerURL, "id_token")
			if err != nil {
				t.Fatal(err)
			}
			amr, _ := claims["amr"].([]any)
			authTime, _ := claims["auth_time"].(float64)
			if claims["acr"] != "urn:kysignon:acr:mfa" || !slices.Contains(amr, any("otp")) || !slices.Contains(amr, any("mfa")) ||
				time.Since(time.Unix(int64(authTime), 0)) > time.Minute || claims["nonce"] != "nc" {
				t.Fatalf("reset sign-in claims: %v", claims)
			}
			// The session now holds fresh MFA, yet the same request still demands a new sign-in.
			begin()
		})
	}
}

// nativeTargetOrNone returns the code a native page carries, or "" when the answer is not a
// native page with a code (an error page or a JSON refusal).
func nativeTargetOrNone(t *testing.T, r *httptest.ResponseRecorder) string {
	t.Helper()
	m := nativePageTarget.FindStringSubmatch(r.Body.String())
	if r.Code != 200 || m == nil {
		return ""
	}
	u, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		return ""
	}
	return u.Query().Get("code")
}
