package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

var nativePageAnchor = regexp.MustCompile(`<a [^>]*href="([^"]+)"`)

// nativeTarget reads the tap-to-continue link a native App Link callback gets instead of a 302.
// The page must carry exactly one link, to exactly the registered callback.
func nativeTarget(t *testing.T, r *httptest.ResponseRecorder, callback string) *url.URL {
	t.Helper()
	if r.Code != 200 || r.Header().Get("Location") != "" {
		t.Fatalf("native callback answered %d, Location %q", r.Code, r.Header().Get("Location"))
	}
	links := nativePageAnchor.FindAllStringSubmatch(r.Body.String(), -1)
	if len(links) != 1 {
		t.Fatalf("native page carries %d links: %s", len(links), r.Body.String())
	}
	u, err := url.Parse(html.UnescapeString(links[0][1]))
	if err != nil {
		t.Fatal(err)
	}
	base := *u
	base.RawQuery = ""
	if base.String() != callback {
		t.Fatalf("native page links to %s, want %s", u, callback)
	}
	return u
}

// TestNativeResetAssuranceContract pins the sign-in contract that KyCalendar's native reset
// relies on (Calendar Android design §4.3 step 1, §4.4 check 1, work item K-0). The phone asks
// for prompt=login, max_age=0 and acr_values=urn:kysignon:acr:mfa on its App Link callback.
// KyIdentity must then issue a code only after a fresh interaction completed with a real
// second factor, and the ID token must say so: acr urn:kysignon:acr:mfa, an amr naming the
// factor and "mfa", and auth_time from this sign-in. A recovery code or a password alone never
// yields a code, and an earlier MFA session never skips the fresh interaction. Push and
// passkey-only sign-in reach the same claims through addAuthenticationClaims:
// TestAuthorizationPreservesAuthenticationEvidence pins push, and TestPasskeyAMR pins the
// passkey-only amr without "pwd".
func TestNativeResetAssuranceContract(t *testing.T) {
	t.Parallel()
	const callback = "https://calendar.staging.krotri.app" + nativeAndroidCallbackPath
	for _, method := range []string{"totp", "passkey", "recovery", "password"} {
		t.Run(method, func(t *testing.T) {
			srv, db, _, _, engine, cleanup := setupTestServer(t)
			defer cleanup()
			u := newUser(t, db, "user")
			newClient(t, db, "kycalendar", []string{callback}, []string{"openid"})
			var secret string
			var recovery []string
			key := newTestAuthenticator(t, "cmVzZXQ")
			if method == "passkey" {
				enrolPasskey(t, db, u.ID, key)
			}
			if method == "totp" || method == "recovery" {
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
				// The interaction stays unfinished: no code, no native page.
				if r := browser("GET", "/oauth/authorize?interaction="+raw, nil); r.Code != 400 || strings.Contains(r.Body.String(), "code=") {
					t.Fatalf("password-only sign-in finished the interaction: %d %s", r.Code, r.Body.String())
				}
				return
			}
			var begun LoginResponse
			if err := json.Unmarshal(r.Body.Bytes(), &begun); err != nil || !begun.MFARequired {
				t.Fatalf("MFA begin: %s", r.Body.String())
			}
			// The password proof time, read before the factor completes: the reference for both
			// the code's evidence and the ID token's auth_time.
			mfaToken, err := srv.mfaEngine.ValidateMFAToken(begun.MFAToken)
			if err != nil || mfaToken.PrimaryAuthenticatedAt == nil {
				t.Fatalf("MFA token: %+v %v", mfaToken, err)
			}
			primary := mfaToken.PrimaryAuthenticatedAt.Unix()
			var factor *httptest.ResponseRecorder
			switch method {
			case "totp":
				factor = browser("POST", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": begun.MFAToken, "code": testTOTPCode(t, secret)})
			case "recovery":
				factor = browser("POST", "/api/auth/mfa/recovery/verify", map[string]string{"mfaToken": begun.MFAToken, "code": recovery[0]})
			case "passkey":
				factor = browser("POST", "/api/auth/mfa/webauthn/verify", assertionFields(t, srv, begun.MFAToken, key, true))
			}
			if factor.Code != 200 {
				t.Fatalf("factor: %d %s", factor.Code, factor.Body.String())
			}
			target := nativeTarget(t, browser("GET", "/oauth/authorize?interaction="+raw, nil), callback)
			if target.Query().Get("state") != "st" {
				t.Fatalf("state lost: %s", target)
			}
			if method == "recovery" {
				if target.Query().Get("code") != "" || target.Query().Get("error") != "login_required" {
					t.Fatalf("recovery satisfied the reset contract: %s", target)
				}
				return
			}
			got := target.Query().Get("code")
			if got == "" {
				t.Fatalf("%s did not satisfy the reset contract: %s", method, target)
			}
			stored, err := db.GetValidAuthorizationCode(crypto.HashSHA256(got))
			if err != nil || stored == nil || stored.PrimaryAuthenticatedAt == nil || stored.PrimaryAuthenticatedAt.Unix() != primary ||
				time.Since(*stored.PrimaryAuthenticatedAt) > time.Minute {
				t.Fatalf("code evidence: %+v %v", stored, err)
			}
			tokens, err := engine.ExchangeAuthorizationCode(got, "kycalendar", "", callback, verifier)
			if err != nil {
				t.Fatal(err)
			}
			claims, err := srv.keyManager.VerifyJWT(tokens.IDToken, srv.cfg.IssuerURL, "id_token")
			if err != nil {
				t.Fatal(err)
			}
			wantAMR := map[string][]any{"totp": {"pwd", "otp", "mfa"}, "passkey": {"pwd", "urn:kysignon:amr:webauthn", "mfa"}}[method]
			// auth_time is this interaction's password proof, not the code's or the token's time.
			if claims["acr"] != "urn:kysignon:acr:mfa" || !reflect.DeepEqual(claims["amr"], wantAMR) ||
				claims["auth_time"] != float64(primary) || claims["nonce"] != "nc" {
				t.Fatalf("reset sign-in claims: %v", claims)
			}
			// The session now holds fresh MFA, yet the same request opens a new interaction that
			// can't be resumed without signing in again.
			again := begin()
			if again == raw {
				t.Fatal("the request reused the spent interaction")
			}
			if r := browser("GET", "/oauth/authorize?interaction="+again, nil); r.Code != 400 {
				t.Fatalf("a fresh interaction resumed without a new sign-in: %d", r.Code)
			}
		})
	}
}
