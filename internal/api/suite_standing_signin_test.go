package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const standingTOTPSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

// may_open is about what a sign-in to the app would give, so this signs in for real, from the
// app's authorize request to its token, and asks for the standing of the same person at the
// same moment. Everything that keeps a person out for good, whatever they try, must agree;
// what only concerns one attempt or one device is not in here (docs/SUITE-DIRECTORY.md).
func TestSuiteStandingAgreesWithSigningIn(t *testing.T) {
	t.Parallel()
	srv, db, orgA, _, cleanup := multiSuite(t)
	defer cleanup()
	if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	// Each sign-in comes a while after the last one, so no limit counts them together.
	now := time.Now()
	srv.middleware.now = func() time.Time { return now }
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(query string) {
		t.Helper()
		if _, err := raw.Exec(query); err != nil {
			t.Fatal(query, err)
		}
	}
	a, app, people := orgA.String(), suiteAppRecord(t, db, "kycalendar"), 0
	// Somebody new for every sign-in: an authenticator code is good once.
	person := func(factors ...string) (string, *testAuthenticator) {
		t.Helper()
		people++
		id := fmt.Sprintf("p%d", people)
		if err := db.Org(orgA).CreateUser(&store.User{ID: id, Username: id, Email: id + "@example.test", Role: "user", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		registerFixturePassword(t, srv, id, "correct-horse-battery")
		key := newTestAuthenticator(t, "key-"+id)
		if slices.Contains(factors, "totp") {
			if err := srv.mfaEngine.SaveUserTOTP(id, standingTOTPSecret, nil); err != nil {
				t.Fatal(err)
			}
		}
		if slices.Contains(factors, "webauthn") {
			enrolPasskey(t, db, id, key)
		}
		return id, key
	}
	// check signs in, compares, and answers may_open. want is what refuses the sign-in, "" for
	// one that works, "any" to take the sign-in's word.
	check := func(name, id string, key *testAuthenticator, want string) bool {
		t.Helper()
		now = now.Add(time.Hour)
		code, body := suiteBody(t, srv, standingPath(a, id), "")
		var standing store.SuiteStanding
		if code != http.StatusOK || json.Unmarshal([]byte(body), &standing) != nil {
			t.Fatalf("%s: standing %d %s", name, code, body)
		}
		got := standingSignIn(t, srv, id, key)
		if want != "any" && (got == "") != (want == "") || want != "any" && !strings.Contains(got, want) {
			t.Errorf("%s: the sign-in was refused with %q, want %q", name, got, want)
		}
		if standing.MayOpen != (got == "") {
			t.Errorf("%s: may_open is %v, and the sign-in was refused with %q", name, standing.MayOpen, got)
		}
		return standing.MayOpen
	}

	policy := func(required bool, mask int) {
		t.Helper()
		exec(fmt.Sprintf(`UPDATE enrollment_policies SET required=%v,allowed_mask=%d WHERE scope='org:%s'`, required, mask, a))
	}
	due := func(id string, at int64) {
		t.Helper()
		exec(`DELETE FROM enrollment_deadlines WHERE user_id='` + id + `'`)
		exec(fmt.Sprintf(`INSERT INTO enrollment_deadlines(user_id,scope,due_at) VALUES('%s','org:%s',%d)`, id, a, at))
	}

	policy(false, 7)
	for _, c := range []struct{ name, set, unset, want string }{
		{"nothing against it", ``, ``, ``},
		{"a disabled account", `UPDATE users SET status='disabled' WHERE id='%s'`, ``, "invalid_credentials"},
		{"an account that has ended", `UPDATE users SET ends_at=1000000000 WHERE id='%s'`, ``, "invalid_credentials"},
		{"an unfinished account", `UPDATE users SET status='disabled',pending=TRUE WHERE id='%s'`, ``, "invalid_credentials"},
		{"a password to choose first", `UPDATE users SET password_change_required=TRUE WHERE id='%s'`, ``, "refused"},
		{"the app is off for the organisation", `UPDATE org_apps SET enabled=FALSE WHERE org_id='` + a + `'`, `UPDATE org_apps SET enabled=TRUE WHERE org_id='` + a + `'`, "access_denied"},
		{"the app isn't given to the person", `UPDATE org_apps SET access_mode='assigned_only' WHERE org_id='` + a + `'`, `UPDATE org_apps SET access_mode=NULL WHERE org_id='` + a + `'`, "access_denied"},
		{"the app is off for everybody", `UPDATE app_registry SET enabled=FALSE WHERE id='` + app + `'`, `UPDATE app_registry SET enabled=TRUE WHERE id='` + app + `'`, "access_denied"},
		{"a suspended organisation", `UPDATE orgs SET status='suspended',status_reason='abuse' WHERE id='` + a + `'`, `UPDATE orgs SET status='active',status_reason='' WHERE id='` + a + `'`, "refused"},
		{"an organisation that will be deleted", `UPDATE orgs SET status='deletion_scheduled',status_reason='abuse',delete_after=4000000000 WHERE id='` + a + `'`, `UPDATE orgs SET status='active',status_reason='',delete_after=NULL WHERE id='` + a + `'`, "refused"},
	} {
		id, key := person()
		if c.set != "" {
			exec(strings.ReplaceAll(c.set, "%s", id))
		}
		check(c.name, id, key, c.want)
		if c.unset != "" {
			exec(c.unset)
		}
	}

	// Two-step sign-in: the organisation's rule, the app's own, and both at once.
	allowed, refused := 0, 0
	for _, factor := range []string{"password", "mfa", "passkey"} {
		exec(`UPDATE app_registry SET auth_factor='` + factor + `' WHERE id='` + app + `'`)
		for _, rule := range []struct {
			name     string
			required bool
			mask     int
			due      int64
		}{
			{"not required", false, 7, 0},
			{"a code app, later", true, 1, 4000000000}, {"a code app, now", true, 1, 1000000000},
			{"a passkey, later", true, 4, 4000000000}, {"a passkey, now", true, 4, 1000000000},
			{"either, later", true, 5, 4000000000}, {"either, now", true, 5, 1000000000},
		} {
			policy(rule.required, rule.mask)
			for _, has := range [][]string{nil, {"totp"}, {"webauthn"}, {"totp", "webauthn"}} {
				id, key := person(has...)
				if rule.required {
					due(id, rule.due)
				}
				name := fmt.Sprintf("the app asks for %s, the organisation for %s, the person has %v", factor, rule.name, has)
				if check(name, id, key, "any") {
					allowed++
				} else {
					refused++
				}
			}
		}
	}
	if allowed < 20 || refused < 20 {
		t.Errorf("the table is lopsided: %d allowed, %d refused", allowed, refused)
	}

	exec(`UPDATE app_registry SET auth_factor='password' WHERE id='` + app + `'`)
	policy(false, 7)
	id, key := person()
	if _, err := db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	check("an organisation a restore holds", id, key, "refused")
}

// standingSignIn signs the person in to Calendar with a new browser, trying each second step
// the server offers, and answers "" once the app has its token, or else the last refusal.
func standingSignIn(t *testing.T, srv *Server, id string, key *testAuthenticator) string {
	t.Helper()
	methods, last := []string{""}, ""
	for i := 0; i < len(methods); i++ {
		browser := interactionBrowser(t, srv)
		refusal := func(step string, r *httptest.ResponseRecorder) string {
			t.Helper()
			if r.Code == http.StatusTooManyRequests || r.Code >= 500 {
				t.Fatalf("%s: %s: %d %s", id, step, r.Code, r.Body)
			}
			return fmt.Sprintf("refused at %s: %d %s %s", step, r.Code, r.Header().Get("Location"), strings.TrimSpace(r.Body.String()))
		}
		q := appAuthQuery("kycalendar")
		q.Set("redirect_uri", "https://cal.example.test/cb")
		r := browser("GET", "/oauth/authorize?"+q.Encode(), nil)
		location, _ := url.Parse(r.Header().Get("Location"))
		interaction := location.Query().Get("interaction")
		if interaction == "" {
			return refusal("the app's request", r)
		}
		r = browser("POST", "/api/auth/login", map[string]string{"username": id, "password": "correct-horse-battery", "interaction": interaction})
		var answer LoginResponse
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &answer) != nil {
			return refusal("the password", r)
		}
		if answer.MFARequired {
			if i == 0 {
				methods = answer.MFAMethods
			}
			switch methods[i] {
			case "totp":
				r = browser("POST", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": answer.MFAToken, "code": testTOTPCode(t, standingTOTPSecret)})
			case "webauthn":
				r = browser("POST", "/api/auth/mfa/webauthn/verify", assertionFields(t, srv, answer.MFAToken, key, true))
			default:
				t.Fatalf("%s: offered %q", id, methods[i])
			}
			if r.Code != http.StatusOK { // these are right, so no refusal belongs here
				t.Fatalf("%s: %s: %d %s", id, methods[i], r.Code, r.Body)
			}
		}
		r = browser("GET", "/oauth/authorize?interaction="+interaction, nil)
		location, _ = url.Parse(r.Header().Get("Location"))
		code := location.Query().Get("code")
		if code == "" {
			last = refusal("the way back to the app", r)
			continue
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://cal.example.test/cb"}, "code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}}
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("kycalendar", "cal-secret")
		token := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(token, req)
		if token.Code == http.StatusOK {
			return ""
		}
		last = refusal("the token", token)
	}
	return last
}
