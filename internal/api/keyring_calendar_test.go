package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const calendarTestCallback = "https://calendar.example.test/api/sso/kysignon/callback"
const calendarTestSecret = "calendar-fixture-secret"

func customerHandoffFixture(t *testing.T, client, callback string) (*provisionFixture, store.OrgID) {
	t.Helper()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	t.Cleanup(cleanup)
	createClient(t, db, client, "confidential", crypto.HashSHA256(calendarTestSecret), "", callback)
	allowTestAppAccess(t, db, client)
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	user := newOrgUser(t, db, org, "user")
	token := newSession(t, db, user, timeIn(1))
	p := calendarBrowserFixture(t, srv, db, user, token)
	// Model a completed factor step-up for fixture setup. Handoff uses the device evidence.
	const grant = "customer-fixture-step-up"
	if err := db.CreateStepUpToken(&store.StepUpToken{ID: uuid.NewString(), UserID: user.ID,
		SessionID: sessionIDFor(t, db, token), TokenHash: crypto.HashSHA256(grant), Operation: "POST " + keyringPath,
		FactorMethod: "totp", ExpiresAt: time.Now().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	p.initKeyringWithGrant(org, grant)

	return p, org
}

func calendarBrowserFixture(t *testing.T, srv *Server, db *store.Store, user *store.User, token string) *provisionFixture {
	t.Helper()
	csrf := srv.middleware.IssueCSRFToken(token)
	return &provisionFixture{
		t: t, cookies: map[string]*http.Cookie{},
		ring: uuid.NewString(), device: uuid.NewString(),
		capability: kb64('c', 32), sealed: kb64('s', 60),
		f: &stepUpFixture{srv: srv, store: db, user: user, cookie: &http.Cookie{Name: "kyidentity_session", Value: token},
			csrf: csrf, csrfCk: &http.Cookie{Name: "kyidentity_csrf", Value: csrf}},
	}
}

func calendarRecipient(t *testing.T) string {
	t.Helper()
	vector, err := os.ReadFile("testdata/keyring_xwing.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ Recipient string }
	if err := json.Unmarshal(vector, &fixture); err != nil || fixture.Recipient == "" {
		t.Fatal("missing X-Wing public key in handoff fixture")
	}
	return fixture.Recipient
}

// Exercise Calendar's registered, confidential client through the member handoff.
func TestHostedCalendarMemberKeyring(t *testing.T) {
	t.Parallel()
	const client = "kycalendar"
	const callback = calendarTestCallback
	p, org := customerHandoffFixture(t, client, callback)
	db, user := p.f.store, p.f.user
	q, verifier := testHandoffQuery(client, callback, calendarRecipient(t))
	denied := p.do("GET", "/oauth/authorize?"+q.Encode(), nil)
	target, err := url.Parse(denied.Header().Get("Location"))
	if err != nil || denied.Code != http.StatusFound || target.Query().Get("error") != "access_denied" {
		t.Fatal("Calendar authorization must require the customer organization entitlement")
	}
	if err := store.EnableOrgAppForTest(db, org, suiteAppRecord(t, db, client), "{}"); err != nil {
		t.Fatal(err)
	}
	start := func() string {
		t.Helper()
		w := p.do("GET", "/oauth/authorize?"+q.Encode(), nil)
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusFound || loc.Path != "/keyring-handoff" || loc.Query().Get("interaction") == "" {
			t.Fatal("Calendar member did not reach the handoff")
		}
		return loc.Query().Get("interaction")
	}

	id := start()
	path := "/api/user/keyring/handoff/" + id
	details := p.do("GET", path, nil)
	var d struct {
		Client   string `json:"client_id"`
		Redirect string `json:"redirect_uri"`
		Key      string `json:"keyring_pk"`
	}
	if details.Code != 200 || json.Unmarshal(details.Body.Bytes(), &d) != nil ||
		d.Client != client || d.Redirect != callback || d.Key != q.Get("keyring_pk") {
		t.Fatal("handoff details do not match the Calendar authorization")
	}
	device := [2]string{"X-Ky-Keyring-Device", p.capability}
	if w := p.provision(id, 2, device); w.Code != http.StatusBadRequest {
		t.Fatalf("provision with unsupported first version: %d", w.Code)
	}
	if w := p.provision(id, 1, device); w.Code != http.StatusNoContent {
		t.Fatalf("provision Calendar: %d", w.Code)
	}
	if w := p.provision(id, 1, device); w.Code != http.StatusConflict {
		t.Fatalf("repeat provision: %d", w.Code)
	}
	w := p.do("POST", path+"/complete", nil, device)
	var done struct {
		Code     string
		Redirect string `json:"redirect_uri"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Redirect != callback || done.Code == "" {
		t.Fatal("Calendar handoff did not return a code at its registered callback")
	}
	tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, client, calendarTestSecret, callback, verifier)
	if err != nil {
		t.Fatal(err)
	}
	claims := idTokenClaims(t, tokens.IDToken)
	handoff, _ := claims["keyring_handoff"].(map[string]any)
	if claims["aud"] != client || claims["sub"] != user.ID || claims["org_id"] != org.String() || handoff["delivered"] != true || handoff["key_version"] != float64(1) ||
		handoff["org_id"] != org.String() || handoff["keyring_version"] != p.ring {
		t.Fatal("Calendar code exchange did not attest delivery for this member and keyring")
	}
	if w := p.provision(id, 1, device); w.Code != http.StatusNotFound {
		t.Fatalf("consumed interaction: %d", w.Code)
	}

	// Effective access must still hold when the browser returns to an active interaction.
	id = start()
	app, err := db.GetAppRecord(suiteAppRecord(t, db, client))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppPolicy(app.ID, "assigned_only", true, app.Revision, nil); err != nil {
		t.Fatal(err)
	}
	if w := p.do("GET", "/api/user/keyring/handoff/"+id, nil); w.Code != http.StatusForbidden {
		t.Fatalf("details after access withdrawn: %d", w.Code)
	}
	if w := p.provision(id, 1, device); w.Code != http.StatusForbidden {
		t.Fatalf("provision after access withdrawn: %d", w.Code)
	}
	if w := p.do("POST", "/api/user/keyring/handoff/"+id+"/complete", nil, device); w.Code != http.StatusForbidden {
		t.Fatalf("completion after access withdrawn: %d", w.Code)
	}
}

// Change eligibility after an ordinary member opens a live handoff. The later
// requests must use current account and session state at each boundary.
func TestHostedCalendarHandoffAdmission(t *testing.T) {
	for _, tc := range []struct{ client, state string }{
		{"kycalendar", "export-only"}, {"kycalendar", "staff"}, {"kycalendar", "disabled"},
		{"kycalendar", "suspended"}, {"kycalendar", "guest"}, {"kycalendar", "bot"},
		{"kydrive", "export-only"}, {"kynotes", "export-only"}, {"kymessage-chat", "export-only"}, {"kypost", "export-only"},
	} {
		t.Run(tc.client+"/"+tc.state, func(t *testing.T) {
			t.Parallel()
			const callback = "https://app.example.test/callback"
			p, org := customerHandoffFixture(t, tc.client, callback)
			db, user := p.f.store, p.f.user
			if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
				t.Fatal(err)
			}
			if err := store.EnableOrgAppForTest(db, org, suiteAppRecord(t, db, tc.client), "{}"); err != nil {
				t.Fatal(err)
			}
			q, verifier := testHandoffQuery(tc.client, callback, testHandoffPoint(t))
			authorize := "/oauth/authorize?" + q.Encode()
			location := func(raw string) *url.URL {
				t.Helper()
				u, err := url.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			start := p.do("GET", authorize, nil)
			id := location(start.Header().Get("Location")).Query().Get("interaction")
			if start.Code != 302 || id == "" {
				t.Fatalf("initial member authorization: %d", start.Code)
			}
			device := [2]string{"X-Ky-Keyring-Device", p.capability}
			if w := p.provision(id, 1, device); w.Code != 204 {
				t.Fatalf("initial provisioning: %d", w.Code)
			}
			raw, err := store.OpenRawForTest(p.f.srv.cfg.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			update := func(stmt, id string) {
				t.Helper()
				res, err := raw.Exec(stmt, id)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := res.RowsAffected(); err != nil || n != 1 {
					t.Fatalf("fixture rows: %d, %v", n, err)
				}
			}
			// What an ordinary sign-in's ID token says about the key.
			var ordinary any
			if tc.state == "export-only" {
				earlier := p.do("GET", authorize, nil)
				w := p.do("POST", "/api/user/keyring/handoff/"+location(earlier.Header().Get("Location")).Query().Get("interaction")+"/complete", nil, device)
				var done struct{ Code string }
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Code == "" {
					t.Fatal("expected an ordinary member code")
				}
				tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, tc.client, calendarTestSecret, callback, verifier)
				if err != nil {
					t.Fatal(err)
				}
				ordinary = idTokenClaims(t, tokens.IDToken)["keyring_handoff"]
			}
			// Hold a completed member code across the staff transition as well.
			var outstanding string
			var candidate *store.AuthorizationCode
			if tc.client == "kycalendar" && tc.state == "staff" {
				earlier := p.do("GET", authorize, nil)
				interaction := location(earlier.Header().Get("Location")).Query().Get("interaction")
				w := p.do("POST", "/api/user/keyring/handoff/"+interaction+"/complete", nil, device)
				var done struct{ Code string }
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Code == "" {
					t.Fatal("expected an ordinary member code")
				}
				outstanding = done.Code
				candidate, err = db.GetValidAuthorizationCode(crypto.HashSHA256(outstanding))
				if err != nil || candidate == nil || !candidate.Keyring.Delivered {
					t.Fatal("expected a delivered Calendar claim")
				}
			}
			var headers [][2]string
			switch tc.state {
			case "export-only":
				if err := store.SetAccountHolderForTest(db, org, user.ID); err != nil {
					t.Fatal(err)
				}
				sid := sessionIDFor(t, db, p.f.cookie.Value)
				update("UPDATE orgs SET status='deletion_scheduled',delete_after=4102444800 WHERE id=$1", org.String())
				update("UPDATE sessions SET export_only=TRUE WHERE id=$1", sid)
				if export, err := db.SessionExportOnly(sid); err != nil || !export {
					t.Fatalf("export fixture: %v, %v", export, err)
				}
			case "staff":
				update("UPDATE orgs SET kind='staff' WHERE id=$1", org.String())
			case "disabled":
				update("UPDATE users SET status='disabled' WHERE id=$1", user.ID)
			case "suspended":
				update("UPDATE orgs SET status='suspended' WHERE id=$1", org.String())
			case "guest", "bot":
				// External guests have no Identity session. A confidential client's own
				// credentials likewise authenticate an application, never a member browser.
				p.f.cookie.Value = ""
				if tc.state == "bot" {
					headers = append(headers, [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(tc.client+":"+calendarTestSecret))})
				}
			}
			next := p.do("GET", authorize, nil, headers...)
			target := location(next.Header().Get("Location"))
			path := "/api/user/keyring/handoff/" + id
			details := p.do("GET", path, nil, headers...)
			complete := p.do("POST", path+"/complete", nil, append(headers, device)...)
			if tc.state != "export-only" {
				if next.Code != http.StatusFound || target.Path == "" || target.Path == "/keyring-handoff" || target.Query().Get("code") != "" {
					t.Errorf("ineligible authorization: status %d, path %q", next.Code, target.Path)
				}
				if tc.state == "staff" && target.Query().Get("error") != "access_denied" {
					t.Error("expected an explicit authorization refusal")
				}
				if (details.Code != 401 && details.Code != 403) || (complete.Code != 401 && complete.Code != 403) {
					t.Errorf("ineligible handoff details %d, completion %d", details.Code, complete.Code)
				}
				expectedCodes := 0
				if candidate != nil {
					// Simulate an eligibility change between the handler's final read and
					// the store write. The write must reject even a previously valid claim.
					candidate.ID = uuid.NewString()
					candidate.CodeHash = crypto.HashSHA256(candidate.ID)
					if err := db.CreateAuthorizationCode(candidate); !errors.Is(err, store.ErrAppAccessDenied) {
						t.Errorf("code write after transition: %v", err)
					}
					if _, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(outstanding, tc.client, calendarTestSecret, callback, verifier); !errors.Is(err, store.ErrAppAccessDenied) {
						t.Errorf("redeem after transition: %v", err)
					}
					expectedCodes = 1 // the previously completed code
				}
				var count int
				if err := p.rawScan("SELECT COUNT(*) FROM authorization_codes WHERE client_id=?", []any{tc.client}, &count); err != nil || count != expectedCodes {
					t.Errorf("authorization codes after refusal: %d, %v", count, err)
				}
				return
			}
			var done struct{ Code string }
			if w := p.provision(id, 2, device); w.Code < 400 {
				t.Errorf("an export-only session wrote a key: %d", w.Code)
			}
			assertKeyringEligible(t, p, false) // Settings offers it nothing to change
			if next.Code != 302 || target.Path != "/keyring-handoff" || details.Code != 200 || complete.Code != 200 || json.Unmarshal(complete.Body.Bytes(), &done) != nil || done.Code == "" {
				t.Fatalf("export handoff: authorize %d (%s), details %d, complete %d", next.Code, target.Path, details.Code, complete.Code)
			}
			tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, tc.client, calendarTestSecret, callback, verifier)
			if err != nil {
				t.Fatal(err)
			}
			claims := idTokenClaims(t, tokens.IDToken)
			handoff, _ := claims["keyring_handoff"].(map[string]any)
			if claims["export_only"] != true || handoff["delivered"] != true || handoff["keyring_version"] != p.ring || handoff["key_version"] != float64(1) || handoff["org_id"] != org.String() {
				t.Fatalf("export sign-in did not deliver the existing key: %v", handoff)
			}
			if !reflect.DeepEqual(ordinary, claims["keyring_handoff"]) {
				t.Errorf("an export sign-in's keyring_handoff is %v, an ordinary one's %v", claims["keyring_handoff"], ordinary)
			}
		})
	}
}
