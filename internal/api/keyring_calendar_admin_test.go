package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func calendarAdminFixture(t *testing.T, tenancy, kind string, mfa bool) (*provisionFixture, store.OrgID, *store.AppRole) {
	t.Helper()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = tenancy })
	t.Cleanup(cleanup)
	if err := db.SetSetting(store.TenancySetting, tenancy); err != nil {
		t.Fatal(err)
	}
	org := db.DefaultOrg().ID()
	if kind != "default" {
		var err error
		org, err = store.CreateOrgForTest(db, kind)
		if err != nil {
			t.Fatal(err)
		}
	}
	createClient(t, db, "kycalendar", "confidential", crypto.HashSHA256(calendarTestSecret), "", calendarTestCallback)
	allowTestAppAccess(t, db, "kycalendar")
	app := suiteAppRecord(t, db, "kycalendar")
	if kind == "staff" {
		if err := store.EnableOrgAppForTest(db, org, app, "{}"); err != nil {
			t.Fatal(err)
		}
	}
	role, err := db.CreateAppRole(app, "kycalendar.admin", "Calendar administrator", nil)
	if err != nil {
		t.Fatal(err)
	}
	u := newOrgUser(t, db, org, "admin")
	p := calendarBrowserFixture(t, srv, db, u, calendarAdminSession(t, db, u, mfa))
	p.mfa = mfa
	return p, org, role
}

func calendarAdminSession(t *testing.T, db *store.Store, u *store.User, mfa bool) string {
	t.Helper()
	now := time.Now().UTC()
	token := uuid.NewString()
	sess := &store.Session{ID: uuid.NewString(), UserID: u.ID, SessionTokenHash: crypto.HashSHA256(token), ExpiresAt: now.Add(time.Hour)}
	if mfa {
		sess.PrimaryAuthenticatedAt = &now
		sess.FactorAuthenticatedAt = &now
		sess.FactorMethod = "totp"
	}
	if err := db.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	return token
}

// signInAgain checks that a change to who holds kycalendar.admin, a right KyIdentity
// evaluates, ended the administrator's session (ended false: it did not), and signs in again.
func (p *provisionFixture) signInAgain(ended bool) {
	p.t.Helper()
	if w := p.do("GET", "/api/auth/me", nil); (w.Code == http.StatusUnauthorized) != ended {
		p.t.Fatalf("the session from before the role change: %d", w.Code)
	}
	token := calendarAdminSession(p.t, p.f.store, p.f.user, p.mfa)
	p.f.cookie = &http.Cookie{Name: "kyidentity_session", Value: token}
	p.f.csrf = p.f.srv.middleware.IssueCSRFToken(token)
	p.f.csrfCk = &http.Cookie{Name: "kyidentity_csrf", Value: p.f.csrf}
}

func assertKeyringEligible(t *testing.T, p *provisionFixture, want bool) {
	t.Helper()
	w := p.do("GET", "/api/auth/me", nil)
	var me struct {
		Eligible *bool `json:"keyringEligible"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &me) != nil {
		t.Fatalf("could not read current user, status %d", w.Code)
	}
	if p.f.srv.cfg.Tenancy != "multi" {
		if me.Eligible != nil {
			t.Fatal("unexpected self-hosted keyringEligible")
		}
		return
	}
	if me.Eligible == nil || *me.Eligible != want {
		t.Fatalf("keyringEligible: want %v, status %d", want, w.Code)
	}
}

func calendarAdminAuthorize(t *testing.T, p *provisionFixture, client string) (*url.URL, string) {
	t.Helper()
	q, verifier := testHandoffQuery(client, calendarTestCallback, calendarRecipient(t))
	w := p.do("GET", "/oauth/authorize?"+q.Encode(), nil)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != 302 || u.Path == "" {
		t.Fatalf("authorize %s: %d", client, w.Code)
	}
	return u, verifier
}

func adminInteraction(t *testing.T, p *provisionFixture) (string, string) {
	t.Helper()
	u, v := calendarAdminAuthorize(t, p, "kycalendar")
	id := u.Query().Get("interaction")
	if u.Path != "/keyring-handoff" || id == "" {
		t.Fatalf("expected Calendar handoff, got %s (%s)", u.Path, u.Query().Get("error"))
	}
	return id, v
}

func TestHostedCalendarAdminKeyring(t *testing.T) {
	t.Parallel()
	p, org, role := calendarAdminFixture(t, "multi", "default", true)
	db, user := p.f.store, p.f.user
	app := suiteAppRecord(t, db, "kycalendar")
	assign := func(on bool) {
		t.Helper()
		if err := db.Org(org).SetAppRoleAssignment(app, role.ID, "users", user.ID, on, nil); err != nil {
			t.Fatal(err)
		}
	}
	assertKeyringEligible(t, p, false)
	assign(true)
	p.signInAgain(true)
	assertKeyringEligible(t, p, true)
	id, verifier := adminInteraction(t, p)
	path := "/api/user/keyring/handoff/" + id
	details := p.do("GET", path, nil)
	var state struct {
		Version *string `json:"keyring_version"`
	}
	if details.Code != 200 || json.Unmarshal(details.Body.Bytes(), &state) != nil || state.Version == nil || *state.Version != "" {
		t.Fatal("first Calendar handoff must offer root setup")
	}
	grant := uuid.NewString()
	sid := sessionIDFor(t, db, p.f.cookie.Value)
	if err := db.CreateStepUpToken(&store.StepUpToken{ID: uuid.NewString(), UserID: user.ID, SessionID: sid, TokenHash: crypto.HashSHA256(grant), Operation: "POST " + keyringPath, FactorMethod: "totp", ExpiresAt: time.Now().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	p.initKeyringWithGrant(org, grant)
	if w := p.provision(id, 1); w.Code != 403 {
		t.Fatalf("provision without evidence: %d", w.Code)
	}
	device := [2]string{"X-Ky-Keyring-Device", p.capability}
	if w := p.provision(id, 1, device); w.Code != 204 {
		t.Fatalf("provision: %d", w.Code)
	}
	w := p.do("POST", path+"/complete", nil, device)
	var done struct{ Code string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Code == "" {
		t.Fatalf("complete: %d", w.Code)
	}
	tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kycalendar", calendarTestSecret, calendarTestCallback, verifier)
	if err != nil {
		t.Fatal(err)
	}
	claims := idTokenClaims(t, tokens.IDToken)
	handoff, _ := claims["keyring_handoff"].(map[string]any)
	roles, _ := claims["roles"].([]any)
	if len(roles) != 1 || roles[0] != "kycalendar.admin" || handoff["delivered"] != true || handoff["key_version"] != float64(1) {
		t.Fatal("admin token lacks its Calendar role or delivery evidence")
	}
	if w := p.do("GET", "/api/keyring/app", nil, [2]string{"Authorization", "Bearer " + tokens.AccessToken}); w.Code != 403 {
		t.Fatalf("bearer key read: %d", w.Code)
	}

	id, verifier = adminInteraction(t, p)
	w = p.do("POST", "/api/user/keyring/handoff/"+id+"/complete", map[string]bool{"delivered": true})
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil {
		t.Fatalf("skip: %d", w.Code)
	}
	tokens, err = p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, "kycalendar", calendarTestSecret, calendarTestCallback, verifier)
	if err != nil {
		t.Fatal(err)
	}
	handoff, _ = idTokenClaims(t, tokens.IDToken)["keyring_handoff"].(map[string]any)
	if handoff["delivered"] != false {
		t.Fatal("skip attested delivery")
	}

	login := store.KeyringSession{SessionID: sid, UserID: user.ID}
	for _, client := range []string{"kydrive", "kynotes", "kymessage", "kymessage-chat", "kypost", "kyvault", "other"} {
		newClient(t, db, client, []string{calendarTestCallback}, []string{"openid"})
		target, verifier := calendarAdminAuthorize(t, p, client)
		if target.Path == "/keyring-handoff" || target.Query().Get("code") == "" {
			t.Fatalf("%s: expected ordinary sign-in", client)
		}
		tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(target.Query().Get("code"), client, "", calendarTestCallback, verifier)
		if err != nil {
			t.Fatal(err)
		}
		otherClaim, _ := idTokenClaims(t, tokens.IDToken)["keyring_handoff"].(map[string]any)
		if otherClaim["delivered"] != false {
			t.Fatalf("%s attested key delivery", client)
		}
		if w := p.do("GET", keyringPath+"/apps/"+client, nil); w.Code != 403 {
			t.Fatalf("read %s: %d", client, w.Code)
		}
		if w := p.do("PUT", keyringPath+"/apps/"+client, map[string]any{"keyring_version": p.ring, "key_version": 1, "sealed": p.sealed}); w.Code != 403 {
			t.Fatalf("write %s: %d", client, w.Code)
		}
		if _, err := db.Org(org).KeyringAppKey(login, client); !errors.Is(err, store.ErrKeyringDenied) {
			t.Fatalf("store read %s: %v", client, err)
		}
		if err := db.Org(org).PutKeyringAppKey(login, p.ring, client, store.KeyringAppKey{Version: 1, Sealed: p.sealed}, store.KeyringGrant{}, nil); !errors.Is(err, store.ErrKeyringDenied) {
			t.Fatalf("store write %s: %v", client, err)
		}
		if _, err := db.Org(org).KeyringHandoffClaim(login, client, true); !errors.Is(err, store.ErrKeyringDenied) {
			t.Fatalf("store claim %s: %v", client, err)
		}
		if err := db.Org(org).ProvisionKeyringAppKey(login, p.ring, client, p.sealed, store.KeyringEvidence{}, nil, nil); !errors.Is(err, store.ErrKeyringDenied) {
			t.Fatalf("store provision %s: %v", client, err)
		}
	}
	id, _ = adminInteraction(t, p)
	assign(false)
	// The removal ended the session the interaction belongs to.
	path = "/api/user/keyring/handoff/" + id
	if w := p.do("GET", keyringPath, nil); w.Code != 401 {
		t.Fatalf("status after revocation: %d", w.Code)
	}
	if w := p.do("GET", path, nil); w.Code != 401 {
		t.Fatalf("details after revocation: %d", w.Code)
	}
	if w := p.do("POST", path+"/complete", nil, device); w.Code != 401 {
		t.Fatalf("complete after revocation: %d", w.Code)
	}
	if w := p.provision(id, 1, device); w.Code != 401 {
		t.Fatalf("provision after revocation: %d", w.Code)
	}
	p.signInAgain(true)
	assertKeyringEligible(t, p, false)
	if w := p.do("GET", keyringPath, nil); w.Code != 403 {
		t.Fatalf("status after signing in again: %d", w.Code)
	}
}

func TestCalendarAdminAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, tenancy, kind string
		mfa                 bool
	}{
		{"staff", "multi", "staff", true},
		{"single-tenant", "single", "default", true},
		{"no-factor", "multi", "default", false},
		{"group", "multi", "default", true},
		{"no-access", "multi", "default", true},
		{"export", "multi", "default", true},
		{"export-scheduled", "multi", "default", true},
		{"other-role", "multi", "default", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, org, role := calendarAdminFixture(t, tc.tenancy, tc.kind, tc.mfa)
			db, u := p.f.store, p.f.user
			app := suiteAppRecord(t, db, "kycalendar")
			if tc.name == "other-role" {
				var err error
				role, err = db.CreateAppRole(app, "kycalendar.admin.read", "Other role", nil)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "group" {
				group := &store.Group{ID: uuid.NewString(), Name: "Calendar signers"}
				if err := db.Org(org).CreateGroup(group, nil); err != nil {
					t.Fatal(err)
				}
				if err := db.Org(org).SetGroupMembership(group.ID, u.ID, true, nil); err != nil {
					t.Fatal(err)
				}
				if err := db.Org(org).SetAppRoleAssignment(app, role.ID, "groups", group.ID, true, nil); err != nil {
					t.Fatal(err)
				}
				p.signInAgain(true)
				assertKeyringEligible(t, p, true)
				adminInteraction(t, p)
				if err := db.Org(org).SetGroupMembership(group.ID, u.ID, false, nil); err != nil {
					t.Fatal(err)
				}
				p.signInAgain(true)
			} else {
				if err := db.Org(org).SetAppRoleAssignment(app, role.ID, "users", u.ID, true, nil); err != nil {
					t.Fatal(err)
				}
				p.signInAgain(tc.name != "other-role")
			}
			if tc.name == "no-access" {
				a, err := db.GetAppRecord(app)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.SetAppPolicy(app, "assigned_only", true, a.Revision, nil); err != nil {
					t.Fatal(err)
				}
			}
			if strings.HasPrefix(tc.name, "export") {
				sid := sessionIDFor(t, db, p.f.cookie.Value)
				raw, err := store.OpenRawForTest(p.f.srv.cfg.DBPath)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				if _, err := raw.Exec("UPDATE sessions SET export_only=TRUE WHERE id=$1", sid); err != nil {
					t.Fatal(err)
				}
				if tc.name == "export" {
					// Paid again, the session is an ordinary one.
					assertKeyringEligible(t, p, true)
					if _, err := raw.Exec("UPDATE orgs SET status='suspended',status_reason='payment' WHERE id=$1", org.String()); err != nil {
						t.Fatal(err)
					}
				}
				if tc.name == "export-scheduled" {
					if err := store.SetAccountHolderForTest(db, org, u.ID); err != nil {
						t.Fatal(err)
					}
					if _, err := raw.Exec("UPDATE orgs SET status='deletion_scheduled',delete_after=4102444800 WHERE id=$1", org.String()); err != nil {
						t.Fatal(err)
					}
					if export, err := db.SessionExportOnly(sid); err != nil || !export {
						t.Fatalf("export fixture: %v, %v", export, err)
					}
				}
			}
			assertKeyringEligible(t, p, false)
			if w := p.do("GET", keyringPath, nil); w.Code != http.StatusForbidden {
				t.Fatalf("ineligible admin keyring status %d", w.Code)
			}
			target, _ := calendarAdminAuthorize(t, p, "kycalendar")
			if target.Path == "/keyring-handoff" {
				t.Fatal("ineligible admin reached handoff")
			}
			if strings.HasPrefix(tc.name, "export") && target.Query().Get("error") != "access_denied" {
				t.Fatalf("export-only admin was not refused: %s", target.Path)
			}
		})
	}
}

// Recheck the client of a previously created, browser-bound interaction at every
// handoff endpoint, independently of the decision to show the page at authorize.
func TestCalendarAdminPendingOtherApp(t *testing.T) {
	t.Parallel()
	p, org, role := calendarAdminFixture(t, "multi", "default", true)
	db := p.f.store
	if err := db.Org(org).SetAppRoleAssignment(suiteAppRecord(t, db, "kycalendar"), role.ID, "users", p.f.user.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	p.signInAgain(true)
	adminInteraction(t, p)
	newClient(t, db, "kydrive", []string{calendarTestCallback}, []string{"openid"})
	browser := httptest.NewRequest("GET", "/", nil)
	browser.AddCookie(p.cookies[authorizationBrowserCookie])
	q, _ := testHandoffQuery("kydrive", calendarTestCallback, calendarRecipient(t))
	id := crypto.HashSHA256("pending-other-app")
	now := time.Now().UTC()
	if err := db.CreateAuthorizationInteraction(&store.AuthorizationInteraction{
		Hash: crypto.HashSHA256(id), BrowserHash: p.f.srv.middleware.authorizationBrowserHash(browser),
		SessionID: sessionIDFor(t, db, p.f.cookie.Value), UserID: p.f.user.ID, Request: q.Encode(), ClientID: "kydrive", CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	path := "/api/user/keyring/handoff/" + id
	if w := p.do("GET", path, nil); w.Code != 403 {
		t.Fatalf("details: %d", w.Code)
	}
	if w := p.provision(id, 1, [2]string{"X-Ky-Keyring-Device", p.capability}); w.Code != 403 {
		t.Fatalf("provision: %d", w.Code)
	}
	if w := p.do("POST", path+"/complete", nil); w.Code != 403 {
		t.Fatalf("complete: %d", w.Code)
	}
	if w := p.do("DELETE", path, nil); w.Code != 403 {
		t.Fatalf("cancel: %d", w.Code)
	}
}
