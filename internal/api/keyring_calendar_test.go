package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// Exercise Calendar's registered, confidential client through the member handoff.
// The operator (or installer) supplies its origin and client secret.
func TestHostedCalendarMemberKeyring(t *testing.T) {
	t.Parallel()
	const client = "kycalendar"
	const callback = "https://calendar.example.test/api/sso/kysignon/callback"
	const secret = "calendar-fixture-secret"
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	createClient(t, db, client, "confidential", crypto.HashSHA256(secret), "", callback)
	allowTestAppAccess(t, db, client)
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	user := newOrgUser(t, db, org, "user")
	token := newSession(t, db, user, timeIn(1))
	csrf := srv.middleware.IssueCSRFToken(token)
	p := &provisionFixture{
		t: t, cookies: map[string]*http.Cookie{},
		ring: uuid.NewString(), device: uuid.NewString(),
		capability: kb64('c', 32), sealed: kb64('s', 60),
		f: &stepUpFixture{srv: srv, store: db, user: user, cookie: &http.Cookie{Name: "kyidentity_session", Value: token},
			csrf: csrf, csrfCk: &http.Cookie{Name: "kyidentity_csrf", Value: csrf}},
	}
	// Model a completed factor step-up for fixture setup. Handoff uses the device evidence.
	const grant = "customer-fixture-step-up"
	if err := db.CreateStepUpToken(&store.StepUpToken{ID: uuid.NewString(), UserID: user.ID,
		SessionID: sessionIDFor(t, db, token), TokenHash: crypto.HashSHA256(grant), Operation: "POST " + keyringPath,
		FactorMethod: "totp", ExpiresAt: time.Now().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	p.initKeyringWithGrant(org, grant)

	vector, err := os.ReadFile("testdata/keyring_xwing.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ Recipient string }
	if err := json.Unmarshal(vector, &fixture); err != nil || fixture.Recipient == "" {
		t.Fatal("missing X-Wing public key in handoff fixture")
	}
	q, verifier := testHandoffQuery(client, callback, fixture.Recipient)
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
		d.Client != client || d.Redirect != callback || d.Key != fixture.Recipient {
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
	tokens, err := p.f.srv.oauthEngine.ExchangeAuthorizationCode(done.Code, client, secret, callback, verifier)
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
