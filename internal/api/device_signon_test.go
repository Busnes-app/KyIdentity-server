package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func TestSetDeviceSignOnTogglesOwnDeviceOnly(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if err := db.UpsertNativeDevice(&store.NativeDevice{ID: "dev-1", UserID: u.ID, DeviceName: "p", DeviceIdentifier: "i", CanSignOn: true}); err != nil {
		t.Fatal(err)
	}
	other := newUser(t, db, "user")
	if err := db.UpsertNativeDevice(&store.NativeDevice{ID: "dev-2", UserID: other.ID, DeviceName: "q", DeviceIdentifier: "j"}); err != nil {
		t.Fatal(err)
	}
	do := func(id, body string) int {
		path := "/api/notifications/native/devices/" + id + "/sign-on"
		return adminRequestWithStepUp(t, srv, http.MethodPut, path, cookie, body, mintStepUp(t, srv, cookie, "PUT "+path)).Code
	}

	if c := do("dev-1", `{"canSignOn":false}`); c != http.StatusOK {
		t.Fatalf("own device: status %d", c)
	}
	if got, _ := db.GetNativeDevice("dev-1"); got.CanSignOn {
		t.Fatal("toggle off did not persist")
	}
	if c := do("dev-2", `{"canSignOn":true}`); c != http.StatusNotFound {
		t.Fatalf("foreign device: status %d", c)
	}
	if got, _ := db.GetNativeDevice("dev-2"); got.CanSignOn {
		t.Fatal("foreign toggle changed the row")
	}
	if c := do("dev-1", `{"canSignOn":`); c != http.StatusBadRequest {
		t.Fatalf("malformed: status %d", c)
	}

	for _, want := range []string{"success", "failure"} {
		evs, _, err := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: "device.sign_on_changed", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range evs {
			if e.Outcome == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("no %s audit event", want)
		}
	}
}

func signAssertion(t *testing.T, priv *ecdsa.PrivateKey, deviceID string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": deviceID})
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestTokenEndpointDeviceSignOnGrant(t *testing.T) {
	t.Parallel()
	server, dbStore, _, mfaEngine, _, cleanup := setupTestServer(t)
	defer cleanup()
	user := newUser(t, dbStore, "user")
	client := &store.OAuthClient{ID: uuid.NewString(), ClientName: "KyPost", ClientType: "public", RedirectURIsJSON: `["https://kypost.example/cb"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}
	if err := dbStore.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, dbStore, client.ID)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	token, _, _, err := mfaEngine.GenerateDevicePairingToken(user.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := mfaEngine.RegisterNativeDevice(&mfa.NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "p", DeviceIdentifier: "i", PublicKey: base64.StdEncoding.EncodeToString(spki), PushToken: "fcm"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	post := func(assertion string) *httptest.ResponseRecorder {
		form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}, "client_id": {client.ID}}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		server.httpServer.Handler.ServeHTTP(rec, req)
		return rec
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": "device:" + dev.ID, "sub": user.ID, "aud": server.cfg.IssuerURL + "/oauth/token", "client_id": client.ID, "origin": "https://kypost.example", "iat": now, "exp": now + 120, "jti": uuid.NewString()}
	rec := post(signAssertion(t, priv, dev.ID, claims))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token response must be no-store")
	}
	var body struct {
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.IDToken == "" || body.RefreshToken != "" {
		t.Fatalf("body %s", rec.Body.String())
	}
	parts := strings.Split(body.IDToken, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var idClaims struct {
		AMR    []string `json:"amr"`
		ACR    string   `json:"acr"`
		Origin string   `json:"origin"`
	}
	if err := json.Unmarshal(payload, &idClaims); err != nil || len(idClaims.AMR) != 1 || idClaims.AMR[0] != "pop" || idClaims.ACR != "urn:kysignon:acr:device" || idClaims.Origin != "https://kypost.example" {
		t.Fatalf("device sign-on must be single factor: %s", payload)
	}

	rec = post("not-a-jwt")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_grant"`) ||
		strings.Contains(rec.Body.String(), "device_signon_disabled") || strings.Contains(rec.Body.String(), "id_token") {
		t.Fatalf("garbage: status %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("error response must be no-store")
	}

	if err := dbStore.SetNativeDeviceCanSignOn(dev.ID, user.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	claims["jti"] = uuid.NewString()
	rec = post(signAssertion(t, priv, dev.ID, claims))
	const wantDisabled = `{"error":"invalid_grant","error_description":"device_signon_disabled"}`
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != wantDisabled {
		t.Fatalf("disabled: status %d body %s", rec.Code, rec.Body.String())
	}
}

type signOnEnv struct {
	server *Server
	db     *store.Store
	user   *store.User
	priv   *ecdsa.PrivateKey
	dev    *store.NativeDevice
}

func newSignOnEnv(t *testing.T) *signOnEnv {
	t.Helper()
	server, db, _, mfaEngine, _, cleanup := setupTestServer(t)
	t.Cleanup(cleanup)
	user := newUser(t, db, "user")
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	token, _, _, err := mfaEngine.GenerateDevicePairingToken(user.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := mfaEngine.RegisterNativeDevice(&mfa.NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "p", DeviceIdentifier: "i", PublicKey: base64.StdEncoding.EncodeToString(spki), PushToken: "fcm"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &signOnEnv{server: server, db: db, user: user, priv: priv, dev: dev}
}

func (e *signOnEnv) client(t *testing.T, clientType, secretHash string) *store.OAuthClient {
	t.Helper()
	c := &store.OAuthClient{ID: uuid.NewString(), ClientName: "App", ClientType: clientType, ClientSecretHash: secretHash, RedirectURIsJSON: `["https://app.example/cb"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}
	if err := e.db.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, e.db, c.ID)
	return c
}

// assertion signs for the origin of e.client's redirect URI.
func (e *signOnEnv) assertion(t *testing.T, clientID string) string {
	t.Helper()
	return e.assertionFrom(t, clientID, "https://app.example")
}

func (e *signOnEnv) assertionFrom(t *testing.T, clientID, origin string) string {
	t.Helper()
	now := time.Now().Unix()
	return signAssertion(t, e.priv, e.dev.ID, map[string]any{"iss": "device:" + e.dev.ID, "sub": e.user.ID, "aud": e.server.cfg.IssuerURL + "/oauth/token", "client_id": clientID, "origin": origin, "iat": now, "exp": now + 120, "jti": uuid.NewString()})
}

func (e *signOnEnv) post(assertion, clientID string, basicUser string) *httptest.ResponseRecorder {
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}, "client_id": {clientID}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, "wrong-secret")
	}
	e.server.httpServer.Handler.ServeHTTP(rec, req)
	return rec
}

func TestDeviceSignOnConfidentialClientNeedsNoSecret(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	conf := e.client(t, "confidential", "private-client-hash")
	other := e.client(t, "public", "")

	rec := e.post(e.assertion(t, conf.ID), conf.ID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "id_token") {
		t.Fatalf("confidential without secret: status %d body %s", rec.Code, rec.Body.String())
	}

	// Basic auth naming a different client overrides client_id; the claim binding must refuse it.
	rec = e.post(e.assertion(t, conf.ID), conf.ID, other.ID)
	const want = `{"error":"invalid_grant","error_description":"The device assertion is invalid"}`
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("client mismatch: status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestDeviceSignOnRateLimit(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	c := e.client(t, "public", "")
	for i := 0; i < 10; i++ {
		if rec := e.post("garbage", c.ID, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("request %d: status %d", i+1, rec.Code)
		}
	}
	rec := e.post("garbage", c.ID, "")
	if rec.Code != http.StatusTooManyRequests || strings.TrimSpace(rec.Body.String()) != `{"error":"slow_down"}` {
		t.Fatalf("11th: status %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("429 must be no-store")
	}
}

func TestDeviceSignOnAudit(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	c := e.client(t, "public", "")
	good := e.assertion(t, c.ID)
	if rec := e.post(good, c.ID, ""); rec.Code != http.StatusOK {
		t.Fatalf("success: status %d body %s", rec.Code, rec.Body.String())
	}
	const bad = "garbage-assertion-marker"
	if rec := e.post(bad, c.ID, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("failure: status %d", rec.Code)
	}
	events, _, err := e.db.DefaultOrg().ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var okRow, failRow *store.AuditEvent
	for i := range events {
		ev := &events[i]
		if ev.Action != "device.signon" {
			continue
		}
		if strings.Contains(ev.DetailsJSON, good) || strings.Contains(ev.DetailsJSON, bad) {
			t.Fatalf("audit details leak the assertion: %s", ev.DetailsJSON)
		}
		if ev.TargetType != "device" {
			t.Fatalf("target type %q", ev.TargetType)
		}
		if ev.Outcome == "success" {
			okRow = ev
		} else {
			failRow = ev
		}
	}
	if okRow == nil || failRow == nil {
		t.Fatalf("missing rows: %+v", events)
	}
	if okRow.ActorID != e.user.ID || okRow.ActorUsername != e.user.Username {
		t.Fatalf("success row names no actor: %+v", okRow)
	}
	if okRow.TargetID != e.dev.ID || !strings.Contains(okRow.DetailsJSON, c.ID) || !strings.Contains(okRow.DetailsJSON, `"origin":"https://app.example"`) {
		t.Fatalf("success row: %+v", okRow)
	}
	if failRow.TargetID != "" || !strings.Contains(failRow.DetailsJSON, c.ID) || !strings.Contains(failRow.DetailsJSON, `"error"`) {
		t.Fatalf("failure row: %+v", failRow)
	}
}

func TestSetDeviceSignOnNeedsApprover(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if err := db.UpsertNativeDevice(&store.NativeDevice{ID: "dev-1", UserID: u.ID, DeviceName: "p", DeviceIdentifier: "i", IsMFAApprover: false, CanSignOn: true}); err != nil {
		t.Fatal(err)
	}
	put := func(body string) *httptest.ResponseRecorder {
		const path = "/api/notifications/native/devices/dev-1/sign-on"
		return adminRequestWithStepUp(t, srv, http.MethodPut, path, cookie, body, mintStepUp(t, srv, cookie, "PUT "+path))
	}
	rec := put(`{"canSignOn":true}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "device_not_approver") {
		t.Fatalf("enable on non-approver: status %d body %s", rec.Code, rec.Body.String())
	}
	if rec := put(`{"canSignOn":false}`); rec.Code != http.StatusOK {
		t.Fatalf("disable on non-approver: status %d", rec.Code)
	}
	if got, _ := db.GetNativeDevice("dev-1"); got.CanSignOn {
		t.Fatal("disable did not persist")
	}
	if rec := put(`{"canSignOn":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("re-enable: status %d", rec.Code)
	}
}

func TestDeviceSignOnNotPermittedIsNamed(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	c := e.client(t, "public", "")
	admin := newUser(t, e.db, "admin")
	if err := e.db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: admin.ID, MethodType: "totp", EncryptedSecret: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := e.db.CreateSession(&store.Session{ID: "policy-admin", UserID: admin.ID, SessionTokenHash: "policy-admin", ExpiresAt: now.Add(time.Hour), AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "totp"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.SetEnrollmentPolicy(store.EnrollmentPolicy{Scope: "organization", Required: true, AllowedMethods: []string{"totp", "push"}, GraceSeconds: 3600, Revision: 1}, "policy-admin", nil); err != nil {
		t.Fatal(err)
	}
	const want = `{"error":"invalid_grant","error_description":"signon_not_permitted"}`
	if rec := e.post(e.assertion(t, c.ID), c.ID, ""); rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("MFA-required user: status %d body %s", rec.Code, rec.Body.String())
	}
	const generic = `{"error":"invalid_grant","error_description":"The device assertion is invalid"}`
	if rec := e.post("garbage", c.ID, ""); rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != generic {
		t.Fatalf("garbage: status %d body %s", rec.Code, rec.Body.String())
	}
}

// While the database doesn't answer, a sign-in is no refused one, also when KyIdentity can't even
// look the device up. The phone then signs again.
func TestDeviceSignOnOutageIsNotARefusal(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	c := e.client(t, "public", "")
	tables := []string{"device_signon_jtis"}
	if store.OnPostgresTest() { // SQLite's writer lock holds no lookup back
		tables = append(tables, "native_devices")
	}
	for _, table := range tables {
		release := databaseOutage(t, e.server, table)
		w := e.post(e.assertion(t, c.ID), c.ID, "")
		var body map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != http.StatusServiceUnavailable || body["error"] != "temporarily_unavailable" || w.Header().Get("Retry-After") != "5" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v %s", table, w.Code, w.Header(), w.Body)
		}
		release()
	}
	if w := e.post(e.assertion(t, c.ID), c.ID, ""); w.Code != http.StatusOK {
		t.Errorf("after the outage: %d %s", w.Code, w.Body)
	}
}

// An MFA reset landing after the engine validated the device but before the token is
// recorded must answer device_signon_disabled. The api package cannot reach the
// engine's hook, so a trigger on the device login session's insert applies the reset's
// device effect inside that window.
func TestDeviceSignOnResetMidExchangeIsDisabled(t *testing.T) {
	t.Parallel()
	store.SkipOnPostgres(t, "injects a race with a SQLite trigger")
	e := newSignOnEnv(t)
	c := e.client(t, "public", "")
	raw, err := store.OpenRawForTest(e.server.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER reset_mid_exchange AFTER INSERT ON sessions BEGIN UPDATE native_devices SET is_mfa_approver=FALSE, can_sign_on=FALSE WHERE user_id=NEW.user_id; END`); err != nil {
		t.Fatal(err)
	}
	const want = `{"error":"invalid_grant","error_description":"device_signon_disabled"}`
	if rec := e.post(e.assertion(t, c.ID), c.ID, ""); rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("reset mid-exchange: status %d body %s", rec.Code, rec.Body.String())
	}
	var tokens, sessions int
	if err := raw.QueryRow(`SELECT (SELECT COUNT(*) FROM issued_tokens WHERE user_id=?), (SELECT COUNT(*) FROM sessions WHERE user_id=?)`, e.user.ID, e.user.ID).Scan(&tokens, &sessions); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 || sessions != 0 {
		t.Fatalf("refusal left %d token(s), %d session(s)", tokens, sessions)
	}
}

// A relay presenting another relay's client_id is refused generically, and the audit
// row names the origin it presented.
func TestDeviceSignOnOriginMismatch(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	c := e.client(t, "public", "")
	rec := e.post(e.assertionFrom(t, c.ID, "https://evil.example"), c.ID, "")
	const generic = `{"error":"invalid_grant","error_description":"The device assertion is invalid"}`
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != generic {
		t.Fatalf("origin mismatch: status %d body %s", rec.Code, rec.Body.String())
	}
	events, _, err := e.db.DefaultOrg().ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Action == "device.signon" && ev.Outcome == "failure" &&
			strings.Contains(ev.DetailsJSON, `"origin":"https://evil.example"`) && strings.Contains(ev.DetailsJSON, c.ID) && ev.TargetID == e.dev.ID {
			return
		}
	}
	t.Fatalf("no failure audit row with the presented origin: %+v", events)
}

// A workstation app is never signed in to with a phone's push-only assertion, even when
// an https redirect (so an origin) is registered for it (the client editor refuses one;
// this sets it directly).
func TestDeviceSignOnRefusesWorkstationApp(t *testing.T) {
	t.Parallel()
	e := newSignOnEnv(t)
	c := &store.OAuthClient{ID: uuid.NewString(), ClientName: "Macs"}
	if err := e.db.CreateWorkstationApp(c, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(e.server.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE oauth_clients SET redirect_uris_json='["https://app.example/cb"]' WHERE id=?`, c.ID); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, e.db, c.ID)
	const want = `{"error":"invalid_grant","error_description":"signon_not_permitted"}`
	if rec := e.post(e.assertion(t, c.ID), c.ID, ""); rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("workstation app sign-on: status %d body %s", rec.Code, rec.Body.String())
	}
}
