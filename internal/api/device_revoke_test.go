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
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// sendRevoke posts what the app sends: no cookie and no CSRF token.
func sendRevoke(srv *Server, deviceID, body string) *httptest.ResponseRecorder {
	return sendRevokeFrom(srv, "192.0.2.88", deviceID, body)
}

func sendRevokeFrom(srv *Server, ip, deviceID, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/native/devices/"+deviceID+"/revoke", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = ip + ":1234"
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	return rec
}

func revokeBody(at int64, signature string) string {
	raw, _ := json.Marshal(deviceRevokeRequest{IssuedAt: at, Signature: signature})
	return string(raw)
}

func signRevoke(t *testing.T, key *ecdsa.PrivateKey, origin, deviceID string, at int64) string {
	t.Helper()
	msg, err := mfa.DeviceRevokeMessage(origin, deviceID, at)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// pairPhone stores an approver device for userID, or pairs identifier again with a new key.
func pairPhone(t *testing.T, db *store.Store, userID, identifier string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertNativeDevice(&store.NativeDevice{
		ID: uuid.NewString(), UserID: userID, DeviceName: identifier, DeviceIdentifier: identifier,
		PublicKey: base64.StdEncoding.EncodeToString(der), PushToken: "token", IsMFAApprover: true,
	}); err != nil {
		t.Fatal(err)
	}
	devices, err := db.ListUserNativeDevices(userID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.DeviceIdentifier == identifier {
			return d.ID, key
		}
	}
	t.Fatal("device not stored")
	return "", nil
}

func deviceDeletions(t *testing.T, db *store.Store) []store.AuditEvent {
	t.Helper()
	events, _, err := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: "device.deleted", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func deviceExists(t *testing.T, db *store.Store, id string) bool {
	t.Helper()
	dev, err := db.GetNativeDevice(id)
	if err != nil {
		t.Fatal(err)
	}
	return dev != nil
}

func TestDeviceRemovesItself(t *testing.T) {
	t.Parallel()
	f, cleanup := newPushFixture(t)
	defer cleanup()
	secondID, secondKey := pairPhone(t, f.store, f.user.ID, "phone-2")
	_, challengeID := f.login(t)
	ch, err := f.store.GetMFAChallenge(challengeID)
	if err != nil || ch == nil {
		t.Fatalf("challenge: %v", err)
	}

	at := time.Now().UnixMilli()
	body := revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))
	if rec := sendRevoke(f.server, f.deviceID, body); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s, want 204", rec.Code, rec.Body.String())
	}
	if deviceExists(t, f.store, f.deviceID) || !deviceExists(t, f.store, secondID) {
		t.Fatal("want the first phone gone and the second kept")
	}
	events := deviceDeletions(t, f.store)
	if len(events) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(events))
	}
	if e := events[0]; e.ActorID != f.user.ID || e.TargetID != f.deviceID || e.DetailsJSON != `{"by":"device"}` || e.IPAddress != "" {
		t.Fatalf("audit row = %+v", e)
	}

	// The sign-in under way: the removed phone can no longer approve it, the second one can.
	if rec := f.respondTo(t, ch, f.deviceID, f.sign(t, ch, true, ch.MatchDigits)); rec.Code == http.StatusOK {
		t.Fatal("a removed phone approved a sign-in")
	}
	if rec := f.respondTo(t, ch, secondID, signPush(t, secondKey, secondID, ch, testIssuerOrigin, true, ch.MatchDigits)); rec.Code != http.StatusOK {
		t.Fatalf("the second phone's approval = %d %s", rec.Code, rec.Body.String())
	}

	// Repeated, or for a device that never was: the same answer, and nothing changes.
	for _, id := range []string{f.deviceID, uuid.NewString()} {
		if rec := sendRevoke(f.server, id, body); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Fatalf("absent device = %d %s, want 204", rec.Code, rec.Body.String())
		}
	}
	if n := len(deviceDeletions(t, f.store)); n != 1 || !deviceExists(t, f.store, secondID) {
		t.Fatalf("a repeat changed something: %d audit rows", n)
	}

	// The last approver takes the push method with it.
	at = time.Now().UnixMilli()
	if rec := sendRevoke(f.server, secondID, revokeBody(at, signRevoke(t, secondKey, testIssuerOrigin, secondID, at))); rec.Code != http.StatusNoContent {
		t.Fatalf("second revoke = %d %s", rec.Code, rec.Body.String())
	}
	methods, err := f.store.ListUserMFAMethods(f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range methods {
		if m.MethodType == "push" {
			t.Fatal("push is still offered without a phone")
		}
	}
}

func TestDeviceRevokeRefusals(t *testing.T) {
	t.Parallel()
	f, cleanup := newPushFixture(t)
	defer cleanup()
	otherID, otherKey := pairPhone(t, f.store, f.user.ID, "phone-2")
	// Paired long ago, so that only the clock window refuses an old request.
	raw, err := store.OpenRawForTest(f.server.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE native_devices SET paired_at_ms=0`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	skew := pushTokenClockSkew.Milliseconds() + 1000
	pushToken := signPushTokenRefresh(t, f.devKey, testIssuerOrigin, f.deviceID, "token", now)

	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"another phone's key":   {revokeBody(now, signRevoke(t, otherKey, testIssuerOrigin, f.deviceID, now)), 401},
		"signed for another id": {revokeBody(now, signRevoke(t, f.devKey, testIssuerOrigin, otherID, now)), 401},
		"another server":        {revokeBody(now, signRevoke(t, f.devKey, "https://id.example.com", f.deviceID, now)), 401},
		"another time":          {revokeBody(now+1, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, now)), 401},
		"a push-token request":  {revokeBody(now, pushToken), 401},
		"not a signature":       {revokeBody(now, "x"), 401},
		"too old":               {revokeBody(now-skew, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, now-skew)), 400},
		"from the future":       {revokeBody(now+skew, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, now+skew)), 400},
		"no signature":          {revokeBody(now, ""), 400},
		"malformed":             {"{", 400},
	} {
		rec := sendRevoke(f.server, f.deviceID, tc.body)
		if rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body.String(), tc.code)
		}
	}

	// Paired again: the id stays, the key does not, so a request from before removes nothing.
	old := revokeBody(now, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, now))
	if id, _ := pairPhone(t, f.store, f.user.ID, "phone-1"); id != f.deviceID {
		t.Fatalf("pairing again changed the id")
	}
	if rec := sendRevokeFrom(f.server, "192.0.2.89", f.deviceID, old); rec.Code != http.StatusUnauthorized {
		t.Errorf("old key = %d, want 401", rec.Code)
	}
	if !deviceExists(t, f.store, f.deviceID) || !deviceExists(t, f.store, otherID) || len(deviceDeletions(t, f.store)) != 0 {
		t.Fatal("a refused request changed something")
	}
}

func TestDeviceRevokeKeepsARequiredFactor(t *testing.T) {
	t.Parallel()
	f, cleanup := newPushFixture(t)
	defer cleanup()
	admin := newUser(t, f.store, "admin")
	if err := f.server.mfaEngine.SaveUserTOTP(admin.ID, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := f.store.CreateSession(&store.Session{ID: "policy-admin", UserID: admin.ID, SessionTokenHash: "policy-admin", ExpiresAt: now.Add(time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "totp"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetEnrollmentPolicy(store.EnrollmentPolicy{Scope: "organization", Required: true, AllowedMethods: []string{"totp", "push"}, Revision: 1}, "policy-admin", nil); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UnixMilli()
	rec := sendRevoke(f.server, f.deviceID, revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at)))
	covRefused(t, rec, http.StatusConflict, "required_factor")
	if !deviceExists(t, f.store, f.deviceID) || len(deviceDeletions(t, f.store)) != 0 {
		t.Fatal("the last required factor was removed")
	}
}

func TestHybridDeviceRemovesItself(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	user := newUser(t, db, "user")
	priv, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dev := &store.NativeDevice{ID: uuid.NewString(), UserID: user.ID, DeviceName: "KyAuth Linux", DeviceIdentifier: "linux-1", Platform: "linux",
		PublicKey: base64.StdEncoding.EncodeToString(priv.Public().Bytes()), PushToken: "token", IsMFAApprover: true}
	if err := db.UpsertNativeDevice(dev); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UnixMilli()
	msg, err := mfa.DeviceRevokeMessage(testIssuerOrigin, dev.ID, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		code  int
	}{{crypto.DevicePushTokenLabel, http.StatusUnauthorized}, {crypto.DeviceRevokeLabel, http.StatusNoContent}} {
		sig, err := priv.Sign(tc.label, msg)
		if err != nil {
			t.Fatal(err)
		}
		if rec := sendRevoke(srv, dev.ID, revokeBody(at, base64.StdEncoding.EncodeToString(sig))); rec.Code != tc.code {
			t.Fatalf("%s = %d %s, want %d", tc.label, rec.Code, rec.Body.String(), tc.code)
		}
	}
	if deviceExists(t, db, dev.ID) {
		t.Fatal("the device is still there")
	}
}

func TestDeviceRevokeIsRateLimited(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	for range 10 {
		if rec := sendRevoke(srv, uuid.NewString(), "{"); rec.Code != http.StatusBadRequest {
			t.Fatalf("within the limit = %d", rec.Code)
		}
	}
	if rec := sendRevoke(srv, uuid.NewString(), "{"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit = %d, want 429", rec.Code)
	}
}
