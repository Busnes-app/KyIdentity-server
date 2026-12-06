package mfa

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

var (
	fcmKeyOnce sync.Once
	fcmKey     *rsa.PrivateKey
)

func testFCMKey(t *testing.T) *rsa.PrivateKey {
	fcmKeyOnce.Do(func() {
		var err error
		if fcmKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
	})
	return fcmKey
}

func serviceAccountJSON(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "device-streaming-e3aa5b87",
		"client_email": "push@device-streaming-e3aa5b87.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	return string(raw)
}

// fakeGoogle is Google's token endpoint and FCM HTTP v1. send answers each FCM request.
type fakeGoogle struct {
	t      *testing.T
	srv    *httptest.Server
	mints  atomic.Int32
	sends  atomic.Int32
	send   func(n int32, auth string, msg map[string]any) (int, string)
	token  func(n int32) (int, string)
	mu     sync.Mutex
	bodies [][]byte
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	g := &fakeGoogle{t: t}
	g.token = func(n int32) (int, string) {
		return 200, `{"access_token":"ya29.access-` + string('0'+rune(n)) + `","expires_in":3600}`
	}
	g.send = func(int32, string, map[string]any) (int, string) { return 200, `{"name":"projects/p/messages/1"}` }
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			n := g.mints.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				t.Errorf("grant_type = %q", r.Form.Get("grant_type"))
			}
			g.checkAssertion(r.Form.Get("assertion"))
			status, body := g.token(n)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		case "/send":
			n := g.sends.Add(1)
			raw, _ := io.ReadAll(r.Body)
			g.mu.Lock()
			g.bodies = append(g.bodies, raw)
			g.mu.Unlock()
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Errorf("send body: %v", err)
			}
			status, body := g.send(n, r.Header.Get("Authorization"), msg)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

// checkAssertion verifies the RS256 signature and that the scope is FCM sending only.
func (g *fakeGoogle) checkAssertion(jwt string) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		g.t.Errorf("assertion has %d parts", len(parts))
		return
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&testFCMKey(g.t).PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		g.t.Errorf("assertion signature: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	_ = json.Unmarshal(raw, &c)
	if c.Scope != "https://www.googleapis.com/auth/firebase.messaging" || c.Aud != "https://oauth2.googleapis.com/token" ||
		!strings.HasPrefix(c.Iss, "push@") || c.Exp-c.Iat != 3600 {
		g.t.Errorf("assertion claims = %s", raw)
	}
}

func (g *fakeGoogle) sender(t *testing.T) *FCMSender {
	s, err := NewFCMSender(serviceAccountJSON(t, testFCMKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	s.tokenURL, s.sendURL = g.srv.URL+"/token", g.srv.URL+"/send"
	return s
}

var fcmChallenge = MFAChallengePush{ChallengeID: "e4da3b7f-bbce-4345-8d1f-6c2a9e0b7d58", Purpose: "login", ExpiresAtMS: 1_800_000_000_000, Username: "alice.sealed"}

// The message is the relay's: data only, high priority, no notification block, and for a
// keyed device only the 968-character RFC 8291 ciphertext.
func TestFCMSenderSendsTheRelayMessage(t *testing.T) {
	g := newFakeGoogle(t)
	s := g.sender(t)
	rk := newReceiver(t)
	dev := store.NativeDevice{ID: "dev1", UserID: "u1", Platform: "android", PushToken: "fcm-device-token", PushP256dh: rk.p256dh, PushAuth: rk.a64}
	var got map[string]any
	g.send = func(_ int32, auth string, msg map[string]any) (int, string) {
		if auth != "Bearer ya29.access-1" {
			t.Errorf("Authorization = %q", auth)
		}
		got = msg
		return 200, `{}`
	}
	if err := s.SendPush(dev, fcmChallenge); err != nil {
		t.Fatal(err)
	}
	m := got["message"].(map[string]any)
	if len(got) != 1 || len(m) != 3 || m["token"] != "fcm-device-token" || m["android"].(map[string]any)["priority"] != "HIGH" {
		t.Fatalf("message = %v", got)
	}
	data := m["data"].(map[string]any)
	if len(data) != 2 || data["type"] != "mfa_challenge" || len(data["kyauth"].(string)) != 968 {
		t.Fatalf("data = %v", data)
	}
	sealed, _ := base64.RawURLEncoding.DecodeString(data["kyauth"].(string))
	var plain map[string]string
	if err := json.Unmarshal(decryptRFC8291(t, rk, sealed), &plain); err != nil {
		t.Fatal(err)
	}
	want := challengeData(dev, fcmChallenge)
	want["username"] = "alice.sealed"
	if !maps.Equal(plain, want) {
		t.Fatalf("sealed %v, want %v", plain, want)
	}

	// An unkeyed pairing gets the relay's plaintext data, still without the username.
	dev.PushP256dh, dev.PushAuth = "", ""
	if err := s.SendPush(dev, fcmChallenge); err != nil {
		t.Fatal(err)
	}
	data = got["message"].(map[string]any)["data"].(map[string]any)
	if len(data) != len(challengeData(dev, fcmChallenge)) || data["username"] != nil || data["challengeId"] != fcmChallenge.ChallengeID {
		t.Fatalf("unsealed data = %v", data)
	}
	if err := s.SendPush(store.NativeDevice{Platform: "ios", PushToken: "x"}, fcmChallenge); err == nil {
		t.Fatal("an Apple device was sent to FCM")
	}
}

// One access token serves every send until five minutes before it expires.
func TestFCMSenderCachesTheAccessToken(t *testing.T) {
	g := newFakeGoogle(t)
	s := g.sender(t)
	clock := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return clock }
	dev := store.NativeDevice{Platform: "android", PushToken: "t"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.SendPush(dev, fcmChallenge) }()
	}
	wg.Wait()
	if g.mints.Load() != 1 || g.sends.Load() != 8 {
		t.Fatalf("8 sends minted %d tokens, sent %d", g.mints.Load(), g.sends.Load())
	}
	clock = clock.Add(54 * time.Minute)
	_ = s.SendPush(dev, fcmChallenge)
	if g.mints.Load() != 1 {
		t.Fatal("token re-minted before its margin")
	}
	clock = clock.Add(2 * time.Minute)
	_ = s.SendPush(dev, fcmChallenge)
	if g.mints.Load() != 2 {
		t.Fatalf("token not re-minted within 5 minutes of expiry (%d mints)", g.mints.Load())
	}
}

// Google refusing a cached token costs one fresh mint and one retry, never a loop.
func TestFCMSenderRetriesOnceOn401(t *testing.T) {
	g := newFakeGoogle(t)
	s := g.sender(t)
	dev := store.NativeDevice{Platform: "android", PushToken: "t"}
	g.send = func(n int32, auth string, _ map[string]any) (int, string) {
		if n == 1 {
			return 401, `{}`
		}
		if auth != "Bearer ya29.access-2" {
			t.Errorf("retry used %q", auth)
		}
		return 200, `{}`
	}
	if err := s.SendPush(dev, fcmChallenge); err != nil || g.mints.Load() != 2 {
		t.Fatalf("err %v after %d mints", err, g.mints.Load())
	}
	g.send = func(int32, string, map[string]any) (int, string) { return 401, `{}` }
	g.sends.Store(0)
	if err := s.SendPush(dev, fcmChallenge); err == nil || g.sends.Load() != 2 {
		t.Fatalf("err %v after %d sends, want an error after 2", err, g.sends.Load())
	}
}

// Only FCM's structured UNREGISTERED at 404 retires a token (fcm.ts isStaleResponse).
func TestFCMSenderStaleOnlyOnUnregistered(t *testing.T) {
	unregistered := `{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`
	for _, c := range []struct {
		status int
		body   string
		stale  bool
	}{
		{404, unregistered, true},
		{400, strings.Replace(unregistered, "404", "400", 1), false},
		{404, `<html>UNREGISTERED</html>`, false},
		{404, `{"error":{"details":[{"errorCode":"SENDER_ID_MISMATCH"}]}}`, false},
		{500, `{}`, false},
	} {
		g := newFakeGoogle(t)
		g.send = func(int32, string, map[string]any) (int, string) { return c.status, c.body }
		err := g.sender(t).SendPush(store.NativeDevice{Platform: "android", PushToken: "t"}, fcmChallenge)
		if errors.Is(err, ErrStalePushToken) != c.stale || err == nil {
			t.Errorf("%d %s: err = %v, stale want %v", c.status, c.body, err, c.stale)
		}
	}
}

// A retired token reaches the engine's existing clearing path: the token goes, the
// signing enrolment stays.
func TestFCMStaleTokenIsClearedWithoutDeletingDevice(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "phone", DeviceIdentifier: "dev-fcm", Platform: "android", PublicKey: pub, PushToken: "dead-token"}, nil); err != nil {
		t.Fatal(err)
	}
	g := newFakeGoogle(t)
	g.send = func(int32, string, map[string]any) (int, string) {
		return 404, `{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}`
	}
	e.SetPushSender(PlatformSender{Android: g.sender(t)})
	if _, err := e.CreatePushChallenge(u.ID, "login"); err != nil {
		t.Fatal(err)
	}
	devices, _ := db.ListUserNativeDevices(u.ID)
	if len(devices) != 1 || devices[0].PushToken != "" || !devices[0].IsMFAApprover || devices[0].PublicKey == "" {
		t.Fatalf("devices = %+v", devices)
	}
}

// The service account's RSA key must be at least 2048 bits (fcm.ts importPrivateKey).
func TestNewFCMSenderKeyFloor(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, key := range map[string]any{"rsa1024": small, "p256": ec} {
		sa := serviceAccountJSON(t, key)
		if _, err := NewFCMSender(sa); err == nil || !strings.Contains(err.Error(), "at least 2048 bits") {
			t.Errorf("%s: err = %v, want the key floor", name, err)
		}
	}
	if _, err := NewFCMSender(serviceAccountJSON(t, testFCMKey(t))); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"not json", `{"type":"authorized_user"}`, strings.Replace(serviceAccountJSON(t, testFCMKey(t)), "PRIVATE KEY", "X", -1)} {
		if _, err := NewFCMSender(bad); err == nil {
			t.Errorf("%.30q accepted", bad)
		}
	}
}

// No device token, access token, assertion or key reaches a log line or an error, whatever
// Google answers.
func TestFCMSenderLogsNoSecrets(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	_, pub := signingKey(t)
	pairing, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	const deviceToken = "secret-device-token-0123456789"
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: pairing, DeviceName: "phone", DeviceIdentifier: "dev-log", Platform: "android", PublicKey: pub, PushToken: deviceToken}, nil); err != nil {
		t.Fatal(err)
	}
	// The dispatch goroutines log after CreatePushChallenge returns, so the buffer is locked.
	buf := &lockedBuffer{}
	log.SetOutput(buf)
	defer log.SetOutput(io.Discard)
	var assertion string
	var secrets []string
	cases := []struct {
		token func(int32) (int, string)
		send  func(int32, string, map[string]any) (int, string)
	}{
		// Token endpoint failures that echo the assertion or carry a token in a bad body.
		{token: func(int32) (int, string) {
			return 400, `{"error":"invalid_grant","error_description":"` + assertion + `"}`
		}},
		{token: func(int32) (int, string) { return 400, `{"error":"` + strings.Repeat("ya29.leak", 3) + `"}` }},
		{token: func(int32) (int, string) { return 200, `ya29.access-leak not json` }},
		// Send failures that echo the request and the token.
		{send: func(_ int32, auth string, msg map[string]any) (int, string) {
			raw, _ := json.Marshal(msg)
			return 400, `{"error":{"status":"INVALID_ARGUMENT","message":"` + auth + string(raw) + `"}}`
		}},
		{send: func(_ int32, auth string, _ map[string]any) (int, string) {
			return 500, `{"error":{"status":"` + auth + `"}}`
		}},
	}
	for _, c := range cases {
		g := newFakeGoogle(t)
		if c.token != nil {
			g.token = c.token
		}
		if c.send != nil {
			g.send = c.send
		}
		s := g.sender(t)
		assertion, _ = s.assertion(time.Now())
		secrets = append(secrets, assertion[len(assertion)-40:])
		e.SetPushSender(PlatformSender{Android: s})
		if _, err := e.CreatePushChallenge(u.ID, "step_up"); err != nil {
			t.Fatal(err)
		}
		err := s.SendPush(store.NativeDevice{Platform: "android", PushToken: deviceToken}, fcmChallenge)
		_, _ = buf.Write([]byte(err.Error()))
	}
	out := buf.String()
	if !strings.Contains(out, "send failed") || !strings.Contains(out, "invalid_grant") {
		t.Fatalf("expected failures to be logged: %s", out)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(testFCMKey(t))
	keyLine := base64.StdEncoding.EncodeToString(der)[100:140]
	for _, secret := range append(secrets, deviceToken, "ya29", keyLine) {
		if strings.Contains(out, secret) {
			t.Fatalf("log carries %.20q:\n%s", secret, out)
		}
	}
}

func TestPlatformSenderRoutes(t *testing.T) {
	android, apple := &fakePushSender{}, &fakePushSender{}
	p := PlatformSender{Android: android, Apple: apple}
	for _, platform := range []string{"", "android", "ios", "macos"} {
		if err := p.SendPush(store.NativeDevice{Platform: platform}, fcmChallenge); err != nil {
			t.Fatal(err)
		}
	}
	if len(android.sent) != 2 || len(apple.sent) != 2 {
		t.Fatalf("android %d, apple %d", len(android.sent), len(apple.sent))
	}
	if err := (PlatformSender{Android: android}).SendPush(store.NativeDevice{Platform: "ios"}, fcmChallenge); err != nil || len(android.sent) != 2 {
		t.Fatal("nil Apple sender did not skip the device")
	}
	if err := p.SendPush(store.NativeDevice{Platform: "windows"}, fcmChallenge); err == nil {
		t.Fatal("unknown platform accepted")
	}
}

// Over the budget no push leaves, the challenge still stands for the polling page, and the
// budget is asked with the user's org. A challenge no device can receive spends nothing.
func TestPushBudgetSkipsPushes(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	var asked []store.OrgID
	allow := false
	var askedUser []string
	e.SetPushBudget(func(org store.OrgID, userID string) bool {
		asked, askedUser = append(asked, org), append(askedUser, userID)
		return allow
	})
	sender := &fakePushSender{}
	e.SetPushSender(sender)
	if _, err := e.CreatePushChallenge(u.ID, "step_up"); err != nil || len(asked) != 0 {
		t.Fatalf("err %v; budget asked %d times with no device", err, len(asked))
	}
	_, pub := signingKey(t)
	pairing, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: pairing, DeviceName: "phone", DeviceIdentifier: "dev-b", Platform: "android", PublicKey: pub, PushToken: "tok"}, nil); err != nil {
		t.Fatal(err)
	}
	ch, err := e.CreatePushChallenge(u.ID, "step_up")
	if err != nil || ch == nil || ch.Status != "pending" {
		t.Fatalf("challenge %v, err %v", ch, err)
	}
	if len(sender.sent) != 0 || len(asked) != 1 || asked[0] != db.DefaultOrg().ID() || askedUser[0] != u.ID {
		t.Fatalf("over budget: %d sent, budget asked %v %v, want once for the user and their org", len(sender.sent), asked, askedUser)
	}
	allow = true
	if _, err := e.CreatePushChallenge(u.ID, "step_up"); err != nil || len(sender.sent) != 1 {
		t.Fatalf("within budget: err %v, %d sent", err, len(sender.sent))
	}
}

// The budget pays for direct FCM sends only. Over it, the user's Android FCM device is
// skipped, but their UnifiedPush and Apple devices still get the push, and a user with no
// Android FCM device never spends from it.
func TestPushBudgetSkipsOnlyDirectFCM(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	asked := 0
	e.SetPushBudget(func(store.OrgID, string) bool { asked++; return false })
	android, apple, unified := &fakePushSender{}, &fakePushSender{}, &fakePushSender{}
	e.SetPushSender(PlatformSender{Android: android, Apple: apple})
	e.SetUnifiedPushSender(unified)
	add := func(u *store.User, id, platform, transport string) {
		_, pub := signingKey(t)
		if err := db.UpsertNativeDevice(&store.NativeDevice{ID: uuid.NewString(), UserID: u.ID, DeviceName: id, DeviceIdentifier: id,
			PublicKey: pub, IsMFAApprover: true, Platform: platform, PushTransport: transport, PushToken: "tok-" + id}); err != nil {
			t.Fatal(err)
		}
	}
	both := mfaUser(t, db)
	add(both, "pixel", "android", store.PushTransportFCM)
	add(both, "iphone", "ios", store.PushTransportFCM)
	add(both, "graphene", "android", store.PushTransportUnifiedPush)
	if _, err := e.CreatePushChallenge(both.ID, "step_up"); err != nil {
		t.Fatal(err)
	}
	if asked != 1 || len(android.sent) != 0 || len(apple.sent) != 1 || len(unified.sent) != 1 {
		t.Fatalf("over budget: asked %d, android %d, apple %d, unifiedpush %d; want 1, 0, 1, 1", asked, len(android.sent), len(apple.sent), len(unified.sent))
	}
	other := mfaUser(t, db)
	add(other, "iphone2", "ios", store.PushTransportFCM)
	add(other, "graphene2", "android", store.PushTransportUnifiedPush)
	if _, err := e.CreatePushChallenge(other.ID, "step_up"); err != nil {
		t.Fatal(err)
	}
	if asked != 1 || len(apple.sent) != 2 || len(unified.sent) != 2 {
		t.Fatalf("no Android FCM device: asked %d, apple %d, unifiedpush %d; want 1, 2, 2", asked, len(apple.sent), len(unified.sent))
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
