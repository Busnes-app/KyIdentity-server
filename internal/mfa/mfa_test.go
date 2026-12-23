package mfa

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/totp"
	"github.com/Busnes-app/kyidentity-server/internal/attest"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func setupTestMFAEngine(t *testing.T) (*Engine, *store.Store, *store.User, func()) {
	tmpDir, err := os.MkdirTemp("", "kyidentity-mfa-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}

	dbPath := filepath.Join(tmpDir, "test.db")
	dbStore, err := store.NewTest(dbPath)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}

	encKey, _ := crypto.GenerateRandomBytes(32)
	engine := NewEngine(dbStore, encKey)
	engine.SetIssuerOrigin(testOrigin)

	user := &store.User{
		ID:           uuid.New().String(),
		Username:     "alice",
		DisplayName:  "Alice",
		Email:        "alice@example.com",
		PasswordHash: "mock-hash",
		Role:         "user",
		Status:       "active",
	}
	if err := dbStore.DefaultOrg().CreateUser(user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	cleanup := func() {
		_ = dbStore.Close()
		_ = os.RemoveAll(tmpDir)
	}

	return engine, dbStore, user, cleanup
}

func TestTOTPEnrollmentAndVerification(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	secret, uri, err := engine.GenerateTOTPSecret(user.Username, "KyIdentity")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}

	if len(secret) < 16 || uri == "" {
		t.Fatalf("unexpected secret or uri: %s, %s", secret, uri)
	}

	if err := engine.SaveUserTOTP(user.ID, secret, nil); err != nil {
		t.Fatalf("SaveUserTOTP failed: %v", err)
	}

	// RFC 6238 appendix B, SHA-1 at T=59: 94287082, of which an authenticator shows 287082.
	setTOTPClock(t, time.Unix(59, 0))
	if !ValidateTOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "287082") {
		t.Fatal("ValidateTOTP failed for RFC 6238 sample secret")
	}
}

func setTOTPClock(t *testing.T, at time.Time) {
	t.Helper()
	totpClock = func() time.Time { return at }
	t.Cleanup(func() { totpClock = time.Now })
}

// One step either side is accepted and two are not, a matched step is spent, and an
// earlier step cannot be used once a later one has been.
func TestVerifyUserTOTPWindowAndReplay(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	// A fixed secret and clock keep the five codes below distinct on every run.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := engine.SaveUserTOTP(user.ID, secret, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0) // a step boundary
	setTOTPClock(t, now)
	codeAt := func(offset time.Duration) string {
		code, err := totp.Code(secret, now.Add(offset))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	for _, step := range []struct {
		name   string
		offset time.Duration
		want   bool
	}{
		{"two steps back", -60 * time.Second, false},
		{"two steps ahead", 60 * time.Second, false},
		{"one step back", -30 * time.Second, true},
		{"one step back replayed", -30 * time.Second, false},
		{"last second of previous step, already spent", -time.Second, false},
		{"current", 0, true},
		{"current replayed", 29 * time.Second, false},
		{"one step ahead", 30 * time.Second, true},
		{"earlier step after a later one", 0, false},
	} {
		if ok, err := engine.VerifyUserTOTP(user.ID, codeAt(step.offset)); ok != step.want || err != nil {
			t.Fatalf("%s: ok=%v err=%v, want %v", step.name, ok, err, step.want)
		}
	}
}

// With database write access, copying the attacker's sealed TOTP secret onto the victim's
// row must not let the attacker's authenticator pass MFA for the victim.
func TestTOTPSecretSwappedBetweenUsersDoesNotOpen(t *testing.T) {
	engine, s, victim, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	attacker := &store.User{ID: uuid.New().String(), Username: "mallory", DisplayName: "M", Email: "m@example.com", PasswordHash: "h", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(attacker); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*store.User{victim, attacker} {
		secret, _, err := engine.GenerateTOTPSecret(u.Username, "KyIdentity")
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.SaveUserTOTP(u.ID, secret, nil); err != nil {
			t.Fatal(err)
		}
	}
	stolen, err := s.GetMFAMethod(attacker.ID, "totp")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMFAMethod(&store.MFAMethod{ID: uuid.New().String(), UserID: victim.ID, MethodType: "totp", EncryptedSecret: stolen.EncryptedSecret, IsPrimary: true}, nil); err != nil {
		t.Fatal(err)
	}
	plain, err := crypto.Open(engine.encryptionKey, store.SealTOTP, attacker.ID, stolen.EncryptedSecret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.Code(string(plain), totpClock())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := engine.VerifyUserTOTP(victim.ID, code); ok || err == nil {
		t.Fatalf("swapped secret verified for the victim: ok=%v err=%v", ok, err)
	}
	// The attacker's own row still works: binding, not breakage.
	if ok, err := engine.VerifyUserTOTP(attacker.ID, code); !ok || err != nil {
		t.Fatalf("attacker's own code: ok=%v err=%v", ok, err)
	}
}

func TestRecoveryCodesGenerationAndSingleUse(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	codes, err := engine.GenerateRecoveryCodes(user.ID, nil)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}

	if len(codes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(codes))
	}

	firstCode := codes[0]

	// 1. Consume first code
	valid, err := engine.VerifyAndConsumeRecoveryCode(user.ID, firstCode, nil)
	if err != nil || !valid {
		t.Fatalf("first recovery code verification failed: %v", err)
	}

	// 2. Replay of same code must fail
	valid, err = engine.VerifyAndConsumeRecoveryCode(user.ID, firstCode, nil)
	if err != nil || valid {
		t.Fatal("expected already consumed recovery code to fail")
	}
}

func TestDevicePairingAndRegistration(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	// 1. Generate 90s device pairing PIN/token
	token, pin, expiresAt, err := engine.GenerateDevicePairingToken(user.ID, true, nil)
	if err != nil {
		t.Fatalf("GenerateDevicePairingToken failed: %v", err)
	}

	if len(pin) != 6 || token == "" {
		t.Fatalf("unexpected token or pin format: %s, %s", token, pin)
	}
	if expiresAt.Before(time.Now().UTC().Add(80 * time.Second)) {
		t.Fatalf("TTL too short: %v", expiresAt)
	}

	// 2. Register native device using PIN. The PIN is scoped to the user who generated
	// it, and a device must present the P-256 key it will sign push responses with.
	_, devicePub := signingKey(t)
	regReq := &NativeDeviceRegisterRequest{
		PINCode:          pin,
		UserID:           user.ID,
		DeviceName:       "Yoshi's Pixel Phone",
		DeviceIdentifier: "pixel-9-pro-uuid",
		PublicKey:        devicePub,
		PushToken:        "fcm-mock-token-12345",
	}

	dev, err := engine.RegisterNativeDevice(regReq, nil)
	if err != nil {
		t.Fatalf("RegisterNativeDevice failed: %v", err)
	}

	if dev.UserID != user.ID || dev.DeviceName != "Yoshi's Pixel Phone" || !dev.IsMFAApprover {
		t.Fatalf("unexpected registered device: %+v", dev)
	}

	// 3. Check store
	devices, err := dbStore.ListUserNativeDevices(user.ID)
	if err != nil || len(devices) != 1 {
		t.Fatalf("expected 1 device in store, got %d", len(devices))
	}

	// 4. The spent PIN pairs no other phone
	regReq.DeviceIdentifier = "another-phone"
	_, err = engine.RegisterNativeDevice(regReq, nil)
	if err == nil {
		t.Fatal("a spent PIN paired another phone")
	}
}

// testDevice is a paired authenticator that can sign push responses.
type testDevice struct {
	id   string
	priv *ecdsa.PrivateKey
}

const testOrigin = "https://id.example.com"

func (d *testDevice) sign(t *testing.T, ch *store.MFAChallenge, approve bool, digits string) string {
	t.Helper()
	msg, err := PushResponseMessage(PushBinding{Origin: testOrigin, UserID: ch.UserID, DeviceID: d.id, ChallengeID: ch.ID,
		Purpose: ch.Purpose, ExpiresAtMS: ch.ExpiresAt.UnixMilli()}, approve, digits)
	if err != nil {
		t.Fatalf("PushResponseMessage failed: %v", err)
	}
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, d.priv, digest[:])
	if err != nil {
		t.Fatalf("SignASN1 failed: %v", err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func pairSigningDevice(t *testing.T, s *store.Store, userID, name string) *testDevice {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey failed: %v", err)
	}

	dev := &store.NativeDevice{
		ID:               uuid.New().String(),
		UserID:           userID,
		DeviceName:       name,
		DeviceIdentifier: name,
		PublicKey:        base64.StdEncoding.EncodeToString(der),
		IsMFAApprover:    true,
	}
	if err := s.UpsertNativeDevice(dev); err != nil {
		t.Fatalf("UpsertNativeDevice failed: %v", err)
	}

	return &testDevice{id: dev.ID, priv: priv}
}

func TestPushChallengeNumberMatching(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	device := pairSigningDevice(t, dbStore, user.ID, "phone-1")

	challenge, err := engine.CreatePushChallenge(user.ID, "login")
	if err != nil {
		t.Fatalf("CreatePushChallenge failed: %v", err)
	}
	if len(challenge.MatchDigits) != 2 {
		t.Fatalf("expected 2-digit match number, got %s", challenge.MatchDigits)
	}

	status, owner, err := engine.CheckPushChallenge(challenge.ID)
	if err != nil || status != "pending" {
		t.Fatalf("expected pending status, got %s (err=%v)", status, err)
	}
	if owner != user.ID {
		t.Fatalf("expected challenge owner %s, got %s", user.ID, owner)
	}

	// Wrong match number, correctly signed: denied.
	wrongDigits := "99"
	if challenge.MatchDigits == wrongDigits {
		wrongDigits = "98"
	}
	ok, _, err := engine.RespondPushChallenge(challenge.ID, device.id, wrongDigits, true, device.sign(t, challenge, true, wrongDigits))
	if err != nil || ok {
		t.Fatalf("expected incorrect number response to fail, got ok=%v err=%v", ok, err)
	}
	if status, _, _ = engine.CheckPushChallenge(challenge.ID); status != "denied" {
		t.Fatalf("expected denied status after incorrect number, got %s", status)
	}

	// Correct match number, correctly signed: approved.
	ch2, err := engine.CreatePushChallenge(user.ID, "login")
	if err != nil {
		t.Fatalf("CreatePushChallenge failed: %v", err)
	}
	ok, deviceID, err := engine.RespondPushChallenge(ch2.ID, device.id, ch2.MatchDigits, true, device.sign(t, ch2, true, ch2.MatchDigits))
	if err != nil || !ok {
		t.Fatalf("expected correct number response to succeed, got ok=%v err=%v", ok, err)
	}
	if deviceID != device.id {
		t.Fatalf("expected responding device %s, got %s", device.id, deviceID)
	}
	if status, _, _ = engine.CheckPushChallenge(ch2.ID); status != "approved" {
		t.Fatalf("expected approved status, got %s", status)
	}
}

func TestPushResponseRequiresValidDeviceSignature(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	device := pairSigningDevice(t, dbStore, user.ID, "phone-1")

	t.Run("unsigned response is rejected", func(t *testing.T) {
		ch, _ := engine.CreatePushChallenge(user.ID, "step_up")
		if ok, _, err := engine.RespondPushChallenge(ch.ID, device.id, ch.MatchDigits, true, ""); ok || err == nil {
			t.Fatalf("expected unsigned response to be rejected, got ok=%v err=%v", ok, err)
		}
		if status, _, _ := engine.CheckPushChallenge(ch.ID); status != "pending" {
			t.Fatalf("rejected response must not move the challenge, got %s", status)
		}
	})

	t.Run("signature from an unpaired key is rejected", func(t *testing.T) {
		ch, _ := engine.CreatePushChallenge(user.ID, "step_up")
		attacker := &testDevice{id: device.id}
		attacker.priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

		if ok, _, err := engine.RespondPushChallenge(ch.ID, device.id, ch.MatchDigits, true, attacker.sign(t, ch, true, ch.MatchDigits)); ok || err == nil {
			t.Fatalf("expected foreign signature to be rejected, got ok=%v err=%v", ok, err)
		}
		if status, _, _ := engine.CheckPushChallenge(ch.ID); status != "pending" {
			t.Fatalf("rejected response must not move the challenge, got %s", status)
		}
	})

	t.Run("signature bound to another challenge is rejected", func(t *testing.T) {
		chA, _ := engine.CreatePushChallenge(user.ID, "step_up")
		chB, _ := engine.CreatePushChallenge(user.ID, "step_up")

		// A valid signature for challenge A, replayed against challenge B.
		replay := device.sign(t, chA, true, chB.MatchDigits)
		if ok, _, err := engine.RespondPushChallenge(chB.ID, device.id, chB.MatchDigits, true, replay); ok || err == nil {
			t.Fatalf("expected cross-challenge replay to be rejected, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("flipping approve invalidates the signature", func(t *testing.T) {
		ch, _ := engine.CreatePushChallenge(user.ID, "step_up")
		denial := device.sign(t, ch, false, ch.MatchDigits)
		if ok, _, err := engine.RespondPushChallenge(ch.ID, device.id, ch.MatchDigits, true, denial); ok || err == nil {
			t.Fatalf("expected an approval carrying a denial signature to be rejected, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("user with no signing device cannot be approved", func(t *testing.T) {
		other := &store.User{
			ID: uuid.New().String(), Username: "bob", Email: "bob@example.com",
			PasswordHash: "mock-hash", Role: "user", Status: "active",
		}
		if err := dbStore.DefaultOrg().CreateUser(other); err != nil {
			t.Fatalf("CreateUser failed: %v", err)
		}

		ch, _ := engine.CreatePushChallenge(other.ID, "login")
		_, _, err := engine.RespondPushChallenge(ch.ID, device.id, ch.MatchDigits, true, device.sign(t, ch, true, ch.MatchDigits))
		if !errors.Is(err, ErrUnsignedDevice) {
			t.Fatalf("expected ErrUnsignedDevice, got %v", err)
		}
	})
}

func TestPushChallengeApprovesExactlyOnce(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	device := pairSigningDevice(t, dbStore, user.ID, "phone-1")
	ch, err := engine.CreatePushChallenge(user.ID, "login")
	if err != nil {
		t.Fatalf("CreatePushChallenge failed: %v", err)
	}
	sig := device.sign(t, ch, true, ch.MatchDigits)

	const racers = 50
	var wg sync.WaitGroup
	results := make([]bool, racers)
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ok, _, _ := engine.RespondPushChallenge(ch.ID, device.id, ch.MatchDigits, true, sig)
			results[idx] = ok
		}(i)
	}
	wg.Wait()

	approvals := 0
	for _, ok := range results {
		if ok {
			approvals++
		}
	}
	if approvals != 1 {
		t.Fatalf("expected exactly one successful approval across %d concurrent responders, got %d", racers, approvals)
	}
}

func TestMFATokenIsSingleUseAndBound(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	raw, err := engine.IssueUpgradeMFAToken(user.ID, "challenge-abc", time.Now().UTC(), "", "", store.AuthorityStamp(0), "")
	if err != nil {
		t.Fatalf("IssueUpgradeMFAToken failed: %v", err)
	}

	token, err := engine.ValidateMFAToken(raw)
	if err != nil {
		t.Fatalf("ValidateMFAToken failed: %v", err)
	}
	if token.UserID != user.ID || token.ChallengeID != "challenge-abc" {
		t.Fatalf("token bound to wrong user/challenge: %+v", token)
	}

	// A token forged in the old "<random>:<userID>" shape must resolve to nothing.
	if _, err := engine.ValidateMFAToken("deadbeef:" + user.ID); err == nil {
		t.Fatal("expected a forged mfa token to be rejected")
	}

	spent, err := engine.ConsumeMFAToken(token.ID)
	if err != nil || !spent {
		t.Fatalf("expected first consume to succeed, got spent=%v err=%v", spent, err)
	}
	spent, err = engine.ConsumeMFAToken(token.ID)
	if err != nil || spent {
		t.Fatalf("expected replayed consume to fail, got spent=%v err=%v", spent, err)
	}
	if _, err := engine.ValidateMFAToken(raw); err == nil {
		t.Fatal("expected a spent token to stop validating")
	}
}

func TestPushChallengeDigitsAreDistinctAndInRange(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	for i := 0; i < 200; i++ {
		ch, err := engine.CreatePushChallenge(user.ID, "step_up")
		if err != nil {
			t.Fatalf("CreatePushChallenge failed: %v", err)
		}

		var decoys []string
		if err := json.Unmarshal([]byte(ch.DecoyDigitsJSON), &decoys); err != nil {
			t.Fatalf("decoy digits are not valid JSON: %v", err)
		}
		if len(decoys) != 3 {
			t.Fatalf("expected 3 decoys, got %d", len(decoys))
		}

		seen := map[string]bool{ch.MatchDigits: true}
		for _, d := range append(decoys, ch.MatchDigits) {
			n, err := strconv.Atoi(d)
			if err != nil || n < 10 || n > 99 {
				t.Fatalf("digit %q outside [10,99]", d)
			}
		}
		for _, d := range decoys {
			if seen[d] {
				t.Fatalf("decoy %q collides with another displayed number", d)
			}
			seen[d] = true
		}
	}
}

func TestPairingTokenSignOnFlagReachesDevice(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	for _, signOn := range []bool{false, true} {
		token, _, _, err := engine.GenerateDevicePairingToken(user.ID, signOn, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, devicePub := signingKey(t)
		dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{
			PairingToken:     token,
			DeviceName:       "phone",
			DeviceIdentifier: fmt.Sprintf("ident-%v", signOn),
			PublicKey:        devicePub,
			PushToken:        "fcm-token",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if dev.CanSignOn != signOn {
			t.Fatalf("signOn=%v: device CanSignOn=%v", signOn, dev.CanSignOn)
		}
	}
}

func TestPINPairingSignOnFlagReachesDevice(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	_, pin, _, err := engine.GenerateDevicePairingToken(user.ID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, devicePub := signingKey(t)
	dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PINCode:          pin,
		UserID:           user.ID,
		DeviceName:       "phone",
		DeviceIdentifier: "ident-pin",
		PublicKey:        devicePub,
		PushToken:        "fcm-token",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if dev.CanSignOn {
		t.Fatal("PIN path granted sign-on from a signOn=false token")
	}
}

func TestRePairingReturnsStoredDevice(t *testing.T) {
	engine, db, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	pair := func(signOn bool, pub string) *store.NativeDevice {
		token, _, _, err := engine.GenerateDevicePairingToken(user.ID, signOn, nil)
		if err != nil {
			t.Fatal(err)
		}
		dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "phone", DeviceIdentifier: "same-ident", PublicKey: pub, PushToken: "fcm"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return dev
	}
	_, pub1 := signingKey(t)
	_, pub2 := signingKey(t)
	first := pair(false, pub1)
	second := pair(true, pub2)

	if second.ID != first.ID {
		t.Fatalf("re-pair returned id %s, stored id is %s", second.ID, first.ID)
	}
	stored, err := db.GetNativeDevice(second.ID)
	if err != nil || stored == nil {
		t.Fatalf("returned device id does not exist: %v %v", stored, err)
	}
	if stored.PublicKey != pub2 || !stored.CanSignOn {
		t.Fatalf("stored device: key match %v, CanSignOn %v", stored.PublicKey == pub2, stored.CanSignOn)
	}
}

func TestExpectedChallengeMatchesKyAuth(t *testing.T) {
	tok := &NativeDeviceRegisterRequest{PairingToken: "abc123"}
	if got := ExpectedChallenge(tok); fmt.Sprintf("%x", got) != fmt.Sprintf("%x", sha256.Sum256([]byte("kyidentity-attest-v1|abc123"))) {
		t.Fatalf("token challenge %x", got)
	}
	pin := &NativeDeviceRegisterRequest{PINCode: "123456", UserID: "u1"}
	if got := ExpectedChallenge(pin); fmt.Sprintf("%x", got) != fmt.Sprintf("%x", sha256.Sum256([]byte("kyidentity-attest-v1|u1|123456"))) {
		t.Fatalf("pin challenge %x", got)
	}
	both := &NativeDeviceRegisterRequest{PairingToken: "tok", PINCode: "123456", UserID: "u1"}
	if got := ExpectedChallenge(both); fmt.Sprintf("%x", got) != fmt.Sprintf("%x", sha256.Sum256([]byte("kyidentity-attest-v1|tok"))) {
		t.Fatal("token must win when both present")
	}
}

type fakeAttestor struct {
	want   []byte
	result attest.Result
	calls  int
	chain  [][]byte
}

func (f *fakeAttestor) Verify(chain [][]byte, want attest.Expectation) attest.Result {
	f.calls++
	f.chain = chain
	if !bytes.Equal(want.Challenge, f.want) {
		return attest.Result{Level: "none", Reason: "test: unexpected challenge", BootState: "unknown"}
	}
	return f.result
}

func TestRegisterNativeDeviceRecordsAttestation(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	token, _, _, _ := engine.GenerateDevicePairingToken(user.ID, true, nil)
	fa := &fakeAttestor{want: ExpectedChallenge(&NativeDeviceRegisterRequest{PairingToken: token}), result: attest.Result{Level: "strongbox", BootState: "locked-verified", Serials: []string{"1", "2"}}}
	engine.SetAttestor(fa)
	_, pub := signingKey(t)
	dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "p", DeviceIdentifier: "i", PublicKey: pub, PushToken: "fcm", Attestation: []string{base64.StdEncoding.EncodeToString([]byte("cert"))}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fa.calls != 1 || dev.AttestedLevel != "strongbox" || dev.BootState != "locked-verified" || dev.AttestedAt == nil {
		t.Fatalf("%+v calls=%d", dev, fa.calls)
	}
	stored, _ := dbStore.GetNativeDevice(dev.ID)
	if stored.AttestedLevel != "strongbox" || len(stored.AttestationSerials) != 2 {
		t.Fatalf("stored %+v", stored)
	}
}

func TestRegisterNativeDeviceWithoutAttestationIsNone(t *testing.T) {
	engine, _, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	token, _, _, _ := engine.GenerateDevicePairingToken(user.ID, true, nil)
	fa := &fakeAttestor{}
	engine.SetAttestor(fa)
	_, pub := signingKey(t)
	dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "p", DeviceIdentifier: "i", PublicKey: pub, PushToken: "fcm"}, nil)
	if err != nil || dev.AttestedLevel != "none" || fa.calls != 0 {
		t.Fatalf("%v %+v calls=%d", err, dev, fa.calls)
	}
}

func TestRegisterNativeDeviceBadChainStillPairs(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	token, _, _, _ := engine.GenerateDevicePairingToken(user.ID, true, nil)
	fa := &fakeAttestor{want: ExpectedChallenge(&NativeDeviceRegisterRequest{PairingToken: token}), result: attest.Result{Level: "none", Reason: "no chain", BootState: "unknown"}}
	engine.SetAttestor(fa)
	_, pub := signingKey(t)
	dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: token, DeviceName: "p", DeviceIdentifier: "i", PublicKey: pub, PushToken: "fcm", Attestation: []string{"!!not base64!!"}}, nil)
	if err != nil || dev.AttestedLevel != "none" || dev.AttestationReason != "no chain" {
		t.Fatalf("%v %+v", err, dev)
	}
	if fa.calls != 1 || fa.chain != nil {
		t.Fatalf("attestor must see a nil chain once: calls=%d chain=%v", fa.calls, fa.chain)
	}
	if stored, err := dbStore.GetNativeDevice(dev.ID); err != nil || stored == nil || stored.AttestedLevel != "none" {
		t.Fatalf("device must be stored: %v %+v", err, stored)
	}
}

// interleavingAttestor re-pairs the same device with an unattested key from inside Verify.
type interleavingAttestor struct {
	result attest.Result
	during func()
}

func (a *interleavingAttestor) Verify([][]byte, attest.Expectation) attest.Result {
	a.during()
	return a.result
}

func TestRegisterNativeDeviceGradeStaysWithItsKey(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	// The registration under way has the later code: with the earlier one it would be refused.
	earlier, _, _, _ := engine.GenerateDevicePairingToken(user.ID, true, nil)
	later, _, _, _ := engine.GenerateDevicePairingToken(user.ID, true, nil)
	_, pub1 := signingKey(t)
	_, pub2 := signingKey(t)
	engine.SetAttestor(&interleavingAttestor{
		result: attest.Result{Level: "strongbox", BootState: "locked-verified", Serials: []string{"1"}},
		during: func() {
			if _, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: earlier, DeviceName: "p", DeviceIdentifier: "i", PublicKey: pub2, PushToken: "fcm"}, nil); err != nil {
				t.Fatal(err)
			}
		},
	})
	dev, err := engine.RegisterNativeDevice(&NativeDeviceRegisterRequest{PairingToken: later, DeviceName: "p", DeviceIdentifier: "i", PublicKey: pub1, PushToken: "fcm", Attestation: []string{base64.StdEncoding.EncodeToString([]byte("cert"))}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := dbStore.GetNativeDevice(dev.ID)
	switch {
	case stored.PublicKey == pub2 && stored.AttestedLevel != "none":
		t.Fatalf("unattested key inherited grade %s", stored.AttestedLevel)
	case stored.PublicKey == pub1 && stored.AttestedLevel != "strongbox":
		t.Fatalf("attested key lost its grade: %s", stored.AttestedLevel)
	case stored.PublicKey != pub1 && stored.PublicKey != pub2:
		t.Fatal("stored key is neither registration's")
	}
}

func TestCreatePushChallengePurposeAndExpiry(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()

	ch, err := engine.CreatePushChallenge(user.ID, "step_up")
	if err != nil {
		t.Fatalf("CreatePushChallenge failed: %v", err)
	}
	if ch.Purpose != "step_up" || ch.ExpiresAt.Nanosecond() != 0 {
		t.Fatalf("purpose=%q nanos=%d", ch.Purpose, ch.ExpiresAt.Nanosecond())
	}
	stored, err := dbStore.GetMFAChallenge(ch.ID)
	if err != nil || stored.Purpose != "step_up" || !stored.ExpiresAt.Equal(ch.ExpiresAt) {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if _, err := engine.CreatePushChallenge(user.ID, "session"); err == nil {
		t.Fatal("accepted unknown purpose")
	}
}

func TestRespondRefusedWithoutIssuerOrigin(t *testing.T) {
	engine, dbStore, user, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	device := pairSigningDevice(t, dbStore, user.ID, "phone-1")
	ch, err := engine.CreatePushChallenge(user.ID, "login")
	if err != nil {
		t.Fatal(err)
	}
	engine.SetIssuerOrigin("")
	ok, _, err := engine.RespondPushChallenge(ch.ID, device.id, ch.MatchDigits, true, device.sign(t, ch, true, ch.MatchDigits))
	if ok || err == nil {
		t.Fatalf("response accepted without an issuer origin: ok=%v err=%v", ok, err)
	}
	if status, _, _ := engine.CheckPushChallenge(ch.ID); status != "pending" {
		t.Fatalf("challenge status = %s, want pending", status)
	}
}
