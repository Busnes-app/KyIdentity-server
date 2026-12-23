package mfa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/totp"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func mfaUser(t *testing.T, db *store.Store) *store.User {
	t.Helper()
	u := &store.User{
		ID: uuid.New().String(), Username: "u" + uuid.New().String()[:8],
		DisplayName: "U", Email: uuid.New().String()[:8] + "@x.test",
		PasswordHash: "x", Role: "user", Status: "active",
	}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return u
}

type fakePushSender struct {
	sent   []store.NativeDevice
	pushes []MFAChallengePush
	err    error
}

func (f *fakePushSender) SendPush(dev store.NativeDevice, ch MFAChallengePush) error {
	f.sent = append(f.sent, dev)
	f.pushes = append(f.pushes, ch)
	return f.err
}

func signingKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y)
	return key, base64.StdEncoding.EncodeToString(pub)
}

// currentTOTPCode computes the code a correctly configured authenticator would show now.
func currentTOTPCode(t *testing.T, secretBase32 string) string {
	t.Helper()
	code, err := totp.Code(secretBase32, totpClock())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func sign(t *testing.T, key *ecdsa.PrivateKey, msg []byte) string {
	t.Helper()
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// A device with no usable key cannot ever approve a push, but registering one still
// enrols push MFA. That combination locks the user out of every future login.
func TestDeviceWithoutPublicKeyIsRejected(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "no-key", DeviceIdentifier: "dev-1",
	}, nil); err == nil {
		t.Error("a device with no public key was paired and made an MFA approver")
	}

	if methods, _ := db.ListUserMFAMethods(u.ID); len(methods) != 0 {
		t.Errorf("push MFA was enrolled for a device that cannot sign: %d method(s)", len(methods))
	}
}

func TestDeviceWithMalformedPublicKeyIsRejected(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "junk-key", DeviceIdentifier: "dev-2",
		PublicKey: "not-a-real-key", PushToken: "fcm-token",
	}, nil); err == nil {
		t.Error("a device with an unparseable public key was paired")
	}
}

func TestDeviceWithoutPushTokenIsRejected(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "no-push-token", DeviceIdentifier: "dev-no-push",
		PublicKey: pub,
	}, nil); err == nil {
		t.Error("a device with no push token was paired")
	}
	if methods, _ := db.ListUserMFAMethods(u.ID); len(methods) != 0 {
		t.Errorf("push MFA was enrolled for a device that cannot receive pushes: %d method(s)", len(methods))
	}
}

func TestDeviceWithValidKeyPairsAndCanApprove(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	key, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "phone", DeviceIdentifier: "dev-3", PublicKey: pub, PushToken: "fcm-token",
	}, nil); err != nil {
		t.Fatalf("a device with a valid P-256 key was rejected: %v", err)
	}

	ch, err := e.CreatePushChallenge(u.ID, "login")
	if err != nil {
		t.Fatal(err)
	}
	devs, err := db.ListUserNativeDevices(u.ID)
	if err != nil || len(devs) != 1 {
		t.Fatalf("devices = %d, %v", len(devs), err)
	}
	msg, err := PushResponseMessage(PushBinding{Origin: testOrigin, UserID: u.ID, DeviceID: devs[0].ID, ChallengeID: ch.ID,
		Purpose: ch.Purpose, ExpiresAtMS: ch.ExpiresAt.UnixMilli()}, true, ch.MatchDigits)
	if err != nil {
		t.Fatal(err)
	}
	approved, _, err := e.RespondPushChallenge(ch.ID, devs[0].ID, ch.MatchDigits, true, sign(t, key, msg))
	if err != nil || !approved {
		t.Errorf("a correctly signed approval failed: approved=%v err=%v", approved, err)
	}
}

// Regenerating recovery codes is what a user does after a leak. It must revoke the old set.
func TestRegeneratingRecoveryCodesRevokesTheOldSet(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	first, err := e.GenerateRecoveryCodes(u.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.GenerateRecoveryCodes(u.ID, nil)
	if err != nil {
		t.Fatal(err)
	}

	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, first[0], nil); ok {
		t.Error("a recovery code from the previous set still works after regeneration")
	}
	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, second[0], nil); !ok {
		t.Error("a freshly generated recovery code did not work")
	}
	if codes, _ := db.GetValidRecoveryCodes(u.ID); len(codes) != 7 {
		t.Errorf("expected 7 unused codes from the current set, got %d", len(codes))
	}
}

func TestRecoveryCodeIsSingleUse(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	codes, err := e.GenerateRecoveryCodes(u.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, codes[0], nil); !ok {
		t.Fatal("first use of a recovery code failed")
	}
	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, codes[0], nil); ok {
		t.Error("a recovery code was accepted twice")
	}
}

func TestRecoveryCodeIsSingleUseUnderConcurrency(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	codes, err := e.GenerateRecoveryCodes(u.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan bool, 2)
	for range 2 {
		go func() { ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, codes[0], nil); results <- ok }()
	}
	if (<-results) == (<-results) {
		t.Fatal("concurrent redemption did not produce exactly one success")
	}
}

// RFC 6238 §5.2: a TOTP value must not be accepted twice.
func TestTOTPCodeCannotBeReplayed(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	secret, _, err := e.GenerateTOTPSecret(u.Username, "KyIdentity")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SaveUserTOTP(u.ID, secret, nil); err != nil {
		t.Fatal(err)
	}

	code := currentTOTPCode(t, secret)
	ok, err := e.VerifyUserTOTP(u.ID, code)
	if err != nil || !ok {
		t.Fatalf("a valid TOTP code was rejected: ok=%v err=%v", ok, err)
	}
	if ok, _ := e.VerifyUserTOTP(u.ID, code); ok {
		t.Error("the same TOTP code was accepted a second time")
	}
}

// A pairing PIN is a 6-digit secret. Storing it in the clear means a database read is a
// pairing capability, and matching it across all users widens the search space to whoever
// happens to be pairing right now.
func TestPairingPINIsHashedAndScopedToItsUser(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	alice := mfaUser(t, db)
	bob := mfaUser(t, db)

	_, alicePIN, _, err := e.GenerateDevicePairingToken(alice.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, bobPIN, _, err := e.GenerateDevicePairingToken(bob.ID, true, nil); err != nil {
		t.Fatal(err)
	} else if bobPIN == alicePIN {
		t.Skip("PIN collision between the two users, rerun")
	}

	stored, err := db.MatchDevicePairingPIN(alice.ID, crypto.HashSHA256(alicePIN), "", "")
	if err != nil || stored == nil {
		t.Fatalf("alice could not redeem her own PIN: %v", err)
	}
	if stored.UserID != alice.ID {
		t.Errorf("PIN resolved to user %s, want %s", stored.UserID, alice.ID)
	}
	if stored.PINHash == alicePIN {
		t.Error("the pairing PIN is stored in plaintext")
	}

	// Scoping is what stops any live PIN in the deployment matching any pairing attempt.
	if other, _ := db.MatchDevicePairingPIN(bob.ID, crypto.HashSHA256(alicePIN), "", ""); other != nil {
		t.Error("alice's PIN was redeemable against bob's account")
	}
}

// One MFA token must not fund unlimited second-factor guesses.
func TestMFATokenIsSpentAfterTooManyFailures(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	secret, _, _ := e.GenerateTOTPSecret(u.Username, "KyIdentity")
	if err := e.SaveUserTOTP(u.ID, secret, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := e.IssueUpgradeMFAToken(u.ID, "", time.Now().UTC(), "", "", store.AuthorityStamp(0), "")
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < MaxMFAAttempts+1; i++ {
		token, err := e.ValidateMFAToken(raw)
		if err != nil {
			break
		}
		if _, err := e.ReserveMFAAttempt(token.ID); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := e.ValidateMFAToken(raw); err == nil {
		t.Errorf("the MFA token survived %d failed attempts", MaxMFAAttempts+1)
	}
}

func TestMFATokenSurvivesAFewFailures(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	raw, err := e.IssueUpgradeMFAToken(u.ID, "", time.Now().UTC(), "", "", store.AuthorityStamp(0), "")
	if err != nil {
		t.Fatal(err)
	}
	token, err := e.ValidateMFAToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ReserveMFAAttempt(token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ValidateMFAToken(raw); err != nil {
		t.Errorf("a single mistyped code invalidated the login attempt: %v", err)
	}
}

func TestExpiredPairingTokenIsRejected(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ExpireDevicePairingTokens(u.ID, time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "late", DeviceIdentifier: "dev-late", PublicKey: pub, PushToken: "fcm-token",
	}, nil); err == nil {
		t.Error("an expired pairing token was accepted")
	}
}

func TestMFAResetExpiresPendingDevicePairingTokens(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "after-reset", DeviceIdentifier: "dev-reset", PublicKey: pub, PushToken: "fcm-token",
	}, nil); err == nil {
		t.Error("a pending pairing token was accepted after MFA reset")
	}
	if devices, _ := db.ListUserNativeDevices(u.ID); len(devices) != 0 {
		t.Fatalf("expected no device to be enrolled after reset, got %d", len(devices))
	}
}

func TestPairingTokenCannotBeConsumedAfterExpiry(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	validToken, err := db.GetValidDevicePairingToken(crypto.HashSHA256(token))
	if err != nil {
		t.Fatal(err)
	}
	if validToken == nil {
		t.Fatal("generated token was not valid")
	}
	if err := db.ExpireDevicePairingTokens(u.ID, time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	spent, err := db.ConsumeDevicePairingToken(validToken.ID)
	if err != nil {
		t.Fatal(err)
	}
	if spent {
		t.Error("an expired pairing token was consumed after a stale lookup")
	}
}

func TestPushChallengeDispatchesToRegisteredRelayToken(t *testing.T) {
	e, _, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, e.store)

	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "iphone", DeviceIdentifier: "dev-ios", Platform: "ios",
		PublicKey: pub, PushToken: "apns-token",
	}, nil); err != nil {
		t.Fatal(err)
	}

	sender := &fakePushSender{}
	e.SetPushSender(sender)
	if _, err := e.CreatePushChallenge(u.ID, "login"); err != nil {
		t.Fatal(err)
	}
	if len(sender.sent) != 1 {
		t.Fatalf("expected one push dispatch, got %d", len(sender.sent))
	}
	if sender.sent[0].Platform != "ios" || sender.sent[0].PushToken != "apns-token" {
		t.Fatalf("unexpected dispatched device: %+v", sender.sent[0])
	}
	// The sender seals it for keyed devices and leaves it out otherwise (push_relay_test.go).
	if sender.pushes[0].Username != u.Username {
		t.Fatalf("dispatched username %q, want %q", sender.pushes[0].Username, u.Username)
	}
}

func TestStaleRelayTokenIsClearedWithoutDeletingDevice(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "phone", DeviceIdentifier: "dev-stale",
		PublicKey: pub, PushToken: "dead-token",
	}, nil); err != nil {
		t.Fatal(err)
	}

	e.SetPushSender(&fakePushSender{err: ErrStalePushToken})
	if _, err := e.CreatePushChallenge(u.ID, "login"); err != nil {
		t.Fatal(err)
	}
	devices, err := db.ListUserNativeDevices(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 {
		t.Fatalf("expected signing device to remain, got %d devices", len(devices))
	}
	if devices[0].PushToken != "" {
		t.Fatalf("stale push token was not cleared: %+v", devices[0])
	}
	if !devices[0].IsMFAApprover || devices[0].PublicKey == "" {
		t.Fatalf("signing enrollment was damaged: %+v", devices[0])
	}
}

func TestUnsupportedDevicePlatformIsRejected(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)

	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "bad", DeviceIdentifier: "dev-bad",
		Platform: "windows-phone", PublicKey: pub, PushToken: "token",
	}, nil)
	if err == nil {
		t.Fatal("unsupported device platform was accepted")
	}
}

// A leaked database must not give up recovery codes: 40 bits under a bare SHA-256 falls
// to an offline search, so rows hold an HMAC under the server key, bound to the user.
func TestRecoveryCodesAreKeyedHashes(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	codes, err := e.GenerateRecoveryCodes(u.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.GetValidRecoveryCodes(u.ID)
	if err != nil || len(rows) != len(codes) {
		t.Fatalf("rows %d %v", len(rows), err)
	}
	for _, row := range rows {
		if !strings.HasPrefix(row.CodeHash, store.RecoveryCodeHMACPrefix) {
			t.Fatalf("recovery code stored unkeyed: %q", row.CodeHash)
		}
		for _, c := range codes {
			if row.CodeHash == crypto.HashSHA256(strings.ReplaceAll(c, "-", "")) {
				t.Fatal("recovery code stored as bare SHA-256")
			}
		}
	}
	if legacy, err := db.HasLegacyRecoveryCodes(u.ID); err != nil || legacy {
		t.Fatalf("fresh codes reported legacy: %v %v", legacy, err)
	}
	otherKey, _ := crypto.GenerateRandomBytes(32)
	if ok, _ := NewEngine(db, otherKey).VerifyAndConsumeRecoveryCode(u.ID, codes[0], nil); ok {
		t.Fatal("a recovery code verified without the server key")
	}
	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, strings.ToLower(codes[0]), nil); !ok {
		t.Fatal("a keyed recovery code did not verify")
	}
}

// Rows from before keyed hashing cannot be converted (no plaintext), so they keep working,
// flagged, until the user regenerates.
func TestLegacyRecoveryCodesRedeemUntilRegenerated(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	legacy := func(code string) {
		t.Helper()
		if err := db.ReplaceRecoveryCodes(u.ID, []store.RecoveryCode{{ID: uuid.NewString(), UserID: u.ID, CodeHash: crypto.HashSHA256(strings.ReplaceAll(code, "-", ""))}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	legacy("ABCD-2345")
	if flagged, err := db.HasLegacyRecoveryCodes(u.ID); err != nil || !flagged {
		t.Fatalf("legacy row not flagged: %v %v", flagged, err)
	}
	if ok, err := e.VerifyAndConsumeRecoveryCode(u.ID, "abcd-2345", nil); err != nil || !ok {
		t.Fatalf("legacy code refused: %v %v", ok, err)
	}
	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, "ABCD-2345", nil); ok {
		t.Fatal("legacy code redeemed twice")
	}
	if flagged, _ := db.HasLegacyRecoveryCodes(u.ID); flagged {
		t.Fatal("a spent legacy code is still flagged")
	}

	legacy("WXYZ-6789")
	if _, err := e.GenerateRecoveryCodes(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.VerifyAndConsumeRecoveryCode(u.ID, "WXYZ-6789", nil); ok {
		t.Fatal("legacy code survived regeneration")
	}
	if flagged, _ := db.HasLegacyRecoveryCodes(u.ID); flagged {
		t.Fatal("regenerated codes still flagged legacy")
	}
}

// Every correct-password login used to push to every device, so a leaked password could
// bombard the phone until someone tapped approve. One live login push per user, raced too.
func TestOneLoginPushPerUser(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	registerTestDevice(t, e, u.ID, "phone", NativeDeviceRegisterRequest{PushToken: "fcm-token"})
	fcm := &fakePushSender{}
	e.SetPushSender(fcm)

	const racers = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	var created []*store.MFAChallenge
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, err := e.CreatePushChallenge(u.ID, "login")
			if err != nil && !errors.Is(err, ErrPushPending) {
				t.Error(err)
			}
			if ch != nil {
				mu.Lock()
				created = append(created, ch)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(created) != 1 || len(fcm.sent) != 1 {
		t.Fatalf("%d login challenges and %d pushes from %d concurrent logins, want 1", len(created), len(fcm.sent), racers)
	}
	if pending, err := db.HasPendingLoginPush(u.ID); err != nil || !pending {
		t.Fatalf("pending = %v %v", pending, err)
	}
	if _, err := e.CreatePushChallenge(u.ID, "step_up"); err != nil {
		t.Fatalf("a pending login push blocked step-up: %v", err)
	}

	// Once the pending push is answered, the next login may push again; denials count.
	if ok, err := db.TransitionMFAChallengeStatus(created[0].ID, "pending", "denied"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := db.CreateMFAChallenge(&store.MFAChallenge{ID: uuid.NewString(), UserID: u.ID, MethodType: "push", MatchDigits: "10", DecoyDigitsJSON: "[]",
		Status: "pending", Purpose: "login", ExpiresAt: time.Now().UTC().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreatePushChallenge(u.ID, "login"); err != nil {
		t.Fatalf("an expired login push still blocks: %v", err)
	}
	if n, err := db.CountUnansweredLoginPushes(u.ID, time.Now().UTC().Add(-time.Hour)); err != nil || n != 2 {
		t.Fatalf("unanswered login pushes = %d %v, want 2 (one denied, one expired)", n, err)
	}
	// Housekeeping keeps them long enough to be counted.
	if err := db.DeleteExpiredMFAChallenges(); err != nil {
		t.Fatal(err)
	}
	if n, _ := db.CountUnansweredLoginPushes(u.ID, time.Now().UTC().Add(-time.Hour)); n != 2 {
		t.Fatalf("housekeeping dropped unanswered pushes inside the hour: %d", n)
	}
}

// slowPushSender takes as long as a relay key renewal can.
type slowPushSender struct{ release, done chan struct{} }

func (s *slowPushSender) SendPush(store.NativeDevice, MFAChallengePush) error {
	<-s.release
	close(s.done)
	return nil
}

// A push that cannot be handed to the relay in time does not hold the sign-in: the challenge
// is created and returned once the dispatch budget is spent, and the send finishes after.
func TestASlowPushSendDoesNotHoldTheSignIn(t *testing.T) {
	e, db, _, cleanup := setupTestMFAEngine(t)
	defer cleanup()
	u := mfaUser(t, db)
	_, pub := signingKey(t)
	token, _, _, err := e.GenerateDevicePairingToken(u.ID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.RegisterNativeDevice(&NativeDeviceRegisterRequest{
		PairingToken: token, DeviceName: "phone", DeviceIdentifier: "dev-slow", Platform: "android",
		PublicKey: pub, PushToken: "fcm-token",
	}, nil); err != nil {
		t.Fatal(err)
	}
	prev := pushDispatchWait
	pushDispatchWait = 200 * time.Millisecond
	defer func() { pushDispatchWait = prev }()
	sender := &slowPushSender{release: make(chan struct{}), done: make(chan struct{})}
	e.SetPushSender(sender)
	begun := time.Now()
	ch, err := e.CreatePushChallenge(u.ID, "login")
	if err != nil || ch == nil {
		t.Fatal(ch, err)
	}
	if took := time.Since(begun); took < pushDispatchWait || took > pushDispatchWait+time.Second {
		t.Fatalf("the sign-in waited %v for a stuck send, budget %v", took, pushDispatchWait)
	}
	select {
	case <-sender.done:
		t.Fatal("the send finished before it was let go")
	default:
	}
	close(sender.release)
	select {
	case <-sender.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the send was abandoned instead of finishing after the answer")
	}
}
