package store

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

var pushKey = bytes.Repeat([]byte{9}, 32)

const plainAuth = "c2VjcmV0LXB1c2gtYXV0aA"

func storedPushAuth(t *testing.T, s *Store, id string) string {
	t.Helper()
	var v string
	if err := s.db.QueryRow(`SELECT COALESCE(push_auth,'') FROM native_devices WHERE id = ?`, id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func pushDevice(t *testing.T, s *Store, userID, id string) {
	t.Helper()
	if err := s.UpsertNativeDevice(&NativeDevice{ID: id, UserID: userID, DeviceName: id, DeviceIdentifier: id,
		PushTransport: PushTransportUnifiedPush, PushToken: "https://push.example.net/" + id, PushP256dh: "k", PushAuth: plainAuth}); err != nil {
		t.Fatal(err)
	}
}

func TestPushAuthIsSealedAtRest(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	s.sealKey = pushKey
	pushDevice(t, s, u.ID, "d1")
	if raw := storedPushAuth(t, s, "d1"); !crypto.IsSealed(raw) || strings.Contains(raw, plainAuth) {
		t.Fatalf("stored %q", raw)
	}
	got, err := s.GetNativeDevice("d1")
	if err != nil || got.PushAuth != plainAuth {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	list, err := s.ListUserNativeDevices(u.ID)
	if err != nil || len(list) != 1 || list[0].PushAuth != plainAuth {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if ok, err := s.UpdateNativeDevicePushToken("d1", PushTransportUnifiedPush, "https://push.example.net/n", "k2", "bmV3LWF1dGg", 5, time.Now().UTC(), nil); err != nil || !ok {
		t.Fatalf("refresh %v %v", ok, err)
	}
	if raw := storedPushAuth(t, s, "d1"); !crypto.IsSealed(raw) {
		t.Fatalf("refresh stored %q", raw)
	}
	if got, _ := s.GetNativeDevice("d1"); got.PushAuth != "bmV3LWF1dGg" {
		t.Fatalf("after refresh: %q", got.PushAuth)
	}
}

func TestPushAuthRefusesToStoreWithoutAKey(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	s.sealKey = nil
	if err := s.UpsertNativeDevice(&NativeDevice{ID: "d", UserID: u.ID, DeviceName: "d", DeviceIdentifier: "d", PushAuth: plainAuth}); err == nil {
		t.Fatal("stored a push auth secret in the clear")
	}
}

// A sealed value copied to another device must not open there.
func TestPushAuthRowSwapFails(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	s.sealKey = pushKey
	pushDevice(t, s, u.ID, "d1")
	pushDevice(t, s, u.ID, "d2")
	if _, err := s.db.Exec(`UPDATE native_devices SET push_auth = ? WHERE id = 'd2'`, storedPushAuth(t, s, "d1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNativeDevice("d2"); err == nil {
		t.Fatal("a sealed value from another device opened")
	}
}

// Re-pairing keeps the stored id, so the secret must be sealed under it, not the new id.
func TestPushAuthRepairKeepsStoredRowBinding(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	s.sealKey = pushKey
	pushDevice(t, s, u.ID, "d1")
	if err := s.UpsertNativeDevice(&NativeDevice{ID: "other-id", UserID: u.ID, DeviceName: "d1", DeviceIdentifier: "d1",
		PushTransport: PushTransportUnifiedPush, PushToken: "https://push.example.net/r", PushP256dh: "k", PushAuth: "cmVwYWlyZWQ"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetNativeDevice("d1")
	if err != nil || got.PushAuth != "cmVwYWlyZWQ" {
		t.Fatalf("re-paired: %+v, %v", got, err)
	}
}

func TestSealPushAuthMigratesIdempotentlyAfterAPartialRun(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	s.sealKey = pushKey
	for _, id := range []string{"d1", "d2", "d3"} {
		pushDevice(t, s, u.ID, id)
	}
	s.sealKey = nil
	if _, err := s.db.Exec(`UPDATE native_devices SET push_auth = ?`, plainAuth); err != nil { // the old plaintext form
		t.Fatal(err)
	}
	// A crash after one row: d1 is sealed, d2 and d3 are not.
	sealed, err := crypto.Seal(pushKey, SealPushAuthPurpose, "d1", []byte(plainAuth))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE native_devices SET push_auth = ? WHERE id = 'd1'`, sealed); err != nil {
		t.Fatal(err)
	}
	if err := s.SealPushAuth(pushKey); err != nil {
		t.Fatal(err)
	}
	first := map[string]string{}
	for _, id := range []string{"d1", "d2", "d3"} {
		first[id] = storedPushAuth(t, s, id)
		if !crypto.IsSealed(first[id]) || strings.Contains(first[id], plainAuth) {
			t.Fatalf("%s stored %q", id, first[id])
		}
		if got, err := s.GetNativeDevice(id); err != nil || got.PushAuth != plainAuth {
			t.Fatalf("%s: %+v, %v", id, got, err)
		}
	}
	if first["d1"] != sealed {
		t.Fatal("an already sealed row was sealed again")
	}
	if err := s.SealPushAuth(pushKey); err != nil {
		t.Fatal(err)
	}
	for id, v := range first {
		if storedPushAuth(t, s, id) != v {
			t.Fatalf("%s changed on rerun", id)
		}
	}
}

func TestPushAuthClearIsCompareAndSet(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	s.sealKey = pushKey
	pushDevice(t, s, u.ID, "d1")
	stale := NativeDevice{ID: "d1", UserID: u.ID, PushToken: "https://push.example.net/d1", PushP256dh: "k", PushAuth: "wrong"}
	if err := s.ClearNativeDevicePushToken(stale); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetNativeDevice("d1"); got.PushAuth != plainAuth {
		t.Fatal("cleared on a mismatched auth secret")
	}
	stale.PushAuth = plainAuth
	if err := s.ClearNativeDevicePushToken(stale); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetNativeDevice("d1"); got.PushAuth != "" || got.PushToken != "" {
		t.Fatalf("not cleared: %+v", got)
	}
}

func TestPlatformEventsSecretSealedAndUpgraded(t *testing.T) {
	t.Parallel()
	s, _ := newStoreWithUser(t, "user")
	secret := strings.Repeat("s", 40)
	if err := s.SetPlatformEventsSecret(secret, pushKey, nil); err != nil {
		t.Fatal(err)
	}
	stored, _ := s.GetSetting(PlatformEventsSecretSetting)
	if !crypto.IsSealed(stored) || strings.Contains(stored, secret) {
		t.Fatalf("stored %q", stored)
	}
	if got, err := s.PlatformEventsSecret(pushKey); err != nil || string(got) != secret {
		t.Fatalf("round trip %q %v", got, err)
	}
	// Copied to another setting row, it must not open.
	if _, err := crypto.Open(pushKey, SealPlatformEvents, "other_setting", stored); err == nil {
		t.Fatal("opened under another row")
	}
	// The old unscoped form is read once and rewritten sealed; a rerun leaves it alone.
	old, _ := crypto.EncryptAESGCM(pushKey, []byte(secret))
	if err := s.SetSetting(PlatformEventsSecretSetting, old); err != nil {
		t.Fatal(err)
	}
	if got, err := s.PlatformEventsSecret(pushKey); err != nil || string(got) != secret {
		t.Fatalf("legacy read %q %v", got, err)
	}
	upgraded, _ := s.GetSetting(PlatformEventsSecretSetting)
	if !crypto.IsSealed(upgraded) {
		t.Fatal("old form not rewritten")
	}
	if _, err := s.PlatformEventsSecret(pushKey); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.GetSetting(PlatformEventsSecretSetting); again != upgraded {
		t.Fatal("rewritten twice")
	}
}

// A keyless (FCM) target has an empty auth secret; the endpoint alone must still guard the clear.
func TestClearKeylessTargetSparesARefreshedEndpoint(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	if err := s.UpsertNativeDevice(&NativeDevice{ID: "d1", UserID: u.ID, DeviceName: "d1", DeviceIdentifier: "d1",
		PushTransport: PushTransportUnifiedPush, PushToken: "https://push.example.net/old"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.UpdateNativeDevicePushToken("d1", PushTransportUnifiedPush, "https://push.example.net/new", "", "", 5, time.Now().UTC(), nil); err != nil || !ok {
		t.Fatalf("refresh %v %v", ok, err)
	}
	if err := s.ClearNativeDevicePushToken(NativeDevice{ID: "d1", UserID: u.ID, PushToken: "https://push.example.net/old"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetNativeDevice("d1"); got.PushToken != "https://push.example.net/new" {
		t.Fatalf("refreshed endpoint cleared: %+v", got)
	}
}

// Pairing the same device again keeps the stored row's id; the secret must open under it.
func TestPushAuthSurvivesRepairingThroughAPairingToken(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	livePairingTokens(t, s, u.ID, "pin", "pin2")
	first, m := pairingDevice(u.ID, "key-1")
	first.PushAuth = plainAuth
	if ok, err := s.RegisterNativeDeviceWithPairingToken(u.ID+"pin", first, m, pairingAudit("p1")); err != nil || !ok {
		t.Fatalf("pair %v %v", ok, err)
	}
	again, m2 := pairingDevice(u.ID, "key-2")
	again.ID, again.PushAuth = "a-new-id", "cmVwYWlyZWQ"
	if ok, err := s.RegisterNativeDeviceWithPairingToken(u.ID+"pin2", again, m2, pairingAudit("p2")); err != nil || !ok {
		t.Fatalf("re-pair %v %v", ok, err)
	}
	got, err := s.GetNativeDevice(first.ID)
	if err != nil || got == nil || got.PushAuth != "cmVwYWlyZWQ" {
		t.Fatalf("after re-pair: %+v, %v", got, err)
	}
}
