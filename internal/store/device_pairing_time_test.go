package store

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// A device paired again with the same key is never taken for an earlier pairing: its time
// rises within one millisecond too, and after the clock was set back.
func TestPairingTimeAlwaysRises(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	pair := func() (ms int64, pairing string) {
		t.Helper()
		d := &NativeDevice{ID: uuid.NewString(), UserID: u.ID, DeviceName: "Phone", DeviceIdentifier: "phone-1", PublicKey: "key", IsMFAApprover: true}
		if err := s.UpsertNativeDevice(d); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRow(`SELECT d.paired_at_ms, `+devicePairingSQL+` FROM native_devices d WHERE d.user_id = ?`, u.ID).Scan(&ms, &pairing); err != nil {
			t.Fatal(err)
		}
		return ms, pairing
	}
	pair()
	// Every later pairing now finds a time that is not in the past.
	ahead := time.Now().Add(time.Hour).UnixMilli()
	if _, err := s.db.Exec(`UPDATE native_devices SET paired_at_ms = ? WHERE user_id = ?`, ahead, u.ID); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range int64(3) {
		ms, pairing := pair()
		if ms != ahead+i+1 || seen[pairing] {
			t.Fatalf("pairing %d: time %d, want %d; name seen before: %v", i, ms, ahead+i+1, seen[pairing])
		}
		seen[pairing] = true
	}
	// A time in the past is replaced by the current one.
	if _, err := s.db.Exec(`UPDATE native_devices SET paired_at_ms = 1 WHERE user_id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if ms, _ := pair(); time.Since(time.UnixMilli(ms)).Abs() > time.Minute {
		t.Fatalf("paired at %d, want now", ms)
	}
}
