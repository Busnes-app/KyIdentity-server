package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fcmFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fcm.json")
	if err := os.WriteFile(path, []byte(`{"type":"service_account"}`), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // past the umask
		t.Fatal(err)
	}
	return path
}

// Unset, push is unchanged: the default relays. Set, Android goes direct and the default FCM
// relay is off; APNs keeps its relay.
func TestFCMServiceAccountFile(t *testing.T) {
	attestEnv(t)
	for _, k := range []string{FCMServiceAccountFileEnv, "PUSH_RELAY_URL", "APNS_RELAY_URL"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	cfg, err := Load()
	if err != nil || cfg.FCMServiceAccount != "" || cfg.PushRelayURL != DefaultPushRelayURL || cfg.APNSRelayURL != DefaultAPNSRelayURL {
		t.Fatalf("default: %v %+v", err, cfg)
	}
	t.Setenv(FCMServiceAccountFileEnv, fcmFile(t, 0o440))
	cfg, err = Load()
	if err != nil || cfg.FCMServiceAccount != `{"type":"service_account"}` || cfg.PushRelayURL != "" || cfg.APNSRelayURL != DefaultAPNSRelayURL {
		t.Fatalf("direct: %v %+v", err, cfg)
	}
	t.Setenv("PUSH_RELAY_URL", "")
	if _, err := Load(); err != nil {
		t.Fatalf("an empty PUSH_RELAY_URL beside the file: %v", err)
	}
	t.Setenv("PUSH_RELAY_URL", "https://relay.example.test")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "keep one") {
		t.Fatalf("err = %v, want a relay beside the file refused", err)
	}
}

// The key file is a secret: group- or world-writable, world-readable, missing or empty stops
// startup, and no error quotes it.
func TestFCMServiceAccountFileRefusals(t *testing.T) {
	attestEnv(t)
	empty := filepath.Join(t.TempDir(), "empty")
	_ = os.WriteFile(empty, nil, 0o400)
	for name, path := range map[string]string{
		"world-readable": fcmFile(t, 0o444), "group-writable": fcmFile(t, 0o460),
		"missing": filepath.Join(t.TempDir(), "none"), "empty": empty, "directory": t.TempDir(),
	} {
		t.Setenv(FCMServiceAccountFileEnv, path)
		_, err := Load()
		if err == nil || !strings.HasPrefix(err.Error(), FCMServiceAccountFileEnv) || strings.Contains(err.Error(), "service_account\"") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
