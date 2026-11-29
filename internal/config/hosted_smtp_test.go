package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHostedSMTPProtectedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "smtp.json")
	t.Setenv(HostedSMTPFileEnv, path)
	for _, tc := range []struct {
		name string
		raw  string
		mode os.FileMode
		ok   bool
	}{
		{"protected", `{"host":"relay.example.test"}`, 0o640, true},
		{"public", `{"host":"relay.example.test"}`, 0o644, false},
		{"group writable", `{"host":"relay.example.test"}`, 0o660, false},
		{"empty", "\n", 0o640, false},
		{"oversized", strings.Repeat("x", 8193), 0o640, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			got, err := loadHostedSMTP("multi")
			if tc.ok && (err != nil || got != tc.raw) || !tc.ok && (err == nil || got != "") {
				t.Fatalf("unexpected hosted SMTP file result: %v", err)
			}
		})
	}
	if got, err := loadHostedSMTP("single"); got != "" || err != nil {
		t.Fatal("single-tenant config inspected the hosted file")
	}
}

func TestHostedSMTPParticipatesInReplicaFingerprint(t *testing.T) {
	for _, tenancy := range []string{"single", "multi"} {
		t.Run(tenancy, func(t *testing.T) {
			cfg := Config{Tenancy: tenancy, EncryptionKey: make([]byte, 32), HostedSMTP: "first"}
			a, err := ReplicaFingerprint(&cfg, ReplicaKeys{})
			if err != nil {
				t.Fatal(err)
			}
			cfg.HostedSMTP = "second"
			b, err := ReplicaFingerprint(&cfg, ReplicaKeys{})
			if err != nil {
				t.Fatal(err)
			}
			want := []string(nil)
			if tenancy == "multi" {
				want = []string{HostedSMTPFileEnv}
			}
			if fields := DiffFingerprint(a, b); !slices.Equal(fields, want) {
				t.Fatalf("changed fields = %v, want %v", fields, want)
			}
		})
	}
}
