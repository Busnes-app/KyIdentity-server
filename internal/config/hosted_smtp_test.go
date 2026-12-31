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

// The signing key is protected like the SMTP file, and replicas must agree on it. A deployment
// without one keeps the fingerprint it had.
func TestHostedDKIMFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dkim.json")
	t.Setenv(HostedSMTPDKIMFileEnv, path)
	for mode, ok := range map[os.FileMode]bool{0o400: true, 0o644: false} {
		_ = os.Remove(path)
		if err := os.WriteFile(path, []byte(`{"domain":"example.test"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if got, err := loadHostedDKIM("multi"); (err == nil && got != "") != ok {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	if got, err := loadHostedDKIM("single"); got != "" || err != nil {
		t.Error("single-tenant config inspected the hosted file")
	}
	print := func(dkim string) map[string]string {
		t.Helper()
		f, err := ReplicaFingerprint(&Config{Tenancy: "multi", EncryptionKey: make([]byte, 32), HostedSMTP: "same", HostedDKIM: dkim}, ReplicaKeys{})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if fields := DiffFingerprint(print("one"), print("two")); !slices.Equal(fields, []string{HostedSMTPDKIMFileEnv}) {
		t.Errorf("changed fields = %v", fields)
	}
	if _, there := print("")[HostedSMTPDKIMFileEnv]; there {
		t.Error("a fingerprint without a key names it")
	}
}

func TestOwnSMTPIsMainWay(t *testing.T) {
	for _, tc := range []struct {
		tenancy, smtp, dkim string
		want                bool
	}{
		{"multi", "/smtp", "/dkim", true},
		{"single", "/smtp", "/dkim", false},
		{"", "/smtp", "/dkim", false},
		{"multi", "/smtp", "", false},
		{"multi", "", "/dkim", false},
	} {
		t.Setenv("KYIDENTITY_TENANCY", tc.tenancy)
		t.Setenv(HostedSMTPFileEnv, tc.smtp)
		t.Setenv(HostedSMTPDKIMFileEnv, tc.dkim)
		if got := OwnSMTPIsMainWay(); got != tc.want {
			t.Errorf("%+v: %t", tc, got)
		}
	}
}
