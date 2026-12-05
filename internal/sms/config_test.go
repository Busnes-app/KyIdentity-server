package sms

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyProtectedConfiguration(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	settings := filepath.Join(dir, "settings")
	if err := os.WriteFile(secret, []byte(strings.Repeat("z", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(Config{Service: testService, Key: "SK00000000000000000000000000000000", SecretFile: secret, Countries: Countries{"US", "DE"}})
	if err := os.WriteFile(settings, raw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	fp := c.FingerprintValue()
	if c.Countries[0] != "DE" || !strings.Contains(fp, strings.Repeat("z", 32)) {
		t.Fatal("fingerprint is incomplete")
	}
	for _, path := range []string{settings, secret} {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(settings); err == nil {
			t.Fatal("public configuration/credential file accepted")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(settings, append(raw, []byte(` {}`)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(settings); err == nil {
		t.Fatal("multiple configuration values accepted")
	}
}
