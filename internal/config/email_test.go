package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/sms"
)

const (
	emailSIDForTest    = "SK00000000000000000000000000000000"
	emailSecretForTest = "email-secret-value-0123456789abcdef"
	emailFromForTest   = "Krotri <system@example.test>"
)

// emailFiles writes the three Email files (0400) and points the variables at them.
func emailFiles(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	paths := map[string]string{}
	for env, v := range map[string]string{EmailKeySIDFileEnv: emailSIDForTest, EmailKeySecretFileEnv: emailSecretForTest, EmailFromFileEnv: emailFromForTest} {
		p := filepath.Join(dir, env)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		t.Setenv(env, p)
		paths[env] = p
	}
	return paths
}

func TestEmailFilesLoad(t *testing.T) {
	if c, err := loadEmail("multi", nil); c != nil || err != nil {
		t.Fatalf("no files: %v, %v; want no sender", c, err)
	}
	emailFiles(t)
	c, err := loadEmail("multi", nil)
	if err != nil || c.KeySID != emailSIDForTest || c.Secret() != emailSecretForTest || c.From != emailFromForTest {
		t.Fatalf("loaded %+v, %v", c, err)
	}
	if _, err := loadEmail("single", nil); err == nil {
		t.Fatal("single-tenant mode accepted Twilio Email")
	}
}

// Any one file missing, unreadable, public, group-writable, empty or oversized stops the
// load, and no error carries a value.
func TestEmailFilesRefused(t *testing.T) {
	for _, env := range []string{EmailKeySIDFileEnv, EmailKeySecretFileEnv, EmailFromFileEnv} {
		for name, broken := range map[string]func(*testing.T, string){
			"unset":          func(t *testing.T, _ string) { t.Setenv(env, "") },
			"missing":        func(_ *testing.T, p string) { os.Remove(p) },
			"directory":      func(t *testing.T, p string) { t.Setenv(env, filepath.Dir(p)) },
			"public":         func(_ *testing.T, p string) { os.Chmod(p, 0o644) },
			"group writable": func(_ *testing.T, p string) { os.Chmod(p, 0o660) },
			"empty":          func(_ *testing.T, p string) { os.Chmod(p, 0o600); os.WriteFile(p, []byte(" \n"), 0o600) },
			"oversized": func(_ *testing.T, p string) {
				os.Chmod(p, 0o600)
				os.WriteFile(p, []byte(strings.Repeat("x", 513)), 0o600)
			},
		} {
			t.Run(env+"/"+name, func(t *testing.T) {
				paths := emailFiles(t)
				broken(t, paths[env])
				c, err := loadEmail("multi", nil)
				if c != nil || err == nil {
					t.Fatal("a broken Email file was accepted")
				}
				for _, v := range []string{emailSIDForTest, emailSecretForTest, "system@example.test"} {
					if strings.Contains(err.Error(), v) {
						t.Fatalf("error %q carries a value", err)
					}
				}
			})
		}
	}
}

// The Email key is never the Verify key: the same key SID or the same secret is refused.
func TestEmailRefusesVerifyKey(t *testing.T) {
	verify := func(t *testing.T, sid, secret string) *sms.Config {
		dir := t.TempDir()
		secretFile, settings := filepath.Join(dir, "secret"), filepath.Join(dir, "verify.json")
		raw, _ := json.Marshal(map[string]any{"serviceSid": "VA00000000000000000000000000000000", "keySid": sid, "secretFile": secretFile, "countries": []string{"US"}})
		if os.WriteFile(secretFile, []byte(secret), 0o600) != nil || os.WriteFile(settings, raw, 0o600) != nil {
			t.Fatal("cannot write the Verify files")
		}
		c, err := sms.LoadConfig(settings)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	emailFiles(t)
	other := "SK11111111111111111111111111111111"
	if _, err := loadEmail("multi", verify(t, other, strings.Repeat("v", 32))); err != nil {
		t.Fatalf("a separate key was refused: %v", err)
	}
	for name, v := range map[string]*sms.Config{
		"same key SID": verify(t, emailSIDForTest, strings.Repeat("v", 32)),
		"same secret":  verify(t, other, emailSecretForTest),
	} {
		if _, err := loadEmail("multi", v); err == nil || !strings.Contains(err.Error(), "never the Verify key") {
			t.Errorf("%s: err %v, want the Verify key refused", name, err)
		}
	}
}

// Replicas must agree on the Email key, including a secret rotated under the same SID.
func TestEmailParticipatesInReplicaFingerprint(t *testing.T) {
	c, k := replicaConfig(t)
	c.Tenancy = "multi"
	c.Email = &EmailConfig{KeySID: emailSIDForTest, From: emailFromForTest, secret: "one"}
	base := fingerprint(t, c, k)
	other := *c
	other.Email = &EmailConfig{KeySID: emailSIDForTest, From: emailFromForTest, secret: "two"}
	if diff := DiffFingerprint(base, fingerprint(t, &other, k)); !slices.Equal(diff, []string{EmailKeySIDFileEnv}) {
		t.Fatalf("rotated secret reported %v", diff)
	}
}

func TestEmailFallback(t *testing.T) {
	file := filepath.Join(t.TempDir(), "smtp.json")
	if err := os.WriteFile(file, []byte(`{"password":"hidden"}`), 0o400); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "dkim.json")
	if err := os.WriteFile(key, []byte(`{"private_key":"hidden"}`), 0o400); err != nil {
		t.Fatal(err)
	}
	for _, half := range [][2]string{{file, ""}, {"", key}} {
		t.Setenv(EmailFallbackSMTPFileEnv, half[0])
		t.Setenv(EmailFallbackDKIMFileEnv, half[1])
		if _, err := loadEmail("multi", nil); err == nil || !strings.Contains(err.Error(), "together") {
			t.Fatalf("half a second way: %v", err)
		}
	}
	t.Setenv(EmailFallbackSMTPFileEnv, file)
	if _, err := loadEmail("multi", nil); err == nil || !strings.Contains(err.Error(), EmailFallbackSMTPFileEnv) {
		t.Fatalf("without Twilio Email: %v", err)
	}
	emailFiles(t)
	c, err := loadEmail("multi", nil)
	if err != nil || c.FallbackSMTP() != `{"password":"hidden"}` || c.FallbackDKIM() != `{"private_key":"hidden"}` {
		t.Fatalf("%v", err)
	}
	if raw, _ := json.Marshal(c); strings.Contains(string(raw), "hidden") {
		t.Fatal("the password is in the printed settings")
	}
	for path, env := range map[string]string{file: EmailFallbackSMTPFileEnv, key: EmailFallbackDKIMFileEnv} {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadEmail("multi", nil); err == nil || !strings.Contains(err.Error(), env) || strings.Contains(err.Error(), "hidden") {
			t.Fatalf("a file everybody may read: %v", err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	r, k := replicaConfig(t)
	r.Tenancy, r.Email = "multi", &EmailConfig{KeySID: emailSIDForTest, From: emailFromForTest, secret: "one"}
	base := fingerprint(t, r, k)
	r.Email.fallbackSMTP = "{}"
	if diff := DiffFingerprint(base, fingerprint(t, r, k)); !slices.Equal(diff, []string{EmailFallbackSMTPFileEnv}) {
		t.Fatalf("another second way reported %v", diff)
	}
	base = fingerprint(t, r, k)
	r.Email.fallbackDKIM = "{}"
	if diff := DiffFingerprint(base, fingerprint(t, r, k)); !slices.Equal(diff, []string{EmailFallbackDKIMFileEnv}) {
		t.Fatalf("another DKIM key reported %v", diff)
	}
}
