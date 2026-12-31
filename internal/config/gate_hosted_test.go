//go:build kyhosted

package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hostedEnv(t *testing.T) map[string]string {
	env := multiEnv(t)
	env["KYIDENTITY_ISSUER_URL"] = "https://id.krotri.app"
	env["PUSH_RELAY_URL"], env["APNS_RELAY_URL"] = "", ""
	env[EULAVersionEnv], env[PrivacyVersionEnv] = "2026-12-20", "2026-12-21"
	for k, v := range emailFiles(t) {
		env[k] = v
	}
	return env
}

// Hosted system mail through Twilio Email: without it and without an SMTP server, or with both, the
// build refuses to start. TestMultiTenantGateOwnSMTP covers the other way.
func TestMultiTenantGateEmail(t *testing.T) {
	withEnv(t, hostedEnv(t))
	if cfg, err := Load(); err != nil || cfg.Email == nil || cfg.Email.KeySID != emailSIDForTest {
		t.Fatalf("cfg %v, err %v", cfg, err)
	}
	smtp := filepath.Join(t.TempDir(), "smtp.json")
	if err := os.WriteFile(smtp, []byte(`{"host":"relay.example.test"}`), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv(HostedSMTPFileEnv, smtp)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "keep one") {
		t.Fatalf("err = %v, want hosted SMTP refused beside Twilio Email", err)
	}
	for _, env := range []string{EmailKeySIDFileEnv, EmailKeySecretFileEnv, EmailFromFileEnv} {
		os.Unsetenv(env)
	}
	for _, smtpFile := range []string{smtp, ""} {
		t.Setenv(HostedSMTPFileEnv, smtpFile)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "this is a hosted build: system mail requires") {
			t.Fatalf("SMTP file %q: err = %v, want the hosted mail refusal", smtpFile, err)
		}
	}
}

// The hosted build asks everybody to agree at first setup, so it doesn't start without the versions.
func TestMultiTenantGateDocuments(t *testing.T) {
	withEnv(t, hostedEnv(t))
	if cfg, err := Load(); err != nil || cfg.EULAVersion != "2026-12-20" || cfg.PrivacyVersion != "2026-12-21" {
		t.Fatalf("cfg %v, err %v", cfg, err)
	}
	os.Unsetenv(EULAVersionEnv)
	os.Unsetenv(PrivacyVersionEnv)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), EULAVersionEnv+" and "+PrivacyVersionEnv+" are required") {
		t.Fatalf("err = %v, want the documents refusal", err)
	}
}

// The hosted build opens multi-tenant startup; every other requirement still holds.
func TestMultiTenantGate(t *testing.T) {
	withEnv(t, hostedEnv(t))
	if cfg, err := Load(); err != nil || cfg.Tenancy != "multi" {
		t.Fatalf("cfg %v, err %v", cfg, err)
	}
	t.Setenv("KYIDENTITY_REPLICATED", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "requires KYIDENTITY_REPLICATED=true") {
		t.Fatalf("err = %v, want the replicated requirement", err)
	}
}

// The hosted build has no single-tenant mode: unset, empty, single or anything else stops it.
func TestMultiTenantGateHostedMode(t *testing.T) {
	for _, mode := range []string{"unset", "", "single", "Multi", "multi "} {
		t.Run(mode, func(t *testing.T) {
			withEnv(t, hostedEnv(t))
			t.Setenv("KYIDENTITY_TENANCY", mode)
			if mode == "unset" {
				os.Unsetenv("KYIDENTITY_TENANCY")
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "this is a hosted build: KYIDENTITY_TENANCY=multi is required") {
				t.Fatalf("err = %v, want the hosted mode refusal", err)
			}
		})
	}
}

// The hosted build serves exactly the compiled-in issuer hosts, nothing near them.
func TestMultiTenantGateIssuer(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://id.krotri.app":                  true,
		"https://id.krotri.app/":                 true,
		"https://ID.Krotri.APP":                  true,
		"https://id.staging.krotri.app":          true,
		"https://id.staging.krotri.app/":         true,
		"https://id.zentri.me":                   false, // lapsed: never served again
		"https://id.staging.zentri.me":           false,
		"https://id.e2e.test":                    false,
		"https://id.example.com":                 false,
		"https://krotri.app":                     false,
		"https://staging.krotri.app":             false,
		"https://mail.krotri.app":                false,
		"https://id.krotri.com":                  false,
		"https://evil.id.krotri.app":             false,
		"https://id.dev.krotri.app":              false,
		"https://id.staging.krotri.app.evil.app": false,
		"https://id.krotri.app.example.com":      false,
		"https://id.krotri.app:8443":             false,
		"https://id.krotri.app:443":              false,
		"http://id.krotri.app":                   false,
		"https://user@id.krotri.app":             false,
		"https://id.krotri.app/realm":            false,
		"https://id.krotri.app?x=1":              false,
		"https://id.krotri.app#x":                false,
		"http://localhost:5867":                  false,
	} {
		t.Run(issuer, func(t *testing.T) {
			env := hostedEnv(t)
			env["KYIDENTITY_ISSUER_URL"] = issuer
			withEnv(t, env)
			_, err := Load()
			if ok && err != nil {
				t.Fatalf("err = %v, want accepted", err)
			}
			// http and a bad URL fail the general https check first; the rest fail the hosted one.
			if !ok && (err == nil || !strings.Contains(err.Error(), "KYIDENTITY_ISSUER_URL must be")) {
				t.Fatalf("err = %v, want an issuer refusal", err)
			}
		})
	}
}

// The hosted build refuses the SMS sink even for a .test issuer.
func TestMultiTenantGateRefusesSMSSink(t *testing.T) {
	t.Setenv("KYIDENTITY_SMS_SENDER", "sink")
	u, _ := url.Parse("https://id.e2e.test")
	if _, err := loadSMSSender(u); err == nil {
		t.Fatal("the hosted build accepted the SMS sink")
	}
}

// Hosted push never goes through a relay, the Busnes.app (Cloudflare) defaults or any other:
// unset (the defaults) or set to any URL stops startup. Direct FCM is the only way out.
func TestMultiTenantGatePushRelays(t *testing.T) {
	for _, name := range []string{"PUSH_RELAY_URL", "APNS_RELAY_URL"} {
		for _, value := range []string{"unset", DefaultPushRelayURL, DefaultAPNSRelayURL, "https://relay.example.test"} {
			withEnv(t, hostedEnv(t))
			if value == "unset" {
				os.Unsetenv(name)
			} else {
				t.Setenv(name, value)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "this is a hosted build: push never goes through a relay") {
				t.Errorf("%s=%s: err = %v, want the hosted relay refusal", name, value, err)
			}
		}
	}
	withEnv(t, hostedEnv(t))
	path := filepath.Join(t.TempDir(), "fcm.json")
	if err := os.WriteFile(path, []byte(`{"type":"service_account"}`), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Setenv(FCMServiceAccountFileEnv, path)
	os.Unsetenv("PUSH_RELAY_URL") // the FCM default is dropped for the file
	if cfg, err := Load(); err != nil || cfg.FCMServiceAccount == "" || cfg.PushRelayURL != "" || cfg.APNSRelayURL != "" {
		t.Fatalf("direct FCM: cfg %+v, err %v", cfg, err)
	}
}

// The activation sink starts at the staging issuer and refuses production, through Load.
func TestHostedActivationSinkOnlyAtStaging(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://id.staging.krotri.app":      true,
		"https://id.krotri.app":              false,
		"https://id.staging.krotri.app.evil": false,
	} {
		env := hostedEnv(t)
		env["KYIDENTITY_ISSUER_URL"] = issuer
		env[ActivationSinkEnv] = ActivationSinkValue
		withEnv(t, env)
		cfg, err := Load()
		if ok && (err != nil || !cfg.ActivationSink) {
			t.Fatalf("%s: %v, want the sink on", issuer, err)
		}
		if !ok && (err == nil || cfg != nil) {
			t.Fatalf("%s: started with the sink on", issuer)
		}
	}
	// Without the switch, staging has no sink.
	env := hostedEnv(t)
	env["KYIDENTITY_ISSUER_URL"] = "https://id.staging.krotri.app"
	env[ActivationSinkEnv] = ""
	withEnv(t, env)
	if cfg, err := Load(); err != nil || cfg.ActivationSink {
		t.Fatalf("sink on without the switch: %v", err)
	}
}

// Either way for system mail is enough; both, neither or half of one stops the start.
func TestMultiTenantGateOwnSMTP(t *testing.T) {
	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o400); err != nil {
			t.Fatal(err)
		}
		return p
	}
	smtp, dkim := file("smtp.json", `{"host":"relay.example.test"}`), file("dkim.json", `{"domain":"example.test"}`)
	for name, tc := range map[string]struct {
		twilio     bool
		smtp, dkim string
		want       string
	}{
		"own server":             {false, smtp, dkim, ""},
		"Twilio Email":           {true, "", "", ""},
		"both":                   {true, smtp, dkim, "keep one"},
		"neither":                {false, "", "", "this is a hosted build: system mail requires"},
		"own without a key":      {false, smtp, "", "this is a hosted build: system mail requires"},
		"only a key":             {false, "", dkim, "this is a hosted build: system mail requires"},
		"Twilio Email and a key": {true, "", dkim, "keep one"},
	} {
		t.Run(name, func(t *testing.T) {
			withEnv(t, hostedEnv(t))
			if !tc.twilio {
				for _, env := range []string{EmailKeySIDFileEnv, EmailKeySecretFileEnv, EmailFromFileEnv} {
					os.Unsetenv(env)
				}
			}
			t.Setenv(HostedSMTPFileEnv, tc.smtp)
			t.Setenv(HostedSMTPDKIMFileEnv, tc.dkim)
			cfg, err := Load()
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil || (cfg.Email != nil) != tc.twilio || (cfg.HostedSMTP != "" && cfg.HostedDKIM != "") == tc.twilio {
				t.Fatalf("err %v", err)
			}
		})
	}
}
