//go:build kye2e

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The test build opens multi-tenant startup; every other requirement still holds.
func TestMultiTenantGate(t *testing.T) {
	withEnv(t, multiEnv(t))
	if cfg, err := Load(); err != nil || cfg.Tenancy != "multi" {
		t.Fatalf("cfg %v, err %v", cfg, err)
	}
	t.Setenv("KYIDENTITY_REPLICATED", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "requires KYIDENTITY_REPLICATED=true") {
		t.Fatalf("err = %v, want the replicated requirement", err)
	}
}

// The test build refuses any issuer outside .test, in either mode.
func TestMultiTenantGateIssuer(t *testing.T) {
	loadIssuers(t, func(t *testing.T, err error) {
		if err == nil || !strings.Contains(err.Error(), "must be a host under .test") {
			t.Fatalf("err = %v, want the .test refusal", err)
		}
	})
}

// In the test build multi-tenant mode reaches the platform listener's own checks: an IP
// literal and port, never the public port.
func TestMultiTenantGatePlatformListen(t *testing.T) {
	for value, want := range map[string]string{
		"10.0.0.5:5868":  "",
		"10.0.0.5:5867":  "on its own port",
		"0.0.0.0:5867":   "on its own port",
		"localhost:5868": "IP literal and port",
	} {
		t.Run(value, func(t *testing.T) {
			env := multiEnv(t)
			env["KYIDENTITY_PORT"] = "5867"
			env["KYIDENTITY_PLATFORM_LISTEN"] = value
			withEnv(t, env)
			cfg, err := Load()
			if want == "" {
				if err != nil || cfg.PlatformListen != value {
					t.Fatalf("cfg %v, err %v", cfg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

func TestMultiTenantSignupURL(t *testing.T) {
	for value, ok := range map[string]bool{
		"https://signup.e2e.test/trial": true, "http://signup.e2e.test/trial": false, "javascript:alert(1)": false,
		"https://a:b@signup.e2e.test/trial": false, "https://signup.e2e.test/trial?x=1": false, "https:///trial": false,
	} {
		t.Run(value, func(t *testing.T) {
			env := multiEnv(t)
			env["KYIDENTITY_SIGNUP_URL"] = value
			withEnv(t, env)
			cfg, err := Load()
			if ok && (err != nil || cfg.SignupURL != value) || !ok && (err == nil || !strings.Contains(err.Error(), "KYIDENTITY_SIGNUP_URL")) {
				t.Fatalf("cfg = %v, err = %v", cfg, err)
			}
		})
	}
}

// In the test build multi-tenant mode reaches the events URL's own checks.
func TestMultiTenantGatePlatformEventsURL(t *testing.T) {
	for value, want := range map[string]string{
		"https://billing.e2e.test/events": "",
		"http://10.0.0.7:8080/events":     "",
		"http://billing.e2e.test/events":  "https URL",
		"http://8.8.8.8/events":           "https URL",
	} {
		t.Run(value, func(t *testing.T) {
			env := multiEnv(t)
			env["KYIDENTITY_PLATFORM_EVENTS_URL"] = value
			withEnv(t, env)
			cfg, err := Load()
			if want == "" {
				if err != nil || cfg.PlatformEventsURL != value {
					t.Fatalf("cfg %v, err %v", cfg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

// In the test build multi-tenant mode refuses to start unless forwarded client addresses
// come only from named edge proxy hosts, and from a header this server parses.
func TestMultiTenantGateProxyTrust(t *testing.T) {
	for _, c := range []struct{ cidrs, header, want string }{
		{"10.0.0.6", "", ""},
		{"10.0.0.6/32, fd00::6, ::ffff:10.0.0.7/128", "", ""},
		{"", "", "requires TRUSTED_PROXY_CIDRS"},
		{"10.42.0.0/16", "", "10.42.0.0/16 is not one address"},
		{"10.0.0.6, 10.0.0.6/31", "", "10.0.0.6/31 is not one address"},
		{"fd00::/64", "", "fd00::/64 is not one address"},
		{"10.0.0.6", "Forwarded", "does not parse"},
	} {
		t.Run(c.cidrs+"|"+c.header, func(t *testing.T) {
			env := multiEnv(t)
			env["TRUSTED_PROXY_CIDRS"] = c.cidrs
			env["KYIDENTITY_FORWARDED_HEADER"] = c.header
			withEnv(t, env)
			cfg, err := Load()
			if c.want == "" {
				if err != nil || cfg.Tenancy != "multi" {
					t.Fatalf("cfg %v, err %v", cfg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestMultiTenantGateReadsHostedSMTPFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "smtp.json")
	const settings = `{"host":"smtp.example.test","port":587,"from":"id@example.test","security":"starttls"}`
	if err := os.WriteFile(path, []byte(settings), 0o440); err != nil {
		t.Fatal(err)
	}
	withEnv(t, multiEnv(t))
	t.Setenv(HostedSMTPFileEnv, path)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HostedSMTP != settings {
		t.Fatal("hosted SMTP settings were not loaded")
	}
}

// Multi-tenant mode enforces the hosted browser session ceiling (24 h absolute, 8 h idle).
func TestMultiTenantGateSessionLimits(t *testing.T) {
	for _, c := range []struct {
		name, ttl, idle, want string
	}{
		{"hosted ceiling accepted", "24h", "8h", ""},
		{"shorter accepted", "12h", "4h", ""},
		{"absolute over 24h refused", "25h", "8h", "24h"},
		{"absolute 7d refused", "168h", "8h", "24h"},
		{"idle over 8h refused", "24h", "9h", "8h"},
		{"idle 24h refused", "24h", "24h", "8h"},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := multiEnv(t)
			env["KYIDENTITY_SESSION_TTL"] = c.ttl
			env["KYIDENTITY_SESSION_IDLE_TTL"] = c.idle
			withEnv(t, env)
			cfg, err := Load()
			if c.want == "" {
				if err != nil || cfg.Tenancy != "multi" {
					t.Fatalf("cfg %v, err %v", cfg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}
