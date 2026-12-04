//go:build kyhosted

package config

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func hostedEnv(t *testing.T) map[string]string {
	env := multiEnv(t)
	env["KYIDENTITY_ISSUER_URL"] = "https://id.krotri.app"
	return env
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
