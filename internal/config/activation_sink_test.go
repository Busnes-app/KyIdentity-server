package config

import (
	"net/url"
	"strings"
	"testing"
)

// The sink starts only for the hosted build at exactly the staging issuer, or the e2e
// build at a .test issuer. Production, lookalikes and every other build refuse.
func TestActivationSinkGate(t *testing.T) {
	const refused = "is for the staging cell"
	for _, c := range []struct {
		name, value, issuer string
		hosted, multi       bool
		want                string // "" accepts; otherwise an error substring
		on                  bool
	}{
		{"unset", "", "https://id.krotri.app", true, true, "", false},
		{"hosted staging", ActivationSinkValue, "https://id.staging.krotri.app", true, true, "", true},
		{"hosted staging, case folded", ActivationSinkValue, "https://ID.Staging.Krotri.App", true, true, "", true},
		{"hosted production", ActivationSinkValue, "https://id.krotri.app", true, true, refused, false},
		{"hosted production, case folded", ActivationSinkValue, "https://ID.KROTRI.APP", true, true, refused, false},
		{"hosted lookalike suffix", ActivationSinkValue, "https://evil.id.staging.krotri.app", true, true, refused, false},
		{"hosted lookalike prefix", ActivationSinkValue, "https://id.staging.krotri.app.example.com", true, true, refused, false},
		{"hosted staging with a port", ActivationSinkValue, "https://id.staging.krotri.app:8443", true, true, refused, false},
		{"hosted .test issuer", ActivationSinkValue, "https://id.e2e.test", true, true, refused, false},
		{"e2e .test issuer", ActivationSinkValue, "https://id.e2e.test", false, true, "", true},
		{"e2e staging issuer", ActivationSinkValue, "https://id.staging.krotri.app", false, true, refused, false},
		{"e2e real issuer", ActivationSinkValue, "https://id.krotri.app", false, true, refused, false},
		{"public build, .test issuer", ActivationSinkValue, "https://id.e2e.test", false, false, refused, false},
		{"self-hosted build", ActivationSinkValue, "https://id.zentri.me", false, false, refused, false},
		{"unknown value", "sink", "https://id.staging.krotri.app", true, true, "must be empty", false},
		{"unknown value, case", "TEST-RECIPIENTS", "https://id.staging.krotri.app", true, true, "must be empty", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(ActivationSinkEnv, c.value)
			u, _ := url.Parse(c.issuer)
			got, err := loadActivationSink(u, c.hosted, c.multi)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) || got != c.on {
				t.Fatalf("got %v, %v; want on=%v err %q", got, err, c.on, c.want)
			}
		})
	}
}
