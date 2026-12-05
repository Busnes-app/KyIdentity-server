package config

import (
	"net/url"
	"strings"
	"testing"
)

// The SMS sink records codes for the test harness. It runs only for a .test issuer and
// never in the hosted build. The AWS adapter is gone; Twilio Verify replaces it.
func TestSMSSenderGate(t *testing.T) {
	for _, c := range []struct{ sender, issuer, want string }{
		{"", "https://id.zentri.me", ""},
		{"sink", "https://id.e2e.test", map[bool]string{true: "for test builds", false: ""}[HostedBuild]},
		{"sink", "https://id.zentri.me", "for test builds"},
		{"sink", "http://localhost:5867", "for test builds"},
		{"aws", "https://id.e2e.test", "use the qualified Verify configuration"},
		{"twilio", "https://id.zentri.me", ""},
		{"SINK", "https://id.e2e.test", "must be empty"},
	} {
		t.Setenv("KYIDENTITY_SMS_SENDER", c.sender)
		u, _ := url.Parse(c.issuer)
		got, err := loadSMSSender(u)
		if c.want == "" && (err != nil || got != c.sender) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%q at %s: %q, %v (want %q)", c.sender, c.issuer, got, err, c.want)
		}
	}
}
