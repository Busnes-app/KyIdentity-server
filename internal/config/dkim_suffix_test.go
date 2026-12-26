package config

import (
	"strings"
	"testing"
)

func TestDKIMSuffix(t *testing.T) {
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "."
	for _, c := range []struct {
		tenancy, raw, want string
	}{
		{"multi", "", DefaultDKIMSuffix},
		{"single", "", DefaultDKIMSuffix},
		{"multi", " dkim.staging.example ", "dkim.staging.example"},
		{"multi", long + "exampleexample", long + "exampleexample"},
		{"multi", long + "exampleexamplee", ""},
		{"single", "dkim.staging.example", ""},
		{"multi", "example", ""},
		{"multi", ".dkim.example.com", ""},
		{"multi", "dkim.example.com.", ""},
		{"multi", "DKIM.example.com", ""},
		{"multi", "dkim..example.com", ""},
		{"multi", "-dkim.example.com", ""},
		{"multi", "dkim.example.com/x", ""},
		{"multi", "192.0.2.1", ""},
	} {
		t.Setenv(DKIMSuffixEnv, c.raw)
		got, err := loadDKIMSuffix(c.tenancy)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s %q: %q, %v", c.tenancy, c.raw, got, err)
		}
	}
}
