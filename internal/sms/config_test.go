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
	raw, _ := json.Marshal(Config{Service: testService, Key: "SK00000000000000000000000000000000", SecretFile: secret, Countries: Countries{"US", "DE"}, CountryPerDay: DefaultCountryPerDay})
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

// Calls need a list of their own inside countries, and the limit per country a sane number.
func TestVerifyVoiceCountriesAndCountryLimit(t *testing.T) {
	dir := t.TempDir()
	secret, settings := filepath.Join(dir, "secret"), filepath.Join(dir, "settings")
	if err := os.WriteFile(secret, []byte(strings.Repeat("z", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	load := func(extra string) (*Config, error) {
		t.Helper()
		raw := `{"serviceSid":"` + testService + `","keySid":"SK00000000000000000000000000000000","secretFile":"` + secret + `","countries":["US","DE","GL"]` + extra + `}`
		if err := os.WriteFile(settings, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(settings)
	}
	old, err := load("")
	if err != nil || len(old.VoiceCountries) != 0 || old.VoiceCountries.Allows("+12125550123") {
		t.Fatalf("no voiceCountries must mean no calls: %v, %v", old, err)
	}
	if old.CountryPerDay != DefaultCountryPerDay {
		t.Fatalf("no countryPerDay means %d", old.CountryPerDay)
	}
	// The first is what a release before these keys recorded for this file: it must not start
	// beside this one, which calls nobody without the list.
	seen := map[string]bool{testService + "|SK00000000000000000000000000000000|" + strings.Repeat("z", 32) + "|DE,GL,US": true}
	for _, extra := range []string{"", `,"voiceCountries":["US","DE"]`, `,"voiceCountries":["US"]`, `,"countryPerDay":50`, `,"voiceCountries":["US"],"countryPerDay":2000`} {
		c, err := load(extra)
		if err != nil {
			t.Fatalf("%s: %v", extra, err)
		}
		if fp := c.FingerprintValue(); seen[fp] {
			t.Errorf("%s isn't in the fingerprint", extra)
		} else {
			seen[fp] = true
		}
	}
	c, err := load(`,"voiceCountries":["US","DE"],"countryPerDay":50`)
	if err != nil || c.CountryPerDay != 50 || !c.VoiceCountries.Allows("+4915123456789") || c.VoiceCountries.Allows("+299221234") {
		t.Fatalf("voice policy: %+v, %v", c, err)
	}
	for _, extra := range []string{`,"voiceCountries":["FR"]`, `,"voiceCountries":["US","US"]`, `,"voiceCountries":["us"]`, `,"countryPerDay":0`, `,"countryPerDay":-1`, `,"countryPerDay":2001`} {
		if _, err := load(extra); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}
