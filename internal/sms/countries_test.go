package sms

import (
	"slices"
	"testing"
)

func TestCountryPolicy(t *testing.T) {
	countries, err := NewCountries([]string{"US", "DE", "AT", "NL", "IE", "FR"})
	if err != nil {
		t.Fatal(err)
	}
	for _, number := range []string{"+12125550123", "+4915123456789", "+436641234567", "+31612345678", "+353851234567", "+33612345678"} {
		if got, ok := countries.Phone(number); !ok || got != number {
			t.Errorf("selected destination refused: %s", number)
		}
	}
	for _, number := range []string{"+14165550123", "+12425550123", "+32470123456", "+18005550123", "+19005550123", "+442071838750", "+31201234567", "+123", "++12125550123", "+12125550123 ext 1", "+12125550123\x00"} {
		if _, ok := countries.Phone(number); ok {
			t.Errorf("refused country or range accepted: %s", number)
		}
	}
	us, _ := NewCountries(nil)
	if us.Allows("+4915123456789") {
		t.Fatal("default policy admitted EU")
	}
	if countries.Allows("+1 (212) 555-0123") {
		t.Fatal("provider accepted noncanonical number")
	}
	if got, ok := countries.Phone("+1 (212) 555-0123"); !ok || got != "+12125550123" {
		t.Fatal("canonical formatting")
	}
	for _, list := range [][]string{{"BE"}, {"JM"}, {"GG"}, {"de"}, {"US", "US"}, {""}, {"EU"}} {
		if _, err := NewCountries(list); err == nil {
			t.Fatalf("invalid policy accepted: %v", list)
		}
	}
}

// Every selectable country: a mobile number it accepts and a landline or premium one it doesn't.
// "" stands where the numbering plan can't tell a landline from a mobile.
func TestSelectableCountries(t *testing.T) {
	numbers := map[string][3]string{ // mobile, landline, premium
		"AT": {"+43664123456", "+431234567890", "+43900123456"},
		"CA": {"+14165550123", "", "+19002123456"},
		"CH": {"+41791234567", "+41212345678", "+41900123456"},
		"DE": {"+4915123456789", "+4930123456", "+499001234567"},
		"DK": {"+4534412345", "", "+4590123456"},
		"FR": {"+33612345678", "+33123456789", "+33891123456"},
		"GB": {"+447400123456", "+441212345678", "+449012345678"},
		"GL": {"+299221234", "+299321000", ""},
		"IE": {"+353850123456", "+3532212345", "+3531520123456"},
		"IS": {"+3546111234", "+3544101234", "+3549001234"},
		"MX": {"+522221234567", "+522001234567", "+529001234567"},
		"NL": {"+31612345678", "+31101234567", "+319061234"},
		"PR": {"+17872345678", "", "+19002345678"},
		"UA": {"+380501234567", "+380441234567", "+380900212345"},
		"US": {"+12125550123", "", "+19002345678"},
		"VG": {"+12843001234", "+12842291234", "+19002345678"},
		"VI": {"+13406421234", "", "+19002345678"},
	}
	all, err := NewCountries(selectable)
	if err != nil || len(numbers) != len(selectable) || len(all) != 17 {
		t.Fatalf("%d numbers for %d countries: %v", len(numbers), len(selectable), err)
	}
	for country, n := range numbers {
		only, err := NewCountries([]string{country})
		if err != nil {
			t.Fatal(err)
		}
		if !only.Allows(n[0]) || Country(n[0]) != country {
			t.Errorf("%s refuses its mobile number %s (%s)", country, n[0], Country(n[0]))
		}
		for _, bad := range n[1:] {
			if bad != "" && all.Allows(bad) {
				t.Errorf("%s: %s accepted", country, bad)
			}
		}
		// Nor does any other country take it, +1 included.
		others := slices.DeleteFunc(slices.Clone(all), func(c string) bool { return c == country })
		if others.Allows(n[0]) {
			t.Errorf("another country took %s of %s", n[0], country)
		}
	}
	// Countries that share a calling code with a selectable one.
	for number, country := range map[string]string{"+18762101234": "JM", "+14734031234": "GD", "+18092345678": "DO", "+18292345678": "DO", "+16712345678": "GU",
		"+447781123456": "GG", "+447797712345": "JE", "+447624123456": "IM", "+262692123456": "RE", "+590690001234": "GP", "+298211234": "FO"} {
		if all.Allows(number) || Country(number) != country {
			t.Errorf("%s: allowed %v, country %q, want %s", number, all.Allows(number), Country(number), country)
		}
	}
	// A UK personal number and a pager, a Swiss pager, and not a number.
	for _, number := range []string{"+447012345678", "+447640123456", "+41744123456", "+123", "12125550123", ""} {
		if all.Allows(number) {
			t.Errorf("%q accepted", number)
		}
	}
}
