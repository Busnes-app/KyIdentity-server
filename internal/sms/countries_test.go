package sms

import "testing"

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
	for _, list := range [][]string{{"BE"}, {"GB"}, {"de"}, {"US", "US"}, {""}, {"EU"}} {
		if _, err := NewCountries(list); err == nil {
			t.Fatalf("invalid policy accepted: %v", list)
		}
	}
}
