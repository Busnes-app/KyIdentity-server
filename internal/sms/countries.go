package sms

import (
	"errors"
	"slices"
	"strings"

	"github.com/nyaruka/phonenumbers/v2"
)

// selectable is every country a deployment may choose (owner decision, 23 December 2026).
var selectable = []string{"AT", "CA", "CH", "DE", "DK", "FR", "GB", "GL", "IE", "IS", "MX", "NL", "PR", "UA", "US", "VG", "VI"}

// Countries is deployment policy. A request cannot add a destination country.
type Countries []string

func NewCountries(countries []string) (Countries, error) {
	if len(countries) == 0 {
		countries = []string{"US"}
	}
	return subset("countries", countries, selectable)
}

func subset(name string, countries, of []string) (Countries, error) {
	out := Countries{}
	for _, country := range countries {
		if !slices.Contains(of, country) || slices.Contains(out, country) {
			return nil, errors.New("verify: " + name + " must be a unique subset of " + strings.Join(of, ", "))
		}
		out = append(out, country)
	}
	slices.Sort(out)
	return out, nil
}

// parse returns a valid number and its country. +1 alone names none: about 25 countries share it.
func parse(raw string) (*phonenumbers.PhoneNumber, string) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 32 || !strings.HasPrefix(raw, "+") || strings.Trim(raw, "+0123456789 -().") != "" || strings.Count(raw, "+") != 1 {
		return nil, ""
	}
	number, err := phonenumbers.Parse(raw, "")
	if err != nil || !phonenumbers.IsValidNumber(number) {
		return nil, ""
	}
	return number, phonenumbers.GetRegionCodeForNumber(number)
}

// Country is the country of a valid number, supported or not, and "" for anything else.
func Country(raw string) string {
	_, country := parse(raw)
	return country
}

// Phone accepts only plausible mobile numbering ranges, not proof of ownership or reachability.
// US, CA, PR, VI, MX and most DK numbers don't tell mobile from fixed, so a landline passes there.
func (c Countries) Phone(raw string) (string, bool) {
	number, country := parse(raw)
	if number == nil || !slices.Contains(c, country) {
		return "", false
	}
	kind := phonenumbers.GetNumberType(number)
	if kind != phonenumbers.MOBILE && kind != phonenumbers.FIXED_LINE_OR_MOBILE {
		return "", false
	}
	return phonenumbers.Format(number, phonenumbers.E164), true
}

func (c Countries) Allows(to string) bool { canonical, ok := c.Phone(to); return ok && canonical == to }
