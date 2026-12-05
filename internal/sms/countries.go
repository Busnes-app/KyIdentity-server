package sms

import (
	"errors"
	"slices"
	"strings"

	"github.com/nyaruka/phonenumbers/v2"
)

// Countries is deployment policy. A request cannot add a destination country.
type Countries []string

func NewCountries(countries []string) (Countries, error) {
	if len(countries) == 0 {
		countries = []string{"US"}
	}
	out := Countries{}
	for _, country := range countries {
		if !slices.Contains([]string{"US", "DE", "AT", "NL", "IE", "FR"}, country) || slices.Contains(out, country) {
			return nil, errors.New("verify: countries must be a unique subset of US, DE, AT, NL, IE, FR")
		}
		out = append(out, country)
	}
	slices.Sort(out)
	return out, nil
}

// Phone accepts only plausible mobile numbering ranges, not proof of ownership or reachability.
func (c Countries) Phone(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 32 || !strings.HasPrefix(raw, "+") || strings.Trim(raw, "+0123456789 -().") != "" || strings.Count(raw, "+") != 1 {
		return "", false
	}
	number, err := phonenumbers.Parse(raw, "")
	if err != nil || !phonenumbers.IsValidNumber(number) || !slices.Contains(c, phonenumbers.GetRegionCodeForNumber(number)) {
		return "", false
	}
	kind := phonenumbers.GetNumberType(number)
	if kind != phonenumbers.MOBILE && kind != phonenumbers.FIXED_LINE_OR_MOBILE {
		return "", false
	}
	return phonenumbers.Format(number, phonenumbers.E164), true
}

func (c Countries) Allows(to string) bool { canonical, ok := c.Phone(to); return ok && canonical == to }
