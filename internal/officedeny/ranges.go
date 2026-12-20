// Package officedeny decides which address ranges an organisation may declare as an office
// network (spec docs/superpowers/specs/2026-12-19-org-office-networks-design.md §1.2–1.3).
//
// It parses a declared range to its canonical form and refuses one that overlaps the deny
// list: ranges that are not public, published cloud and hosting ranges, anonymising relays
// and the install's own edge. It holds reference data only, never a visitor address.
package officedeny

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Busnes-app/ky-primitives/netallow"
)

// The size bounds of a declared range (spec §1.2). IPv6 rate limits already key on /64, so
// nothing narrower than a /64 is meaningful.
const (
	MinIPv4Bits = 24
	MaxIPv4Bits = 32
	MinIPv6Bits = 48
	MaxIPv6Bits = 64
)

// Refusal reasons a declaration can be answered with (spec §5.1). Overlap with another org
// is "unavailable", and never names that org.
const (
	ReasonTooBroad  = "too_broad"
	ReasonTooNarrow = "too_narrow"
	ReasonInvalid   = "invalid"
)

// RangeError is a declared range that cannot be accepted, with its spec §5.1 reason.
type RangeError struct{ Reason string }

func (e *RangeError) Error() string { return "officedeny: range refused: " + e.Reason }

// ReasonOf returns the refusal reason of err, or "" when err is not a RangeError.
func ReasonOf(err error) string {
	var r *RangeError
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// ParseRange parses one declared range: a CIDR or a single address. It goes through
// netallow, so zones, loopback and IPv4-mapped IPv6 are refused as they are for the
// install-wide list, then applies the office bounds (IPv4 /24–/32, IPv6 /48–/64) and masks
// host bits. The result is canonical: the same network always prints the same way.
func ParseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, ",") {
		return netip.Prefix{}, &RangeError{ReasonInvalid}
	}
	l, err := netallow.Parse(s)
	if err != nil {
		// netallow refuses anything broader than its own floor (/16, /48) and malformed
		// input. Tell the two apart so the caller can say "too broad".
		if p, perr := looseParse(s); perr == nil && tooBroad(p) {
			return netip.Prefix{}, &RangeError{ReasonTooBroad}
		}
		return netip.Prefix{}, &RangeError{ReasonInvalid}
	}
	if l.Len() != 1 {
		return netip.Prefix{}, &RangeError{ReasonInvalid}
	}
	p, err := netip.ParsePrefix(l.String())
	if err != nil {
		return netip.Prefix{}, &RangeError{ReasonInvalid}
	}
	p = p.Masked()
	if tooBroad(p) {
		return netip.Prefix{}, &RangeError{ReasonTooBroad}
	}
	if p.Addr().Is6() && p.Bits() > MaxIPv6Bits {
		return netip.Prefix{}, &RangeError{ReasonTooNarrow}
	}
	return p, nil
}

func looseParse(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func tooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < MinIPv4Bits
	}
	return p.Bits() < MinIPv6Bits
}

// Family is 4 or 6.
func Family(p netip.Prefix) int {
	if p.Addr().Is4() {
		return 4
	}
	return 6
}

// SourceCount reports how many distinct rate-limit sources a range spans: IPv4 addresses, or
// IPv6 /64s (spec §4.2, §4.6). It saturates at 1<<16, which is more than any rule needs.
func SourceCount(p netip.Prefix) int {
	host := 32 - p.Bits()
	if p.Addr().Is6() {
		host = MaxIPv6Bits - p.Bits()
	}
	if host >= 16 {
		return 1 << 16
	}
	return 1 << host
}

// Overlaps reports whether two prefixes share any address.
func Overlaps(a, b netip.Prefix) bool {
	return a.Overlaps(b)
}

// mustPrefixes parses a static table; a typo is a programming error.
func mustPrefixes(entries ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(entries))
	for _, e := range entries {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			panic(fmt.Sprintf("officedeny: bad static prefix %q: %v", e, err))
		}
		out = append(out, p.Masked())
	}
	return out
}
