package officedeny

import (
	"net/netip"
	"slices"
	"time"
)

// FutureSkew is how far ahead of the reader's clock a fetch time may be and still count.
// Fetch times are the database's and readers compare them with the database's time, so
// this only catches a future time an earlier version stamped with a fast replica clock;
// past it the source is stale and fetched again, never trusted for longer than maxAge.
const FutureSkew = 5 * time.Minute

// Expired reports whether a source fetched at at is too old, or too far in the future, to
// use at now.
func Expired(now, at time.Time, maxAge time.Duration) bool {
	return now.Sub(at) > maxAge || at.Sub(now) > FutureSkew
}

// SourceData is one deny source as stored: its canonical prefixes and when they were
// fetched.
type SourceData struct {
	Name      string
	Prefixes  []netip.Prefix
	Digest    string
	FetchedAt time.Time
}

type entry struct {
	prefix netip.Prefix
	cat    Category
	source string
}

// Set is an immutable deny list: the stored sources plus the code-defined categories and
// the install's edge ranges. The zero value holds only the code-defined categories.
type Set struct {
	exact  map[netip.Prefix]entry // every fetched prefix, for supernet lookups
	sorted []entry                // the same, by address, for subnet lookups
	edge   []netip.Prefix
	ages   map[string]time.Time
}

// NewSet builds a Set from stored sources and the install's edge ranges (trusted proxies
// and load balancers, deny source 4). Unknown source names are kept under Cloud.
func NewSet(sources []SourceData, edge []netip.Prefix) *Set {
	s := &Set{exact: map[netip.Prefix]entry{}, edge: slices.Clone(edge), ages: map[string]time.Time{}}
	for _, src := range sources {
		cat := Cloud
		if def, ok := SourceByName(src.Name); ok {
			cat = def.Category
		}
		s.ages[src.Name] = src.FetchedAt
		for _, p := range src.Prefixes {
			e := entry{p.Masked(), cat, src.Name}
			if _, dup := s.exact[e.prefix]; !dup {
				s.exact[e.prefix] = e
				s.sorted = append(s.sorted, e)
			}
		}
	}
	slices.SortFunc(s.sorted, func(a, b entry) int { return comparePrefix(a.prefix, b.prefix) })
	return s
}

// Match is a deny-list hit.
type Match struct {
	Category Category
	Source   string // empty for the code-defined categories
}

// Overlap reports the first deny entry sharing any address with p.
func (s *Set) Overlap(p netip.Prefix) (Match, bool) {
	p = p.Masked()
	var edge []netip.Prefix
	if s != nil {
		edge = s.edge
	}
	if cat, ok := staticOverlap(p, edge); ok {
		return Match{Category: cat}, true
	}
	if s == nil {
		return Match{}, false
	}
	// A deny entry containing p: one of p's supernets, p itself included.
	for bits := p.Bits(); bits >= 0; bits-- {
		super := netip.PrefixFrom(p.Addr(), bits).Masked()
		if e, ok := s.exact[super]; ok {
			return Match{e.cat, e.source}, true
		}
	}
	// A deny entry inside p: its address falls in p's span.
	first := p.Addr()
	i, _ := slices.BinarySearchFunc(s.sorted, first, func(e entry, a netip.Addr) int { return e.prefix.Addr().Compare(a) })
	if i < len(s.sorted) && p.Contains(s.sorted[i].prefix.Addr()) {
		e := s.sorted[i]
		return Match{e.cat, e.source}, true
	}
	return Match{}, false
}

// Ages returns when each stored source was fetched.
func (s *Set) Ages() map[string]time.Time {
	out := map[string]time.Time{}
	if s != nil {
		for k, v := range s.ages {
			out[k] = v
		}
	}
	return out
}

// Fresh reports whether every fetched source was fetched within maxAge of now (spec §1.3,
// "every fetched source must be ≤ 24 h old") and not more than FutureSkew after it. A
// source never stored is not fresh.
func (s *Set) Fresh(now time.Time, maxAge time.Duration) bool {
	if s == nil {
		return false
	}
	for _, src := range Sources {
		at, ok := s.ages[src.Name]
		if !ok || Expired(now, at, maxAge) {
			return false
		}
	}
	return true
}

// Missing lists the sources with no stored copy at all: until a first fetch of each one
// succeeds the list is incomplete, and nothing may be approved or confirmed against it.
func (s *Set) Missing() []string {
	var out []string
	for _, src := range Sources {
		ok := false
		if s != nil {
			_, ok = s.ages[src.Name]
		}
		if !ok {
			out = append(out, src.Name)
		}
	}
	return out
}

// Stale lists the sources older than maxAge, dated more than FutureSkew ahead, or missing,
// at now.
func (s *Set) Stale(now time.Time, maxAge time.Duration) []string {
	var out []string
	for _, src := range Sources {
		at, ok := time.Time{}, false
		if s != nil {
			at, ok = s.ages[src.Name]
		}
		if !ok || Expired(now, at, maxAge) {
			out = append(out, src.Name)
		}
	}
	return out
}
