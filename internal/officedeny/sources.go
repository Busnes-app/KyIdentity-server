package officedeny

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Format is how a feed's body is laid out.
type Format string

const (
	// FormatAWS is ip-ranges.json: prefixes[].ip_prefix and ipv6_prefixes[].ipv6_prefix.
	FormatAWS Format = "aws"
	// FormatGCP is cloud.json: prefixes[].ipv4Prefix / ipv6Prefix.
	FormatGCP Format = "gcp"
	// FormatOracle is public_ip_ranges.json: regions[].cidrs[].cidr.
	FormatOracle Format = "oracle"
	// FormatRIPEStat is the RIPEstat announced-prefixes answer: data.prefixes[].prefix. It
	// stands in for providers that publish no list of their own (owner decision Q7 keeps
	// ASN data for carrier pools for after launch; hosting providers are not carriers).
	FormatRIPEStat Format = "ripestat"
	// FormatLines is one prefix or address per line, the first comma-separated field taken:
	// plain lists, RFC 8805 geofeeds and Apple's egress CSV. '#' starts a comment line.
	FormatLines Format = "lines"
)

// Feed is one published document.
type Feed struct {
	URL    string
	Format Format
}

// Source is one entry of deny sources 2 and 3 (spec §1.3), fetched at runtime. A source
// with several feeds is their union, replaced as one.
type Source struct {
	Name     string
	Category Category
	Feeds    []Feed
	// Coarsen widens IPv4 entries narrower than /24 to their /24, and IPv6 narrower than
	// /48 to their /48: the broadest a declared range may be, so overlap with a declared
	// range is still found. Used where a list is very long (iCloud Private Relay's 285,000
	// entries become about 26,000); it refuses a little more, never less.
	Coarsen bool
}

func ripe(asn string) Feed {
	return Feed{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=" + asn, FormatRIPEStat}
}

// Sources lists the fetched deny sources. scripts/refresh-office-denylist writes the
// vendored snapshot of exactly these.
var Sources = []Source{
	{Name: "aws", Category: Cloud, Feeds: []Feed{{"https://ip-ranges.amazonaws.com/ip-ranges.json", FormatAWS}}},
	{Name: "google_cloud", Category: Cloud, Feeds: []Feed{{"https://www.gstatic.com/ipranges/cloud.json", FormatGCP}}},
	// Microsoft publishes Azure service tags only under a URL that changes every week.
	{Name: "azure", Category: Cloud, Feeds: []Feed{ripe("AS8075")}},
	{Name: "oracle", Category: Cloud, Feeds: []Feed{{"https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", FormatOracle}}},
	{Name: "digitalocean", Category: Cloud, Feeds: []Feed{{"https://www.digitalocean.com/geo/google.csv", FormatLines}}},
	{Name: "linode", Category: Cloud, Feeds: []Feed{{"https://geoip.linode.com/", FormatLines}}},
	{Name: "hetzner", Category: Cloud, Feeds: []Feed{ripe("AS24940"), ripe("AS213230")}},
	{Name: "ovh", Category: Cloud, Feeds: []Feed{ripe("AS16276")}},
	{Name: "scaleway", Category: Cloud, Feeds: []Feed{ripe("AS12876")}},
	// Cloudflare's published list covers its proxies; WARP egresses from the rest of its
	// announced space (104.28.0.0/16 among it).
	{Name: "cloudflare", Category: Cloud, Feeds: []Feed{
		{"https://www.cloudflare.com/ips-v4", FormatLines},
		{"https://www.cloudflare.com/ips-v6", FormatLines},
		ripe("AS13335"),
	}},
	{Name: "icloud_private_relay", Category: Relay, Coarsen: true, Feeds: []Feed{{"https://mask-api.icloud.com/egress-ip-ranges.csv", FormatLines}}},
	{Name: "tor_exits", Category: Relay, Feeds: []Feed{{"https://check.torproject.org/torbulkexitlist", FormatLines}}},
}

// SourceByName returns the named source.
func SourceByName(name string) (Source, bool) {
	for _, s := range Sources {
		if s.Name == name {
			return s, true
		}
	}
	return Source{}, false
}

// ErrEmpty is a feed that parsed to nothing. It is a failure: an empty answer never
// replaces a good list.
var ErrEmpty = errors.New("officedeny: feed holds no ranges")

// ParseFeed reads one feed body. Entries that are not ranges are skipped (geofeeds carry
// header lines); the result is never empty without an error.
func ParseFeed(format Format, body []byte) ([]netip.Prefix, error) {
	var raw []string
	switch format {
	case FormatAWS:
		var doc struct {
			Prefixes []struct {
				IPPrefix string `json:"ip_prefix"`
			} `json:"prefixes"`
			IPv6Prefixes []struct {
				IPv6Prefix string `json:"ipv6_prefix"`
			} `json:"ipv6_prefixes"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("officedeny: aws: %w", err)
		}
		for _, p := range doc.Prefixes {
			raw = append(raw, p.IPPrefix)
		}
		for _, p := range doc.IPv6Prefixes {
			raw = append(raw, p.IPv6Prefix)
		}
	case FormatGCP:
		var doc struct {
			Prefixes []struct {
				IPv4 string `json:"ipv4Prefix"`
				IPv6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("officedeny: gcp: %w", err)
		}
		for _, p := range doc.Prefixes {
			raw = append(raw, p.IPv4, p.IPv6)
		}
	case FormatOracle:
		var doc struct {
			Regions []struct {
				CIDRs []struct {
					CIDR string `json:"cidr"`
				} `json:"cidrs"`
			} `json:"regions"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("officedeny: oracle: %w", err)
		}
		for _, r := range doc.Regions {
			for _, c := range r.CIDRs {
				raw = append(raw, c.CIDR)
			}
		}
	case FormatRIPEStat:
		var doc struct {
			Data struct {
				Prefixes []struct {
					Prefix string `json:"prefix"`
				} `json:"prefixes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("officedeny: ripestat: %w", err)
		}
		for _, p := range doc.Data.Prefixes {
			raw = append(raw, p.Prefix)
		}
	case FormatLines:
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' {
				continue
			}
			field, _, _ := strings.Cut(line, ",")
			raw = append(raw, strings.TrimSpace(field))
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("officedeny: lines: %w", err)
		}
	default:
		return nil, fmt.Errorf("officedeny: unknown format %q", format)
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		if p, ok := parseEntry(r); ok {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, ErrEmpty
	}
	return out, nil
}

func parseEntry(s string) (netip.Prefix, bool) {
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, false
		}
		return normalizePrefix(p), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return normalizePrefix(netip.PrefixFrom(a, a.BitLen())), true
}

// normalizePrefix masks host bits and writes IPv4-mapped IPv6 as IPv4.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// Normalize sorts, deduplicates and (for a Coarsen source) widens a source's prefixes, and
// drops any prefix another one already contains. The result is the source's canonical
// content: its Digest is stable whatever order the feed listed it in.
func Normalize(prefixes []netip.Prefix, coarsen bool) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		p = normalizePrefix(p)
		if coarsen {
			limit := MinIPv4Bits
			if p.Addr().Is6() {
				limit = MinIPv6Bits
			}
			if p.Bits() > limit {
				p = netip.PrefixFrom(p.Addr(), limit).Masked()
			}
		}
		out = append(out, p)
	}
	slices.SortFunc(out, comparePrefix)
	out = slices.Compact(out)
	// Drop contained prefixes: after sorting by address then length, a prefix contained in
	// an earlier kept one follows it directly in address order.
	kept := out[:0]
	for _, p := range out {
		if n := len(kept); n > 0 && kept[n-1].Contains(p.Addr()) && kept[n-1].Bits() <= p.Bits() {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// Digest is the SHA-256 of a normalized source's canonical text, one prefix per line.
func Digest(prefixes []netip.Prefix) string {
	h := sha256.New()
	for _, p := range prefixes {
		h.Write([]byte(p.String()))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Strings renders prefixes canonically.
func Strings(prefixes []netip.Prefix) []string {
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out
}
