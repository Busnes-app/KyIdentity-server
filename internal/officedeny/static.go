package officedeny

import "net/netip"

// Category is why a range is on the deny list. Its value is the refusal reason the API
// answers with (spec §5.1).
type Category string

const (
	NotPublic Category = "not_public" // IANA special purpose, private, CGNAT, transition
	Cloud     Category = "cloud"      // cloud and hosting providers
	Relay     Category = "relay"      // anonymising relays: iCloud Private Relay, Tor exits
	Proxy     Category = "proxy"      // this install's own edge: trusted proxies, load balancers
)

// notPublic is deny source 1 (spec §1.3): ranges that are never a customer's public egress.
// From the IANA IPv4 and IPv6 special-purpose address registries, plus RFC 1918, CGNAT,
// NAT64, 6to4 and Teredo. Anything outside 2000::/3 is refused separately (globalUnicast).
var notPublic = mustPrefixes(
	// IPv4
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // RFC 1918
	"100.64.0.0/10",   // shared address space (carrier-grade NAT)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link local
	"172.16.0.0/12",   // RFC 1918
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.31.196.0/24", // AS112-v4
	"192.52.193.0/24", // AMT
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"192.168.0.0/16",  // RFC 1918
	"192.175.48.0/24", // direct delegation AS112
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, and limited broadcast
	// IPv6
	"::/128", "::1/128", // unspecified, loopback
	"::ffff:0:0/96",  // IPv4-mapped
	"64:ff9b::/96",   // NAT64 well known
	"64:ff9b:1::/48", // NAT64 local use
	"100::/64",       // discard only
	"2001::/23",      // IETF protocol assignments, Teredo (2001::/32) among them
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4
	"3fff::/20",      // documentation
	"5f00::/16",      // SRv6 SIDs
	"fc00::/7",       // unique local
	"fe80::/10",      // link local
	"ff00::/8",       // multicast
)

// globalUnicast is the only IPv6 space a declared range may sit in.
var globalUnicast = netip.MustParsePrefix("2000::/3")

// staticOverlap checks the code-defined categories: not public, and the install's own edge.
func staticOverlap(p netip.Prefix, edge []netip.Prefix) (Category, bool) {
	if p.Addr().Is6() && !globalUnicast.Contains(p.Addr()) {
		return NotPublic, true
	}
	for _, d := range notPublic {
		if d.Overlaps(p) {
			return NotPublic, true
		}
	}
	for _, d := range edge {
		if d.Overlaps(p) {
			return Proxy, true
		}
	}
	return "", false
}
