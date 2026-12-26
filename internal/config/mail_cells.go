package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

// MailCellsEnv lists the mail cells the custom-domain page names in its MX and SPF records:
// "<home region> <MX host> <sending IP>...", cells separated by ";". A cell that is not
// listed has no MX or SPF record on the page: the page never guesses one.
const MailCellsEnv = "KYIDENTITY_MAIL_CELLS"

// MailCell is where one home region receives mail and which addresses it sends from.
type MailCell struct {
	MX  string
	IPs []netip.Addr
}

var mailCellRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// notMailIPs are ranges Go calls global unicast that no mail server sends from, the
// documentation ranges among them, so a placeholder never reaches a customer's SPF record.
var notMailIPs = func() (out []netip.Prefix) {
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// globalIPv6 is the only range IPv6 mail leaves from; notMailIPv6 are its special parts.
var (
	globalIPv6  = netip.MustParsePrefix("2000::/3")
	notMailIPv6 = []netip.Prefix{netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20")}
)

func publicMailIP(ip netip.Addr) bool {
	if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	refused := notMailIPs
	if ip.Is6() {
		if !globalIPv6.Contains(ip) {
			return false
		}
		refused = notMailIPv6
	}
	return !slices.ContainsFunc(refused, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// ParseMailCells reads a MailCellsEnv value. Errors name the cell's position and rule, not
// its addresses.
func ParseMailCells(raw string) (map[string]MailCell, error) {
	cells := map[string]MailCell{}
	if strings.TrimSpace(raw) == "" {
		return cells, nil
	}
	for i, part := range strings.Split(raw, ";") {
		f := strings.Fields(part)
		fail := func(rule string) (map[string]MailCell, error) {
			return nil, fmt.Errorf("%s: cell %d %s", MailCellsEnv, i+1, rule)
		}
		switch {
		case len(f) < 3:
			return fail("must be a home region, an MX host and at least one IPv4 address")
		case !mailCellRE.MatchString(f[0]):
			return fail("has no valid home region")
		case len(f[1]) > 253 || !dkimSuffixRE.MatchString(f[1]):
			return fail("has no valid MX host: a lowercase DNS name without a dot at either end")
		case len(f) > 2+10:
			return fail("has more than 10 addresses")
		}
		if _, dup := cells[f[0]]; dup {
			return fail("repeats a home region")
		}
		c := MailCell{MX: f[1]}
		v4 := false
		for _, s := range f[2:] {
			ip, err := netip.ParseAddr(s)
			if err != nil || !publicMailIP(ip) {
				return fail("has an address that is not a public IP address")
			}
			if slices.Contains(c.IPs, ip) {
				return fail("repeats an address")
			}
			v4 = v4 || ip.Is4()
			c.IPs = append(c.IPs, ip)
		}
		if !v4 {
			return fail("needs at least one IPv4 address")
		}
		cells[f[0]] = c
	}
	return cells, nil
}

func loadMailCells(tenancy string) (string, error) {
	raw := strings.Join(strings.Fields(os.Getenv(MailCellsEnv)), " ")
	if raw == "" {
		return "", nil
	}
	if tenancy != "multi" {
		return "", errors.New(MailCellsEnv + " is for multi-tenant mode only")
	}
	_, err := ParseMailCells(raw)
	if err != nil {
		return "", err
	}
	return raw, nil
}
