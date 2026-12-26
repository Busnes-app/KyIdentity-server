package dnscheck

import (
	"context"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Status is what a customer is told about one record. It never decides whether mail is
// sent or received; the owning products check that themselves.
type Status string

const (
	StatusOK       Status = "ok"
	StatusMissing  Status = "missing"
	StatusWrong    Status = "wrong"
	StatusConflict Status = "conflict"
	StatusWeak     Status = "weak"
	StatusInvalid  Status = "invalid"
	StatusUnknown  Status = "unknown"
)

// WarnOtherMX comes with a good MX when a later server is listed too.
const WarnOtherMX = "other_mx"

// Check is the live state of one record. Found is bounded, printable public text.
type Check struct {
	Status  Status
	Found   []string
	Warning string
	// Suggest is a full value to publish instead of the record found, when one can be made.
	Suggest string
}

// Reader is the part of Resolver the checks use.
type Reader interface {
	TXT(ctx context.Context, name string) ([]string, Result)
	MX(ctx context.Context, name string) ([]MX, Result)
	CNAME(ctx context.Context, name string) (string, Result)
}

const (
	maxFound      = 3
	maxFoundRunes = 255
	maxSuggest    = 1000
)

// CheckMX reports whether domain receives its mail at host. Any preference works while
// host is the first choice.
func CheckMX(ctx context.Context, r Reader, domain, host string) Check {
	records, res := r.MX(ctx, domain)
	if c, done := unread(res); done {
		return c
	}
	var c Check
	var texts []string
	best, ours := uint16(0), false
	for _, mx := range records {
		texts = append(texts, strconv.Itoa(int(mx.Pref))+" "+mx.Host)
		if sameHost(mx.Host, host) && (!ours || mx.Pref < best) {
			best, ours = mx.Pref, true
		}
	}
	c.Found = shown(texts)
	if !ours {
		c.Status = StatusWrong
		return c
	}
	c.Status = StatusOK
	for _, mx := range records {
		if sameHost(mx.Host, host) {
			continue
		}
		if mx.Pref <= best {
			c.Status, c.Warning = StatusConflict, ""
			return c
		}
		c.Warning = WarnOtherMX
	}
	if c.Warning == "" {
		c.Found = nil
	}
	return c
}

// CheckCNAME reports whether name is a CNAME directly to target.
func CheckCNAME(ctx context.Context, r Reader, name, target string) Check {
	got, res := r.CNAME(ctx, name)
	if res == Absent {
		// A key published directly at the name blocks the CNAME.
		values, txt := r.TXT(ctx, name)
		if txt == Found {
			return Check{Status: StatusConflict, Found: shown(values)}
		}
		if c, done := unread(txt); done {
			return c
		}
	}
	if c, done := unread(res); done {
		return c
	}
	if !sameHost(got, target) {
		return Check{Status: StatusWrong, Found: shown([]string{got})}
	}
	return Check{Status: StatusOK}
}

// CheckSPF reports whether the domain's one SPF policy lets every address in ips send. The
// record is recommended, so nothing but the page's text follows from it.
func CheckSPF(ctx context.Context, r Reader, domain string, ips []netip.Addr) Check {
	values, res := r.TXT(ctx, domain)
	if c, done := unread(res); done && res != Absent {
		return c
	}
	var policies []string
	for _, v := range values {
		f := strings.Fields(v)
		if len(f) > 0 && strings.EqualFold(f[0], "v=spf1") {
			policies = append(policies, v)
		}
	}
	switch len(policies) {
	case 0:
		return Check{Status: StatusMissing, Suggest: NewSPF(ips)}
	case 1:
	default:
		return Check{Status: StatusConflict, Found: shown(policies)}
	}
	terms := strings.Fields(policies[0])[1:]
	var missing []string
	for _, ip := range ips {
		if !spfPasses(terms, ip) {
			missing = append(missing, spfTerm(ip))
		}
	}
	if len(missing) == 0 {
		return Check{Status: StatusOK}
	}
	c := Check{Status: StatusWrong, Found: shown(policies)}
	merged := strings.Join(append(append([]string{"v=spf1"}, missing...), terms...), " ")
	if len(merged) <= maxSuggest && printable(merged) {
		c.Suggest = merged
	}
	return c
}

// NewSPF is the policy for a domain that sends only through ips.
func NewSPF(ips []netip.Addr) string {
	terms := []string{"v=spf1"}
	for _, ip := range ips {
		terms = append(terms, spfTerm(ip))
	}
	return strings.Join(append(terms, "-all"), " ")
}

func spfTerm(ip netip.Addr) string {
	if ip.Is4() {
		return "ip4:" + ip.String()
	}
	return "ip6:" + ip.String()
}

// spfPasses reads only the literal address terms: the first that covers ip decides, and
// nothing after "all" is reached. An include is not followed, so an address allowed only
// through one is asked for again, which is harmless.
func spfPasses(terms []string, ip netip.Addr) bool {
	for _, term := range terms {
		term = strings.ToLower(term)
		pass := true
		if strings.ContainsAny(term[:1], "+-~?") {
			pass = term[0] == '+'
			term = term[1:]
		}
		if term == "all" {
			return false
		}
		kind, value, ok := strings.Cut(term, ":")
		if !ok || (kind != "ip4" && kind != "ip6") {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Contains(ip) {
			return pass
		}
	}
	return false
}

// DefaultDMARC is the policy suggested to a domain without one.
const DefaultDMARC = "v=DMARC1; p=quarantine; adkim=r; aspf=r"

// CheckDMARC reports whether the policy receivers apply to domain is quarantine or reject
// for all mail. A domain without a record of its own takes its organisational domain's.
func CheckDMARC(ctx context.Context, r Reader, domain string) Check {
	values, res := r.TXT(ctx, "_dmarc."+domain)
	if c, done := unread(res); done && res != Absent {
		return c
	}
	records := dmarcRecords(values)
	inherited := false
	if len(records) == 0 {
		if org, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil && org != domain {
			values, res = r.TXT(ctx, "_dmarc."+org)
			if c, done := unread(res); done && res != Absent {
				return c
			}
			records, inherited = dmarcRecords(values), true
		}
	}
	switch len(records) {
	case 0:
		return Check{Status: StatusMissing, Suggest: DefaultDMARC}
	case 1:
	default:
		return Check{Status: StatusConflict, Found: shown(records)}
	}
	c := Check{Status: dmarcStatus(records[0], inherited)}
	if c.Status == StatusOK {
		return c
	}
	c.Found = shown(records)
	if inherited {
		c.Suggest = DefaultDMARC
	} else if fixed := strongerDMARC(records[0]); len(fixed) <= maxSuggest && printable(fixed) {
		c.Suggest = fixed
	}
	return c
}

func dmarcRecords(values []string) []string {
	var out []string
	for _, v := range values {
		first, _, _ := strings.Cut(v, ";")
		if key, val, ok := dmarcTag(first); ok && key == "v" && val == "DMARC1" {
			out = append(out, v)
		}
	}
	return out
}

func dmarcTag(part string) (string, string, bool) {
	key, val, ok := strings.Cut(part, "=")
	return strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val), ok
}

func dmarcStatus(record string, inherited bool) Status {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		key, val, ok := dmarcTag(part)
		if _, twice := tags[key]; !ok || twice {
			return StatusInvalid
		}
		tags[key] = val
	}
	policy := tags["p"]
	if sp, ok := tags["sp"]; ok && inherited {
		policy = sp
	}
	switch strings.ToLower(policy) {
	case "quarantine", "reject":
	case "none":
		return StatusWeak
	default:
		return StatusInvalid
	}
	if pct, ok := tags["pct"]; ok {
		n, err := strconv.Atoi(pct)
		if err != nil || n < 0 || n > 100 {
			return StatusInvalid
		}
		if n < 100 {
			return StatusWeak
		}
	}
	if strings.EqualFold(tags["t"], "y") {
		return StatusWeak
	}
	return StatusOK
}

// strongerDMARC keeps the record's other tags, such as its report addresses.
func strongerDMARC(record string) string {
	out := []string{"v=DMARC1", "p=quarantine"}
	seen := map[string]bool{"v": true, "p": true, "pct": true, "t": true}
	for _, part := range strings.Split(record, ";") {
		key, val, ok := dmarcTag(part)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key+"="+val)
	}
	return strings.Join(out, "; ")
}

func unread(res Result) (Check, bool) {
	switch res {
	case Found:
		return Check{}, false
	case Absent:
		return Check{Status: StatusMissing}, true
	case Bogus:
		return Check{Status: StatusInvalid}, true
	}
	return Check{Status: StatusUnknown}, true
}

func sameHost(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func printable(s string) bool {
	for _, r := range s {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}

// shown bounds public DNS text for a page: a few values, printable ASCII, cut in length.
func shown(values []string) []string {
	var out []string
	for _, v := range values {
		if len(out) == maxFound {
			break
		}
		var b strings.Builder
		for _, r := range v {
			if b.Len() == maxFoundRunes {
				break
			}
			if r < ' ' || r > '~' {
				r = '?'
			}
			b.WriteRune(r)
		}
		out = append(out, b.String())
	}
	return out
}
