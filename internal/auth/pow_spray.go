package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
)

// Password spraying tries one password against many accounts from many addresses, so no
// per-account or per-address meter moves. The install-wide signal is the number of
// distinct sign-in names that failed in the last SprayWindow, counted in the shared
// database (every replica records, every replica reads). At SetSpray's threshold every
// sign-in challenge is priced at the busy level (the visible check); it drops back only
// after the count stays under half the threshold for SprayQuiet. A typed email domain
// with many failing names gets the busy level on its own: the domain is the attacker's
// own input, applied whether or not any account behind it exists, so it reveals nothing.
const (
	SprayWindow = 10 * time.Minute
	SprayQuiet  = 10 * time.Minute
)

type powSpray struct {
	high       int
	active     bool
	quietSince time.Time
	names      int
	domains    map[string]bool
	raised     int64
}

// SetSprayThreshold sets how many failing names make a spray; 0 turns the response off.
func (p *PoW) SetSprayThreshold(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.spray.high = n
}

// SprayDomainMin is how many failing names put one typed domain at the busy level.
func (p *PoW) SprayDomainMin() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return max(3, p.spray.high/3)
}

// SprayName is the keyed hash a failing name is recorded under, and the domain it was
// typed with ("" without an '@'). The name itself is never stored.
func (p *PoW) SprayName(account string) (hash, domain string) {
	a := strings.ToLower(strings.TrimSpace(account))
	m := hmac.New(sha256.New, p.key)
	fmt.Fprintf(m, "kyidentity-spray/1\n%s", a)
	return hex.EncodeToString(m.Sum(nil)[:16]), sprayDomain(a)
}

// AddressPressureKey hashes the normalized address without storing it in failure history.
func (p *PoW) AddressPressureKey(addr string) string {
	if addr == "" {
		return ""
	}
	m := hmac.New(sha256.New, p.key)
	fmt.Fprintf(m, "kyidentity-login-source/1\n%s", addr)
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func sprayDomain(account string) string {
	a := strings.ToLower(strings.TrimSpace(account))
	if at := strings.LastIndexByte(a, '@'); at >= 0 {
		return a[at+1:]
	}
	return ""
}

// UpdateSpray takes the shared counts (distinct failing names in SprayWindow, and the
// domains at SprayDomainMin or more) and moves the install-wide state, with hysteresis.
func (p *PoW) UpdateSpray(names int, domains map[string]int) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.spray
	s.names = names
	s.domains = make(map[string]bool, len(domains))
	for d := range domains {
		s.domains[d] = true
	}
	switch {
	case s.high <= 0:
		s.active = false
	case names >= s.high:
		if !s.active {
			s.raised++
		}
		s.active, s.quietSince = true, time.Time{}
	case !s.active:
	case names >= s.high/2:
		s.quietSince = time.Time{}
	case s.quietSince.IsZero():
		s.quietSince = now
	case now.Sub(s.quietSince) >= SprayQuiet:
		s.active, s.quietSince = false, time.Time{}
	}
}

// Spraying reports the install-wide state.
func (p *PoW) Spraying() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.spray.active
}

func (p *PoW) sprayed(account string) bool {
	domain := sprayDomain(account)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.spray.high > 0 && (p.spray.active || domain != "" && p.spray.domains[domain])
}

func (p *PoW) writeSprayMetrics(w io.Writer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.spray
	fmt.Fprintf(w, "kyidentity_pow_spray_names %d\nkyidentity_pow_spray_threshold %d\nkyidentity_pow_spray_active %d\nkyidentity_pow_spray_domains %d\nkyidentity_pow_spray_raised_total %d\n",
		s.names, s.high, btoi(s.active), len(s.domains), s.raised)
}
