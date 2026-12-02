package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// Password sign-in is limited per account and address, and per address overall. The
// account bucket keeps the old per-address allowance (10, then one every 5 s), so one
// person retrying cannot spend an office's share. The address ceiling lets about 100
// people behind one NAT address sign in at once and 15 more a minute after that; a spray
// from one address gets at most 100 + 900 an hour across accounts (720 an hour before),
// each account still locks after MaxFailedLogins from that address, and multi-tenant
// installs keep the /48 pre-auth budget. IPv6 addresses count by /64 (rateLimitIP).
const (
	loginAccountBurst, loginAccountRate = 10, 0.2
	loginAddressBurst, loginAddressRate = 100, 0.25
)

// loginGate refuses a sign-in from an address whose ceiling is spent, before the body is
// read and without spending: Login spends after it knows the account (allowLogin).
func (m *MiddlewareManager) loginGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, office := m.officeIP(r); !office && !m.peekLocal("login:"+m.rateLimitIP(r), loginAddressBurst, loginAddressRate) {
			rateLimited(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allowLogin spends the account's bucket at this address, then the address ceiling. Both
// are per-address limits, so a listed office draws on its office budget instead
// (allowPerIP); the account lockout bounds its guesses.
func (m *MiddlewareManager) allowLogin(r *http.Request, username string) bool {
	if _, _, office := m.officeIP(r); !office {
		sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
		if !m.allowRateLimit("login_account:"+hex.EncodeToString(sum[:12])+":"+m.rateLimitIP(r), loginAccountBurst, loginAccountRate) {
			return false
		}
	}
	return m.allowPerIP(r, "login", loginAddressBurst, loginAddressRate)
}
