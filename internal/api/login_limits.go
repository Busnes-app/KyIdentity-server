package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/store"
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
	if _, _, office := m.officeIP(r); !office && !m.allowRateLimit(loginAccountKey(r, m, username), loginAccountBurst, loginAccountRate) {
		return false
	}
	return m.allowPerIP(r, "login", loginAddressBurst, loginAddressRate)
}

func loginAccountKey(r *http.Request, m *MiddlewareManager, username string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	return "login_account:" + hex.EncodeToString(sum[:12]) + ":" + m.rateLimitIP(r)
}

// loginRates is allowLogin for login/start, whose lockout reservation spends the shared
// buckets in its own statement (store.ReservePasswordAttempt). An office address keeps
// allowLogin: its office budget is spent here.
func (m *MiddlewareManager) loginRates(r *http.Request, username string) (store.Rates, bool) {
	if _, _, office := m.officeIP(r); office {
		return store.Rates{}, m.allowLogin(r, username)
	}
	return m.chainRates(store.RateSpend{Bucket: loginAccountKey(r, m, username), Burst: loginAccountBurst, PerSecond: loginAccountRate},
		store.RateSpend{Bucket: "login:" + m.rateLimitIP(r), Burst: loginAddressBurst, PerSecond: loginAddressRate})
}

// chainRates is allowRateLimit for buckets, in order, whose shared halves the request's
// first write spends in the same statement (store.Rates): it checks each in-memory bucket
// here and returns the shared ones. Without a shared limiter, or with its table at the cap,
// it spends each bucket here as allowRateLimit does and leaves nothing to spend.
func (m *MiddlewareManager) chainRates(buckets ...store.RateSpend) (store.Rates, bool) {
	if !m.shared || m.sharedFull.Load() {
		for _, b := range buckets {
			if !m.allowRateLimit(b.Bucket, b.Burst, b.PerSecond) {
				return store.Rates{}, false
			}
		}
		return store.Rates{}, true
	}
	now := m.now()
	for _, b := range buckets {
		if !m.allowLocal(b.Bucket, b.Burst, b.PerSecond, now) {
			return store.Rates{}, false
		}
	}
	return store.Rates{Now: now, Spend: buckets}, true
}

type rateSlot struct {
	rates store.Rates
	taken bool
}

type rateSlotKey struct{}

// RateLimitWithWrite is RateLimit for a handler that spends the shared bucket with its
// first write (requestRates). One that ends before that write has it spent here after it,
// so every request that passed the in-memory bucket still spends the shared one.
func (m *MiddlewareManager) RateLimitWithWrite(bucket string, maxTokens, refillRate float64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rates, ok := m.chainRates(store.RateSpend{Bucket: bucket + ":" + m.rateLimitIP(r), Burst: maxTokens, PerSecond: refillRate})
			if !ok {
				rateLimited(w)
				return
			}
			slot := &rateSlot{rates: rates}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), rateSlotKey{}, slot)))
			if !slot.taken && len(rates.Spend) != 0 {
				if err := m.store.SpendRates(rates); err != nil && !errors.Is(err, store.ErrRateLimited) {
					log.Printf("rate limit: spending %s after the request: %v", bucket, err)
				}
			}
		})
	}
}

// requestRates hands a handler the shared buckets RateLimitWithWrite left for its first
// write, once; later calls, and requests without that middleware, get none.
func requestRates(r *http.Request) store.Rates {
	if slot, _ := r.Context().Value(rateSlotKey{}).(*rateSlot); slot != nil && !slot.taken {
		slot.taken = true
		return slot.rates
	}
	return store.Rates{}
}
