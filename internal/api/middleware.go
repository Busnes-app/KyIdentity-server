package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type contextKey string

const (
	userContextKey    contextKey = "user"
	orgContextKey     contextKey = "org"
	sessionContextKey contextKey = "session"
	// enrollmentContextKey holds the store.EnrollmentStatus RequireAuth read with the session.
	enrollmentContextKey contextKey = "enrollment"
)

// defaultMaxLimiters caps the bucket map so a stream of distinct clients cannot exhaust
// memory. At the cap a new bucket replaces a fully refilled one; when a bounded probe finds
// none, a live bucket is never evicted: the newcomer spends from its limit's overflow
// bucket instead when the limit is per address (overflowKey).
const defaultMaxLimiters = 100_000

// overflowScale sizes the bucket every newcomer to a limit shares while the table is full.
// Refusing them all would let one IPv6 /48 lock every first-time visitor out.
const overflowScale = 64

// overflowKey is the shared bucket of a per-address limit ("login:iph_<16 hex>" ->
// "login:overflow"); there is one per limit name, so these few keys may pass the cap. A
// limit keyed on an account or a client has none ("", false): its budget is a ceiling
// for that account, so at the cap it is refused, never widened.
// The name may hold colons itself ("authorize:ip:iph_…"), so each split is tried, shortest
// name first.
func overflowKey(key string) (string, bool) {
	for i := strings.IndexByte(key, ':'); i >= 0; {
		id := key[i+1:]
		if store.IsIPHashToken(id) {
			return key[:i] + ":overflow", true
		}
		next := strings.IndexByte(id, ':')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return "", false
}

// limiterEvictionProbe bounds the buckets inspected per refused-at-capacity request, so a
// map full of live buckets costs O(1) per request instead of a full walk under the lock.
const limiterEvictionProbe = 64

type MiddlewareManager struct {
	store             *store.Store
	ipHasher          *iphash.Hasher // only without a store (limiterKey)
	appIDs            appIDCache     // confidential client IDs (authenticateApp)
	trustedCIDRs      []*net.IPNet
	forwardedHeader   string
	rateLimiters      map[string]*RateLimiter
	rateLimitersMutex sync.Mutex
	maxLimiters       int
	// shared keeps the buckets in the database, so N replicas enforce one allowance, not N.
	shared     bool
	sharedFull atomic.Bool
	csrfKey    []byte
	// exempt is the office-network allowlist (environment plus admin setting) whose
	// requests skip per-IP limits; exemptEnv is the environment's half.
	exempt    atomic.Pointer[exemptNetworks]
	exemptEnv string
	exemptMu  sync.Mutex
	// multiTenant leaves the allowlist to second-factor requests whose token staffToken
	// says was issued to a staff account.
	multiTenant bool
	staffToken  func(mfaToken string) bool
	officePeek  chan struct{} // places for bodies read before their limit (officePeeks)
	// now is injectable so eviction behaviour can be tested without waiting real minutes.
	now func() time.Time
}

type RateLimiter struct {
	tokens     float64
	maxTokens  float64
	refillRate float64 // tokens per second
	lastRefill time.Time
	mu         sync.Mutex
}

func NewMiddlewareManager(s *store.Store, trustedCIDRs []string, forwardedHeader string, csrfKey []byte) *MiddlewareManager {
	var parsedCIDRs []*net.IPNet
	for _, cidr := range trustedCIDRs {
		if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
			parsedCIDRs = append(parsedCIDRs, ipNet)
		}
	}

	var h *iphash.Hasher
	if s == nil {
		h = iphash.New() // tests without a store; with one, the store's hasher is used
	}
	return &MiddlewareManager{
		store:           s,
		ipHasher:        h,
		trustedCIDRs:    parsedCIDRs,
		forwardedHeader: http.CanonicalHeaderKey(strings.TrimSpace(forwardedHeader)),
		rateLimiters:    make(map[string]*RateLimiter),
		maxLimiters:     defaultMaxLimiters,
		csrfKey:         csrfKey,
		now:             time.Now,
		officePeek:      make(chan struct{}, officePeeks),
	}
}

// isTrustedProxy reports whether the request's immediate peer is a proxy the operator has
// named. Only such a peer's forwarding headers are believed.
func (m *MiddlewareManager) isTrustedProxy(r *http.Request) bool {
	if len(m.trustedCIDRs) == 0 {
		return false
	}
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	return m.isTrustedIP(net.ParseIP(remoteHost))
}

// isTrustedIP reports whether an address belongs to a configured proxy.
func (m *MiddlewareManager) isTrustedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range m.trustedCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP returns the address the request should be attributed to.
//
// Exactly one forwarding header is honoured, and only from a configured proxy. Trying
// several headers in turn is what turns an attacker-supplied string into an identity: the
// edge overwrites the one it owns, and the attacker supplies whichever of the others the
// server happens to prefer. The value must parse as an IP, so a rate-limit bucket and an
// audit entry are always a real address rather than whatever the caller typed.
func (m *MiddlewareManager) ClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}

	if !m.isTrustedProxy(r) || m.forwardedHeader == "" {
		return remoteHost
	}

	// Walk the forwarded chain from the right. Everything appended by a proxy we trust is
	// skipped; the first entry that is not one of ours is the closest hop we can attribute,
	// and anything further left was written by someone we have no reason to believe.
	// A single-value header (CF-Connecting-IP, X-Real-IP) is simply a chain of length one.
	// Repeated header lines are one list (RFC 9110 5.3): a proxy that appends its own line
	// (HAProxy) puts the address it saw last, after any line the client sent.
	parts := strings.Split(strings.Join(r.Header.Values(m.forwardedHeader), ","), ",")
	var ip net.IP
	for i := len(parts) - 1; i >= 0; i-- {
		if ip = net.ParseIP(strings.TrimSpace(parts[i])); ip == nil {
			// A malformed entry means the chain cannot be trusted past this point.
			return remoteHost
		}
		if !m.isTrustedIP(ip) {
			return ip.String()
		}
	}
	// Every entry is inside the trusted ranges (a Cloudflare Tunnel trusts 0.0.0.0/0):
	// the leftmost is still the client the proxies reported, never the proxy itself, or
	// every caller would share one lockout and rate-limit key.
	return ip.String()
}

// rateLimitIP is the caller's part of every per-address rate-limit, lockout
// (login_failures.source) and spray-pressure key: ClientIP as a limiterKey token.
func (m *MiddlewareManager) rateLimitIP(r *http.Request) string {
	return m.limiterKey(m.ClientIP(r))
}

// unknownAddressKey stands in for an address the hasher cannot read (not an IP, or a closed
// hasher). Never "": that is the account-wide second-factor source of login_failures.
const unknownAddressKey = "iph_unknown"

// limiterKey is the ky-primitives iphash bucket token of ip (IPv4 as is, IPv6 by its /64)
// under this process's in-memory key, which rotates every 24 hours. No raw address, prefix
// or plain hash of one reaches a limiter map or a table (rate_limits, login_failures,
// opaque_login_failures): one IPv6 subscriber holds a whole /64, and a SHA-256 of an IPv4
// address is reversed by hashing all of them.
//
// ponytail: each replica hashes under its own key, so with KYIDENTITY_REPLICATED every
// per-address window and per-(account, address) lockout counts per replica: N replicas give
// an address N times its allowance, and a key rotation starts fresh windows. Address-free
// limits stay shared: the account-wide failure count (source "*"), second-factor lockouts
// (source ""), per-account, per-client and office buckets. Upgrade path: a replica-shared
// ephemeral key that is never written down.
func (m *MiddlewareManager) limiterKey(ip string) string {
	h := m.ipHasher
	if m.store != nil {
		h = m.store.IPHasher()
	}
	if h != nil {
		if token := h.HashBucket(ip); token != "" {
			return token
		}
	}
	return unknownAddressKey
}

// IsHTTPS reports whether the request reached the user over TLS. X-Forwarded-Proto is only
// believed from a configured proxy.
func (m *MiddlewareManager) IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if m.isTrustedProxy(r) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return false
}

// TrackedLimiters reports how many rate limit buckets are currently held.
func (m *MiddlewareManager) TrackedLimiters() int {
	m.rateLimitersMutex.Lock()
	defer m.rateLimitersMutex.Unlock()
	return len(m.rateLimiters)
}

// refilled reports whether the bucket is back to full, which makes it indistinguishable
// from one that never existed: dropping it loses nothing.
func (l *RateLimiter) refilled(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tokens+now.Sub(l.lastRefill).Seconds()*l.refillRate >= l.maxTokens
}

// sweepLimiters drops buckets idle for a minute that have refilled. A bucket still
// owed tokens is live state, however long idle: dropping it hands its owner a fresh
// allowance (a 5-per-hour bucket refills one token every 12 minutes). Every limiter
// refills, so each bucket goes within its refill time, and maxLimiters bounds the map.
func (m *MiddlewareManager) sweepLimiters() {
	now := m.now()
	if m.shared {
		if n, err := m.store.SweepRateLimits(now); err != nil {
			log.Printf("rate limit: sweep failed: %v", err)
		} else {
			m.sharedFull.Store(n >= m.maxLimiters)
		}
	}
	m.rateLimitersMutex.Lock()
	defer m.rateLimitersMutex.Unlock()
	for key, limiter := range m.rateLimiters {
		limiter.mu.Lock()
		idle := now.Sub(limiter.lastRefill)
		limiter.mu.Unlock()
		if idle > time.Minute && limiter.refilled(now) {
			delete(m.rateLimiters, key)
		}
	}
}

// sweepLimitersEvery runs sweepLimiters until ctx ends, off the request path.
func (m *MiddlewareManager) sweepLimitersEvery(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sweepLimiters()
			if m.shared {
				m.reloadExemptNetworks(false) // another replica may have changed the list
			}
		}
	}
}

// evictRefilledLocked frees one slot by dropping a refilled bucket from a bounded sample
// (map iteration starts at a random entry). The caller holds rateLimitersMutex.
func (m *MiddlewareManager) evictRefilledLocked(now time.Time) bool {
	probed := 0
	for key, limiter := range m.rateLimiters {
		if limiter.refilled(now) {
			delete(m.rateLimiters, key)
			return true
		}
		if probed++; probed >= limiterEvictionProbe {
			break
		}
	}
	return false
}

// SecurityHeaders applies security and CSP headers.
func (m *MiddlewareManager) SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/oauth/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		// Content Security Policy allowing local assets, local fonts, and inline styles for UI
		// Custom launcher favicons load directly in the browser. Keeping this to HTTPS images
		// avoids making the server an SSRF proxy or permitting active external content.
		csp := "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';"
		w.Header().Set("Content-Security-Policy", csp)
		// Pages that handle keys must not run a script whose bytes differ from its index.html
		// integrity hash (Vite SRI); until KyVerify this limits a tampered bundle, it does not detect one.
		w.Header().Set("Integrity-Policy", "blocked-destinations=(script)")

		next.ServeHTTP(w, r)
	})
}

// RateLimit limits requests per IP and action bucket.
func (m *MiddlewareManager) RateLimit(bucket string, maxTokens, refillRate float64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !m.allowRateLimit(bucket+":"+m.rateLimitIP(r), maxTokens, refillRate) {
				http.Error(w, `{"error":"rate_limit_exceeded","error_description":"Too many requests"}`, http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

const (
	preAuthIPv6Burst  = 60
	preAuthIPv6Refill = 2
)

func (m *MiddlewareManager) preAuthIPv6Budget(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if addr, err := netip.ParseAddr(m.ClientIP(r)); err == nil && addr.Unmap().Is6() {
			prefix, _ := addr.Unmap().Prefix(48)
			// The /48's first address is its own /64, so its bucket token names the /48.
			if !m.allowRateLimit("preauth_ipv6:"+m.limiterKey(prefix.Addr().String()), preAuthIPv6Burst, preAuthIPv6Refill) {
				http.Error(w, `{"error":"rate_limit_exceeded","error_description":"Too many requests"}`, http.StatusTooManyRequests)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Protocol endpoints can reuse the same bounded limiter and send their own error.
// With shared set the request must also fit the database bucket all replicas spend from;
// the in-memory bucket still goes first, so a flood is refused without a query.
func (m *MiddlewareManager) allowRateLimit(key string, maxTokens, refillRate float64) bool {
	now := m.now()
	if !m.allowLocal(key, maxTokens, refillRate, now) {
		return false
	}
	if !m.shared {
		return true
	}
	// At the cap no bucket is added, as in memory: live buckets are never evicted, and a
	// newcomer spends from the overflow bucket. A database that cannot answer refuses the
	// request rather than waving it through.
	ok, err := m.store.AllowRate(key, maxTokens, refillRate, now, !m.sharedFull.Load())
	if errors.Is(err, store.ErrNoBucket) {
		ok, err = false, nil
		if ov, shared := overflowKey(key); shared {
			ok, err = m.store.AllowRate(ov, maxTokens*overflowScale, refillRate*overflowScale, now, true)
		}
	}
	if err != nil {
		log.Printf("rate limit: refusing, the shared limiter is unavailable: %v", err)
	}
	return ok
}

// peekRateLimit reports whether allowRateLimit would admit one more request, spending
// nothing. A shared limiter that cannot answer reads as spent.
func (m *MiddlewareManager) peekRateLimit(key string, maxTokens, refillRate float64) bool {
	if !m.peekLocal(key, maxTokens, refillRate) {
		return false
	}
	if !m.shared {
		return true
	}
	ok, err := m.store.PeekRate(key, maxTokens, refillRate, m.now())
	if err != nil {
		log.Printf("rate limit: the shared limiter is unavailable, reading it as spent: %v", err)
	}
	return ok
}

// peekLocal reports whether the in-memory bucket would admit one more request, spending
// nothing: a caller that spends only on failure checks it first.
func (m *MiddlewareManager) peekLocal(key string, maxTokens, refillRate float64) bool {
	m.rateLimitersMutex.Lock()
	limiter, exists := m.rateLimiters[key]
	m.rateLimitersMutex.Unlock()
	if !exists {
		return true
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	return min(limiter.tokens+m.now().Sub(limiter.lastRefill).Seconds()*limiter.refillRate, maxTokens) >= 1
}

func (m *MiddlewareManager) allowLocal(key string, maxTokens, refillRate float64, now time.Time) bool {
	m.rateLimitersMutex.Lock()
	limiter, exists := m.rateLimiters[key]
	if !exists {
		// Keep live buckets at capacity: evicting them would reset an attacker's allowance.
		if ov, shared := overflowKey(key); !strings.HasSuffix(key, ":overflow") && len(m.rateLimiters) >= m.maxLimiters && !m.evictRefilledLocked(now) {
			m.rateLimitersMutex.Unlock()
			return shared && m.allowLocal(ov, maxTokens*overflowScale, refillRate*overflowScale, now)
		}
		limiter = &RateLimiter{tokens: maxTokens, maxTokens: maxTokens, refillRate: refillRate, lastRefill: now}
		m.rateLimiters[key] = limiter
	}
	m.rateLimitersMutex.Unlock()
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.tokens += now.Sub(limiter.lastRefill).Seconds() * limiter.refillRate
	if limiter.tokens > limiter.maxTokens {
		limiter.tokens = limiter.maxTokens
	}
	limiter.lastRefill = now
	if limiter.tokens < 1 {
		return false
	}
	limiter.tokens--
	return true
}

// authenticate resolves the session cookie to a live session and active user, or returns
// nil. This is the single definition of "logged in"; RequireAuth and OptionalAuth both
// use it so no endpoint can accidentally apply a weaker rule.
// authenticate resolves the session cookie. err is a lookup that failed, which is not the
// same as no session: the caller answers 503 rather than sending a signed-in user to sign in.
func (m *MiddlewareManager) authenticate(r *http.Request) (*store.User, *store.Session, *store.EnrollmentStatus, error) {
	cookie, err := r.Cookie("kyidentity_session")
	if err != nil || cookie.Value == "" {
		return nil, nil, nil, nil
	}

	// One read: the session (filtered on its lifetimes, so an expired one is never
	// returned), its user and its enrollment status.
	idle := m.store.SessionLimits().IdleTTL()
	sess, user, enrollment, err := m.store.SessionSubject(crypto.HashSHA256(cookie.Value), idle)
	if err != nil || user == nil || user.Status != "active" {
		return nil, nil, nil, err
	}

	// One write per twentieth of the idle limit, not per request: a session ends at most
	// 5% of its idle limit early.
	if time.Since(sess.LastActiveAt) >= idle/20 {
		if err := m.store.TouchSession(sess.ID); err != nil {
			log.Printf("session touch failed: %v", err)
		}
	}
	return user, sess, enrollment, nil
}

func writeSessionUnavailable(w http.ResponseWriter, err error) {
	log.Printf("session lookup failed: %v", err)
	w.Header().Set("Cache-Control", "no-store")
	writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "The session could not be checked; try again shortly.")
}

// withIdentity also binds the request's OrgStore to the signed-in user's org: the org
// comes from the principal, never from the request.
func (m *MiddlewareManager) withIdentity(r *http.Request, user *store.User, sess *store.Session) *http.Request {
	ctx := context.WithValue(r.Context(), userContextKey, user)
	ctx = context.WithValue(ctx, sessionContextKey, sess)
	ctx = context.WithValue(ctx, orgContextKey, m.store.Org(user.Org()))
	return r.WithContext(ctx)
}

// RequireAuth rejects the request unless it carries a live session.
func (m *MiddlewareManager) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, sess, enrollment, err := m.authenticate(r)
		if err != nil {
			writeSessionUnavailable(w, err)
			return
		}
		if user == nil {
			http.Error(w, `{"error":"unauthorized","error_description":"Authentication required"}`, http.StatusUnauthorized)
			return
		}
		if enrollment == nil { // every user has a requirement row
			stepUpInternalError(w)
			return
		}
		status := *enrollment
		if user.PasswordChangeRequired && !passwordChangeRouteAllowed(r.Method, r.URL.Path) {
			writePasswordChangeRequired(w)
			return
		}
		// A password the account must replace, or a factor it must enroll, comes first, or no
		// code is ever issued; the gates below still hold those sessions to their own routes.
		if status.ExportOnly && !exportRouteAllowed(r.Method, r.Pattern) &&
			!(user.PasswordChangeRequired && passwordChangeRouteAllowed(r.Method, r.URL.Path)) &&
			!(status.Restricted && enrollmentRouteAllowed(r.Method, r.URL.Path)) {
			why := "This organisation is being deleted. You can only export your data and sign out."
			if status.PaymentPaused {
				why = "This organisation's plan is paused because of an open payment. You can only export your data and sign out."
			}
			writeAPIError(w, http.StatusForbidden, "export_only", why)
			return
		}
		if status.Restricted && !enrollmentRouteAllowed(r.Method, r.URL.Path) {
			http.Error(w, `{"error":"enrollment_required","error_description":"Complete MFA enrollment and sign in again to continue."}`, 403)
			return
		}
		r = m.withIdentity(r, user, sess)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), enrollmentContextKey, status)))
	})
}

// OptionalAuth attaches the identity when one is present and proceeds either way. Used by
// /oauth/authorize, which redirects anonymous callers to the login UI.
func (m *MiddlewareManager) OptionalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, sess, enrollment, err := m.authenticate(r)
		if err != nil {
			writeSessionUnavailable(w, err)
			return
		}
		if user != nil {
			r = m.withIdentity(r, user, sess)
			if enrollment != nil {
				r = r.WithContext(context.WithValue(r.Context(), enrollmentContextKey, *enrollment))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// CSRFValidate enforces double-submit CSRF protection for non-GET/HEAD/OPTIONS methods.
func (m *MiddlewareManager) CSRFValidate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		// Bypass CSRF for public native push response, system registration, and OAuth token endpoints
		path := r.URL.Path
		if strings.HasPrefix(path, "/scim/v2/") || strings.HasPrefix(path, "/hr/v1/") || strings.HasPrefix(path, "/api/ad-agent/v1/") || // Bearer-only machine boundaries; cookies are never read there.
			path == "/api/systems/register" ||
			strings.HasPrefix(path, "/api/v1/drive/") || // Bearer token plus device signature; cookies are never read there.
			(path == "/api/suite/storage" || path == purgeOrderPath || path == nameCheckPath || strings.HasPrefix(path, "/api/suite/v1/org-domains/")) || // HTTP Basic client credentials only; cookies are never read there.
			path == "/api/notifications/native/register" ||
			(strings.HasPrefix(path, "/api/notifications/native/devices/") && (strings.HasSuffix(path, "/push-token") || strings.HasSuffix(path, "/revoke"))) || // Signed by the device key; cookies are never read there.
			path == "/api/mfa/push/respond" ||
			strings.HasPrefix(path, "/api/onboarding/") || // guidedHandler.setup checks Origin and a token bound to the setup cookie.
			path == "/oauth/token" ||
			path == "/oauth/device_authorization" || // Public-client machine request; no cookie is read.
			path == "/oauth/revoke" ||
			path == "/oauth/logout" { // Its same-site confirmation form carries the session-bound token in a `confirm` field, checked by EndSession; a cross-site POST has no session cookie and is bounced to a GET.
			next.ServeHTTP(w, r)
			return
		}

		csrfCookie, err := r.Cookie("kyidentity_csrf")
		if err != nil || csrfCookie.Value == "" {
			http.Error(w, `{"error":"invalid_csrf","error_description":"CSRF cookie missing"}`, http.StatusForbidden)
			return
		}

		csrfHeader := r.Header.Get("X-CSRF-Token")
		if csrfHeader == "" {
			csrfHeader = r.FormValue("csrf_token")
		}

		if subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(csrfHeader)) != 1 {
			http.Error(w, `{"error":"invalid_csrf","error_description":"CSRF token mismatch"}`, http.StatusForbidden)
			return
		}

		// Matching cookie and header alone proves only that the caller could set both,
		// which any sibling subdomain or network attacker able to write a cookie for this
		// domain can do. For a request that carries a session, the token must also be one
		// this server issued to that session.
		if sessionCookie, err := r.Cookie("kyidentity_session"); err == nil && sessionCookie.Value != "" {
			if !m.csrfTokenMatchesSession(sessionCookie.Value, csrfCookie.Value) {
				http.Error(w, `{"error":"invalid_csrf","error_description":"CSRF token was not issued for this session"}`, http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// IssueCSRFToken mints a CSRF token bound to a session. The token is the session-scoped
// HMAC itself, so validation needs no server-side storage and cannot be satisfied by a
// value the caller invented.
func (m *MiddlewareManager) IssueCSRFToken(sessionToken string) string {
	if sessionToken == "" {
		// Pre-login (the sign-in POST itself) there is no session to bind to. The token
		// still blocks a blind cross-site POST, which is all it can do at this point.
		random, err := crypto.GenerateRandomHex(32)
		if err != nil {
			return ""
		}
		return "u." + random
	}
	return "s." + crypto.SignHMACSHA256(m.csrfKey, []byte(crypto.HashSHA256(sessionToken)))
}

// csrfTokenMatchesSession reports whether a token was issued for this session.
func (m *MiddlewareManager) csrfTokenMatchesSession(sessionToken, csrfToken string) bool {
	expected := m.IssueCSRFToken(sessionToken)
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(csrfToken)) == 1
}

// GetUserFromContext retrieves authenticated user from context.
func GetUserFromContext(ctx context.Context) *store.User {
	if u, ok := ctx.Value(userContextKey).(*store.User); ok {
		return u
	}
	return nil
}

// orgStore is the store bound to the signed-in user's org. Only routes behind RequireAuth
// or a signed-in OptionalAuth have one; anything else is a programming error.
func orgStore(r *http.Request) *store.OrgStore {
	o, ok := r.Context().Value(orgContextKey).(*store.OrgStore)
	if !ok {
		panic("api: no OrgStore on an unauthenticated request")
	}
	return o
}

// orgUser resolves a user ID from the request in the caller's org. Another org's user
// answers user_not_found, exactly as a missing one does.
func orgUser(w http.ResponseWriter, r *http.Request, id string) (*store.User, bool) {
	u, err := orgStore(r).GetUserByID(id)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return nil, false
	}
	if u == nil {
		http.Error(w, `{"error":"user_not_found"}`, http.StatusNotFound)
		return nil, false
	}
	return u, true
}

// GetSessionFromContext retrieves active session from context.
// enrollmentFromContext is the session's enrollment status RequireAuth read for this request.
func enrollmentFromContext(ctx context.Context) (store.EnrollmentStatus, bool) {
	st, ok := ctx.Value(enrollmentContextKey).(store.EnrollmentStatus)
	return st, ok
}

func GetSessionFromContext(ctx context.Context) *store.Session {
	if s, ok := ctx.Value(sessionContextKey).(*store.Session); ok {
		return s
	}
	return nil
}
