package auth

// Proof of work in front of the expensive and abusable public routes. Ported from
// ky_server_base internal/auth/pow.go (GeneratePoWChallenge, CheckPoWSolution, PoWSpent):
// the same SHA-256 puzzle (find the number n in [0, maxnumber] with
// SHA-256(salt || decimal n) == challenge) and the same browser solver, with these changes:
//   - the HMAC key is derived for this purpose alone, not the session secret;
//   - the signature also binds the route (purpose) and, where the route names one, the
//     account, so a solution buys one attempt at one route for one account;
//   - challenges live two minutes, not five;
//   - spent salts are recorded in the shared database on every backend, so a solution is
//     single-use across replicas (the source kept a per-process map on SQLite);
//   - the work and signature comparisons are constant time;
//   - the server picks the size per challenge from current pressure (Difficulty).

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PoWTTL is how long a challenge stays solvable.
const PoWTTL = 2 * time.Minute

// The routes a solution can be bound to. A purpose with an account field binds the account too.
var PoWPurposes = []string{"login", "activate", "reset", "forgot", "recovery", "activation_resend", "termination", "hosted_signup"}

// Mail-sending and sign-up routes: their global rate also raises the difficulty.
var powRatePurposes = map[string]bool{"forgot": true, "activation_resend": true, "termination": true, "hosted_signup": true, "activate": true}

// The reasons a proof is refused, and so the failure metric's labels.
var powFailures = []string{"missing", "malformed", "purpose", "signature", "expired", "work", "stale", "replayed"}

// PoWChallenge is what a client solves. Salt doubles as the single-use ID.
type PoWChallenge struct {
	Algorithm string `json:"algorithm"`
	Purpose   string `json:"purpose"`
	Salt      string `json:"salt"`
	Challenge string `json:"challenge"`
	MaxNumber int    `json:"maxnumber"`
	ExpiresAt int64  `json:"expires_at"`
	Signature string `json:"signature"`
	// Busy and ExpiresIn (seconds) are display hints, outside the signature: the page shows a
	// visible check while busy, and fetches a fresh challenge before this one expires.
	Busy      bool `json:"busy,omitempty"`
	ExpiresIn int  `json:"expires_in,omitempty"`
}

// PoWSolution is a challenge plus its answer, sent base64url JSON in the KyIdentity-PoW header.
type PoWSolution struct {
	PoWChallenge
	Number int `json:"number"`
}

// PoWError is a refused proof; Reason is one of powFailures.
type PoWError struct{ Reason string }

func (e *PoWError) Error() string { return "proof of work refused: " + e.Reason }

// ErrPoWUnavailable means the spent-challenge store failed; nothing was decided.
var ErrPoWUnavailable = errors.New("proof of work: spent-challenge store unavailable")

// PoWSpender records a salt as spent until expiry and reports false if it already was.
type PoWSpender func(ctx context.Context, salt string, until time.Time) (bool, error)

// PoW issues and checks challenges and keeps the pressure signals and metrics of this replica.
type PoW struct {
	key                 []byte
	base, ceiling, busy int
	spend               PoWSpender
	now                 func() time.Time
	load                func() (inUse, waiting, slots int)

	mu       sync.Mutex
	meters   map[string]*powMeter
	shared   map[string]float64
	overflow bool

	issued, issuedWork, solved map[string]*atomic.Int64
	failed                     map[string]*atomic.Int64 // purpose|reason

	spray powSpray

	// ceilingFor, when set, names a purpose and account whose puzzle is at the ceiling for a
	// reason the caller keeps (a spent shared window on that name). It must answer alike for
	// names with and without an account.
	ceilingFor func(purpose, account string) bool
}

// SetCeilingFor installs ceilingFor; call it before serving.
func (p *PoW) SetCeilingFor(f func(purpose, account string) bool) { p.ceilingFor = f }

// Ceiling is the largest puzzle this PoW issues.
func (p *PoW) Ceiling() int { return p.ceiling }

// PoWSolvedMax is the puzzle size a solution token carries, or 0 if it does not decode. It
// checks nothing: call it only on a token Verify accepted.
func PoWSolvedMax(token string) int {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(token, "="))
	if err != nil {
		return 0
	}
	var s PoWSolution
	if json.Unmarshal(raw, &s) != nil {
		return 0
	}
	return s.MaxNumber
}

// NewPoW takes a key used for nothing else, the puzzle bounds, the size from which a challenge
// is marked busy, and the shared spent store.
func NewPoW(key []byte, base, ceiling, busy int, spend PoWSpender) *PoW {
	p := &PoW{key: key, base: base, ceiling: ceiling, busy: busy, spend: spend, now: time.Now, load: ArgonLoad,
		meters: map[string]*powMeter{}, issued: map[string]*atomic.Int64{}, issuedWork: map[string]*atomic.Int64{},
		solved: map[string]*atomic.Int64{}, failed: map[string]*atomic.Int64{}}
	for _, purpose := range PoWPurposes {
		p.issued[purpose], p.issuedWork[purpose], p.solved[purpose] = new(atomic.Int64), new(atomic.Int64), new(atomic.Int64)
		for _, r := range powFailures {
			p.failed[purpose+"|"+r] = new(atomic.Int64)
		}
	}
	return p
}

// ValidPoWPurpose reports whether purpose names a protected route.
func ValidPoWPurpose(purpose string) bool {
	for _, p := range PoWPurposes {
		if p == purpose {
			return true
		}
	}
	return false
}

// Issue makes a challenge for purpose (and account, when the route names one) from addr,
// the client's rate-limit key, sized by Difficulty.
func (p *PoW) Issue(purpose, account, addr string) (*PoWChallenge, error) {
	if !ValidPoWPurpose(purpose) {
		return nil, fmt.Errorf("unknown proof-of-work purpose %q", purpose)
	}
	max := p.Difficulty(purpose, account, addr)
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)+1))
	if err != nil {
		return nil, err
	}
	c := &PoWChallenge{Algorithm: "SHA-256", Purpose: purpose, Salt: hex.EncodeToString(salt), MaxNumber: max,
		ExpiresAt: p.now().Add(PoWTTL).Unix(), Busy: max >= p.busy, ExpiresIn: int(PoWTTL / time.Second)}
	c.Challenge = powHash(c.Salt, int(n.Int64()))
	c.Signature = p.sign(c, account)
	p.issued[purpose].Add(1)
	p.issuedWork[purpose].Add(int64(max))
	return c, nil
}

// Verify checks a solution for purpose and account, sent from addr (the client's rate-limit
// key), and spends it. A *PoWError is a refused proof; ErrPoWUnavailable is a store failure.
// Neither is a failed sign-in.
func (p *PoW) Verify(ctx context.Context, token, purpose, account, addr string) error {
	err := p.verify(ctx, token, purpose, account, addr)
	var pe *PoWError
	switch {
	case err == nil:
		p.solved[purpose].Add(1)
		if powRatePurposes[purpose] {
			p.add("rate:"+purpose, 1)
		}
	case errors.As(err, &pe):
		p.failed[purpose+"|"+pe.Reason].Add(1)
	}
	return err
}

func (p *PoW) verify(ctx context.Context, token, purpose, account, addr string) error {
	if token == "" {
		return &PoWError{"missing"}
	}
	if len(token) > 1024 {
		return &PoWError{"malformed"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(token, "="))
	if err != nil {
		return &PoWError{"malformed"}
	}
	var s PoWSolution
	if json.Unmarshal(raw, &s) != nil || s.Algorithm != "SHA-256" || !lowerHex(s.Salt, 32) || !lowerHex(s.Challenge, 64) ||
		!lowerHex(s.Signature, 64) || s.MaxNumber < 1 || s.Number < 0 || s.Number > s.MaxNumber {
		return &PoWError{"malformed"}
	}
	if s.Purpose != purpose {
		return &PoWError{"purpose"}
	}
	if !hmac.Equal([]byte(s.Signature), []byte(p.sign(&s.PoWChallenge, account))) {
		return &PoWError{"signature"}
	}
	expires := time.Unix(s.ExpiresAt, 0)
	if !p.now().Before(expires) {
		return &PoWError{"expired"}
	}
	if subtle.ConstantTimeCompare([]byte(powHash(s.Salt, s.Number)), []byte(s.Challenge)) != 1 {
		return &PoWError{"work"}
	}
	// Priced now, not only when issued: cheap challenges stockpiled while the server was
	// quiet buy nothing once pressure or failures have raised the price more than one step.
	// The client fetches a fresh one (the page does so on its own, once).
	if s.MaxNumber < p.Difficulty(purpose, account, addr)/2 {
		return &PoWError{"stale"}
	}
	fresh, err := p.spend(ctx, s.Salt, expires)
	if err != nil {
		return ErrPoWUnavailable
	}
	if !fresh {
		return &PoWError{"replayed"}
	}
	return nil
}

// sign is the challenge's MAC. Every field is fixed-format (hex, digits or a known purpose)
// or hashed, so the newline-joined message is unambiguous.
func (p *PoW) sign(c *PoWChallenge, account string) string {
	m := hmac.New(sha256.New, p.key)
	fmt.Fprintf(m, "kyidentity-pow/1\n%s\n%s\n%s\n%s\n%d\n%d", c.Purpose, PoWAccountBinding(account), c.Salt, c.Challenge, c.MaxNumber, c.ExpiresAt)
	return hex.EncodeToString(m.Sum(nil))
}

// PoWAccountBinding is the account as the challenge binds it: case and outer space ignored,
// hashed so the meter keys and the MAC input stay fixed-size. "" binds no account.
func PoWAccountBinding(account string) string {
	a := strings.ToLower(strings.TrimSpace(account))
	if a == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("kyidentity-pow-account\n" + a))
	return hex.EncodeToString(sum[:16])
}

func powHash(salt string, n int) string {
	sum := sha256.Sum256([]byte(salt + strconv.Itoa(n)))
	return hex.EncodeToString(sum[:])
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Difficulty is the puzzle size for a new challenge: the base, doubled once for each sign of
// pressure, never above the ceiling. OPAQUE outcomes are shared; Argon2 load, other
// route failures, and the rate of mail and signup stay local.
func (p *PoW) Difficulty(purpose, account, addr string) int {
	steps := 0
	inUse, waiting, slots := p.load()
	if slots > 0 {
		load := float64(inUse+waiting) / float64(slots)
		steps += btoi(load >= 0.5) + btoi(load >= 1) + btoi(waiting >= slots)
	}
	addressScore, accountScore, overflow := p.loginPressure(account, addr)
	if addr != "" {
		steps += powLevel(addressScore+p.value("addr:"+addr), 5)
	}
	if b := PoWAccountBinding(account); b != "" {
		steps += powLevel(accountScore+p.value("acct:"+b), 5)
	}
	// An account guessed at from many addresses gets the most expensive puzzle. The score
	// is keyed on the name, so unknown names reach it too and it tells no account apart.
	if purpose == "login" && (overflow || accountScore >= AccountAttackScore) {
		return p.ceiling
	}
	if account != "" && p.ceilingFor != nil && p.ceilingFor(purpose, account) {
		return p.ceiling
	}
	if powRatePurposes[purpose] {
		steps += powLevel(p.value("rate:"+purpose), 60)
	}
	d := p.base
	for ; steps > 0 && d < p.ceiling; steps-- {
		d *= 2
	}
	if purpose == "login" && p.sprayed(account) {
		d = max(d, p.busy)
	}
	return min(d, p.ceiling)
}

// AccountAttackScore is the shared failure score for one name (roughly the failures of the
// last seven minutes) at which its sign-in puzzle goes straight to the ceiling: about the
// pace of store.AccountWideFailures in a lockout window.
const AccountAttackScore = 20

// powLevel is 0 below first, then one more per fourfold: first, 4*first, 16*first, at most 3.
func powLevel(v, first float64) int {
	n := 0
	for t := first; v >= t && n < 3; t *= 4 {
		n++
	}
	return n
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RecordFailure counts a failed attempt (wrong password, dead link, wrong recovery code)
// that carried a valid proof, against the address and, when named, the account.
func (p *PoW) RecordFailure(account, addr string) {
	if addr != "" {
		p.add("addr:"+addr, 1)
	}
	if b := PoWAccountBinding(account); b != "" {
		p.add("acct:"+b, 1)
	}
}

// Meters decay with a five-minute half-life, so a value is roughly the events of the last
// seven minutes. At maxPoWMeters keys a new key counts under powOverflow, which every
// unknown key then reads too: a flood of fresh addresses raises the price for all of them.
const (
	powHalfLife  = 5 * time.Minute
	maxPoWMeters = 50_000
	powOverflow  = "overflow"
)

type powMeter struct {
	v float64
	t time.Time
}

func (m *powMeter) at(now time.Time) float64 {
	return m.v * math.Exp2(-now.Sub(m.t).Seconds()/powHalfLife.Seconds())
}

func (p *PoW) add(key string, n float64) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.meters[key]
	if m == nil {
		if len(p.meters) >= maxPoWMeters {
			key = powOverflow
			if m = p.meters[key]; m == nil {
				m = &powMeter{t: now}
				p.meters[key] = m
			}
		} else {
			m = &powMeter{t: now}
			p.meters[key] = m
		}
	}
	m.v, m.t = max(m.at(now)+n, 0), now
}

// LoginPressureWindow keeps six half-lives of shared OPAQUE failure history.
const LoginPressureWindow = 6 * powHalfLife

func FailureWeight(age time.Duration) float64 {
	return math.Exp2(-max(0, age.Seconds()) / powHalfLife.Seconds())
}

// UpdateLoginPressure replaces the previous snapshot. Scores use separate namespaces
// for hashed names and network addresses, so neither can impersonate the other.
func (p *PoW) UpdateLoginPressure(accounts, addresses map[string]float64, overflow bool) {
	scores := make(map[string]float64, len(accounts)+len(addresses))
	for k, v := range accounts {
		scores["name:"+k] = v
	}
	for k, v := range addresses {
		scores["addr:"+k] = v
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shared, p.overflow = scores, overflow
}

func (p *PoW) loginPressure(account, addr string) (float64, float64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.shared) == 0 {
		return 0, 0, p.overflow
	}
	var accountScore float64
	if account != "" {
		hash, _ := p.SprayName(account)
		accountScore = p.shared["name:"+hash]
	}
	return p.shared["addr:"+p.AddressPressureKey(addr)], accountScore, p.overflow
}

func (p *PoW) value(key string) float64 {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if m := p.meters[key]; m != nil {
		return m.at(now)
	}
	if o := p.meters[powOverflow]; o != nil && !strings.HasPrefix(key, "rate:") {
		return o.at(now)
	}
	return 0
}

// Sweep drops meters that have decayed below a tenth of an event.
func (p *PoW) Sweep() {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, m := range p.meters {
		if m.at(now) < 0.1 {
			delete(p.meters, k)
		}
	}
}

// WriteMetrics writes the Prometheus text lines for issued challenges and their total size,
// solves and refusals by reason ("expired" is the expiry count).
func (p *PoW) WriteMetrics(w io.Writer) {
	for _, purpose := range PoWPurposes {
		fmt.Fprintf(w, "kyidentity_pow_issued_total{purpose=%q} %d\n", purpose, p.issued[purpose].Load())
		fmt.Fprintf(w, "kyidentity_pow_issued_difficulty_total{purpose=%q} %d\n", purpose, p.issuedWork[purpose].Load())
		fmt.Fprintf(w, "kyidentity_pow_solved_total{purpose=%q} %d\n", purpose, p.solved[purpose].Load())
		for _, r := range powFailures {
			fmt.Fprintf(w, "kyidentity_pow_failed_total{purpose=%q,reason=%q} %d\n", purpose, r, p.failed[purpose+"|"+r].Load())
		}
	}
	fmt.Fprintf(w, "kyidentity_pow_base %d\nkyidentity_pow_ceiling %d\nkyidentity_pow_busy %d\n", p.base, p.ceiling, p.busy)
	p.writeSprayMetrics(w)
}

// SetClock replaces the clock, for tests that need a challenge to expire.
func (p *PoW) SetClock(now func() time.Time) { p.now = now }
