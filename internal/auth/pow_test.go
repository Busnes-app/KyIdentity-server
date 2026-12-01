package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// memSpent is a spent set for unit tests; the server uses Store.SpendPoW.
func memSpent() PoWSpender {
	var mu sync.Mutex
	seen := map[string]bool{}
	return func(_ context.Context, salt string, _ time.Time) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if seen[salt] {
			return false, nil
		}
		seen[salt] = true
		return true, nil
	}
}

func newTestPoW() *PoW {
	p := NewPoW([]byte("unit-test-pow-key-unit-test-pow!"), 500, 4000, 2000, memSpent())
	p.load = func() (int, int, int) { return 0, 0, 8 }
	start := time.Now()
	p.now = func() time.Time { return start }
	return p
}

// SolvePoWForTest brute-forces a challenge into a header token.
func SolvePoWForTest(t testing.TB, c *PoWChallenge) string {
	t.Helper()
	for n := 0; n <= c.MaxNumber; n++ {
		if powHash(c.Salt, n) == c.Challenge {
			return EncodePoWSolution(t, PoWSolution{PoWChallenge: *c, Number: n})
		}
	}
	t.Fatal("challenge has no solution")
	return ""
}

func EncodePoWSolution(t testing.TB, s PoWSolution) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func reason(err error) string {
	var pe *PoWError
	if errors.As(err, &pe) {
		return pe.Reason
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestPoWSolutionIsSingleUse(t *testing.T) {
	p := newTestPoW()
	c, err := p.Issue("login", "Alice", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	tok := SolvePoWForTest(t, c)
	if err := p.Verify(context.Background(), tok, "login", " alice ", "192.0.2.1"); err != nil {
		t.Fatalf("a fresh solution for the same account (case and space aside) was refused: %v", err)
	}
	if got := reason(p.Verify(context.Background(), tok, "login", "alice", "192.0.2.1")); got != "replayed" {
		t.Fatalf("second use: %q, want replayed", got)
	}
}

func TestPoWRefusals(t *testing.T) {
	p := newTestPoW()
	ctx := context.Background()
	issue := func(purpose, account string) *PoWChallenge {
		c, err := p.Issue(purpose, account, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	solution := func(c *PoWChallenge) PoWSolution {
		for n := 0; n <= c.MaxNumber; n++ {
			if powHash(c.Salt, n) == c.Challenge {
				return PoWSolution{PoWChallenge: *c, Number: n}
			}
		}
		t.Fatal("no solution")
		return PoWSolution{}
	}

	if got := reason(p.Verify(ctx, "", "login", "alice", "192.0.2.1")); got != "missing" {
		t.Errorf("no proof: %q", got)
	}
	if got := reason(p.Verify(ctx, "not base64!", "login", "alice", "192.0.2.1")); got != "malformed" {
		t.Errorf("garbage: %q", got)
	}
	// Bound to the route: a reset-request proof does not buy a password guess.
	if got := reason(p.Verify(ctx, SolvePoWForTest(t, issue("forgot", "alice")), "login", "alice", "192.0.2.1")); got != "purpose" {
		t.Errorf("wrong purpose: %q", got)
	}
	// Relabelling the purpose breaks the signature.
	s := solution(issue("forgot", "alice"))
	s.Purpose = "login"
	if got := reason(p.Verify(ctx, EncodePoWSolution(t, s), "login", "alice", "192.0.2.1")); got != "signature" {
		t.Errorf("relabelled purpose: %q", got)
	}
	// Bound to the account: a cheap challenge for a decoy cannot be spent on the target.
	if got := reason(p.Verify(ctx, SolvePoWForTest(t, issue("login", "decoy")), "login", "alice", "192.0.2.1")); got != "signature" {
		t.Errorf("other account: %q", got)
	}
	// Bound to its difficulty: any other size is a forgery.
	s = solution(issue("login", "alice"))
	s.MaxNumber++
	if got := reason(p.Verify(ctx, EncodePoWSolution(t, s), "login", "alice", "192.0.2.1")); got != "signature" {
		t.Errorf("changed difficulty: %q", got)
	}
	// Signed with another key.
	other := NewPoW([]byte("another-install-another-pow-key!"), 500, 4000, 2000, memSpent())
	other.load = p.load
	oc, _ := other.Issue("login", "alice", "192.0.2.1")
	if got := reason(p.Verify(ctx, SolvePoWForTest(t, oc), "login", "alice", "192.0.2.1")); got != "signature" {
		t.Errorf("foreign key: %q", got)
	}
	// A wrong answer under a genuine signature.
	s = solution(issue("login", "alice"))
	s.Number = (s.Number + 1) % (s.MaxNumber + 1)
	if got := reason(p.Verify(ctx, EncodePoWSolution(t, s), "login", "alice", "192.0.2.1")); got != "work" {
		t.Errorf("wrong answer: %q", got)
	}
	// Expired: solvable for PoWTTL only.
	tok := SolvePoWForTest(t, issue("login", "alice"))
	start := p.now()
	p.now = func() time.Time { return start.Add(PoWTTL) }
	if got := reason(p.Verify(ctx, tok, "login", "alice", "192.0.2.1")); got != "expired" {
		t.Errorf("expired: %q", got)
	}
	p.now = func() time.Time { return start }

	// Every refusal is counted under its reason, none as a solve.
	var b strings.Builder
	p.WriteMetrics(&b)
	for _, want := range []string{
		`kyidentity_pow_failed_total{purpose="login",reason="expired"} 1`,
		`kyidentity_pow_failed_total{purpose="login",reason="signature"} 4`,
		`kyidentity_pow_failed_total{purpose="login",reason="purpose"} 1`,
		`kyidentity_pow_solved_total{purpose="login"} 0`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, b.String())
		}
	}
}

func TestPoWSpentStoreFailureIsNotARefusal(t *testing.T) {
	p := newTestPoW()
	p.spend = func(context.Context, string, time.Time) (bool, error) { return false, errors.New("database down") }
	c, _ := p.Issue("login", "alice", "192.0.2.1")
	if err := p.Verify(context.Background(), SolvePoWForTest(t, c), "login", "alice", "192.0.2.1"); !errors.Is(err, ErrPoWUnavailable) {
		t.Fatalf("store failure: %v", err)
	}
}

// The size rises with Argon2 slot pressure, failures from the address and against the
// account, and the rate of mail sends, and never passes the ceiling.
func TestPoWDifficultyRisesUnderPressureAndStaysCapped(t *testing.T) {
	p := NewPoW([]byte("unit-test-pow-key-unit-test-pow!"), 1000, 64_000, 8000, memSpent())
	inUse, waiting := 0, 0
	p.load = func() (int, int, int) { return inUse, waiting, 8 }
	start := time.Now()
	p.now = func() time.Time { return start } // no decay between the counts and the reads
	d := func() int { return p.Difficulty("login", "alice", "192.0.2.1") }

	if got := d(); got != 1000 {
		t.Fatalf("idle: %d, want the base", got)
	}
	inUse = 4
	if got := d(); got != 2000 {
		t.Fatalf("half the slots busy: %d", got)
	}
	inUse, waiting = 8, 8
	if got := d(); got != 8000 {
		t.Fatalf("slots full with a queue as long: %d", got)
	}
	inUse, waiting = 0, 0
	for range 5 {
		p.RecordFailure("someone-else", "192.0.2.1")
	}
	if got := d(); got != 2000 {
		t.Fatalf("five failures from the address: %d", got)
	}
	if got := p.Difficulty("login", "alice", "198.51.100.7"); got != 1000 {
		t.Fatalf("another address pays the base: %d", got)
	}
	for range 20 {
		p.RecordFailure("Alice", "203.0.113.9")
	}
	if got := p.Difficulty("login", "alice", "198.51.100.7"); got != 4000 {
		t.Fatalf("twenty failures against the account, from anywhere: %d", got)
	}
	// Mail sends: the global rate on a mail route.
	for range 60 {
		p.add("rate:forgot", 1)
	}
	if got := p.Difficulty("forgot", "", "198.51.100.7"); got != 2000 {
		t.Fatalf("60 recent reset mails: %d", got)
	}
	// Everything at once stops at the ceiling.
	inUse, waiting = 8, 100
	for range 1000 {
		p.RecordFailure("alice", "192.0.2.1")
	}
	if got := d(); got != 64_000 {
		t.Fatalf("under every pressure: %d, want the ceiling", got)
	}
	// It decays: half-life five minutes.
	inUse, waiting = 0, 0
	later := start.Add(2 * time.Hour)
	p.now = func() time.Time { return later }
	if got := d(); got != 1000 {
		t.Fatalf("two quiet hours later: %d, want the base", got)
	}
	p.Sweep()
	if len(p.meters) != 0 {
		t.Fatalf("decayed meters kept: %d", len(p.meters))
	}
}

// A flood of fresh addresses past the meter cap is counted together, and all of them pay.
func TestPoWMeterOverflowIsShared(t *testing.T) {
	p := newTestPoW()
	for i := range maxPoWMeters {
		p.meters["addr:filler"+strconv.Itoa(i)] = &powMeter{v: 1, t: p.now()}
	}
	for range 20 {
		p.RecordFailure("", "fresh-address")
	}
	if got := p.Difficulty("login", "", "another-fresh-address"); got <= p.base {
		t.Fatalf("an unknown address past the cap pays only the base: %d", got)
	}
}

// A challenge is priced again when it is spent: one issued cheap and held while failures
// pile up is refused once the price has risen more than one step, accepted within one.
func TestPoWStockpiledChallengeGoesStale(t *testing.T) {
	p := newTestPoW()
	ctx := context.Background()
	issue := func() string {
		c, err := p.Issue("login", "alice", "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		return SolvePoWForTest(t, c)
	}
	held, slack := issue(), issue()
	for range 5 {
		p.RecordFailure("alice", "198.51.100.1")
	}
	if err := p.Verify(ctx, slack, "login", "alice", "192.0.2.1"); err != nil {
		t.Fatalf("one step dearer since issue: %v", err)
	}
	for range 15 {
		p.RecordFailure("alice", "198.51.100.1")
	}
	if got := reason(p.Verify(ctx, held, "login", "alice", "192.0.2.1")); got != "stale" {
		t.Fatalf("two steps dearer since issue: %q, want stale", got)
	}
	if err := p.Verify(ctx, issue(), "login", "alice", "192.0.2.1"); err != nil {
		t.Fatalf("a fresh challenge at the new price: %v", err)
	}
}
