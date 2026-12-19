package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func withSpray(c *config.Config) { c.PoWSpray = 5 }

// failSignIn makes one refused sign-in for name from its own address, through the proof.
func failSignIn(t *testing.T, srv *Server, i int, name string) {
	t.Helper()
	ip := fmt.Sprintf("198.18.60.%d", i+1)
	body := map[string]string{"username": name, "password": "not-the-password-1"}
	if w := powPostFrom(t, srv, ip, "/api/auth/login", body, powProof(t, srv, ip, "login", name)); w.Code != http.StatusUnauthorized {
		t.Fatalf("sign-in %d for %s: %d %s", i, name, w.Code, w.Body.String())
	}
}

// One wrong password on each of many accounts, spread over addresses and replicas, puts
// every replica's sign-in at the busy level; it drops back only after a quiet period.
func TestSprayRaisesBusyAcrossReplicasAndLowersAfterQuiet(t *testing.T) {
	t.Parallel()
	f := newPoWFixture(t, withSpray)
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	now := time.Now()
	clock := now
	other.pow.SetClock(func() time.Time { return clock })
	other.refreshSpray(now)
	if c := challengeFrom(t, other, "192.0.2.200", "login", "anyone"); c.Busy {
		t.Fatalf("quiet install: %+v", c)
	}
	for i := range 5 { // half on each replica; one failure per name
		srv := f.srv
		if i%2 == 1 {
			srv = other
		}
		failSignIn(t, srv, i, fmt.Sprintf("sprayed-%d", i))
	}
	other.refreshSpray(now)
	c := challengeFrom(t, other, "192.0.2.200", "login", "anyone")
	if !c.Busy || c.MaxNumber != f.srv.cfg.PoWBusy {
		t.Fatalf("after five names failed: %+v, want busy at %d", c, f.srv.cfg.PoWBusy)
	}
	if c := challengeFrom(t, other, "192.0.2.200", "forgot", "anyone"); c.Busy {
		t.Fatalf("spraying prices sign-in only, not %+v", c)
	}
	var m strings.Builder
	other.pow.WriteMetrics(&m)
	for _, want := range []string{"kyidentity_pow_spray_names 5\n", "kyidentity_pow_spray_active 1\n", "kyidentity_pow_spray_raised_total 1\n"} {
		if !strings.Contains(m.String(), want) {
			t.Fatalf("metrics lack %q:\n%s", want, m.String())
		}
	}
	// The window passes with no failures: still busy until the quiet period has run.
	clock = now.Add(auth.SprayWindow + time.Minute)
	other.refreshSpray(clock)
	if !other.pow.Spraying() {
		t.Fatal("lowered as soon as the count fell, without a quiet period")
	}
	clock = clock.Add(auth.SprayQuiet)
	other.refreshSpray(clock)
	if other.pow.Spraying() {
		t.Fatal("still busy after the quiet period")
	}
	if c := challengeFrom(t, other, "192.0.2.200", "login", "anyone"); c.Busy {
		t.Fatalf("after the quiet period: %+v", c)
	}
}

// Hysteresis: a count between half the threshold and the threshold keeps it raised.
func TestSprayHysteresis(t *testing.T) {
	t.Parallel()
	p := auth.NewPoW([]byte("k"), 100, 10000, 1000, nil)
	p.SetSprayThreshold(10)
	now := time.Now()
	p.SetClock(func() time.Time { return now })
	p.UpdateSpray(9, nil)
	if p.Spraying() {
		t.Fatal("raised below the threshold")
	}
	p.UpdateSpray(10, nil)
	for _, n := range []int{5, 9, 5} {
		now = now.Add(time.Hour)
		if p.UpdateSpray(n, nil); !p.Spraying() {
			t.Fatalf("lowered at %d, not under half the threshold", n)
		}
	}
	p.UpdateSpray(4, nil)
	now = now.Add(auth.SprayQuiet - time.Second)
	if p.UpdateSpray(4, nil); !p.Spraying() {
		t.Fatal("lowered before the quiet period ran")
	}
	now = now.Add(time.Second)
	if p.UpdateSpray(4, nil); p.Spraying() {
		t.Fatal("still raised after the quiet period")
	}
}

// Per-domain pressure keys on the domain as typed and counts every refused name, so an
// existing account and an unknown one in a pressed domain get the same challenge and the
// same refusal; an unpressed domain is untouched.
func TestSprayDomainPressureTreatsExistingAndUnknownAlike(t *testing.T) {
	t.Parallel()
	f := newPoWFixture(t, func(c *config.Config) { c.PoWSpray = 30 }) // domain at 10, install at 30
	hash, _ := auth.HashPassword(f.pass)
	real := &store.User{ID: uuid.NewString(), Username: "real@pressed.test", DisplayName: "Real", Email: "real@pressed.test", PasswordHash: hash, Role: "user", Status: "active"}
	if err := f.store.DefaultOrg().CreateUser(real); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		failSignIn(t, f.srv, i, fmt.Sprintf("guess-%d@Pressed.test", i))
	}
	f.srv.refreshSpray(time.Now())
	if f.srv.pow.Spraying() {
		t.Fatal("ten names should press their domain only, not the install")
	}
	existing := challengeFrom(t, f.srv, "192.0.2.210", "login", real.Username)
	unknown := challengeFrom(t, f.srv, "192.0.2.211", "login", "nobody@PRESSED.test")
	elsewhere := challengeFrom(t, f.srv, "192.0.2.212", "login", "someone@other.test")
	if !existing.Busy || existing.Busy != unknown.Busy || existing.MaxNumber != unknown.MaxNumber {
		t.Fatalf("existing %+v and unknown %+v differ, or are not busy", existing, unknown)
	}
	if elsewhere.Busy {
		t.Fatalf("another domain was pressed: %+v", elsewhere)
	}
	wrong := func(name string, c auth.PoWChallenge, ip string) (int, string) {
		w := powPostFrom(t, f.srv, ip, "/api/auth/login", map[string]string{"username": name, "password": "not-the-password-1"}, solvePoW(t, c))
		return w.Code, w.Body.String()
	}
	ec, eb := wrong(real.Username, existing, "192.0.2.210")
	uc, ub := wrong("nobody@PRESSED.test", unknown, "192.0.2.211")
	if ec != http.StatusUnauthorized || ec != uc || eb != ub {
		t.Fatalf("refusals differ: existing %d %s, unknown %d %s", ec, eb, uc, ub)
	}
}

func TestOpaqueAbandonedLoginsRaiseOnlySharedOutcomePressure(t *testing.T) {
	t.Parallel()
	f := newPoWFixture(t, withSpray, func(c *config.Config) {
		c.Replicated = true
		c.RateLimitExemptCIDRs = "192.0.2.18/32"
	})
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	const ordinary, office, newIP = "192.0.2.17", "192.0.2.18", "192.0.2.19"
	for i := range 12 {
		ip := ordinary
		if i >= 6 {
			ip = office
		}
		name := fmt.Sprintf("pending-%d@pressed.test", i)
		// The ordinary address goes to one replica: address pricing keys on that
		// replica's own iphash key (#477). The office names alternate, so the
		// install-wide spray signal still has to come from both.
		srv := f.srv
		if i >= 6 && i%2 == 1 {
			srv = other
		}
		_, err := testOpaque.Login([]byte(f.pass), func(ke1 []byte) ([]byte, error) {
			w := powPostFrom(t, srv, ip, "/api/auth/opaque/login/start", map[string]string{
				"username": name, "ke1": opaqueB64.EncodeToString(ke1),
			}, powProof(t, srv, ip, "login", name))
			if w.Code != http.StatusOK {
				t.Fatalf("pending start %d: %d %s", i, w.Code, w.Body.String())
			}
			return nil, errStopExchange
		})
		if !errors.Is(err, errStopExchange) {
			t.Fatalf("abandoning exchange: %v", err)
		}
	}
	for _, srv := range []*Server{f.srv, other} {
		srv.refreshSpray(time.Now())
		if c := challengeFrom(t, srv, ordinary, "login", "new@pressed.test"); c.MaxNumber != f.srv.cfg.PoWBase || c.Busy {
			t.Fatalf("pending logins raised pressure: %+v", c)
		}
	}
	afterExpiry := time.Now().Add(opaqueLoginTTL + time.Second)
	for _, srv := range []*Server{other, f.srv} {
		srv.refreshSpray(afterExpiry)
		if c := challengeFrom(t, srv, newIP, "login", "new@pressed.test"); !c.Busy {
			t.Fatalf("abandoned names didn't raise shared spray pressure: %+v", c)
		}
		// Address pricing can be observed independently of the install-wide spray floor.
		srv.pow.SetSprayThreshold(0)
		// ponytail: address pressure is per replica, as every per-address window is.
		want := f.srv.cfg.PoWBase * 2
		if srv == other {
			want = f.srv.cfg.PoWBase
		}
		if c := challengeFrom(t, srv, ordinary, "login", "new@other.test"); c.MaxNumber != want {
			t.Fatalf("ordinary address price on its own replica = %d, want %d: %+v", c.MaxNumber, want, c)
		}
		if d := srv.pow.Difficulty("login", "new@other.test", srv.middleware.limiterKey(office)); d != f.srv.cfg.PoWBase {
			t.Fatalf("office address was recorded as pressure: %d", d)
		}
	}
}

// Address lockouts count per replica (#477), so the fleet-wide per-name bound is the shared
// failure history: MaxFailedLogins refused sign-ins on one name inside the lockout window,
// from any address on any replica, put that name's puzzle at the ceiling on every replica.
// Friction, not a lock, and the same for a name with no account.
func TestNameFailuresAcrossReplicasRaiseItsPuzzle(t *testing.T) {
	t.Parallel()
	f := newPoWFixture(t, func(c *config.Config) { c.Replicated = true })
	registerFixturePassword(t, f.srv, f.user.ID, f.pass)
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	replicas := []*Server{f.srv, other}
	ceiling := f.srv.cfg.PoWCeiling
	for n, name := range []string{f.user.Username, "nobody-" + uuid.NewString()[:8]} {
		for i := range store.MaxFailedLogins {
			if i == store.MaxFailedLogins-1 {
				for _, srv := range replicas {
					srv.refreshSpray(time.Now())
					if d := srv.pow.Difficulty("login", name, ""); d >= ceiling {
						t.Fatalf("%s at the ceiling after %d failures", name, i)
					}
				}
			}
			ip := fmt.Sprintf("198.18.%d.%d", 70+n, i+1)
			if start, _, finish := powGuess(t, replicas[i%2], ip, name, "not-the-password-1"); start != http.StatusOK || finish.Code != http.StatusUnauthorized {
				t.Fatalf("guess %d for %s: start %d finish %d %s", i, name, start, finish.Code, finish.Body.String())
			}
		}
		for _, srv := range replicas {
			srv.refreshSpray(time.Now())
			if d := srv.pow.Difficulty("login", name, ""); d != ceiling {
				t.Fatalf("%s after %d failures across replicas: puzzle %d, want the ceiling %d", name, store.MaxFailedLogins, d, ceiling)
			}
		}
	}
	if d := f.srv.pow.Difficulty("login", "someone-else", ""); d == ceiling {
		t.Fatal("another name was raised")
	}
}
