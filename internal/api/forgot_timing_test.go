package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/google/uuid"
)

// Audit U1-3: forgot-password answers before any account-specific work, so a verified
// account whose reset work is stuck answers as fast as an unknown name.
func TestForgotAnswersBeforeAccountWork(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	release := make(chan struct{})
	srv.onboarding.mailSource = func() (*mail.Settings, error) { <-release; return nil, nil }
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	done := make(chan int, 1)
	go func() {
		done <- anonPostFrom(t, srv, "198.51.100.20", "/api/auth/password/forgot", map[string]string{"identifier": u.Username}).Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Errorf("forgot: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Error("the answer waited on the account's reset work")
		close(release)
		<-done
		return
	}
	close(release)
	srv.onboarding.background.Wait()
}

// The same, measured: verified and unknown names must not be told apart by answer time.
func TestForgotTimingDoesNotTellAccountsApart(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	if err := mail.Save(db, srv.cfg.EncryptionKey, &mail.Settings{Host: "127.0.0.1", Port: 1, From: "id@example.test", Security: "starttls"}); err != nil {
		t.Fatal(err)
	}
	const n = 40
	timed := func(ip, id string) time.Duration {
		t0 := time.Now()
		w := anonPostFrom(t, srv, ip, "/api/auth/password/forgot", map[string]string{"identifier": id})
		d := time.Since(t0)
		srv.onboarding.background.Wait() // outside the measurement, so work never spills over
		if w.Code != http.StatusOK {
			t.Fatalf("forgot %d %s", w.Code, w.Body.String())
		}
		return d
	}
	names := make([]string, n)
	for i := range names {
		u := newUser(t, db, "user")
		verifyEmail(t, srv, u)
		names[i] = u.Username
	}
	var known, unknown []time.Duration
	for i, name := range names {
		k := func() { known = append(known, timed(fmt.Sprintf("10.3.0.%d", i+1), name)) }
		u := func() {
			unknown = append(unknown, timed(fmt.Sprintf("10.4.0.%d", i+1), "nobody-"+uuid.NewString()[:8]))
		}
		if i%2 == 0 { // alternate, so neither kind always runs first
			k()
			u()
		} else {
			u()
			k()
		}
	}
	med := func(d []time.Duration) time.Duration {
		s := append([]time.Duration(nil), d...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		return s[len(s)/2]
	}
	mk, mu := med(known), med(unknown)
	thr := (mk + mu) / 2
	right := 0
	for i := range known {
		if known[i] > thr {
			right++
		}
		if unknown[i] <= thr {
			right++
		}
	}
	t.Logf("median verified %v, unknown %v; midpoint classification %d/%d", mk, mu, right, 2*n)
	// Before the fix this was 118/120 (the audit's PoC); a coin is 50%.
	if right = max(right, 2*n-right); right*100 > 80*2*n { // a tell either way round
		t.Fatalf("answer time tells a verified account from an unknown name: %d/%d", right, 2*n)
	}
}

// The shared reset window on a name folds every variant the lookup could match: spending it
// with mixed spellings prices the next variant's puzzle at the ceiling, from any address.
func TestForgotTargetBucketFoldsVariants(t *testing.T) {
	f := newPoWFixture(t)
	verifyEmail(t, f.srv, f.user)
	ceiling := f.srv.pow.Ceiling()
	for _, name := range []string{f.user.Email, "nobody-" + uuid.NewString()[:8] + "@example.com"} {
		variants := []string{name, strings.ToUpper(name), "  " + name + " ", strings.ToUpper(name[:1]) + name[1:]}
		for i := range forgotTargetBurst {
			ip, v := fmt.Sprintf("198.51.100.%d", 100+i), variants[i%len(variants)]
			if w := powPostFrom(t, f.srv, ip, "/api/auth/password/forgot", map[string]string{"identifier": v}, powProof(t, f.srv, ip, "forgot", v)); w.Code != http.StatusOK {
				t.Fatalf("%s request %d: %d %s", name, i, w.Code, w.Body.String())
			}
		}
		if c := challengeFrom(t, f.srv, "198.51.100.200", "forgot", " "+strings.ToUpper(name)); c.MaxNumber != ceiling {
			t.Fatalf("%s: a variant's puzzle is %d, want the ceiling %d from the shared window", name, c.MaxNumber, ceiling)
		}
	}
	f.srv.onboarding.background.Wait()
}

// A spent reset window is friction, never a refusal (owner: slow, never lock out). An
// attacker who keeps a name's window empty pays the ceiling puzzle for every further
// request; the owner, from a fresh address, still gets a reset accepted with that puzzle;
// the mail stays under the per-account reset:<id> cap. Known and unknown names alike.
func TestSpentResetWindowIsFrictionNotARefusal(t *testing.T) {
	f := newPoWFixture(t)
	verifyEmail(t, f.srv, f.user)
	ceiling := f.srv.pow.Ceiling()
	forgot := func(ip, id, proof string) *httptest.ResponseRecorder {
		return powPostFrom(t, f.srv, ip, "/api/auth/password/forgot", map[string]string{"identifier": id}, proof)
	}
	const extra = 4
	for _, name := range []string{f.user.Username, "nobody-" + uuid.NewString()[:8] + "@example.com"} {
		stale := powProof(t, f.srv, "198.51.100.199", "forgot", name) // base price, fetched early
		for i := range forgotTargetBurst + extra {
			ip := fmt.Sprintf("198.51.100.%d", 10+i)
			c := challengeFrom(t, f.srv, ip, "forgot", name)
			if spent := i >= forgotTargetBurst; spent != (c.MaxNumber == ceiling) {
				t.Fatalf("%s attacker request %d: puzzle %d (ceiling %d)", name, i, c.MaxNumber, ceiling)
			}
			if w := forgot(ip, name, solvePoW(t, c)); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"success":true`) {
				t.Fatalf("%s attacker request %d: %d %s", name, i, w.Code, w.Body.String())
			}
		}
		if w := forgot("198.51.100.199", name, stale); !isPoWRequired(w) {
			t.Fatalf("%s: a base proof past the window got %d %s, want 428", name, w.Code, w.Body.String())
		}
		owner := "203.0.113.50"
		c := challengeFrom(t, f.srv, owner, "forgot", name)
		if c.MaxNumber != ceiling {
			t.Fatalf("%s: the owner's puzzle is %d, want the ceiling", name, c.MaxNumber)
		}
		if w := forgot(owner, name, solvePoW(t, c)); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"success":true`) {
			t.Fatalf("%s: the owner's reset with the ceiling proof: %d %s", name, w.Code, w.Body.String())
		}
	}
	f.srv.onboarding.background.Wait()
	passed, capped := 0, 0
	for _, e := range auditRows(t, f.store, "auth.password_reset_requested") {
		if strings.Contains(e.DetailsJSON, "rate_limited") {
			capped++
		} else {
			passed++
		}
	}
	if total := forgotTargetBurst + extra + 1; passed != 3 || capped != total-3 {
		t.Fatalf("reset mail past the per-account cap: %d through, %d capped, want 3 and %d", passed, capped, total-3)
	}
}
