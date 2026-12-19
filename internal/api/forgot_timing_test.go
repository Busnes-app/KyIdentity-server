package api

import (
	"fmt"
	"net/http"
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

// #477: reset requests for one target share one fleet-wide bucket whatever case or outer
// space it is typed in, from any address, and an unknown name answers exactly alike.
func TestForgotTargetBucketFoldsVariants(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	for _, name := range []string{u.Email, "nobody-" + uuid.NewString()[:8] + "@example.com"} {
		variants := []string{name, strings.ToUpper(name), "  " + name + " ", strings.ToUpper(name[:1]) + name[1:]}
		for i := range forgotTargetBurst {
			ip := fmt.Sprintf("198.51.100.%d", 100+i)
			if w := anonPostFrom(t, srv, ip, "/api/auth/password/forgot", map[string]string{"identifier": variants[i%len(variants)]}); w.Code != http.StatusOK {
				t.Fatalf("%s request %d: %d %s", name, i, w.Code, w.Body.String())
			}
		}
		w := anonPostFrom(t, srv, "198.51.100.200", "/api/auth/password/forgot", map[string]string{"identifier": " " + strings.ToUpper(name)})
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: a variant from a fresh address got %d, want 429 from the shared bucket", name, w.Code)
		}
	}
	srv.onboarding.background.Wait()
}
