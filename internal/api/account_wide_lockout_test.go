package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// Audit U1-1, inverted: a password spray that rotates /64s and /48s under the hosted
// defaults (multi-tenant /48 budget, real proof of work per guess) must not end with the
// right password buying a session from a fresh /48. The account is never locked.
func TestSprayedPasswordGuessesNeverYieldPasswordOnlySession(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) {
		c.Tenancy = "multi"
		c.PoWEnabled, c.PoWBase, c.PoWCeiling, c.PoWBusy, c.PoWSpray = true,
			config.DefaultPoWBase, config.DefaultPoWCeiling, config.DefaultPoWBusy, config.DefaultPoWSpray
	})
	defer cleanup()
	pass := "Correct-Horse-" + uuid.NewString()[:6]
	u := &store.User{ID: uuid.NewString(), Username: "victim-" + uuid.NewString()[:6], DisplayName: "V", Email: uuid.NewString()[:8] + "@victim.test", Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	registerFixturePassword(t, srv, u.ID, pass)

	// 10 guesses per /64 and 25 per /48, as the audit's PoC: under every per-source limit.
	const guesses = 2 * store.AccountWideFailures
	for g := range guesses {
		ip := fmt.Sprintf("2001:db8:%x:%x::1", 0x100+g/25, g/10)
		if g%20 == 0 {
			srv.refreshSpray(time.Now())
		}
		if start, _, finish := powGuess(t, srv, ip, u.Username, fmt.Sprintf("wrong-%d", g)); start != http.StatusOK || finish.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d from %s: start %d", g, ip, start)
		}
	}
	srv.refreshSpray(time.Now())

	const fresh = "2001:db8:ffff:1::1"
	if d := srv.pow.Difficulty("login", u.Username, "2001:db8:ffff:1::/64"); d != config.DefaultPoWCeiling {
		t.Fatalf("puzzle for the attacked account = %d, want the ceiling %d", d, config.DefaultPoWCeiling)
	}
	if locked, err := db.IsAccountLocked(u.ID, srv.middleware.limiterKey(fresh)); err != nil || locked {
		t.Fatalf("the account is hard-locked for the owner: %v %v", locked, err)
	}
	start, opened, finish := powGuess(t, srv, fresh, u.Username, pass)
	if start != http.StatusOK || !opened {
		t.Fatalf("right password refused at start: %d opened=%v", start, opened)
	}
	if finish.Code != http.StatusForbidden || !strings.Contains(finish.Body.String(), "second_factor_required") {
		t.Fatalf("right password after a spray: %d %s, want 403 second_factor_required", finish.Code, finish.Body.String())
	}
	for _, c := range finish.Result().Cookies() {
		if c.Name == "kyidentity_session" {
			t.Fatal("a session cookie was set")
		}
	}

	// The sprayer already learned the password at login/start, so waiting out the window
	// and housekeeping must not bring back a password-only session.
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE login_failures SET last_failure_at=? WHERE user_id=?`, time.Now().UTC().Add(-2*store.LockoutDuration), u.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteExpiredLoginFailures(); err != nil {
		t.Fatal(err)
	}
	if _, _, later := powGuess(t, srv, "2001:db8:fffe:1::1", u.Username, pass); later.Code != http.StatusForbidden || !strings.Contains(later.Body.String(), "second_factor_required") {
		t.Fatalf("right password after the window: %d %s, want 403 second_factor_required", later.Code, later.Body.String())
	}
}

// The account-wide counter asks for a second factor; it never locks, enrolled factors still
// work, honest sign-ins hand their attempt back, and an administrator reset clears it.
func TestAccountWidePasswordFailuresRequireSecondFactor(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	// An honest sign-in does not count toward the attack.
	for range 3 {
		if rec := anonPostFrom(t, f.srv, "198.51.100.10", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass}); rec.Code != http.StatusOK {
			t.Fatalf("honest sign-in: %d %s", rec.Code, rec.Body.String())
		}
	}
	// Nine guesses per address, under the per-address lock.
	guess := func(g int) {
		ip := fmt.Sprintf("203.0.113.%d", 1+g/9)
		if rec := anonPostFrom(t, f.srv, ip, "/api/auth/login", map[string]string{"username": f.user.Username, "password": fmt.Sprintf("wrong-%d", g)}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d %s", g, rec.Code, rec.Body.String())
		}
	}
	for g := range store.AccountWideFailures - 1 {
		guess(g)
	}
	if rec := anonPostFrom(t, f.srv, "198.51.100.77", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass}); rec.Code != http.StatusOK {
		t.Fatalf("one failure under the limit: %d %s", rec.Code, rec.Body.String())
	}
	guess(store.AccountWideFailures)
	rec := anonPostFrom(t, f.srv, "198.51.100.77", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "second_factor_required") {
		t.Fatalf("password alone under attack: %d %s", rec.Code, rec.Body.String())
	}

	// With a factor enrolled the owner gets the usual challenge, not a refusal.
	enrolTOTP(t, f)
	rec = anonPostFrom(t, f.srv, "198.51.100.77", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass})
	var resp LoginResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || !resp.MFARequired || resp.MFAToken == "" {
		t.Fatalf("factor holder under attack: %d %s", rec.Code, rec.Body.String())
	}

	// A full sign-in leaves it; an administrator password set clears it with the rest.
	if err := f.store.ClearFailedLogins(f.user.ID, "198.51.100.77"); err != nil {
		t.Fatal(err)
	}
	if hit, err := f.store.PasswordUnderAttack(f.user.ID); err != nil || !hit {
		t.Fatalf("a sign-in cleared the account-wide counter: %v %v", hit, err)
	}
	if err := f.store.ClearFailedLogins(f.user.ID, ""); err != nil {
		t.Fatal(err)
	}
	if hit, err := f.store.PasswordUnderAttack(f.user.ID); err != nil || hit {
		t.Fatalf("an administrator reset left the account-wide counter: %v %v", hit, err)
	}
}

// powReq sends one request from ip with a double-submit CSRF pair and an optional proof.
func powReq(srv *Server, method, ip, path string, body any, proof string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	if body == nil {
		raw = nil
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.RemoteAddr = "[" + ip + "]:1234"
	req.Header.Set("Content-Type", "application/json")
	csrf := "c-" + uuid.NewString()
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	if proof != "" {
		req.Header.Set(PoWHeader, proof)
	}
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, req)
	return w
}

// powGuess is one OPAQUE sign-in with a solved puzzle, finishing even when the password
// did not open the envelope (the attacker's worst case: every failure is recorded).
func powGuess(t *testing.T, srv *Server, ip, user, pass string) (int, bool, *httptest.ResponseRecorder) {
	t.Helper()
	w := powReq(srv, http.MethodGet, ip, "/api/auth/pow?"+url.Values{"purpose": {"login"}, "account": {user}}.Encode(), nil, "")
	var c auth.PoWChallenge
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &c) != nil {
		t.Fatalf("pow challenge: %d %s", w.Code, w.Body.String())
	}
	proof := ""
	for n := 0; n <= c.MaxNumber && proof == ""; n++ {
		if sum := sha256.Sum256([]byte(c.Salt + strconv.Itoa(n))); hex.EncodeToString(sum[:]) == c.Challenge {
			raw, _ := json.Marshal(auth.PoWSolution{PoWChallenge: c, Number: n})
			proof = base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	start, handle := 0, ""
	ke3, err := testOpaque.Login([]byte(pass), func(ke1 []byte) ([]byte, error) {
		w := powReq(srv, http.MethodPost, ip, "/api/auth/opaque/login/start", map[string]string{"username": user, "ke1": opaqueB64.EncodeToString(ke1)}, proof)
		if start = w.Code; w.Code != http.StatusOK {
			return nil, errStopExchange
		}
		var out struct{ Handle, KE2 string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		handle = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if start != http.StatusOK {
		return start, false, nil
	}
	opened := err == nil
	if errors.Is(err, opaque.ErrAuth) {
		ke3 = make([]byte, 64)
	}
	fw := powReq(srv, http.MethodPost, ip, "/api/auth/opaque/login/finish", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3)}, "")
	return start, opened, fw
}
