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

// Small puzzles keep the brute force in these tests quick.
func withPoW(c *config.Config) {
	c.PoWEnabled, c.PoWBase, c.PoWCeiling, c.PoWBusy = true, 200, 3200, 800
}

type powFixture struct {
	srv   *Server
	store *store.Store
	user  *store.User
	pass  string
}

func newPoWFixture(t *testing.T, opts ...func(*config.Config)) *powFixture {
	t.Helper()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, append([]func(*config.Config){withPoW}, opts...)...)
	t.Cleanup(cleanup)
	pass := "CorrectHorseBattery1!"
	hash, _ := auth.HashPassword(pass)
	u := &store.User{ID: uuid.NewString(), Username: "pow-" + uuid.NewString()[:8], DisplayName: "PoW", Email: uuid.NewString()[:8] + "@pow.test",
		PasswordHash: hash, Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return &powFixture{srv: srv, store: db, user: u, pass: pass}
}

// challengeFrom fetches a challenge as a client at ip would.
func challengeFrom(t *testing.T, srv *Server, ip, purpose, account string) auth.PoWChallenge {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/pow?"+url.Values{"purpose": {purpose}, "account": {account}}.Encode(), nil)
	req.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, req)
	var c auth.PoWChallenge
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &c) != nil {
		t.Fatalf("challenge: %d %s", w.Code, w.Body.String())
	}
	return c
}

// solvePoW is what the browser's worker does.
func solvePoW(t *testing.T, c auth.PoWChallenge) string {
	t.Helper()
	for n := 0; n <= c.MaxNumber; n++ {
		sum := sha256.Sum256([]byte(c.Salt + strconv.Itoa(n)))
		if hex.EncodeToString(sum[:]) == c.Challenge {
			raw, _ := json.Marshal(auth.PoWSolution{PoWChallenge: c, Number: n})
			return base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	t.Fatal("no solution")
	return ""
}

func powProof(t *testing.T, srv *Server, ip, purpose, account string) string {
	t.Helper()
	return solvePoW(t, challengeFrom(t, srv, ip, purpose, account))
}

// powPostFrom is anonPostFrom with an optional KyIdentity-PoW header.
func powPostFrom(t *testing.T, srv *Server, ip, path string, body any, proof string) *httptest.ResponseRecorder {
	t.Helper()
	if m, ok := body.(map[string]string); ok && path == "/api/auth/login" && m["password"] != "" {
		return powSignIn(t, srv, ip, m, proof)
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.RemoteAddr = ip + ":1234"
	req.Header.Set("Content-Type", "application/json")
	csrf := "test-csrf-" + uuid.NewString()
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	if proof != "" {
		req.Header.Set(PoWHeader, proof)
	}
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, req)
	return w
}

// powSignIn is an OPAQUE sign-in for a {username, password} body: the proof goes with
// login/start (the account key keeps its spelling), and finish needs none.
func powSignIn(t *testing.T, srv *Server, ip string, body map[string]string, proof string) *httptest.ResponseRecorder {
	t.Helper()
	start := map[string]string{}
	username := ""
	for k, v := range body {
		if k == "password" {
			continue
		}
		if strings.EqualFold(k, "username") {
			username = v
		}
		start[k] = v
	}
	upgradeFixturePassword(t, srv, username, body["password"])
	var refused *httptest.ResponseRecorder
	var handle string
	ke3, err := testOpaque.Login([]byte(body["password"]), func(ke1 []byte) ([]byte, error) {
		start["ke1"] = opaqueB64.EncodeToString(ke1)
		w := powPostFrom(t, srv, ip, "/api/auth/opaque/login/start", start, proof)
		if w.Code != http.StatusOK {
			refused = w
			return nil, errStopExchange
		}
		var out struct{ Handle, KE2 string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		handle = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if refused != nil {
		return refused
	}
	if errors.Is(err, opaque.ErrAuth) {
		ke3 = make([]byte, 64)
	} else if err != nil {
		t.Fatal(err)
	}
	return powPostFrom(t, srv, ip, "/api/auth/opaque/login/finish", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3)}, "")
}

func isPoWRequired(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusPreconditionRequired && strings.Contains(w.Body.String(), `"pow_required"`)
}

// Every protected route refuses a request without a valid proof before its own work, at
// once: refused at the proof it answers 428, and nothing behind it ran. No password route
// waits for Argon2 any more (OPAQUE): with every slot taken, a valid proof still answers.
func TestPoWGuardsExpensiveRoutesBeforeTheirWork(t *testing.T) {
	for _, tenancy := range []string{"single", "multi"} {
		t.Run(tenancy, func(t *testing.T) {
			f := newPoWFixture(t, func(c *config.Config) { c.Tenancy = tenancy })
			link := func(kind string) map[string]any {
				return map[string]any{"authority": map[string]string{"kind": kind, "token": "x"}, "registrationRecord": "AAAA"}
			}
			routes := []struct {
				path string
				body any
			}{
				{"/api/auth/opaque/login/start", map[string]string{"username": f.user.Username, "ke1": "AAAA"}},
				{"/api/auth/opaque/register/finish", link("activation")},
				{"/api/auth/opaque/register/finish", link("reset")},
				{"/api/auth/password/forgot", map[string]string{"identifier": f.user.Username}},
				{"/api/auth/activation/resend", map[string]string{"email": f.user.Email}},
				{"/api/auth/termination/request", map[string]string{"email": f.user.Email}},
				{"/api/auth/mfa/recovery/verify", map[string]string{"mfaToken": "x", "code": "x"}},
			}
			if tenancy == "multi" {
				for path, body := range map[string]map[string]string{
					"/api/auth/hosted-passkey/enroll/finish": {"grant": "x"},
					"/api/auth/recovery/start":               {"address": f.user.Email, "kind": "email", "contact": f.user.Email},
					"/api/auth/recovery/redeem":              {"token": "x"},
				} {
					routes = append(routes, struct {
						path string
						body any
					}{path, body})
				}
			}
			registerFixturePassword(t, f.srv, f.user.ID, f.pass)
			release := auth.Saturate()
			defer release()
			for i, r := range routes {
				start := time.Now()
				w := powPostFrom(t, f.srv, fmt.Sprintf("198.51.100.%d", i+1), r.path, r.body, "")
				if !isPoWRequired(w) || time.Since(start) > time.Second {
					t.Errorf("%s without a proof: %d %s after %v", r.path, w.Code, w.Body.String(), time.Since(start))
				}
			}
			// The contrast: with a valid proof the sign-in goes through, Argon2 saturated or not.
			proof := powProof(t, f.srv, "203.0.113.1", "login", f.user.Username)
			start := time.Now()
			w := powPostFrom(t, f.srv, "203.0.113.1", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass}, proof)
			if w.Code != http.StatusOK || time.Since(start) > 2*time.Second {
				t.Fatalf("a sign-in with a valid proof: %d %s after %v", w.Code, w.Body.String(), time.Since(start))
			}
		})
	}
}

func TestOpaqueHonestLoginsDoNotRaisePoWAcrossReplicas(t *testing.T) {
	f := newPoWFixture(t, withSpray, func(c *config.Config) { c.Replicated = true })
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	const ip = "192.0.2.17"
	users := []string{f.user.Username}
	for i := range 2 {
		name := fmt.Sprintf("other-pow-%d", i)
		u := &store.User{ID: uuid.NewString(), Username: name, Email: name + "@pow.test", DisplayName: name, Role: "user", Status: "active", PasswordHash: f.user.PasswordHash}
		if err := f.store.DefaultOrg().CreateUser(u); err != nil {
			t.Fatal(err)
		}
		users = append(users, name)
	}
	for _, name := range users {
		upgradeFixturePassword(t, f.srv, name, f.pass)
	}
	for i := range 24 {
		name := users[i%len(users)]
		var handle string
		ke3, err := testOpaque.Login([]byte(f.pass), func(ke1 []byte) ([]byte, error) {
			w := powPostFrom(t, f.srv, ip, "/api/auth/opaque/login/start", map[string]string{
				"username": name, "ke1": opaqueB64.EncodeToString(ke1),
			}, powProof(t, other, ip, "login", name))
			var out struct{ Handle, KE2 string }
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatalf("start on A using B's proof: %d %s", w.Code, w.Body.String())
			}
			handle = out.Handle
			return opaqueB64.DecodeString(out.KE2)
		})
		if err != nil {
			t.Fatal(err)
		}
		w := powPostFrom(t, other, ip, "/api/auth/opaque/login/finish", map[string]string{
			"handle": handle, "ke3": opaqueB64.EncodeToString(ke3),
		}, "")
		if w.Code != http.StatusOK {
			t.Fatalf("finish on B: %d %s", w.Code, w.Body.String())
		}
	}
	f.srv.refreshSpray(time.Now())
	if d := challengeFrom(t, f.srv, ip, "login", f.user.Username).MaxNumber; d != f.srv.cfg.PoWBase {
		t.Fatalf("honest sign-ins raised the price to %d", d)
	}
}

// A solution is spent in the shared database: a second replica on the same database
// refuses it, and so does the first.
func TestPoWReplayIsRefusedAcrossReplicas(t *testing.T) {
	f := newPoWFixture(t)
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	body := map[string]string{"username": f.user.Username, "password": "wrong-password-here"}
	proof := powProof(t, f.srv, "192.0.2.10", "login", f.user.Username)
	if w := powPostFrom(t, f.srv, "192.0.2.10", "/api/auth/login", body, proof); w.Code != http.StatusUnauthorized {
		t.Fatalf("first use on replica A: %d %s", w.Code, w.Body.String())
	}
	if w := powPostFrom(t, other, "192.0.2.10", "/api/auth/login", body, proof); !isPoWRequired(w) {
		t.Fatalf("replay on replica B: %d %s", w.Code, w.Body.String())
	}
	if w := powPostFrom(t, f.srv, "192.0.2.10", "/api/auth/login", body, proof); !isPoWRequired(w) {
		t.Fatalf("replay on replica A: %d %s", w.Code, w.Body.String())
	}
	// A proof issued by replica B is good on replica A: they share the key.
	proof = powProof(t, other, "192.0.2.11", "login", f.user.Username)
	if w := powPostFrom(t, f.srv, "192.0.2.11", "/api/auth/login", body, proof); w.Code != http.StatusUnauthorized {
		t.Fatalf("B's proof on A: %d %s", w.Code, w.Body.String())
	}
	var m strings.Builder
	other.pow.WriteMetrics(&m)
	if !strings.Contains(m.String(), `kyidentity_pow_failed_total{purpose="login",reason="replayed"} 1`) {
		t.Fatalf("replica B did not count the replay:\n%s", m.String())
	}
}

// Expired, wrong-route, wrong-account and forged proofs are all refused at the proof.
func TestPoWRefusesExpiredMisdirectedAndForgedProofs(t *testing.T) {
	f := newPoWFixture(t)
	body := map[string]string{"username": f.user.Username, "password": f.pass}
	post := func(ip, proof string) *httptest.ResponseRecorder {
		return powPostFrom(t, f.srv, ip, "/api/auth/login", body, proof)
	}

	// Wrong purpose: a reset-request proof for the same account.
	if w := post("192.0.2.20", powProof(t, f.srv, "192.0.2.20", "forgot", f.user.Username)); !isPoWRequired(w) {
		t.Errorf("forgot proof on login: %d", w.Code)
	}
	// Wrong account: a challenge fetched for someone else.
	if w := post("192.0.2.21", powProof(t, f.srv, "192.0.2.21", "login", "decoy")); !isPoWRequired(w) {
		t.Errorf("decoy account's proof: %d", w.Code)
	}
	// Forged: the size changed after signing, and a proof from another install's key.
	c := challengeFrom(t, f.srv, "192.0.2.22", "login", f.user.Username)
	c.MaxNumber *= 2
	if w := post("192.0.2.22", solveForged(c)); !isPoWRequired(w) {
		t.Errorf("changed difficulty: %d", w.Code)
	}
	stranger, _, _, _, _, cleanup := setupTestServerWith(t, withPoW)
	defer cleanup()
	if w := post("192.0.2.23", powProof(t, stranger, "192.0.2.23", "login", f.user.Username)); !isPoWRequired(w) {
		t.Errorf("another install's proof: %d", w.Code)
	}
	// Expired: solved, then held past its two minutes.
	proof := powProof(t, f.srv, "192.0.2.24", "login", f.user.Username)
	f.srv.pow.SetClock(func() time.Time { return time.Now().Add(auth.PoWTTL + time.Second) })
	if w := post("192.0.2.24", proof); !isPoWRequired(w) {
		t.Errorf("expired proof: %d", w.Code)
	}
	f.srv.pow.SetClock(time.Now)
	// And the genuine article still works.
	if w := post("192.0.2.25", powProof(t, f.srv, "192.0.2.25", "login", f.user.Username)); w.Code != http.StatusOK {
		t.Fatalf("valid proof and password: %d %s", w.Code, w.Body.String())
	}
}

// solveForged answers a tampered challenge honestly; only the signature can catch it.
func solveForged(c auth.PoWChallenge) string {
	for n := 0; ; n++ {
		sum := sha256.Sum256([]byte(c.Salt + strconv.Itoa(n)))
		if hex.EncodeToString(sum[:]) == c.Challenge {
			c.MaxNumber = max(c.MaxNumber, n)
			raw, _ := json.Marshal(auth.PoWSolution{PoWChallenge: c, Number: n})
			return base64.RawURLEncoding.EncodeToString(raw)
		}
	}
}

// Bad or missing proofs never reach the lockout: three times the lockout's worth of them
// from one address (an office network, so the per-address rate limit lets them all through)
// leave the account unlocked there, and the owner signs straight in.
func TestPoWBadProofsDoNotCountTowardLockout(t *testing.T) {
	f := newPoWFixture(t, withOffice)
	ip := "203.0.113.77" // in officeRange
	body := map[string]string{"username": f.user.Username, "password": "wrong-password-here"}
	for i := range store.MaxFailedLogins * 3 {
		proof := []string{"", "garbage", powProof(t, f.srv, ip, "forgot", f.user.Username)}[i%3]
		if w := powPostFrom(t, f.srv, ip, "/api/auth/login", body, proof); !isPoWRequired(w) {
			t.Fatalf("attempt %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	for _, source := range []string{"", ip} {
		if locked, err := f.store.IsAccountLocked(f.user.ID, source); err != nil || locked {
			t.Fatalf("locked by bad proofs (source %q): %v %v", source, locked, err)
		}
	}
	proof := powProof(t, f.srv, ip, "login", f.user.Username)
	if w := powPostFrom(t, f.srv, ip, "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass}, proof); w.Code != http.StatusOK {
		t.Fatalf("owner after the flood of bad proofs: %d %s", w.Code, w.Body.String())
	}
}

// Wrong passwords carried by valid proofs raise the next challenge for that account, from
// any address, up to the ceiling and no further.
func TestPoWDifficultyRisesWithFailuresAndStaysCapped(t *testing.T) {
	f := newPoWFixture(t)
	idle := challengeFrom(t, f.srv, "192.0.2.40", "login", f.user.Username)
	base := idle.MaxNumber
	if base != 200 || idle.Busy || idle.ExpiresIn != 120 {
		t.Fatalf("idle challenge %+v, want the base 200, not busy, 120 s", idle)
	}
	body := map[string]string{"username": f.user.Username, "password": "wrong-password-here"}
	for i := range 6 {
		ip := fmt.Sprintf("192.0.2.%d", 50+i)
		if w := powPostFrom(t, f.srv, ip, "/api/auth/login", body, powProof(t, f.srv, ip, "login", f.user.Username)); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	f.srv.refreshSpray(time.Now())
	if got := challengeFrom(t, f.srv, "192.0.2.99", "login", f.user.Username).MaxNumber; got <= base {
		t.Fatalf("after six failures the account's challenge is %d, not above the base %d", got, base)
	}
	if got := challengeFrom(t, f.srv, "192.0.2.99", "login", "someone-else").MaxNumber; got != base {
		t.Fatalf("another account from a clean address pays %d, want the base", got)
	}
	for range 2000 {
		f.srv.pow.RecordFailure(f.user.Username, "192.0.2.99")
	}
	release := auth.Saturate()
	c := challengeFrom(t, f.srv, "192.0.2.99", "login", f.user.Username)
	release()
	if c.MaxNumber != f.srv.cfg.PoWCeiling || !c.Busy {
		t.Fatalf("under every pressure: %d busy=%v, want the ceiling %d, busy", c.MaxNumber, c.Busy, f.srv.cfg.PoWCeiling)
	}
	// Busy is only a display hint: a solved busy challenge works like any other.
	if w := powPostFrom(t, f.srv, "192.0.2.99", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass}, solvePoW(t, c)); w.Code != http.StatusOK {
		t.Fatalf("busy challenge solved: %d %s", w.Code, w.Body.String())
	}
}

// Passkey sign-in, token endpoints, userinfo, discovery, JWKS and CSRF need no proof.
func TestPoWExemptRoutesNeedNoProof(t *testing.T) {
	f := newPoWFixture(t, func(c *config.Config) { c.Tenancy = "multi" })
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/jwks.json", "/api/auth/csrf", "/oauth/userinfo", "/api/auth/hosted-passkey/enabled"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.0.2.60:1234"
		w := httptest.NewRecorder()
		f.srv.httpServer.Handler.ServeHTTP(w, req)
		if isPoWRequired(w) || w.Code >= 500 {
			t.Errorf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/oauth/token", "/oauth/revoke", "/api/auth/mfa/webauthn/begin", "/api/auth/mfa/webauthn/verify",
		"/api/auth/mfa/totp/verify", "/api/auth/hosted-passkey/login/begin", "/api/auth/hosted-passkey/login/finish", "/api/auth/hosted-passkey/enroll/begin"} {
		if w := powPostFrom(t, f.srv, "192.0.2.61", path, map[string]string{}, ""); isPoWRequired(w) {
			t.Errorf("POST %s asked for a proof", path)
		}
	}
}

// With the check off (KYIDENTITY_POW=off) there is no challenge and sign-in needs no proof.
func TestPoWOffLeavesRoutesUnchanged(t *testing.T) {
	f := newPoWFixture(t, func(c *config.Config) { c.PoWEnabled = false })
	req := httptest.NewRequest(http.MethodGet, "/api/auth/pow?purpose=login", nil)
	w := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("challenge with the check off: %d", w.Code)
	}
	if w := powPostFrom(t, f.srv, "192.0.2.70", "/api/auth/login", map[string]string{"username": f.user.Username, "password": f.pass}, ""); w.Code != http.StatusOK {
		t.Fatalf("sign-in with the check off: %d %s", w.Code, w.Body.String())
	}
}

// The challenge endpoint refuses unknown purposes, and the metrics show issued work.
func TestPoWChallengeEndpoint(t *testing.T) {
	f := newPoWFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/pow?purpose=userinfo", nil)
	w := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown purpose: %d", w.Code)
	}
	c := challengeFrom(t, f.srv, "192.0.2.80", "forgot", "someone")
	if c.ExpiresAt-time.Now().Unix() > int64(auth.PoWTTL/time.Second) || c.Purpose != "forgot" {
		t.Fatalf("challenge %+v", c)
	}
	mreq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mreq.Host = "127.0.0.1"
	mw := httptest.NewRecorder()
	f.srv.DBMetrics().ServeHTTP(mw, mreq)
	for _, want := range []string{`kyidentity_pow_issued_total{purpose="forgot"} 1`, `kyidentity_pow_issued_difficulty_total{purpose="forgot"} 200`, "kyidentity_pow_ceiling 3200"} {
		if !strings.Contains(mw.Body.String(), want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

// The proof is bound to the account the handler will use: Go matches JSON keys to fields
// case-insensitively, so a second, differently cased account key cannot ride on a proof
// bound to a cheaper decoy, and a single differently cased key binds like the plain one.
func TestPoWAccountBindingFollowsTheHandlersFieldMatching(t *testing.T) {
	f := newPoWFixture(t)
	decoy := powProof(t, f.srv, "192.0.2.90", "login", "decoy")
	// Raw, so the victim's key comes last and would win in the handler's decode.
	body := json.RawMessage(fmt.Sprintf(`{"username":"decoy","ke1":"AAAA","USERNAME":%q}`, f.user.Username))
	w := powPostFrom(t, f.srv, "192.0.2.90", "/api/auth/opaque/login/start", body, decoy)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("two cased account keys with a decoy's proof: %d %s", w.Code, w.Body.String())
	}
	proof := powProof(t, f.srv, "192.0.2.91", "login", f.user.Username)
	if w := powPostFrom(t, f.srv, "192.0.2.91", "/api/auth/login", map[string]string{"UserName": f.user.Username, "password": f.pass}, proof); w.Code != http.StatusOK {
		t.Fatalf("one cased account key with its own proof: %d %s", w.Code, w.Body.String())
	}
	// The handler reads the first JSON value and ignores what follows; so does the binding.
	// A proof bound to no account does not buy a guess at one behind trailing bytes.
	unbound := powProof(t, f.srv, "192.0.2.92", "login", "")
	trailing := []byte(fmt.Sprintf(`{"username":%q,"ke1":"AAAA"} trailing`, f.user.Username))
	if w := powPostRaw(t, f.srv, "192.0.2.92", "/api/auth/opaque/login/start", trailing, unbound); !isPoWRequired(w) {
		t.Fatalf("trailing bytes after the body with an unbound proof: %d %s", w.Code, w.Body.String())
	}
	// Identical account keys with mixed-type values: map decoding kept the null and bound
	// no account while the typed decoder kept the victim. Refused before the handler runs.
	mixed := []byte(fmt.Sprintf(`{"username":%q,"ke1":"AAAA","username":null}`, f.user.Username))
	if w := powPostRaw(t, f.srv, "192.0.2.93", "/api/auth/opaque/login/start", mixed, powProof(t, f.srv, "192.0.2.93", "login", "")); w.Code != http.StatusBadRequest {
		t.Fatalf("duplicate account keys with mixed types and an unbound proof: %d %s", w.Code, w.Body.String())
	}
}

// powPostRaw is powPostFrom with the body sent byte for byte.
func powPostRaw(t *testing.T, srv *Server, ip, path string, body []byte, proof string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.RemoteAddr = ip + ":1234"
	req.Header.Set("Content-Type", "application/json")
	csrf := "test-csrf-" + uuid.NewString()
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set(PoWHeader, proof)
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, req)
	return w
}

// Challenges fetched cheap before an attack and spent after the account's price rose are
// refused; the attacker has to pay the current price.
func TestPoWStockpiledChallengesGoStale(t *testing.T) {
	f := newPoWFixture(t)
	held := powProof(t, f.srv, "192.0.2.110", "login", f.user.Username)
	wrong := map[string]string{"username": f.user.Username, "password": "wrong-password-here"}
	for i := range 25 { // past the second step (20), with room for the meter's decay
		ip := fmt.Sprintf("198.18.40.%d", i+1)
		if w := powPostFrom(t, f.srv, ip, "/api/auth/login", wrong, powProof(t, f.srv, ip, "login", f.user.Username)); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	f.srv.refreshSpray(time.Now())
	if w := powPostFrom(t, f.srv, "192.0.2.110", "/api/auth/login", wrong, held); !isPoWRequired(w) {
		t.Fatalf("a stockpiled base-price proof after 25 failures: %d %s", w.Code, w.Body.String())
	}
}

// Every account-bound route reads its account in requirePoW's single pass and refuses any
// body where that pass and a typed decode could disagree, before the handler runs.
func TestPoWAccountFieldRefusesAmbiguousBodies(t *testing.T) {
	f := newPoWFixture(t)
	for _, field := range []string{"username", "email", "identifier"} {
		upper := strings.ToUpper(field)
		for name, body := range map[string]string{
			"exact duplicate":      `{"%k":"a","%k":"b"}`,
			"identical duplicate":  `{"%k":"a","%k":"a"}`,
			"cased duplicate":      `{"%k":"a","` + upper + `":"b"}`,
			"escaped duplicate":    `{"%k":"a","\u00` + fmt.Sprintf("%x", field[0]) + field[1:] + `":"b"}`,
			"mixed types":          `{"%k":"a","%k":7}`,
			"mixed types reversed": `{"%k":7,"%k":"a"}`,
			"null then string":     `{"%k":null,"%k":"a"}`,
			"string then null":     `{"%k":"a","%k":null}`,
			"null":                 `{"%k":null}`,
			"number":               `{"%k":7}`,
			"bool":                 `{"%k":true}`,
			"nested object":        `{"%k":{"%k":"a"}}`,
			"array":                `{"%k":["a"]}`,
			"truncated":            `{"%k":"a",`,
		} {
			ran := false
			h := f.srv.requirePoW("login", field)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true }))
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.ReplaceAll(body, "%k", field)))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest || ran {
				t.Errorf("%s %s: %d, handler ran %v", field, name, w.Code, ran)
			}
		}
		// One account key, however cased, beside a nested object reusing the name: the
		// handler gets exactly the string the proof is bound to.
		body := `{"` + upper + `":"acct","other":{"%k":"decoy"}} trailing`
		got, ok := accountField([]byte(strings.ReplaceAll(body, "%k", field)), field)
		if !ok || got != "acct" {
			t.Errorf("%s single key: %q %v", field, got, ok)
		}
	}
}
