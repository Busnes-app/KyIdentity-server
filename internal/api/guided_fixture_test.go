package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	kysync "github.com/Busnes-app/kyidentity-server/internal/sync"
	"github.com/Busnes-app/kyidentity-server/web"
)

// TestGuidedBillingFixture runs only on request, with a fresh test database and loopback
// listeners. It supplies synthetic proofs for steps not implemented in Build A.
func TestGuidedBillingFixture(t *testing.T) {
	t.Parallel()
	target := os.Getenv("KY_TEST_GUIDED_BILLING_EVENTS_URL")
	if target == "" {
		t.Skip("set KY_TEST_GUIDED_BILLING_EVENTS_URL to run the loopback billing fixture")
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.User != nil || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" || u.Path != "/kyidentity/events" || u.RawQuery != "" || u.Fragment != "" {
		t.Fatal("fixture events URL must be HTTP with a literal loopback IP and path /kyidentity/events")
	}
	ps := newPlatformSuite(t)
	ps.noMail = true
	secret, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	control, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	engine := kysync.NewEngine(ps.db, ps.srv.cfg.EncryptionKey)
	engine.SetPlatformEventsURL(target)
	web := httptest.NewUnstartedServer(ps.srv.httpServer.Handler)
	ps.srv.cfg.Origin = "https://" + web.Listener.Addr().String()
	web.StartTLS()
	defer web.Close()

	done := make(chan struct{}, 1)
	mux := http.NewServeMux()
	fixture := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+control {
				http.NotFound(w, r)
				return
			}
			fn(w, r)
		}
	}
	mux.Handle("/platform/", ps.h)
	// Stands in for OPAQUE register/finish (PR 3): the grant authorizes the credential step.
	mux.HandleFunc("POST /__fixture/onboarding/credential", fixture(func(w http.ResponseWriter, r *http.Request) {
		setup, err := completeFixtureGuidedCredential(ps.db, r.Header.Get("Ky-Test-Grant"))
		if err != nil {
			writeGuidedRefusal(w, err)
			return
		}
		writePlatformJSON(w, http.StatusOK, map[string]string{"setup": setup})
	}))
	mux.HandleFunc("POST /__fixture/onboarding/{channel}", fixture(func(w http.ResponseWriter, r *http.Request) {
		if channel := r.PathValue("channel"); channel != "email" && channel != "sms" {
			http.NotFound(w, r)
			return
		}
		if err := completeFixtureGuidedSetup(r.Context(), ps.db, r.Header.Get("Ky-Test-Setup")); err != nil {
			writeGuidedRefusal(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /__fixture/flush", fixture(func(w http.ResponseWriter, r *http.Request) {
		if err := engine.DeliverPlatformEvents(r.Context()); err != nil {
			stepUpInternalError(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /__fixture/stop", fixture(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		select {
		case done <- struct{}{}:
		default:
		}
	}))
	platform := httptest.NewServer(mux)
	defer platform.Close()
	fmt.Printf("GUIDED_FIXTURE platform=%s web=%s platform_token=%s control_token=%s signing_secret=%s\n", platform.URL, web.URL, ps.billing, control, secret)
	select {
	case <-done:
	case <-t.Context().Done():
	case <-time.After(10 * time.Minute):
		t.Fatal("guided billing fixture timed out")
	}
}

// completeFixtureGuidedCredential drives the store hook as OPAQUE register/finish will,
// and returns the setup credential the browser would hold.
func completeFixtureGuidedCredential(db *store.Store, grant string) (string, error) {
	user, err := db.GuidedGrantUser(context.Background(), grant)
	if err != nil {
		return "", err
	}
	if user == "" {
		return "", store.ErrNotFound
	}
	var setup string
	err = db.UserWrite(user, func(tx *sql.Tx) error {
		setup, err = db.CompleteGuidedCredential(context.Background(), tx, user, crypto.HashSHA256(grant))
		return err
	})
	return setup, err
}

func writeGuidedRefusal(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	stepUpInternalError(w)
}

func completeFixtureGuidedSetup(ctx context.Context, db *store.Store, setup string) error {
	complete, _, err := db.ApplyGuidedSetupStep(ctx, setup, func(tx *sql.Tx, now time.Time, org store.OrgID, user string) error {
		q := []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES(?,?,?,'fixture-not-a-key',0,'fixture',?,?)`, []any{user, user, user, now, now}},
			{`UPDATE users SET guided_recovery_verified_at=?,guided_factor_id=?,guided_factor_bit=4 WHERE org_id=? AND id=?`, []any{now.Unix(), user, org.String(), user}},
			{`INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'fixture')`, []any{org.String(), user}},
			{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'device','device',?,?,'')`, []any{org.String(), user, strings.Repeat("a", 80), strings.Repeat("a", 64)}},
			{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'recovery','recovery',?,'','')`, []any{org.String(), user, strings.Repeat("b", 80)}},
		}
		for _, row := range q {
			if _, err := tx.Exec(row.sql, row.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && !complete {
		return fmt.Errorf("fixture did not complete onboarding")
	}
	return err
}

// TestGuidedBrowserFixture serves the built page for web/e2e/guided-browser.mjs, on demand
// only. The origin is http://localhost, which Chrome treats as secure for WebAuthn and
// __Host- cookies. Control routes, behind a random token, hand the harness the recovery
// code that real mail would carry and report completion.
func TestGuidedBrowserFixture(t *testing.T) {
	t.Parallel()
	if os.Getenv("KY_TEST_GUIDED_BROWSER") == "" {
		t.Skip("set KY_TEST_GUIDED_BROWSER=1 to serve the guided page to the browser harness")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := fmt.Sprintf("http://localhost:%d", ln.Addr().(*net.TCPAddr).Port)
	ps, sink := newGuidedSuite(t, func(c *config.Config) { c.IssuerURL, c.Origin, c.RPID = origin, origin, "localhost" })
	ps.srv.hosted = os.Getenv("KY_TEST_GUIDED_HOSTED") != ""
	ps.srv.cfg.SignupURL = "https://signup.example.test/trial"
	if os.Getenv("KY_TEST_GUIDED_VERIFY") != "" {
		countries, _ := sms.NewCountries([]string{"US", "DE", "AT", "NL", "IE", "FR"})
		service := "VA00000000000000000000000000000000"
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			status, channel := "pending", r.Form.Get("Channel")
			if strings.HasSuffix(r.URL.Path, "VerificationCheck") {
				status, channel = "approved", "sms"
			} else {
				if err := sink.Send(r.Context(), r.Form.Get("To"), "Your code is "+r.Form.Get("CustomCode")); err != nil {
					t.Error(err)
				}
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(sms.Verification{SID: "VE11111111111111111111111111111111", Service: service, Status: status, Channel: channel})
		}))
		defer provider.Close()
		target, _ := url.Parse(provider.URL)
		ps.srv.cfg.Verify = &sms.Config{Countries: countries, VoiceCountries: countries}
		ps.srv.verify, err = sms.NewVerify(service, "SK00000000000000000000000000000000", strings.Repeat("a", 32), countries.Allows, verifyTestTransport{target})
		if err != nil {
			t.Fatal(err)
		}
		ps.srv.sms = nil
	}
	if ps.srv.staticFS, err = web.FS(); err != nil {
		t.Fatal(err)
	}
	if ps.srv.hosted { // the hosted binary embeds the Krotri build (web/embed_hosted.go)
		ps.srv.staticFS = os.DirFS("../../web/hosted/dist")
		ps.db.SetAgreement(store.Agreement{EULA: "2026-12-20", Privacy: "2026-12-21"})
	}
	address, grant, org := createGuided(t, ps, "browser")
	control, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 1)
	mux := http.NewServeMux()
	fixture := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+control {
				http.NotFound(w, r)
				return
			}
			fn(w, r)
		}
	}
	mux.HandleFunc("GET /__fixture/code", fixture(func(w http.ResponseWriter, r *http.Request) {
		ps.srv.deliverRecovery(r.Context())
		to := r.URL.Query().Get("to")
		ps.mu.Lock()
		code := ""
		for _, m := range ps.mail {
			if m.to == to {
				code = sixDigits.FindString(m.body)
			}
		}
		ps.mu.Unlock()
		messages := sink.Messages(to)
		if len(messages) > 0 {
			code = sixDigits.FindString(messages[len(messages)-1].Body)
		}
		writePlatformJSON(w, http.StatusOK, map[string]any{"code": code, "messages": len(messages)})
	}))
	// The link of a password reset that real mail would carry.
	mux.HandleFunc("GET /__fixture/link", fixture(func(w http.ResponseWriter, r *http.Request) {
		ps.srv.onboarding.background.Wait()
		ps.srv.deliverRecovery(r.Context())
		ps.mu.Lock()
		defer ps.mu.Unlock()
		link := ""
		for _, m := range ps.mail {
			if _, token, ok := strings.Cut(m.body, "/recover#token="); ok && m.to == r.URL.Query().Get("to") {
				link = origin + "/recover#token=" + strings.Fields(token)[0]
			}
		}
		writePlatformJSON(w, http.StatusOK, map[string]string{"link": link})
	}))
	db := rawDB(t, ps)
	// What a multi-tenant start records; without it no organisation's sign-in policy applies.
	if err := ps.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("POST /__fixture/cooldown", fixture(func(w http.ResponseWriter, r *http.Request) {
		if _, err := db.Exec(`UPDATE recovery_sends SET at=at-120`); err != nil {
			stepUpInternalError(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /__fixture/security-notice", fixture(func(w http.ResponseWriter, r *http.Request) {
		u, err := ps.db.GetUserByUsername(address)
		if err != nil || u == nil {
			stepUpInternalError(w)
			return
		}
		if _, err := db.Exec(`INSERT INTO password_resets(user_id,reset_at) VALUES(?,?)`, u.ID, time.Now().UTC()); err != nil {
			stepUpInternalError(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	// The holder, once set up, invites a member; the answer is the link the member's mail carries.
	mux.HandleFunc("POST /__fixture/invite", fixture(func(w http.ResponseWriter, _ *http.Request) {
		holder, err := ps.db.GetUserByUsername(address)
		if err != nil || holder == nil {
			stepUpInternalError(w)
			return
		}
		id, member := org["id"].(string), "member@example.test"
		// The holder of a signed-in portal, second factor and all: the policy lets no other act.
		now := time.Now().UTC()
		exp := now.Add(15 * time.Minute)
		if _, err := db.Exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id='portal' ON CONFLICT DO NOTHING`, id); err != nil {
			t.Error(err)
		}
		if err := ps.db.CreateSession(&store.Session{ID: "guided-invite", UserID: holder.ID, SessionTokenHash: "guided-invite", ExpiresAt: exp,
			AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "webauthn"}}); err != nil {
			t.Error(err)
		}
		if err := ps.db.RecordIssuedToken(&store.IssuedToken{JTI: "guided-invite", UserID: holder.ID, ClientID: "portal", SessionID: "guided-invite", ExpiresAt: exp}); err != nil {
			t.Error(err)
		}
		ps.holders[id] = ps.signAccess(holder.ID, "portal", "guided-invite", id, exp)
		ps.noMail = false // an invitation needs a relay; this one keeps the mail for activationLink
		body := `{"email":"` + member + `","name":"Invited Member"}`
		if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members", "guided-invite", body); code != http.StatusCreated {
			t.Errorf("invite = %d %s", code, raw)
			stepUpInternalError(w)
			return
		}
		writePlatformJSON(w, http.StatusOK, map[string]string{"address": member, "link": origin + "/activate?token=" + ps.activationLink(member)})
	}))
	// A first sign-in to an app, by somebody without a keyring yet. The app is a callback here
	// that trades the code and keeps what the ID token says of the keyring.
	callback := origin + "/first-app/callback"
	var handoff atomic.Value
	mux.HandleFunc("POST /__fixture/first-app", fixture(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("keyring") == "none" {
			for _, table := range []string{"keyring_app_keys", "keyring_wrappers", "keyrings"} {
				if _, err := db.Exec(`DELETE FROM `+table+` WHERE org_id=?`, org["id"]); err != nil {
					t.Error(err)
				}
			}
		}
		if c, _ := ps.db.GetOAuthClientByID("kyvault"); c == nil {
			newClient(t, ps.db, "kyvault", []string{callback}, []string{"openid"})
			if _, err := db.Exec(`UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='kyvault'`); err != nil {
				t.Error(err)
			}
			if _, err := db.Exec(`INSERT INTO org_apps (org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id='kyvault' ON CONFLICT (org_id,app_id) DO UPDATE SET enabled=TRUE`, org["id"]); err != nil {
				t.Error(err)
			}
		}
		q, _ := testHandoffQuery("kyvault", callback, testHandoffPoint(t))
		handoff.Store(map[string]any{})
		writePlatformJSON(w, http.StatusOK, map[string]string{"url": origin + "/oauth/authorize?" + q.Encode()})
	}))
	mux.HandleFunc("GET /first-app/callback", func(w http.ResponseWriter, r *http.Request) {
		tokens, err := ps.srv.oauthEngine.ExchangeAuthorizationCode(r.URL.Query().Get("code"), "kyvault", "", callback, strings.Repeat("k", 43))
		if err != nil {
			t.Error(err)
			http.Error(w, "no token: "+err.Error(), http.StatusBadRequest)
			return
		}
		claim, _ := idTokenClaims(t, tokens.IDToken)["keyring_handoff"].(map[string]any)
		handoff.Store(claim)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><title>App</title><p>Signed in to the app"))
	})
	mux.HandleFunc("GET /__fixture/first-app", fixture(func(w http.ResponseWriter, _ *http.Request) {
		writePlatformJSON(w, http.StatusOK, handoff.Load())
	}))
	mux.HandleFunc("GET /__fixture/done", fixture(func(w http.ResponseWriter, _ *http.Request) {
		var completed, wrappers int
		err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM orgs WHERE id=? AND onboarding_completed_at IS NOT NULL),
 (SELECT COUNT(*) FROM keyring_wrappers WHERE org_id=?)`, org["id"], org["id"]).Scan(&completed, &wrappers)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		writePlatformJSON(w, http.StatusOK, map[string]any{"completed": completed == 1, "wrappers": wrappers})
	}))
	mux.HandleFunc("POST /__fixture/stop", fixture(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		select {
		case done <- struct{}{}:
		default:
		}
	}))
	mux.Handle("/", ps.srv.httpServer.Handler)
	web := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = web.Serve(ln) }()
	defer web.Close()
	fmt.Printf("GUIDED_BROWSER origin=%s grant=%s address=%s control=%s\n", origin, grant, address, control)
	select {
	case <-done:
	case <-t.Context().Done():
	case <-time.After(10 * time.Minute):
		t.Fatal("guided browser fixture timed out")
	}
}
