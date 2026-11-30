package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	kysync "github.com/Busnes-app/kyidentity-server/internal/sync"
)

func TestGuidedHostedPasswordSetup(t *testing.T) {
	ps := newPlatformSuite(t)
	ps.noMail = true
	const address = "guided@mail.example.test"
	const password = "correct-horse-battery"
	grant := strings.Repeat("a", 64)
	deadline := time.Now().Add(25 * time.Minute).Unix()
	body := orgBody("guided", address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"onboarding_grant_hash":%q,"onboarding_deadline":%d`, address, crypto.HashSHA256(grant), deadline))
	const create = "/platform/v1/orgs/onboarding"
	if status, _, _ := ps.call(ps.portal, http.MethodPost, create, "not-billing", body); status != http.StatusForbidden {
		t.Fatalf("member credential: %d", status)
	}
	status, org, response := ps.call(ps.billing, http.MethodPost, create, "new-guided", body)
	if status != http.StatusCreated || org["hosted_signup_mode"] != "guided" || org["holder_activated"] != false || org["onboarding_completed_at"] != nil {
		t.Fatalf("create guided: %d %s", status, response)
	}
	if status, _, replay := ps.call(ps.billing, http.MethodPost, create, "new-guided", body); status != http.StatusCreated || replay != response {
		t.Fatalf("create replay: %d %s", status, replay)
	}
	orgPath := "/platform/v1/orgs/" + org["id"].(string)
	if status, _, _ := ps.call(ps.billing, http.MethodPost, orgPath+"/expire-hosted", "live-expiry", fmt.Sprintf(`{"revision":2,"delete_after":%d}`, deadline+60)); status != http.StatusConflict {
		t.Fatalf("live reservation expired: %d", status)
	}
	if ps.mailsTo(address) != 0 {
		t.Fatal("guided signup sent an invite")
	}

	post := func(path, origin string, withCSRF bool, data map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/onboarding/"+path, bytes.NewReader(payload))
		r.RemoteAddr = "192.0.2.3:1234"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if withCSRF {
			r.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: "csrf-fixture"})
			r.Header.Set("X-CSRF-Token", "csrf-fixture")
		}
		w := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(w, r)
		return w
	}
	origin := ps.srv.cfg.Origin
	data := map[string]string{"grant": grant, "password": password}
	if w := post("password", "https://other.example.test", true, data); w.Code != http.StatusForbidden {
		t.Fatalf("wrong origin: %d", w.Code)
	}
	if w := post("password", origin, false, data); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	if w := post("password", origin, true, map[string]string{"grant": crypto.HashSHA256(grant), "password": password}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong grant: %d", w.Code)
	}
	w := post("password", origin, true, data)
	if w.Code != http.StatusOK {
		t.Fatalf("set password: %d %s", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != guidedCookie || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("password setup did not issue only its secure scoped credential")
	}
	if w := post("password", origin, true, data); w.Code != http.StatusUnauthorized {
		t.Fatalf("grant replay: %d", w.Code)
	}
	if w := login(t, ps.srv, address, password); w.Code != http.StatusUnauthorized {
		t.Fatalf("pending account signed in: %d", w.Code)
	}
	u, err := ps.db.GetUserByEmail(address)
	if err != nil || u == nil || !u.Pending || u.Status == "active" || u.PasswordHash == "" {
		t.Fatalf("password setup did not keep a pending identity: %v", err)
	}
	if _, err := ps.db.Org(u.Org()).IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("guided holder can obtain a legacy link: %v", err)
	}
	get := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(w, r)
		return w
	}
	if w := get("/api/auth/me", cookies[0]); w.Code != http.StatusUnauthorized {
		t.Fatalf("setup cookie authenticated as a login: %d", w.Code)
	}
	if w := get("/api/onboarding/status", cookies[0]); w.Code != http.StatusOK {
		t.Fatalf("setup status: %d %s", w.Code, w.Body)
	}
	w = post("resume", origin, true, map[string]string{"address": address, "password": password})
	if w.Code != http.StatusOK || w.Result().Cookies()[0].Value == cookies[0].Value {
		t.Fatalf("resume did not rotate setup: %d", w.Code)
	}
	if w := get("/api/onboarding/status", cookies[0]); w.Code != http.StatusUnauthorized {
		t.Fatalf("old setup still works: %d", w.Code)
	}
	if status, org, _ := ps.call(ps.billing, http.MethodGet, orgPath, "", ""); status != http.StatusOK || org["hosted_signup_mode"] != "guided" || org["onboarding_completed_at"] != nil || org["hosted_holder_activated_at"] != nil {
		t.Fatalf("password setup changed the trial clock: %d %+v", status, org)
	}
	setup := w.Result().Cookies()[0].Value
	if err := completeFixtureGuidedSetup(t.Context(), ps.db, setup); err != nil {
		t.Fatal(err)
	}
	if err := completeFixtureGuidedSetup(t.Context(), ps.db, setup); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("setup credential survives completion: %v", err)
	}
	_, completed, _ := ps.call(ps.billing, http.MethodGet, orgPath, "", "")
	verifyGuidedEvent(t, ps, completed)
}

func verifyGuidedEvent(t *testing.T, ps *platformSuite, org map[string]any) {
	t.Helper()
	secret := strings.Repeat("s", 40)
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 4)
	billing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		h := syncauth.FromRequest(r)
		if _, signatureErr := syncauth.Verify([]byte(secret), h, body, syncauth.Options{}); err != nil || signatureErr != nil {
			t.Error("billing refused an unsigned fixture event", errors.Join(err, signatureErr))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if h.EventType == "org.onboarding_completed" {
			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil || decoded["event_id"] != h.EventID || decoded["type"] != h.EventType {
				t.Error("wire payload disagrees with its signed fields", err)
			}
			received <- body
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer billing.Close()
	eng := kysync.NewEngine(ps.db, ps.srv.cfg.EncryptionKey)
	eng.SetPlatformEventsURL(billing.URL)
	if err := eng.DeliverPlatformEvents(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(received) != 1 {
		t.Fatalf("signed completion deliveries = %d", len(received))
	}
	var body map[string]any
	if err := json.Unmarshal(<-received, &body); err != nil || org["onboarding_completed_at"] == nil || body["at"] != org["onboarding_completed_at"] || body["onboarding_completed_at"] != body["at"] || body["org_id"] != org["id"] {
		t.Fatalf("delivery and org read disagree: %v %v", body, err)
	}
}
