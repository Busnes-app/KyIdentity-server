package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// guidedBrowser is the onboarding page: it holds the setup cookie and CSRF token and
// adopts each rotated credential.
type guidedBrowser struct {
	t           *testing.T
	ps          *platformSuite
	setup, csrf string
	address     string
	org         map[string]any
}

func (b *guidedBrowser) post(path string, body any) *httptest.ResponseRecorder {
	b.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		b.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/onboarding/"+path, bytes.NewReader(raw))
	r.RemoteAddr = "192.0.2.50:1234"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", b.ps.srv.cfg.Origin)
	r.Header.Set("X-CSRF-Token", b.csrf)
	r.AddCookie(&http.Cookie{Name: guidedCookie, Value: b.setup})
	w := httptest.NewRecorder()
	b.ps.srv.httpServer.Handler.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == guidedCookie {
			b.setup = c.Value
		}
	}
	var out struct {
		CSRF string `json:"csrfToken"`
	}
	if json.Unmarshal(w.Body.Bytes(), &out) == nil && out.CSRF != "" {
		b.csrf = out.CSRF
	}
	return w
}

func (b *guidedBrowser) must(path string, body any) map[string]any {
	b.t.Helper()
	w := b.post(path, body)
	var out map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		b.t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	return out
}

func (b *guidedBrowser) status() *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/api/onboarding/status", nil)
	r.AddCookie(&http.Cookie{Name: guidedCookie, Value: b.setup})
	w := httptest.NewRecorder()
	b.ps.srv.httpServer.Handler.ServeHTTP(w, r)
	var out struct {
		CSRF string `json:"csrfToken"`
	}
	if json.Unmarshal(w.Body.Bytes(), &out) == nil && out.CSRF != "" {
		b.csrf = out.CSRF
	}
	return w
}

// guidedMailDown makes the in-memory recovery mail fail, as an SMTP outage would.
var guidedMailDown atomic.Bool

// newGuidedSuite is a multi-tenant server whose recovery mail and SMS land in memory.
func newGuidedSuite(t *testing.T, opts ...func(*config.Config)) (*platformSuite, *sms.Sink) {
	ps := newPlatformSuiteWithMail(t, "", opts...)
	ps.noMail = true
	sink := &sms.Sink{}
	ps.srv.sms, ps.srv.smsSink = sink, sink
	ps.srv.recoveryMail = func() (func(to, subject, body string) error, error) {
		return func(to, subject, body string) error {
			if guidedMailDown.Load() {
				return errors.New("mail is down")
			}
			ps.mu.Lock()
			defer ps.mu.Unlock()
			ps.mail = append(ps.mail, sentMail{to, subject, body})
			return nil
		}, nil
	}
	return ps, sink
}

// startGuided reserves a guided org and sets its password over OPAQUE.
func startGuided(t *testing.T, ps *platformSuite, name string) *guidedBrowser {
	t.Helper()
	address, grant, org := createGuided(t, ps, name)
	w := redeemLink(t, ps.srv, "onboarding_grant", grant, "first chosen phrase for "+name)
	b := &guidedBrowser{t: t, ps: ps, address: address, org: org}
	for _, c := range w.Result().Cookies() {
		if c.Name == guidedCookie {
			b.setup = c.Value
		}
	}
	if w.Code != http.StatusOK || b.setup == "" {
		t.Fatalf("register/finish: %d %s", w.Code, w.Body)
	}
	if w := b.status(); w.Code != http.StatusOK {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	return b
}

// createGuided reserves a guided org as billing does and returns its onboarding grant.
func createGuided(t *testing.T, ps *platformSuite, name string) (address, grant string, org map[string]any) {
	t.Helper()
	address = name + "@mail.example.test"
	grant, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	body := orgBody(name, address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"onboarding_grant_hash":%q,"onboarding_deadline":%d`,
		address, crypto.HashSHA256(grant), time.Now().Add(119*time.Minute).Unix()))
	status, org, out := ps.call(ps.billing, http.MethodPost, "/platform/v1/orgs/onboarding", "create-"+name, body)
	if status != http.StatusCreated {
		t.Fatalf("create guided: %d %s", status, out)
	}
	return address, grant, org
}

// smsSeen counts the sink messages a test already read, per sink and number.
var smsSeen = map[string]int{}

var sixDigits = regexp.MustCompile(`\b\d{6}\b`)

// waitMessage drains the queue until a message to `to` arrives and returns its body.
func waitMessage(t *testing.T, ps *platformSuite, sink *sms.Sink, to string) string {
	t.Helper()
	for range 50 {
		ps.srv.deliverRecovery(t.Context())
		ps.mu.Lock()
		for i := len(ps.mail) - 1; i >= 0; i-- {
			if ps.mail[i].to == to {
				body := ps.mail[i].body
				ps.mail = append(ps.mail[:i], ps.mail[i+1:]...)
				ps.mu.Unlock()
				return body
			}
		}
		ps.mu.Unlock()
		if msgs, key := sink.Messages(to), fmt.Sprintf("%p %s", sink, to); len(msgs) > smsSeen[key] {
			smsSeen[key] = len(msgs)
			return msgs[len(msgs)-1].Body
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no message to %s", to)
	return ""
}

func (b *guidedBrowser) verifyContact(sink *sms.Sink, kind, contact, to string) {
	b.t.Helper()
	b.must("recovery/start", map[string]string{"kind": kind, "contact": contact})
	code := sixDigits.FindString(waitMessage(b.t, b.ps, sink, to))
	wrong := fmt.Sprintf("%06d", (atoi(code)+1)%1000000)
	if w := b.post("recovery/verify", map[string]string{"code": wrong}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "proof_rejected") {
		b.t.Fatalf("wrong code: %d %s", w.Code, w.Body)
	}
	b.must("recovery/verify", map[string]string{"code": code})
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// enrolPasskey registers a passkey through the guided routes, then proves it with a fresh
// user-verified assertion.
func (b *guidedBrowser) enrolPasskey(a *testAuthenticator) {
	b.t.Helper()
	b.registerPasskey(a)
	b.assert(a, 0x01|0x04, http.StatusOK)
}

func (b *guidedBrowser) registerPasskey(a *testAuthenticator) beginRegistrationResponse {
	b.t.Helper()
	var reg beginRegistrationResponse
	raw, _ := json.Marshal(b.must("passkey/begin", map[string]any{}))
	_ = json.Unmarshal(raw, &reg)
	b.must("passkey/finish", map[string]string{"credentialId": a.credID, "attestationObject": a.attestationObject(b.t, reg.RPID, 0x41|0x04),
		"clientDataJSON": b64(a.clientData(b.t, "webauthn.create", reg.Challenge, b.ps.srv.cfg.Origin))})
	return reg
}

// guidedPhone is a KyAuth paired through the guided routes.
type guidedPhone struct {
	id  string
	key *ecdsa.PrivateKey
}

func (b *guidedBrowser) pairPhone(name string) guidedPhone {
	b.t.Helper()
	pair := b.must("kyauth/pair", map[string]any{})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	w := anonPost(b.t, b.ps.srv, "/api/notifications/native/register", map[string]string{"pairingToken": pair["pairingToken"].(string),
		"deviceName": name, "deviceIdentifier": name, "platform": "android", "publicKey": base64.StdEncoding.EncodeToString(der), "pushToken": "fcm-" + name})
	var reg struct{ DeviceID string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reg) != nil {
		b.t.Fatalf("pair: %d %s", w.Code, w.Body)
	}
	return guidedPhone{reg.DeviceID, key}
}

// answer is phone's signed answer to a request, and the body that finishes it.
func (b *guidedBrowser) answer(ch map[string]any, phone guidedPhone, approve bool) map[string]string {
	b.t.Helper()
	id, digits := ch["challengeId"].(string), ch["matchDigits"].(string)
	pc, err := b.ps.db.GetMFAChallenge(id)
	if err != nil || pc == nil {
		b.t.Fatal(err)
	}
	if w := anonPost(b.t, b.ps.srv, "/api/mfa/push/respond", map[string]any{"challengeId": id, "deviceId": phone.id, "selectedDigits": digits, "approve": approve,
		"signature": signPush(b.t, phone.key, phone.id, pc, b.ps.srv.cfg.Origin, approve, digits)}); w.Code != http.StatusOK {
		b.t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	return map[string]string{"challengeId": id}
}

// refused checks that a step is refused with this status and error code.
func (b *guidedBrowser) refused(path string, body any, status int, code string) {
	b.t.Helper()
	if w := b.post(path, body); w.Code != status || !strings.Contains(w.Body.String(), `"`+code+`"`) {
		b.t.Fatalf("%s: %d %s, want %d %s", path, w.Code, w.Body, status, code)
	}
}

// ringing records the devices a push went to.
type ringing struct {
	mu  sync.Mutex
	ids []string
}

func (r *ringing) SendPush(d store.NativeDevice, _ mfa.MFAChallengePush) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, d.ID)
	return nil
}

func (r *ringing) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := r.ids
	r.ids = nil
	return ids
}

func (b *guidedBrowser) assert(a *testAuthenticator, flags byte, want int) {
	b.t.Helper()
	var login beginLoginResponse
	raw, _ := json.Marshal(b.must("passkey/assert/begin", map[string]any{}))
	_ = json.Unmarshal(raw, &login)
	a.signCount++
	data := a.authData(login.RPID, flags)
	client := a.clientData(b.t, "webauthn.get", login.Challenge, b.ps.srv.cfg.Origin)
	if w := b.post("passkey/assert/finish", map[string]string{"credentialId": a.credID, "authenticatorData": b64(data),
		"clientDataJSON": b64(client), "signature": a.sign(b.t, data, client)}); w.Code != want {
		b.t.Fatalf("assertion: %d %s", w.Code, w.Body)
	}
}

func keyringBody(user, org string) map[string]any {
	sealed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 60))
	return map[string]any{"keyring_version": uuid.NewString(), "org_id": org, "user_id": user,
		"device":   map[string]string{"id": uuid.NewString(), "kind": "device", "sealed": sealed, "device_hash": strings.Repeat("ab", 32)},
		"recovery": map[string]string{"id": uuid.NewString(), "kind": "recovery", "sealed": sealed}}
}

func (b *guidedBrowser) holder() *store.User {
	b.t.Helper()
	u, err := b.ps.db.GetUserByEmail(b.address)
	if err != nil || u == nil {
		b.t.Fatal("holder missing", err)
	}
	return u
}

// TestGuidedOnboardingEndToEnd drives every build B step over HTTP: password (OPAQUE),
// verified recovery email, passkey with a fresh assertion, keyring and Emergency Kit
// wrappers. Completion fires org.onboarding_completed, which a billing stand-in receives
// signed. Then both reset routes set a new password through a reset ticket.
func TestGuidedOnboardingEndToEnd(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	b := startGuided(t, ps, "journey")
	u := b.holder()
	org := b.org["id"].(string)

	// Every step needs this origin and the CSRF token bound to the current setup credential.
	for name, mutate := range map[string]func(*http.Request){
		"foreign origin": func(r *http.Request) { r.Header.Set("Origin", "https://billing.example.test") },
		"unbound csrf": func(r *http.Request) {
			r.Header.Set("X-CSRF-Token", "s.forged")
			r.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: "s.forged"})
		},
		"no csrf": func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/onboarding/passkey/begin", strings.NewReader(`{}`))
		r.Header.Set("Origin", ps.srv.cfg.Origin)
		r.Header.Set("X-CSRF-Token", b.csrf)
		r.AddCookie(&http.Cookie{Name: guidedCookie, Value: b.setup})
		mutate(r)
		w := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Status names the holder's own keyring scope, which the browser binds its wrappers to.
	var st struct {
		Issuer string `json:"issuer"`
		Steps  struct {
			User string `json:"user_id"`
			Org  string `json:"org_id"`
		} `json:"steps"`
	}
	if w := b.status(); json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Issuer != ps.srv.cfg.IssuerURL || st.Steps.User != u.ID || st.Steps.Org != org {
		t.Fatalf("status keyring scope: %s", w.Body)
	}
	// The keyring is the last step: never before the contact and factor.
	if w := b.post("keyring", keyringBody(u.ID, org)); w.Code != http.StatusConflict {
		t.Fatalf("keyring first: %d %s", w.Code, w.Body)
	}
	if _, err := rawDB(t, ps).Exec(`INSERT INTO proved_domains(domain,first_proved_at) VALUES('hosted-customer.example.org',1)`); err != nil {
		t.Fatal(err)
	}
	for _, refused := range []string{"x@zentri.me", "x@krotrimail.com", "x@mail.krotri.com", "x@Zentrimail.com", "x@mail.example.test",
		"x@team.hosted-customer.example.org", "not an address", "Name <x@outside.example.org>"} {
		if w := b.post("recovery/start", map[string]string{"kind": "email", "contact": refused}); w.Code != http.StatusBadRequest {
			t.Errorf("recovery email %q: %d %s", refused, w.Code, w.Body)
		}
	}
	// A new code drops the one it replaced, even while mail is down and both would retry.
	guidedMailDown.Store(true)
	defer guidedMailDown.Store(false)
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "first@outside.example.org"})
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "second@outside.example.org"})
	// The per-source send cap keys on the rotating address token, never the address (#477).
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_sends WHERE source LIKE '%192.0.2.50%' OR prefix<>'' OR source NOT LIKE 'iph\_%' ESCAPE '\'`); n != 0 {
		t.Fatalf("%d recovery sends keep the client address", n)
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_sends`); n != 2 {
		t.Fatalf("%d recovery sends recorded, want 2", n)
	}
	ps.srv.deliverRecovery(t.Context())
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_outbox WHERE user_id=?`, u.ID); n != 1 {
		t.Fatalf("%d code messages queued, want only the newest", n)
	}
	guidedMailDown.Store(false)
	if _, err := rawDB(t, ps).Exec(`DELETE FROM recovery_sends`); err != nil {
		t.Fatal(err)
	}
	// A domain proved while its code is in flight: the right code no longer verifies it.
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "x@later.example.org"})
	late := sixDigits.FindString(waitMessage(t, ps, sink, "x@later.example.org"))
	if _, err := rawDB(t, ps).Exec(`INSERT INTO proved_domains(domain,first_proved_at) VALUES('later.example.org',1)`); err != nil {
		t.Fatal(err)
	}
	if w := b.post("recovery/verify", map[string]string{"code": late}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_contact") {
		t.Fatalf("contact on a newly hosted domain: %d %s", w.Code, w.Body)
	}
	cooldown(t, ps)
	b.verifyContact(sink, "email", "Alt@Outside.Example.org", "alt@outside.example.org")
	a := newTestAuthenticator(t, "Z3VpZGVkLWpvdXJuZXk")
	// A passkey without user verification is no factor.
	var reg beginRegistrationResponse
	raw, _ := json.Marshal(b.must("passkey/begin", map[string]any{}))
	_ = json.Unmarshal(raw, &reg)
	if w := b.post("passkey/finish", map[string]string{"credentialId": a.credID, "attestationObject": a.attestationObject(t, reg.RPID, 0x41),
		"clientDataJSON": b64(a.clientData(t, "webauthn.create", reg.Challenge, ps.srv.cfg.Origin))}); w.Code != http.StatusUnauthorized {
		t.Fatalf("unverified passkey: %d %s", w.Code, w.Body)
	}
	b.enrolPasskey(a)
	b.assert(a, 0x01, http.StatusUnauthorized) // no user verification, no proof
	if got := count(t, ps, `SELECT COUNT(*) FROM users WHERE id=? AND guided_factor_bit=4 AND pending`, u.ID); got != 1 {
		t.Fatal("passkey not recorded as the factor")
	}
	_, before, _ := ps.call(ps.billing, http.MethodGet, "/platform/v1/orgs/"+org, "", "")
	if before["onboarding_completed_at"] != nil {
		t.Fatal("completed before the keyring")
	}
	done := b.must("keyring", keyringBody(u.ID, org))
	if done["completed"] != true {
		t.Fatalf("keyring did not complete onboarding: %v", done)
	}
	if w := b.status(); w.Code != http.StatusUnauthorized {
		t.Fatalf("setup credential outlived completion: %d", w.Code)
	}
	_, completed, _ := ps.call(ps.billing, http.MethodGet, "/platform/v1/orgs/"+org, "", "")
	verifyGuidedEvent(t, ps, completed)
	if h := b.holder(); h.Pending || h.Status != "active" || h.EmailVerifiedAt == nil {
		t.Fatalf("holder not active with a verified allocated primary after completion: %+v", h)
	}

	// Forgotten password by the verified email: an unknown contact gets the same answer
	// and no message; the right one gets a link, which buys a ticket, which OPAQUE spends.
	start := func(kind, contact string) {
		t.Helper()
		w := anonPostFrom(t, ps.srv, "192.0.2.60", "/api/auth/recovery/start", map[string]string{"address": b.address, "kind": kind, "contact": contact})
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != recoveryStartAnswer {
			t.Fatalf("recovery start: %d %s", w.Code, w.Body)
		}
		ps.srv.onboarding.background.Wait()
	}
	start("email", "someone@outside.example.org")
	start("sms", "+1 202 555 0143")
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_proofs WHERE user_id=? AND purpose='reset'`, u.ID); n != 0 {
		t.Fatalf("an unverified contact got %d reset proofs", n)
	}
	cooldown(t, ps)
	start("email", "ALT@outside.example.org")
	link := regexp.MustCompile(`/recover#token=([0-9a-f]{64})`).FindStringSubmatch(waitMessage(t, ps, sink, "alt@outside.example.org"))
	if link == nil {
		t.Fatal("reset mail carried no link")
	}
	redeem := func(body map[string]string) string {
		t.Helper()
		w := anonPostFrom(t, ps.srv, "192.0.2.61", "/api/auth/recovery/redeem", body)
		var out struct{ Ticket string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Ticket
	}
	ticket := redeem(map[string]string{"token": link[1]})
	if ticket == "" || redeem(map[string]string{"token": link[1]}) != "" {
		t.Fatal("reset link did not buy exactly one ticket")
	}
	wrappers := count(t, ps, `SELECT COUNT(*) FROM keyring_wrappers WHERE user_id=?`, u.ID)
	session := newSessionFor(t, ps.db, b.holder())
	if w := redeemLink(t, ps.srv, "recovery_ticket", ticket, "second chosen phrase"); w.Code != http.StatusOK {
		t.Fatalf("reset register: %d %s", w.Code, w.Body)
	}
	if w := redeemLink(t, ps.srv, "recovery_ticket", ticket, "third chosen phrase"); w.Code != http.StatusBadRequest {
		t.Fatalf("ticket replay: %d %s", w.Code, w.Body)
	}
	if _, version, err := ps.db.OpaqueRecord(u.ID); err != nil || version != 2 {
		t.Fatalf("reset record version %d: %v", version, err)
	}
	if s, _ := ps.db.GetSessionByTokenHash(crypto.HashSHA256(session), time.Hour); s != nil {
		t.Fatal("reset left a session alive")
	}
	if count(t, ps, `SELECT COUNT(*) FROM keyring_wrappers WHERE user_id=?`, u.ID) != wrappers || count(t, ps, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=?`, u.ID) != 1 {
		t.Fatal("reset touched factors or wrappers")
	}
	if notice := waitMessage(t, ps, sink, "alt@outside.example.org"); !strings.Contains(notice, "was just reset") || strings.Contains(notice, "token") {
		t.Fatalf("reset notice: %q", notice)
	}

	// A passkey and a fresh, user-verified assertion buy a ticket; without verification, none.
	passkeyTicket := func(flags byte) string {
		t.Helper()
		var login beginLoginResponse
		w := anonPostFrom(t, ps.srv, "192.0.2.62", "/api/auth/recovery/passkey/begin", map[string]string{"address": b.address})
		_ = json.Unmarshal(w.Body.Bytes(), &login)
		a.signCount++
		data := a.authData(login.RPID, flags)
		client := a.clientData(t, "webauthn.get", login.Challenge, ps.srv.cfg.Origin)
		w = anonPostFrom(t, ps.srv, "192.0.2.62", "/api/auth/recovery/passkey/finish", map[string]string{"address": b.address, "credentialId": a.credID,
			"authenticatorData": b64(data), "clientDataJSON": b64(client), "signature": a.sign(t, data, client), "userHandle": b64([]byte(u.ID))})
		var out struct{ Ticket string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Ticket
	}
	if passkeyTicket(0x01) != "" {
		t.Fatal("an assertion without user verification bought a ticket")
	}
	if w := redeemLink(t, ps.srv, "recovery_ticket", passkeyTicket(0x01|0x04), "fourth chosen phrase"); w.Code != http.StatusOK {
		t.Fatalf("passkey reset: %d %s", w.Code, w.Body)
	}

	// A password change, or revoked access, ends every outstanding link and ticket.
	// TestRecoverySendBudgets covers the caps; here the ledger is cleared between sends.
	pendingLink := func() string {
		t.Helper()
		if _, err := rawDB(t, ps).Exec(`DELETE FROM recovery_sends`); err != nil {
			t.Fatal(err)
		}
		start("email", "alt@outside.example.org")
		for range 3 { // reset notices may be queued first
			if m := regexp.MustCompile(`/recover#token=([0-9a-f]{64})`).FindStringSubmatch(waitMessage(t, ps, sink, "alt@outside.example.org")); m != nil {
				return m[1]
			}
		}
		t.Fatal("reset mail carried no link")
		return ""
	}
	for name, end := range map[string]func(){
		"password change": func() {
			record, current, err := ps.db.OpaqueRecord(u.ID)
			if err == nil {
				err = ps.db.SetOpaqueRecord(u.ID, opaque.Version, current+1, record)
			}
			if err != nil {
				t.Fatal(err)
			}
		},
		"access revocation": func() {
			if err := ps.db.Org(u.Org()).RevokeUserAccess(u.ID, nil); err != nil {
				t.Fatal(err)
			}
		},
	} {
		ticket, token := passkeyTicket(0x01|0x04), pendingLink()
		end()
		if w := redeemLink(t, ps.srv, "recovery_ticket", ticket, "fifth chosen phrase"); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: an earlier ticket still resets: %d %s", name, w.Code, w.Body)
		}
		if redeem(map[string]string{"token": token}) != "" {
			t.Fatalf("%s: an earlier link still buys a ticket", name)
		}
	}

	// Once the contact's domain is hosted, an earlier link buys nothing and no new one is sent.
	token := pendingLink()
	if _, err := rawDB(t, ps).Exec(`INSERT INTO proved_domains(domain,first_proved_at) VALUES('outside.example.org',1)`); err != nil {
		t.Fatal(err)
	}
	if redeem(map[string]string{"token": token}) != "" {
		t.Fatal("a link to a newly hosted domain bought a ticket")
	}
	if _, err := rawDB(t, ps).Exec(`DELETE FROM recovery_sends`); err != nil {
		t.Fatal(err)
	}
	start("email", "alt@outside.example.org")
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_proofs WHERE user_id=? AND purpose='reset'`, u.ID); n != 0 {
		t.Fatalf("a newly hosted domain got %d reset proofs", n)
	}
}

// TestGuidedSMSAndKyAuth: a US mobile verified by an SMS code through the sink, KyAuth as
// the factor through number matching, and KyAuth alone cannot reset the password.
func TestGuidedSMSAndKyAuth(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	b := startGuided(t, ps, "kyauth")
	u := b.holder()
	for _, refused := range []string{"+44 20 7946 0018", "416 555 0100", "+1 800 555 0100", "202 155 0100", "12025550100x"} {
		if w := b.post("recovery/start", map[string]string{"kind": "sms", "contact": refused}); w.Code != http.StatusBadRequest {
			t.Errorf("sms %q: %d %s", refused, w.Code, w.Body)
		}
	}
	// Five wrong codes spend the proof: the right one no longer verifies.
	b.must("recovery/start", map[string]string{"kind": "sms", "contact": "2025550143"})
	code := sixDigits.FindString(waitMessage(t, ps, sink, "+12025550143"))
	for range store.RecoveryMaxAttempts {
		b.post("recovery/verify", map[string]string{"code": fmt.Sprintf("%06d", (atoi(code)+1)%1000000)})
	}
	if w := b.post("recovery/verify", map[string]string{"code": code}); w.Code != http.StatusBadRequest {
		t.Fatalf("right code after five wrong ones: %d %s", w.Code, w.Body)
	}
	cooldown(t, ps)
	b.verifyContact(sink, "sms", "(202) 555-0143", "+12025550143")

	pair := b.must("kyauth/pair", map[string]any{})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	w := anonPost(t, ps.srv, "/api/notifications/native/register", map[string]string{"pairingToken": pair["pairingToken"].(string),
		"deviceName": "phone", "deviceIdentifier": "phone-1", "platform": "android", "publicKey": base64.StdEncoding.EncodeToString(der), "pushToken": "fcm-token"})
	var reg struct{ DeviceID string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reg) != nil {
		t.Fatalf("pair: %d %s", w.Code, w.Body)
	}
	ch := b.must("kyauth/challenge", map[string]any{})
	id := ch["challengeId"].(string)
	if w := b.post("kyauth/finish", map[string]string{"challengeId": id}); w.Code != http.StatusBadRequest {
		t.Fatalf("unanswered push accepted: %d %s", w.Code, w.Body)
	}
	pc, err := ps.db.GetMFAChallenge(id)
	if err != nil || pc == nil {
		t.Fatal(err)
	}
	approval := map[string]any{"challengeId": id, "deviceId": reg.DeviceID, "selectedDigits": ch["matchDigits"], "approve": true,
		"signature": signPush(t, key, reg.DeviceID, pc, ps.srv.cfg.Origin, true, ch["matchDigits"].(string))}
	if w := anonPost(t, ps.srv, "/api/mfa/push/respond", approval); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	b.must("kyauth/finish", map[string]string{"challengeId": id})
	if w := b.post("kyauth/finish", map[string]string{"challengeId": id}); w.Code != http.StatusBadRequest {
		t.Fatalf("push approval replayed: %d %s", w.Code, w.Body)
	}
	if done := b.must("keyring", keyringBody(u.ID, b.org["id"].(string))); done["completed"] != true {
		t.Fatalf("KyAuth onboarding did not complete: %v", done)
	}
	// KyAuth is no reset credential: no passkey, so the passkey route issues nothing.
	w = anonPostFrom(t, ps.srv, "192.0.2.70", "/api/auth/recovery/passkey/begin", map[string]string{"address": b.address})
	var login beginLoginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &login)
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_proofs WHERE user_id=? AND purpose='ticket'`, u.ID); n != 0 {
		t.Fatal("KyAuth holder holds a reset ticket")
	}
	// Once the day's texts are used up, no text goes out and the answer is the usual one.
	cooldown(t, ps)
	resets := func() int {
		return count(t, ps, `SELECT COUNT(*) FROM recovery_proofs WHERE user_id=? AND purpose='reset'`, u.ID)
	}
	before := resets()
	if _, err := rawDB(t, ps).Exec(`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at)
 WITH RECURSIVE f(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM f WHERE n<500) SELECT 'fill-'||n,'sms','fill','fill','fill','',FALSE,? FROM f`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	w = anonPostFrom(t, ps.srv, "192.0.2.72", "/api/auth/recovery/start", map[string]string{"address": b.address, "kind": "sms", "contact": "202-555-0143"})
	ps.srv.onboarding.background.Wait()
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != recoveryStartAnswer || resets() != before {
		t.Fatalf("no texts left: %d %s, %d new proofs", w.Code, w.Body, resets()-before)
	}
	if _, err := rawDB(t, ps).Exec(`DELETE FROM recovery_sends WHERE user_id='fill'`); err != nil {
		t.Fatal(err)
	}
	// Nor does a call where none may be made.
	w = anonPostFrom(t, ps.srv, "192.0.2.73", "/api/auth/recovery/start", map[string]string{"address": b.address, "kind": "sms", "contact": "202-555-0143", "delivery": "call"})
	ps.srv.onboarding.background.Wait()
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != recoveryStartAnswer || resets() != before {
		t.Fatalf("a call without calls: %d %s, %d new proofs", w.Code, w.Body, resets()-before)
	}
	// The SMS route resets with a code to the verified number.
	anonPostFrom(t, ps.srv, "192.0.2.71", "/api/auth/recovery/start", map[string]string{"address": b.address, "kind": "sms", "contact": "202-555-0143"})
	ps.srv.onboarding.background.Wait()
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_sends WHERE user_id=? AND country<>'US'`, u.ID); n != 0 {
		t.Fatalf("%d texts don't name their country", n)
	}
	code = sixDigits.FindString(waitMessage(t, ps, sink, "+12025550143"))
	w = anonPostFrom(t, ps.srv, "192.0.2.71", "/api/auth/recovery/redeem", map[string]string{"address": b.address, "code": code})
	var out struct{ Ticket string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Ticket == "" {
		t.Fatalf("sms redeem: %d %s", w.Code, w.Body)
	}
	// A country removed after the code was proved also refuses the ticket, without spending it.
	ps.srv.cfg.Verify = &sms.Config{Countries: mustCountries(t, "DE")}
	if w := redeemLink(t, ps.srv, "recovery_ticket", out.Ticket, "kyauth holder new phrase"); w.Code == http.StatusOK {
		t.Fatal("a ticket for a removed country reset the password")
	}
	ps.srv.cfg.Verify = nil
	if w := redeemLink(t, ps.srv, "recovery_ticket", out.Ticket, "kyauth holder new phrase"); w.Code != http.StatusOK {
		t.Fatalf("sms reset: %d %s", w.Code, w.Body)
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_outbox WHERE notice AND channel='sms'`); n != 0 {
		t.Fatal("phone-only reset queued an SMS security notice")
	}
	if notice, err := ps.db.Org(u.Org()).RecoveryNotice(u.ID); err != nil || !strings.Contains(notice, "Your password was reset") {
		t.Fatalf("account notice: %q %v", notice, err)
	}
}

func rawDB(t *testing.T, ps *platformSuite) *sql.DB {
	t.Helper()
	// The server may be writing in the background (deliverRecoverySoon): wait for the lock.
	db, err := store.OpenRawForTest(ps.srv.cfg.DBPath + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func count(t *testing.T, ps *platformSuite, q string, args ...any) int {
	t.Helper()
	var n int
	if err := rawDB(t, ps).QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newSessionFor(t *testing.T, db *store.Store, u *store.User) string {
	t.Helper()
	return newSession(t, db, u, time.Now().UTC().Add(time.Hour))
}

// recoveryStartAnswer is what every reset request gets, whatever happened to it.
const recoveryStartAnswer = `{"message":"If those details match, we'll send reset instructions. If no text or call arrives, use your recovery email or another recovery method.","success":true}`

// cooldown ages the send ledger past the per-number one-minute cooldown.
func cooldown(t *testing.T, ps *platformSuite) {
	t.Helper()
	if _, err := rawDB(t, ps).Exec(`UPDATE recovery_sends SET at=at-120`); err != nil {
		t.Fatal(err)
	}
}

// The guided page shows Krotri copy only in the hosted build.
func TestGuidedBrandFollowsBuild(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	w := httptest.NewRecorder()
	ps.srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/onboarding/brand", nil))
	if want := fmt.Sprintf(`{"hosted":%t}`, config.HostedBuild); strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("brand: %d %s, want %s", w.Code, w.Body, want)
	}
	// The start-again page links to the signup page, once the server names one.
	ps.srv.cfg.SignupURL = "https://signup.example.test/trial"
	w = httptest.NewRecorder()
	ps.srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/onboarding/brand", nil))
	if !strings.Contains(w.Body.String(), `"signup":"https://signup.example.test/trial"`) {
		t.Fatalf("brand with a signup page: %s", w.Body)
	}
}

// timePasses ages everything a holder's setup depends on, as if they had waited d.
func (b *guidedBrowser) timePasses(d time.Duration) {
	b.t.Helper()
	db, user, seconds := rawDB(b.t, b.ps), b.holder().ID, int64(d/time.Second)
	var ends time.Time
	if err := db.QueryRow(`SELECT expires_at FROM webauthn_challenges WHERE challenge=?`, crypto.HashSHA256(b.setup)).Scan(&ends); err != nil {
		b.t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TRIGGER IF EXISTS orgs_guided_write_once ON orgs`); err != nil { // SQLite takes no table
		if _, err := db.Exec(`DROP TRIGGER IF EXISTS orgs_guided_write_once`); err != nil {
			b.t.Fatal(err)
		}
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE orgs SET onboarding_deadline=onboarding_deadline-? WHERE id=?`, []any{seconds, b.org["id"]}},
		{`UPDATE users SET guided_credential_at=guided_credential_at-? WHERE id=?`, []any{seconds, user}},
		{`UPDATE recovery_proofs SET expires_at=expires_at-?,created_at=created_at-? WHERE user_id=?`, []any{seconds, seconds, user}},
		{`UPDATE webauthn_challenges SET expires_at=? WHERE challenge=?`, []any{ends.Add(-d), crypto.HashSHA256(b.setup)}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			b.t.Fatal(err)
		}
	}
}

// The page calls nothing while the holder waits for a mailed code: the setup outlasts it.
func TestGuidedSetupOutlastsTheMailedCode(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	b := startGuided(t, ps, "slowmail")
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "slow@outside.example.org"})
	code := sixDigits.FindString(waitMessage(t, ps, sink, "slow@outside.example.org"))
	b.timePasses(11 * time.Minute)
	b.must("recovery/verify", map[string]string{"code": code})
	if store.GuidedSessionTTL <= recoveryEmailCodeTTL {
		t.Fatalf("a setup of %v ends before a mailed code of %v", store.GuidedSessionTTL, recoveryEmailCodeTTL)
	}
}

// An hour after the signup the holder signs in again and finishes. Past the deadline the same
// right password gets the wrong password's answer, and nothing else continues the setup.
func TestGuidedFinishesAfterAnHourButNotPastTheDeadline(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	b, late := startGuided(t, ps, "anhour"), startGuided(t, ps, "toolate")
	b.verifyContact(sink, "email", "hour@outside.example.org", "hour@outside.example.org")
	b.timePasses(time.Hour)
	if w := b.status(); w.Code != http.StatusUnauthorized {
		t.Fatalf("an hour without a step: %d %s", w.Code, w.Body)
	}
	back := b.signIn("first chosen phrase for anhour")
	a := newTestAuthenticator(t, "Z3VpZGVkLWFuLWhvdXI")
	back.enrolPasskey(a)
	if done := back.must("keyring", keyringBody(back.holder().ID, back.org["id"].(string))); done["completed"] != true {
		t.Fatalf("not completed after an hour: %v", done)
	}

	late.timePasses(119 * time.Minute)
	if w := late.status(); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_setup") {
		t.Fatalf("status past the deadline: %d %s", w.Code, w.Body)
	}
	right, wrong := login(t, ps.srv, late.address, "first chosen phrase for toolate"), login(t, ps.srv, late.address, "a wrong phrase entirely")
	if right.Code != http.StatusUnauthorized || right.Code != wrong.Code || right.Body.String() != wrong.Body.String() || len(right.Result().Cookies()) != 0 {
		t.Fatalf("past the deadline the right password reads as %d %s, a wrong one as %d %s", right.Code, right.Body, wrong.Code, wrong.Body)
	}
}

// TestGuidedManualPINPairingUsesStatusUserID proves the exact User ID and issuer shown on
// step 3 (from GET /api/onboarding/status) complete manual PIN pairing in /api/notifications/native/register.
func TestGuidedManualPINPairingUsesStatusUserID(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	b := startGuided(t, ps, "pinpair")
	sw := b.status()
	var st struct {
		Issuer string `json:"issuer"`
		Steps  struct {
			UserID string `json:"user_id"`
		} `json:"steps"`
	}
	if sw.Code != http.StatusOK || json.Unmarshal(sw.Body.Bytes(), &st) != nil || st.Steps.UserID == "" || st.Issuer == "" {
		t.Fatalf("status: %d %s", sw.Code, sw.Body)
	}
	pair := b.must("kyauth/pair", map[string]any{})
	var qr struct {
		ServerURL string `json:"serverUrl"`
		UserID    string `json:"userId"`
		PINCode   string `json:"pinCode"`
	}
	if err := json.Unmarshal([]byte(pair["qrPayload"].(string)), &qr); err != nil {
		t.Fatalf("qrPayload: %v", err)
	}
	if qr.UserID != st.Steps.UserID || qr.ServerURL != st.Issuer || qr.PINCode != pair["pinCode"].(string) {
		t.Fatalf("qr mismatch: qr=%+v status=(%q, %q) pin=%q", qr, st.Steps.UserID, st.Issuer, pair["pinCode"])
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := base64.StdEncoding.EncodeToString(der)
	// PIN without User ID must be refused; pairing needs both.
	if w := anonPost(t, ps.srv, "/api/notifications/native/register", map[string]string{
		"pinCode": pair["pinCode"].(string), "deviceName": "phone", "deviceIdentifier": "pin-1",
		"platform": "android", "publicKey": pub, "pushToken": "fcm-token",
	}); w.Code != http.StatusBadRequest {
		t.Fatalf("PIN without userId accepted: %d %s", w.Code, w.Body)
	}
	// PIN + exact status user_id succeeds.
	if w := anonPost(t, ps.srv, "/api/notifications/native/register", map[string]string{
		"pinCode": pair["pinCode"].(string), "userId": st.Steps.UserID, "deviceName": "phone", "deviceIdentifier": "pin-1",
		"platform": "android", "publicKey": pub, "pushToken": "fcm-token",
	}); w.Code != http.StatusOK {
		t.Fatalf("manual PIN pairing with status user_id failed: %d %s", w.Code, w.Body)
	}
}

// TestGuidedResumeAfterExpiry: a pending holder whose setup credential lapsed signs in with
// the OPAQUE password into the guided flow only, on a fresh credential. It never gets a
// session or token; a wrong password, another holder's password and a holder who has no
// password yet get the ordinary refusal.
func TestGuidedResumeAfterExpiry(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	a := startGuided(t, ps, "resumea")
	other := startGuided(t, ps, "resumeb")
	_, _, org := createGuided(t, ps, "resumec") // reserved, password not chosen yet
	_ = org
	pwA, pwB := "first chosen phrase for resumea", "first chosen phrase for resumeb"
	lapse := func(b *guidedBrowser) {
		t.Helper()
		if _, err := rawDB(t, ps).Exec(`UPDATE webauthn_challenges SET expires_at=? WHERE purpose='guided_onboarding_session' AND user_id=?`, time.Now().UTC().Add(-time.Minute), b.holder().ID); err != nil {
			t.Fatal(err)
		}
		if w := b.status(); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_setup") {
			t.Fatalf("lapsed credential: %d %s", w.Code, w.Body)
		}
	}
	// An account under a many-address password attack gets the ordinary second-factor refusal.
	if _, err := rawDB(t, ps).Exec(`INSERT INTO login_failures(user_id,source,failures,last_failure_at) VALUES(?,?,?,?)`, a.holder().ID, store.AccountWideSource, store.AccountWideFailures+5, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	lapse(a)
	stale := a.setup
	if w := login(t, ps.srv, a.address, pwA); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "second_factor_required") || strings.Contains(w.Body.String(), "guidedSetup") || len(w.Result().Cookies()) != 0 {
		t.Fatalf("resume under a password attack: %d %s", w.Code, w.Body)
	}
	if _, err := rawDB(t, ps).Exec(`DELETE FROM login_failures WHERE user_id=?`, a.holder().ID); err != nil {
		t.Fatal(err)
	}

	for name, try := range map[string]struct{ user, password string }{
		"wrong password":            {a.address, "a wrong phrase entirely"},
		"another holder's password": {a.address, pwB},
		"no password chosen yet":    {"resumec@mail.example.test", pwA},
	} {
		w := login(t, ps.srv, try.user, try.password)
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "guidedSetup") || len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s: %d %s %v", name, w.Code, w.Body, w.Result().Cookies())
		}
	}

	w := login(t, ps.srv, a.address, pwA)
	var out map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["guidedSetup"] != true || out["success"] != false || out["user"] != nil || out["mfaToken"] != nil {
		t.Fatalf("resume: %d %s", w.Code, w.Body)
	}
	var fresh string
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case guidedCookie:
			fresh = c.Value
		default:
			t.Fatalf("resume set cookie %q: no session may exist", c.Name)
		}
	}
	if fresh == "" || fresh == stale {
		t.Fatal("resume gave no fresh setup credential")
	}
	for _, table := range []string{"sessions", "mfa_tokens", "issued_tokens"} {
		if n := count(t, ps, `SELECT COUNT(*) FROM `+table+` WHERE user_id=?`, a.holder().ID); n != 0 {
			t.Fatalf("resume left %d rows in %s", n, table)
		}
	}
	a.setup = fresh
	if w := a.status(); w.Code != http.StatusOK {
		t.Fatalf("the fresh credential: %d %s", w.Code, w.Body)
	}
	if w := (&guidedBrowser{t: t, ps: ps, setup: stale}).status(); w.Code != http.StatusUnauthorized {
		t.Fatalf("the lapsed credential works again: %d", w.Code)
	}
	// It is the same holder's remaining steps: another holder's credential is another account.
	if w := other.status(); w.Code != http.StatusOK || strings.Contains(w.Body.String(), a.address) {
		t.Fatalf("the other holder: %d %s", w.Code, w.Body)
	}
	if w := a.post("recovery/start", map[string]any{"kind": "email", "contact": "alt@outside.example.org"}); w.Code != http.StatusOK {
		t.Fatalf("a step on the resumed credential: %d %s", w.Code, w.Body)
	}
}

// A completed holder signs in normally: no setup credential, a session as ever.
func TestGuidedCompletedHolderSignsInNormally(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	b := startGuided(t, ps, "resumedone")
	b.verifyContact(sink, "email", "alt@outside.example.org", "alt@outside.example.org")
	a := newTestAuthenticator(t, "Z3VpZGVkLXJlc3VtZQ")
	b.enrolPasskey(a)
	b.assert(a, 0x05, http.StatusOK)
	u := b.holder()
	if done := b.must("keyring", keyringBody(u.ID, b.org["id"].(string))); done["completed"] != true {
		t.Fatalf("not completed: %v", done)
	}
	w := login(t, ps.srv, b.address, "first chosen phrase for resumedone")
	if strings.Contains(w.Body.String(), "guidedSetup") {
		t.Fatalf("a completed holder was sent to setup: %s", w.Body)
	}
}

// Creating a challenge (pairing code, approval push, passkey ceremony) slides the setup
// credential's expiry and refreshes its cookie; a lapsed credential gets invalid_setup.
func TestGuidedChallengeCreationExtendsSetup(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	b := startGuided(t, ps, "extend")
	soon := func(d time.Duration) {
		t.Helper()
		if _, err := rawDB(t, ps).Exec(`UPDATE webauthn_challenges SET expires_at=? WHERE purpose='guided_onboarding_session' AND user_id=?`, time.Now().UTC().Add(d), b.holder().ID); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"kyauth/pair", "passkey/begin", "passkey/assert/begin"} {
		soon(time.Minute)
		w := b.post(path, map[string]any{})
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if n := count(t, ps, `SELECT COUNT(*) FROM webauthn_challenges WHERE purpose='guided_onboarding_session' AND user_id=? AND expires_at>?`, b.holder().ID, time.Now().UTC().Add(5*time.Minute)); n != 1 {
			t.Fatalf("%s did not slide the setup credential", path)
		}
		if got := w.Result().Cookies(); len(got) != 1 || got[0].Name != guidedCookie || got[0].Value != b.setup || got[0].MaxAge <= 0 {
			t.Fatalf("%s: cookie %+v", path, got)
		}
	}
	soon(-time.Second)
	if w := b.post("kyauth/pair", map[string]any{}); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_setup") {
		t.Fatalf("a lapsed credential made a challenge: %d %s", w.Code, w.Body)
	}
}

// A passkey is begun knowing the ones already there, and no more than any account may have.
func TestGuidedPasskeyBeginKnowsTheOthers(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	b := startGuided(t, ps, "manykeys")
	first := newTestAuthenticator(t, "Z3VpZGVkLWZpcnN0")
	if reg := b.registerPasskey(first); len(reg.Exclude) != 0 {
		t.Fatalf("the first passkey excludes %v", reg.Exclude)
	}
	if reg := b.registerPasskey(newTestAuthenticator(t, "Z3VpZGVkLXNlY29uZA")); !slices.Equal(reg.Exclude, []string{first.credID}) {
		t.Fatalf("the second passkey excludes %v", reg.Exclude)
	}
	for i := range maxPasskeysPerUser - 2 {
		if _, err := rawDB(t, ps).Exec(`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at) VALUES(?,?,?,'key',0,'fill',?)`,
			fmt.Sprintf("fill-%d", i), b.holder().ID, fmt.Sprintf("fill-%d", i), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	b.refused("passkey/begin", map[string]any{}, http.StatusConflict, "too_many_passkeys")
	b.assert(first, 0x01|0x04, http.StatusOK) // one of them still becomes the factor
}

// A proved contact and factor are never replaced through a setup credential, and once a
// factor is proved the password only leads to proving it again.
func TestGuidedProvedStepsStayAndResumeNeedsTheFactor(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	b := startGuided(t, ps, "provedstay")
	b.verifyContact(sink, "email", "alt@outside.example.org", "alt@outside.example.org")
	if w := b.post("recovery/start", map[string]string{"kind": "email", "contact": "mine@outside.example.org"}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "step_order") {
		t.Fatalf("a verified contact was replaced: %d %s", w.Code, w.Body)
	}
	// Begun and never proved: a passkey, a phone and an open pairing code of somebody else.
	stray := newTestAuthenticator(t, "Z3VpZGVkLXN0cmF5")
	b.registerPasskey(stray)
	phone := b.pairPhone("stray")
	b.must("kyauth/pair", map[string]any{})
	a := newTestAuthenticator(t, "Z3VpZGVkLXByb3ZlZA")
	b.registerPasskey(a)
	b.assert(a, 0x01|0x04, http.StatusOK)
	for _, path := range []string{"passkey/begin", "kyauth/pair"} {
		if w := b.post(path, map[string]any{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "step_order") {
			t.Fatalf("%s after a proved factor: %d %s", path, w.Code, w.Body)
		}
	}
	u := b.holder()
	deadline := func() int {
		return count(t, ps, `SELECT onboarding_deadline FROM orgs WHERE id=?`, u.Org().String())
	}
	ends := deadline()

	// The password in another browser: one that can do nothing but prove the passkey. A password
	// attack doesn't stop it, since the password alone opens nothing here.
	if _, err := rawDB(t, ps).Exec(`INSERT INTO login_failures(user_id,source,failures,last_failure_at) VALUES(?,?,?,?)`, u.ID, store.AccountWideSource, store.AccountWideFailures+5, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	back := b.signIn("first chosen phrase for provedstay")
	var st struct{ State, Factor, Address string }
	if w := back.status(); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.State != "confirm_factor" || st.Factor != "passkey" || st.Address != b.address {
		t.Fatalf("status before the factor: %d %s", w.Code, w.Body)
	}
	for path, body := range map[string]any{
		"recovery/start": map[string]string{"kind": "email", "contact": "mine@outside.example.org"}, "recovery/verify": map[string]string{"code": "123456"},
		"passkey/begin": map[string]any{}, "passkey/finish": map[string]any{}, "kyauth/pair": map[string]any{}, "keyring": keyringBody(u.ID, u.Org().String()),
	} {
		if w := back.post(path, body); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_setup") {
			t.Fatalf("%s with the password alone: %d %s", path, w.Code, w.Body)
		}
	}
	if w := b.status(); w.Code != http.StatusOK {
		t.Fatalf("a password ended the running setup: %d %s", w.Code, w.Body)
	}
	// No request reaches a phone that isn't the factor.
	rung := &ringing{}
	ps.srv.mfaEngine.SetPushSender(rung)
	back.refused("kyauth/challenge", map[string]any{}, http.StatusConflict, "wrong_factor")
	back.refused("kyauth/finish", map[string]string{"challengeId": "any"}, http.StatusConflict, "wrong_factor")
	if ids := rung.take(); len(ids) != 0 {
		t.Fatalf("rang %v (%s is not the factor)", ids, phone.id)
	}
	back.assert(a, 0x01, http.StatusUnauthorized) // no user verification
	var factor string
	if err := rawDB(t, ps).QueryRow(`SELECT guided_factor_id FROM users WHERE id=?`, u.ID).Scan(&factor); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB(t, ps).Exec(`UPDATE users SET guided_factor_id='another-passkey' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if w := back.post("passkey/assert/begin", map[string]any{}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), a.credID) {
		t.Fatalf("offered a passkey that is not the factor: %d %s", w.Code, w.Body)
	}
	back.assert(a, 0x01|0x04, http.StatusConflict)
	if _, err := rawDB(t, ps).Exec(`UPDATE users SET guided_factor_id=? WHERE id=?`, factor, u.ID); err != nil {
		t.Fatal(err)
	}
	waiting := back.setup
	back.assert(a, 0x01|0x04, http.StatusOK)
	if w := back.status(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"setting_up"`) {
		t.Fatalf("status after the factor: %d %s", w.Code, w.Body)
	}
	for name, old := range map[string]string{"the first browser's setup credential": b.setup, "the spent confirming credential": waiting} {
		if w := (&guidedBrowser{t: t, ps: ps, setup: old}).status(); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s still works: %d %s", name, w.Code, w.Body)
		}
	}
	if n := deadline(); n != ends {
		t.Fatalf("coming back moved the deadline from %d to %d", ends, n)
	}
	if done := back.must("keyring", keyringBody(u.ID, u.Org().String())); done["completed"] != true {
		t.Fatalf("not completed: %v", done)
	}
	b.onlyFactorLeft(factor, "")
	if w := login(t, ps.srv, b.address, "first chosen phrase for provedstay"); strings.Contains(w.Body.String(), "guidedSetup") {
		t.Fatalf("a completed holder was sent to setup: %s", w.Body)
	}
}

// onlyFactorLeft checks that a completed holder keeps exactly the factor they proved: this
// passkey or this phone, the other being "".
func (b *guidedBrowser) onlyFactorLeft(passkey, phone string) {
	b.t.Helper()
	u := b.holder()
	if u.Pending {
		b.t.Fatal("not completed")
	}
	var ids []string
	creds, err := b.ps.db.ListUserWebAuthnCredentials(u.ID)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, c := range creds {
		ids = append(ids, c.ID)
	}
	devices, err := b.ps.db.ListUserNativeDevices(u.ID)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	if !slices.Equal(ids, []string{passkey + phone}) {
		b.t.Fatalf("factors after completion %v, want only %s", ids, passkey+phone)
	}
	push := count(b.t, b.ps, `SELECT COUNT(*) FROM mfa_methods WHERE user_id=? AND method_type='push'`, u.ID)
	if (push == 1) != (phone != "") {
		b.t.Fatalf("%d push methods", push)
	}
	if n := count(b.t, b.ps, `SELECT COUNT(*) FROM device_pairing_tokens WHERE user_id=? AND used_at IS NULL AND expires_at>?`, u.ID, time.Now().UTC()); n != 0 {
		b.t.Fatalf("%d pairing codes still open", n)
	}
}

// signIn is the holder back in another browser with the password.
func (b *guidedBrowser) signIn(password string) *guidedBrowser {
	b.t.Helper()
	w := login(b.t, b.ps.srv, b.address, password)
	back := &guidedBrowser{t: b.t, ps: b.ps, address: b.address, org: b.org}
	for _, c := range w.Result().Cookies() {
		if c.Name != guidedCookie {
			b.t.Fatalf("sign-in during setup set cookie %q", c.Name)
		}
		back.setup = c.Value
	}
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"guidedSetup":true`) || back.setup == "" {
		b.t.Fatalf("sign-in during setup: %d %s", w.Code, w.Body)
	}
	if w := back.status(); w.Code != http.StatusOK {
		b.t.Fatalf("status after a sign-in during setup: %d %s", w.Code, w.Body)
	}
	return back
}

// With KyAuth as the factor, coming back takes a new approval on that phone. Until then the
// password can do no more than at sign-in: one request at a time, few in an hour, with the
// same alert, and only to that phone. None counts after the deadline.
func TestGuidedResumeWithKyAuth(t *testing.T) {
	ps, sink := newGuidedSuite(t)
	rung := &ringing{}
	ps.srv.mfaEngine.SetPushSender(rung)
	b := startGuided(t, ps, "kyback")
	b.verifyContact(sink, "email", "alt@outside.example.org", "alt@outside.example.org")
	b.registerPasskey(newTestAuthenticator(t, "Z3VpZGVkLWt5YmFjaw")) // begun, never proved
	mine, other := b.pairPhone("mine"), b.pairPhone("other")
	ch := b.must("kyauth/challenge", map[string]any{})
	if ids := rung.take(); len(ids) != 2 {
		t.Fatalf("set-up rang %v, want both phones", ids)
	}
	// The phone that approves is the factor, not the one paired last.
	b.must("kyauth/finish", b.answer(ch, mine, true))
	b.must("kyauth/challenge", map[string]any{})
	if ids := rung.take(); !slices.Equal(ids, []string{mine.id}) {
		t.Fatalf("once it is the factor, set-up rang %v", ids)
	}

	password := "first chosen phrase for kyback"
	back := b.signIn(password)
	if w := back.status(); !strings.Contains(w.Body.String(), `"factor":"kyauth"`) {
		t.Fatalf("status before the factor: %d %s", w.Code, w.Body)
	}
	back.refused("passkey/assert/begin", map[string]any{}, http.StatusConflict, "wrong_factor")
	back.refused("passkey/assert/finish", map[string]any{}, http.StatusConflict, "wrong_factor")
	ch = back.must("kyauth/challenge", map[string]any{})
	if ids := rung.take(); !slices.Equal(ids, []string{mine.id}) {
		t.Fatalf("coming back rang %v, want only the factor %s", ids, mine.id)
	}
	back.refused("kyauth/finish", map[string]string{"challengeId": ch["challengeId"].(string)}, http.StatusBadRequest, "proof_rejected")
	back.refused("kyauth/challenge", map[string]any{}, http.StatusConflict, "push_pending")
	if ids := rung.take(); len(ids) != 0 {
		t.Fatalf("a second request rang %v beside the open one", ids)
	}
	back.refused("kyauth/finish", back.answer(ch, other, true), http.StatusConflict, "wrong_factor")
	approved := back.answer(back.must("kyauth/challenge", map[string]any{}), mine, true)
	back.must("kyauth/finish", approved)
	if w := back.status(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"setting_up"`) {
		t.Fatalf("status after the factor: %d %s", w.Code, w.Body)
	}

	again := b.signIn(password)
	again.refused("kyauth/finish", approved, http.StatusBadRequest, "proof_rejected")
	fatigue := func() int {
		return count(t, ps, `SELECT COUNT(*) FROM audit_events WHERE action='auth.mfa_push_fatigue'`)
	}
	if n := fatigue(); n != 0 {
		t.Fatalf("%d alerts before anybody declined", n)
	}
	for range loginPushesPerHour - 2 {
		again.refused("kyauth/finish", again.answer(again.must("kyauth/challenge", map[string]any{}), mine, false), http.StatusBadRequest, "proof_rejected")
	}
	if fatigue() == 0 {
		t.Fatal("declined requests raised no alert")
	}
	again.refused("kyauth/challenge", map[string]any{}, http.StatusTooManyRequests, "rate_limited")
	if _, err := rawDB(t, ps).Exec(`UPDATE webauthn_challenges SET expires_at=? WHERE purpose='guided_onboarding_confirm'`, time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if w := again.status(); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_setup") {
		t.Fatalf("a lapsed credential: %d %s", w.Code, w.Body)
	}
	u := b.holder()
	if done := back.must("keyring", keyringBody(u.ID, u.Org().String())); done["completed"] != true {
		t.Fatalf("not completed: %v", done)
	}
	b.onlyFactorLeft("", mine.id)
}

// The status call the kit step repeats keeps a live setup credential alive and never revives a lapsed one.
func TestGuidedStatusSlidesLiveSetup(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	b := startGuided(t, ps, "statusslide")
	set := func(d time.Duration) {
		t.Helper()
		if _, err := rawDB(t, ps).Exec(`UPDATE webauthn_challenges SET expires_at=? WHERE purpose='guided_onboarding_session' AND user_id=?`, time.Now().UTC().Add(d), b.holder().ID); err != nil {
			t.Fatal(err)
		}
	}
	set(time.Minute)
	if w := b.status(); w.Code != http.StatusOK {
		t.Fatalf("status: %d", w.Code)
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM webauthn_challenges WHERE purpose='guided_onboarding_session' AND user_id=? AND expires_at>?`, b.holder().ID, time.Now().UTC().Add(5*time.Minute)); n != 1 {
		t.Fatal("status did not slide the setup credential")
	}
	set(-time.Second)
	if w := b.status(); w.Code != http.StatusUnauthorized {
		t.Fatalf("a lapsed credential: %d", w.Code)
	}
}
