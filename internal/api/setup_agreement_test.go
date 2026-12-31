package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

var testDocuments = store.Agreement{EULA: "2026-12-20", Privacy: "2026-12-21"}

// asked is what the setup page hears; nil is nothing to agree to.
func asked(t *testing.T, srv *Server, kind, token string) *store.Agreement {
	t.Helper()
	w := anonPost(t, srv, "/api/auth/setup/agreement", map[string]string{"kind": kind, "token": token})
	var out map[string]*store.Agreement
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("setup agreement: %d %s", w.Code, w.Body)
	}
	agreement, ok := out["agreement"]
	if !ok {
		t.Fatalf("setup agreement: %s", w.Body)
	}
	return agreement
}

func wantAgreementRequired(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"agreement_required"`) {
		t.Fatalf("%s: %d %s, want agreement_required", what, w.Code, w.Body)
	}
}

// storedAgreement is email's record, "" for none.
func (ps *platformSuite) storedAgreement(email string) string {
	ps.t.Helper()
	db, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		ps.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT a.agreed_at,a.eula_version,a.privacy_version,a.refund_version FROM user_agreements a JOIN users u ON u.id=a.user_id WHERE u.email=?`, email)
	if err != nil {
		ps.t.Fatal(err)
	}
	defer rows.Close()
	out := ""
	for rows.Next() {
		var at int64
		var eula, privacy, refund string
		if err := rows.Scan(&at, &eula, &privacy, &refund); err != nil {
			ps.t.Fatal(err)
		}
		when := fmt.Sprint(at)
		if age := time.Now().Unix() - at; age >= 0 && age < 120 {
			when = "now"
		}
		out += strings.Join([]string{when, eula, privacy, refund}, " ")
	}
	if err := rows.Err(); err != nil {
		ps.t.Fatal(err)
	}
	return out
}

// Without the agreement, or with other versions, an activation is refused and the link stays
// good. It is asked once: a later reset doesn't.
func TestSetupAgreementActivation(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.db.SetAgreement(testDocuments)
	const holder, member = "holder-agree@example.test", "kid-agree@example.test"
	org := ps.create("agree", holder)["id"].(string)
	link := ps.activationLink(holder)
	if got := asked(t, ps.srv, "activation", link); got == nil || *got != testDocuments {
		t.Fatalf("the page is told %v", got)
	}
	wantAgreementRequired(t, "no agreement", redeemLink(t, ps.srv, "activation", link, "correct-horse-battery"))
	wantAgreementRequired(t, "an older EULA", redeemLinkAgreed(t, ps.srv, "activation", link, "correct-horse-battery", &store.Agreement{EULA: "2026-12-19", Privacy: testDocuments.Privacy}))
	wantAgreementRequired(t, "a newer Privacy Policy", redeemLinkAgreed(t, ps.srv, "activation", link, "correct-horse-battery", &store.Agreement{EULA: testDocuments.EULA, Privacy: "2026-12-22"}))
	if u, err := ps.db.GetUserByEmail(holder); err != nil || u.Status == "active" && !u.Pending || ps.storedAgreement(holder) != "" {
		t.Fatalf("a refusal left %+v, %q (%v)", u, ps.storedAgreement(holder), err)
	}
	if w := redeemLinkAgreed(t, ps.srv, "activation", link, "correct-horse-battery", &testDocuments); w.Code != http.StatusOK {
		t.Fatalf("agreed: %d %s", w.Code, w.Body)
	}
	if got := ps.storedAgreement(holder); got != "now 2026-12-20 2026-12-21 " {
		t.Fatalf("stored %q", got)
	}

	u, err := ps.db.GetUserByEmail(holder)
	if err != nil {
		t.Fatal(err)
	}
	ps.holderToken(org, u)
	if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", "kid", `{"email":"`+member+`","name":"Kid"}`); code != http.StatusCreated {
		t.Fatalf("add member: %d %s", code, raw)
	}
	link = ps.activationLink(member)
	wantAgreementRequired(t, "an invited member", redeemLink(t, ps.srv, "activation", link, "correct-horse-battery"))
	if w := redeemLinkWith(t, ps.srv, "192.0.2.2", "activation", link, "correct-horse-battery", &testDocuments); w.Code != http.StatusOK {
		t.Fatalf("member agreed: %d %s", w.Code, w.Body)
	}

	// Neither a new version of a document nor a reset asks again.
	ps.db.SetAgreement(store.Agreement{EULA: "2027-02-01", Privacy: "2027-02-01"})
	before := ps.storedAgreement(member)
	kid, err := ps.db.GetUserByEmail(member)
	if err != nil {
		t.Fatal(err)
	}
	if needed, err := ps.db.AgreementNeeded(kid.ID); err != nil || needed != nil {
		t.Fatalf("asked again: %v, %v", needed, err)
	}
	// Even an account without a record, as those from before this rule are.
	db, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM user_agreements WHERE user_id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	reset, _, err := ps.db.Org(u.Org()).IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := redeemLinkFrom(t, ps.srv, "192.0.2.3", "reset", reset, "another-correct-horse"); w.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if ps.storedAgreement(holder) != "" || ps.storedAgreement(member) != before {
		t.Fatal("a reset changed a record")
	}
}

// A dead link learns nothing, and a kind that isn't a first setup isn't one here.
func TestSetupAgreementQuestionNeedsALiveLink(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.db.SetAgreement(testDocuments)
	dead := strings.Repeat("a", 64)
	for _, kind := range []string{"activation", "onboarding_grant", "hosted_passkey"} {
		if w := anonPost(t, ps.srv, "/api/auth/setup/agreement", map[string]string{"kind": kind, "token": dead}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_link") {
			t.Errorf("%s: %d %s", kind, w.Code, w.Body)
		}
	}
	if w := anonPost(t, ps.srv, "/api/auth/setup/agreement", map[string]string{"kind": "reset", "token": dead}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request") {
		t.Errorf("reset: %d %s", w.Code, w.Body)
	}
}

// The holder whose agreement billing passed on isn't asked, also when this server's documents are
// newer, and what billing sent is kept as it is.
func TestHolderAgreementFromBilling(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.db.SetAgreement(testDocuments)
	const email = "holder-signed@example.test"
	agreement := func(v string) string { return `,"holder_agreement":` + v }
	const good = `{"agreed_at":1790000000,"eula_version":"2026-01-02","privacy_version":"2026-01-03","refund_version":"2026-01-04"}`
	before := ps.countOrgs()
	for name, bad := range map[string]string{
		"empty":       `{}`,
		"no refund":   `{"agreed_at":1790000000,"eula_version":"2026-01-02","privacy_version":"2026-01-03"}`,
		"no time":     `{"eula_version":"2026-01-02","privacy_version":"2026-01-03","refund_version":"2026-01-04"}`,
		"not a date":  `{"agreed_at":1790000000,"eula_version":"2026-02-30","privacy_version":"2026-01-03","refund_version":"2026-01-04"}`,
		"in future":   fmt.Sprintf(`{"agreed_at":%d,"eula_version":"2026-01-02","privacy_version":"2026-01-03","refund_version":"2026-01-04"}`, time.Now().Add(5*time.Minute).Unix()),
		"extra field": strings.Replace(good, "{", `{"ip":"192.0.2.1",`, 1),
	} {
		if code, out, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "bad-"+name, orgBody("signed", email, 1, agreement(bad))); code != http.StatusBadRequest || out["error"] != "invalid_request" {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	if got := ps.countOrgs(); got != before {
		t.Fatalf("a refusal made %d organisations", got-before)
	}
	body := orgBody("signed", email, 1, agreement(good))
	for range 2 {
		if code, _, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "signed", body); code != http.StatusCreated || strings.Contains(raw, "agree") {
			t.Fatalf("create: %d %s", code, raw)
		}
	}
	if code, _, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "signed", orgBody("signed", email, 1, "")); code != http.StatusConflict && code != http.StatusUnprocessableEntity {
		t.Fatalf("the same key without the agreement: %d %s", code, raw)
	}
	link := ps.activationLink(email)
	if got := asked(t, ps.srv, "activation", link); got != nil {
		t.Fatalf("the holder is asked for %v", got)
	}
	ps.activate(email)
	if got := ps.storedAgreement(email); got != "1790000000 2026-01-02 2026-01-03 2026-01-04" {
		t.Fatalf("stored %q", got)
	}
}

// Without the settings, as on every self-hosted server, nobody is asked and nothing is stored.
func TestSetupAgreementOffWithoutDocuments(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	const email = "holder-off@example.test"
	ps.create("off", email)
	link := ps.activationLink(email)
	if got := asked(t, ps.srv, "activation", link); got != nil {
		t.Fatalf("asked for %v", got)
	}
	if w := redeemLinkAgreed(t, ps.srv, "activation", link, "correct-horse-battery", &testDocuments); w.Code != http.StatusOK {
		t.Fatalf("activation: %d %s", w.Code, w.Body)
	}
	if got := ps.storedAgreement(email); got != "" {
		t.Fatalf("stored %q", got)
	}

	single, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	if w := anonPost(t, single, "/api/auth/setup/agreement", map[string]string{"kind": "activation", "token": strings.Repeat("a", 64)}); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("a server with one organisation answers %d %s", w.Code, w.Body)
	}
}

// Guided setup asks at its first step, before the recovery contact, the factor and the kit.
func TestSetupAgreementGuided(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t)
	ps.db.SetAgreement(testDocuments)
	address, grant, _ := createGuided(t, ps, "agreeing")
	if got := asked(t, ps.srv, "onboarding_grant", grant); got == nil || *got != testDocuments {
		t.Fatalf("the page is told %v", got)
	}
	w := redeemLink(t, ps.srv, "onboarding_grant", grant, "correct-horse-battery")
	wantAgreementRequired(t, "guided", w)
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("a refusal opened the setup")
	}
	if w := redeemLinkAgreed(t, ps.srv, "onboarding_grant", grant, "correct-horse-battery", &testDocuments); w.Code != http.StatusOK {
		t.Fatalf("agreed: %d %s", w.Code, w.Body)
	}
	if got := ps.storedAgreement(address); got != "now 2026-12-20 2026-12-21 " {
		t.Fatalf("stored %q", got)
	}
}

// A passkey signup is refused before the device makes a passkey, and again at the finish.
func TestSetupAgreementHostedPasskey(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	ps.noMail = true
	ps.db.SetAgreement(testDocuments)
	const address, route = "agreekey@mail.example.test", "/api/auth/hosted-passkey/enroll/"
	grant, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	body := orgBody("agreekey", address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"passkey_grant_hash":%q`, address, crypto.HashSHA256(grant)))
	if status, _, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/passkey", "agreekey", body); status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, out)
	}
	if got := asked(t, ps.srv, "hosted_passkey", grant); got == nil || *got != testDocuments {
		t.Fatalf("the page is told %v", got)
	}
	wantAgreementRequired(t, "begin", anonPost(t, ps.srv, route+"begin", map[string]any{"grant": grant}))
	begin := func() map[string]any {
		t.Helper()
		w := anonPost(t, ps.srv, route+"begin", map[string]any{"grant": grant, "agreement": testDocuments})
		var started beginRegistrationResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
			t.Fatalf("begin: %d %s", w.Code, w.Body)
		}
		a := newTestAuthenticator(t, "Y3JlZC1hZ3JlZQ")
		return map[string]any{"grant": grant, "credentialId": a.credID, "attestationObject": a.attestationObject(t, started.RPID, 0x41|0x04),
			"clientDataJSON": b64(a.clientData(t, "webauthn.create", started.Challenge, ps.srv.cfg.Origin))}
	}
	wantAgreementRequired(t, "finish", anonPost(t, ps.srv, route+"finish", begin()))
	if u, err := ps.db.GetUserByEmail(address); err != nil || !u.Pending || ps.storedAgreement(address) != "" {
		t.Fatalf("a refusal left %+v (%v)", u, err)
	}
	register := begin()
	register["agreement"] = testDocuments
	if w := anonPost(t, ps.srv, route+"finish", register); w.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	if got := ps.storedAgreement(address); got != "now 2026-12-20 2026-12-21 " {
		t.Fatalf("stored %q", got)
	}
}
