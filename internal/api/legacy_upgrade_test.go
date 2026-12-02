package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"golang.org/x/crypto/argon2"
)

// openLegacyWindow keys the fixture hashes as the first 3b start does and opens the window.
func openLegacyWindow(t *testing.T, srv *Server) {
	t.Helper()
	if _, err := srv.store.KeyLegacyPasswords(crypto.DeriveKey(srv.cfg.EncryptionKey, store.LegacyKeyLabel), time.Now()); err != nil {
		t.Fatal(err)
	}
	srv.SetLegacyWindow(time.Now().Add(24 * time.Hour))
}

type legacySalt struct {
	Salt      string `json:"salt"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Time      uint32 `json:"time"`
	Threads   uint32 `json:"threads"`
}

// legacyStart is login/start as the browser sends it; it returns the handle, whether the
// password opened the envelope, and the legacy salt the server answered.
func legacyStart(t *testing.T, srv *Server, ip, username, password string) (string, bool, *legacySalt) {
	t.Helper()
	var out struct {
		Handle string      `json:"handle"`
		KE2    string      `json:"ke2"`
		Legacy *legacySalt `json:"legacy"`
	}
	_, err := testOpaque.Login([]byte(password), func(ke1 []byte) ([]byte, error) {
		w := anonPostFrom(t, srv, ip, "/api/auth/opaque/login/start", map[string]string{"username": username, "ke1": opaqueB64.EncodeToString(ke1)})
		if w.Code != http.StatusOK {
			t.Fatalf("login/start: %d %s", w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return opaqueB64.DecodeString(out.KE2)
	})
	if err != nil && !errors.Is(err, opaque.ErrAuth) {
		t.Fatal(err)
	}
	return out.Handle, err == nil, out.Legacy
}

// legacySignIn is the browser's sign-in while the window is open: OPAQUE first; when the
// envelope does not open, H with the answered salt to legacy/finish, a registration of the
// same password, and legacy/upgrade. It returns the last answer (or the first refusal).
func legacySignIn(t *testing.T, srv *Server, ip, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	handle, opened, salt := legacyStart(t, srv, ip, username, password)
	if opened || salt == nil {
		t.Fatalf("not a legacy sign-in: opened=%v salt=%v", opened, salt)
	}
	rawSalt, err := opaqueB64.DecodeString(salt.Salt)
	if err != nil {
		t.Fatal(err)
	}
	h := argon2.IDKey([]byte(password), rawSalt, salt.Time, salt.MemoryKiB, uint8(salt.Threads), 32)
	var refused *httptest.ResponseRecorder
	var answer struct {
		Response string `json:"registrationResponse"`
		Context  string `json:"registrationContext"`
		Upgrade  string `json:"upgrade"`
		Proof    string `json:"proof"`
	}
	record, err := testOpaque.Register([]byte(password), func(req []byte) ([]byte, error) {
		w := anonPostFrom(t, srv, ip, "/api/auth/opaque/legacy/finish", map[string]string{"handle": handle, "h": opaqueB64.EncodeToString(h), "registrationRequest": opaqueB64.EncodeToString(req)})
		if w.Code != http.StatusOK {
			refused = w
			return nil, errStopExchange
		}
		if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		return opaqueB64.DecodeString(answer.Response)
	})
	if refused != nil {
		return refused
	}
	if err != nil {
		t.Fatal(err)
	}
	return anonPostFrom(t, srv, ip, "/api/auth/opaque/legacy/upgrade", map[string]string{"upgrade": answer.Upgrade, "registrationRecord": opaqueB64.EncodeToString(record), "registrationContext": answer.Context})
}

func assertNotUpgraded(t *testing.T, srv *Server, userID, when string) {
	t.Helper()
	record, _, err := srv.store.OpaqueRecord(userID)
	_, _, verifier, verr := srv.store.LegacyCredential(userID)
	if err != nil || verr != nil || record != nil || verifier == "" {
		t.Fatalf("%s: record stored=%v verifier=%q (%v %v)", when, record != nil, verifier, err, verr)
	}
}

func assertUpgraded(t *testing.T, srv *Server, userID string, version int64) {
	t.Helper()
	record, v, err := srv.store.OpaqueRecord(userID)
	_, _, verifier, verr := srv.store.LegacyCredential(userID)
	if err != nil || verr != nil || record == nil || v != version || verifier != "" {
		t.Fatalf("not upgraded: record=%v v%d verifier=%q (%v %v)", record != nil, v, verifier, err, verr)
	}
}

// H alone never upgrades an account: the record waits for the account's second factor and
// is stored only with the session that factor creates (design §4.3 step 2).
func TestLegacyUpgradeNeedsTheFactor(t *testing.T) {
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	secret := enrolTOTP(t, f)
	openLegacyWindow(t, f.srv)
	if u, _ := f.store.DefaultOrg().GetUserByID(f.user.ID); u.PasswordHash != "" {
		t.Fatal("the legacy hash survived keying")
	}
	salt0, _, _, _ := f.store.LegacyCredential(f.user.ID)

	w := legacySignIn(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	var mfa struct {
		MFARequired bool   `json:"mfaRequired"`
		MFAToken    string `json:"mfaToken"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &mfa) != nil || !mfa.MFARequired || mfa.MFAToken == "" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("legacy/upgrade did not ask for the factor: %d %s", w.Code, w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "before the factor")
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": mfa.MFAToken, "code": "000000"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong factor: %d %s", w.Code, w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "after a wrong factor")

	w = anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": mfa.MFAToken, "code": testTOTPCode(t, secret)})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"success":true`) {
		t.Fatalf("factor: %d %s", w.Code, w.Body)
	}
	assertUpgraded(t, f.srv, f.user.ID, 1)
	if salt, _, _, _ := f.store.LegacyCredential(f.user.ID); salt != salt0 {
		t.Fatal("the upgrade changed the account's legacy salt, so polling would show it")
	}
	// The password now opens the envelope, and the legacy route refuses the account.
	handle, opened, _ := legacyStart(t, f.srv, "198.51.100.2", f.user.Username, f.pass)
	if !opened {
		t.Fatal("the upgraded record does not open with the password")
	}
	if w := anonPostFrom(t, f.srv, "198.51.100.2", "/api/auth/opaque/legacy/finish", map[string]string{"handle": handle, "h": opaqueB64.EncodeToString(make([]byte, 32)), "registrationRequest": "AA"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy/finish for an upgraded account: %d %s", w.Code, w.Body)
	}
}

// Without a factor, a code mailed to the verified address is the second proof.
func TestLegacyUpgradeByMailedCode(t *testing.T) {
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	var sent []sentMail
	f.srv.legacy.mailer = func() (func(to, subject, body string) error, error) {
		return func(to, subject, body string) error { sent = append(sent, sentMail{to, subject, body}); return nil }, nil
	}
	openLegacyWindow(t, f.srv)

	w := legacySignIn(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	var out struct {
		CodeRequired bool   `json:"codeRequired"`
		Upgrade      string `json:"upgrade"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.CodeRequired || len(sent) != 1 || sent[0].to != f.user.Email {
		t.Fatalf("no code mailed: %d %s %v", w.Code, w.Body, sent)
	}
	code := regexp.MustCompile(`\b\d{8}\b`).FindString(sent[0].body)
	if code == "" || strings.Contains(out.Upgrade, code) {
		t.Fatalf("code: %q", code)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "before the code")
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": out.Upgrade, "code": wrong}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d %s", w.Code, w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "after a wrong code")
	w = anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": out.Upgrade, "code": code})
	if w.Code != http.StatusOK || !slices.ContainsFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == "kyidentity_session" && c.Value != "" }) {
		t.Fatalf("right code: %d %s", w.Code, w.Body)
	}
	assertUpgraded(t, f.srv, f.user.ID, 1)
	if len(sent) != 2 || !strings.Contains(sent[1].subject, "upgraded") {
		t.Fatalf("no upgrade notice: %v", sent)
	}
	// The same ticket does not upgrade twice.
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": out.Upgrade, "code": code}); w.Code != http.StatusConflict {
		t.Fatalf("replayed upgrade: %d %s", w.Code, w.Body)
	}
}

// An account with neither a factor nor a verified address cannot upgrade this way, and a
// wrong password learns nothing more than at a normal sign-in.
func TestLegacyUpgradeRefusals(t *testing.T) {
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	openLegacyWindow(t, f.srv)
	if w := legacySignIn(t, f.srv, "198.51.100.1", f.user.Username, "not-the-password-at-all"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_credentials") {
		t.Fatalf("wrong password: %d %s", w.Code, w.Body)
	}
	if w := legacySignIn(t, f.srv, "198.51.100.1", "nobody-here", "whatever-password"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_credentials") {
		t.Fatalf("unknown account: %d %s", w.Code, w.Body)
	}
	if w := legacySignIn(t, f.srv, "198.51.100.1", f.user.Username, f.pass); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "reset_required") {
		t.Fatalf("no second proof: %d %s", w.Code, w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "with no second proof")
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var failures int
	if err := raw.QueryRow(`SELECT COALESCE(SUM(failures),0) FROM login_failures WHERE user_id=?`, f.user.ID).Scan(&failures); err != nil || failures < 2 {
		t.Fatalf("legacy attempts were not counted as failed sign-ins: %d %v", failures, err)
	}
}

// Legacy, upgraded, OPAQUE-only and unknown names all get a salt of the same shape, and the
// same one each time, so the answer tells none of them apart (design §4.3 step 3).
func TestLegacyAnswersAreUniform(t *testing.T) {
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	native := newUser(t, f.store, "user")
	registerFixturePassword(t, f.srv, native.ID, "native-password-1") // drops its legacy hash
	openLegacyWindow(t, f.srv)
	shape := func(s *legacySalt) string {
		raw, _ := opaqueB64.DecodeString(s.Salt)
		b, _ := json.Marshal(map[string]any{"len": len(raw), "m": s.MemoryKiB, "t": s.Time, "p": s.Threads})
		return string(b)
	}
	var shapes []string
	for _, name := range []string{f.user.Username, native.Username, "nobody-here"} {
		_, _, a := legacyStart(t, f.srv, "198.51.100.1", name, "a-guess-password")
		_, _, b := legacyStart(t, f.srv, "198.51.100.2", name, "another-guess")
		if a == nil || b == nil || *a != *b {
			t.Fatalf("%s: the legacy answer is missing or changes: %v %v", name, a, b)
		}
		shapes = append(shapes, shape(a))
	}
	if shapes[0] != shapes[1] || shapes[1] != shapes[2] {
		t.Fatalf("legacy answers differ in shape: %v", shapes)
	}
	// Closed, the window answers nobody with a salt and the routes are gone.
	f.srv.SetLegacyWindow(time.Time{})
	handle, _, salt := legacyStart(t, f.srv, "198.51.100.3", f.user.Username, f.pass)
	if salt != nil {
		t.Fatal("a closed window still answers a legacy salt")
	}
	if w := anonPostFrom(t, f.srv, "198.51.100.3", "/api/auth/opaque/legacy/finish", map[string]string{"handle": handle, "h": opaqueB64.EncodeToString(make([]byte, 32)), "registrationRequest": "AA"}); w.Code != http.StatusNotFound {
		t.Fatalf("legacy/finish with the window closed: %d", w.Code)
	}
}
