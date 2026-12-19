package api

import (
	"encoding/json"
	"errors"
	"fmt"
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
	return legacySignInThen(t, srv, ip, username, password, func() {})
}

// legacySignInThen is legacySignIn with between run after legacy/finish, before legacy/upgrade.
func legacySignInThen(t *testing.T, srv *Server, ip, username, password string, between func()) *httptest.ResponseRecorder {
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
	between()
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
	t.Parallel()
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

// mailedCodes captures the legacy mail, which goes out after the answer.
func mailedCodes(t *testing.T, srv *Server) func() sentMail {
	mails := make(chan sentMail, 16)
	srv.legacy.mailer = func() (func(to, subject, body string) error, error) {
		return func(to, subject, body string) error { mails <- sentMail{to, subject, body}; return nil }, nil
	}
	return func() sentMail {
		t.Helper()
		select {
		case m := <-mails:
			return m
		case <-time.After(10 * time.Second):
			t.Fatal("no mail")
		}
		return sentMail{}
	}
}

func codeStep(t *testing.T, srv *Server, ip, username, password string) (string, *httptest.ResponseRecorder) {
	t.Helper()
	w := legacySignIn(t, srv, ip, username, password)
	var out struct {
		CodeRequired bool   `json:"codeRequired"`
		Upgrade      string `json:"upgrade"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.CodeRequired {
		return "", w
	}
	return out.Upgrade, w
}

// Without a factor, a code mailed to the verified address is the second proof.
func TestLegacyUpgradeByMailedCode(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	next := mailedCodes(t, f.srv)
	openLegacyWindow(t, f.srv)

	upgrade, w := codeStep(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	if upgrade == "" {
		t.Fatalf("no code step: %d %s", w.Code, w.Body)
	}
	mail := next()
	code := regexp.MustCompile(`\b\d{8}\b`).FindString(mail.body)
	if mail.to != f.user.Email || code == "" || strings.Contains(upgrade, code) {
		t.Fatalf("code mail: %+v", mail)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "before the code")
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": wrong}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d %s", w.Code, w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "after a wrong code")
	w = anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code})
	if w.Code != http.StatusOK || !slices.ContainsFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == "kyidentity_session" && c.Value != "" }) {
		t.Fatalf("right code: %d %s", w.Code, w.Body)
	}
	assertUpgraded(t, f.srv, f.user.ID, 1)
	if notice := next(); !strings.Contains(notice.subject, "upgraded") {
		t.Fatalf("no upgrade notice: %+v", notice)
	}
	// The same ticket does not upgrade twice.
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code}); w.Code != http.StatusConflict {
		t.Fatalf("replayed upgrade: %d %s", w.Code, w.Body)
	}
}

// Wrong codes count for the account from every address, so one ticket can't be guessed
// from many; and an account gets at most three codes an hour, however the ticket is replayed.
func TestLegacyCodeGuessesAndMailAreBounded(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	next := mailedCodes(t, f.srv)
	openLegacyWindow(t, f.srv)
	upgrade, w := codeStep(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	if upgrade == "" {
		t.Fatalf("no code step: %d %s", w.Code, w.Body)
	}
	code := regexp.MustCompile(`\b\d{8}\b`).FindString(next().body)
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	for i := range 10 {
		anonPostFrom(t, f.srv, fmt.Sprintf("203.0.113.%d", i+1), "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": wrong})
	}
	if w := anonPostFrom(t, f.srv, "203.0.113.99", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code}); w.Code == http.StatusOK {
		t.Fatal("ten wrong codes from ten addresses still let the right one through")
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "after spread guesses")

	g, cleanup2 := newStepUpFixture(t)
	defer cleanup2()
	verifyEmail(t, g.srv, g.user)
	mailedCodes(t, g.srv)
	openLegacyWindow(t, g.srv)
	for i := range 3 {
		if up, w := codeStep(t, g.srv, fmt.Sprintf("198.51.100.%d", 10+i), g.user.Username, g.pass); up == "" {
			t.Fatalf("code %d: %d %s", i, w.Code, w.Body)
		}
	}
	if up, w := codeStep(t, g.srv, "198.51.100.20", g.user.Username, g.pass); up != "" || w.Code != http.StatusTooManyRequests {
		t.Fatalf("a fourth code within the hour: %d %s", w.Code, w.Body)
	}
}

// An account with neither a factor nor a verified address cannot upgrade this way, and a
// wrong password learns nothing more than at a normal sign-in.
func TestLegacyUpgradeRefusals(t *testing.T) {
	t.Parallel()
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
	// The wrong password counts, per address and account-wide; the right H settles its own attempt.
	for _, source := range []string{f.srv.middleware.limiterKey("198.51.100.1"), store.AccountWideSource} {
		var failures int
		if err := raw.QueryRow(`SELECT COALESCE(SUM(failures),0) FROM login_failures WHERE user_id=? AND source=?`, f.user.ID, source).Scan(&failures); err != nil || failures != 1 {
			t.Fatalf("failed legacy sign-ins counted under %q: %d %v, want 1", source, failures, err)
		}
	}
}

// Legacy, upgraded, OPAQUE-only and unknown names all get a salt of the same shape, and the
// same one each time, so the answer tells none of them apart (design §4.3 step 3).
func TestLegacyAnswersAreUniform(t *testing.T) {
	t.Parallel()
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

// A ticket from before a lockout asks for no factor and mails no code after it.
func TestLegacyUpgradeHonoursALaterLockout(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	mailedCodes(t, f.srv)
	openLegacyWindow(t, f.srv)
	w := legacySignInThen(t, f.srv, "198.51.100.1", f.user.Username, f.pass, func() { recordFailures(t, f, store.MaxFailedLogins) })
	if w.Code != http.StatusTooManyRequests || strings.Contains(w.Body.String(), "codeRequired") {
		t.Fatalf("legacy/upgrade after the lockout: %d %s", w.Code, w.Body)
	}
}

// The last attempt the lockout allows still upgrades with the right password: login/start's
// own reservation must not lock it out at legacy/finish.
func TestLegacyLastAllowedAttemptSucceeds(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	mailedCodes(t, f.srv)
	openLegacyWindow(t, f.srv)
	for range store.MaxFailedLogins - 1 {
		if _, err := f.store.RecordFailedLogin(f.user.ID, "198.51.100.1"); err != nil {
			t.Fatal(err)
		}
	}
	if upgrade, w := codeStep(t, f.srv, "198.51.100.1", f.user.Username, f.pass); upgrade == "" {
		t.Fatalf("the last allowed legacy sign-in: %d %s", w.Code, w.Body)
	}
}

// legacy/finish answers an OPRF evaluation under the key the new record will use, so an
// account gets only a few an hour: whoever holds an old hash can't harvest them for later
// offline guessing against the record.
func TestLegacyFinishAnswersAreBoundedPerAccount(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	enrolTOTP(t, f) // a factor: each answer reaches the registration step
	openLegacyWindow(t, f.srv)
	for i := range 5 {
		if w := legacySignIn(t, f.srv, fmt.Sprintf("198.51.100.%d", 30+i), f.user.Username, f.pass); w.Code != http.StatusOK {
			t.Fatalf("answer %d: %d %s", i, w.Code, w.Body)
		}
	}
	if w := legacySignIn(t, f.srv, "198.51.100.40", f.user.Username, f.pass); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a sixth answer within the hour: %d %s", w.Code, w.Body)
	}
}

// An upgrade the window allowed at legacy/upgrade does not complete once it has closed.
func TestLegacyUpgradeStopsWhenTheWindowCloses(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	secret := enrolTOTP(t, f)
	openLegacyWindow(t, f.srv)
	w := legacySignIn(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	var mfa struct {
		MFAToken string `json:"mfaToken"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &mfa) != nil || mfa.MFAToken == "" {
		t.Fatalf("no factor step: %d %s", w.Code, w.Body)
	}
	f.srv.SetLegacyWindow(time.Time{})
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": mfa.MFAToken, "code": testTOTPCode(t, secret)}); w.Code == http.StatusOK {
		t.Fatalf("the upgrade completed after the window closed: %s", w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "after the window closed")
}

// A password reset ends the legacy path for good. The reset retires the verifier with the
// record it stores, and a legacy proof is refused for an account holding an OPAQUE
// credential, also through a handle from a refused (locked) start, both when the upgrade is
// issued and when it commits. The reset record is never replaced.
func TestLegacyProofAfterAResetCannotReplaceIt(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	secret := enrolTOTP(t, f)
	openLegacyWindow(t, f.srv)
	admin := newSession(t, f.store, newUser(t, f.store, "admin"), time.Now().UTC().Add(time.Hour))
	_, _, verifier, _ := f.store.LegacyCredential(f.user.ID)
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	restoreVerifier := func() { // as if some path had missed retiring it
		if _, err := raw.Exec(`UPDATE users SET legacy_verifier=? WHERE id=?`, verifier, f.user.ID); err != nil {
			t.Fatal(err)
		}
	}
	reset := func(password string) {
		t.Helper()
		issued := adminRequest(t, f.srv, http.MethodPost, "/api/admin/users/"+f.user.ID+"/reset-link", admin, "{}")
		if issued.Code != http.StatusOK {
			t.Fatalf("reset link: %d %s", issued.Code, issued.Body)
		}
		if w := redeemLink(t, f.srv, "reset", tokenFromLink(t, issued.Body.Bytes()), password); w.Code != http.StatusOK {
			t.Fatalf("reset: %d %s", w.Code, w.Body)
		}
	}
	resetOpens := func(password, when string) {
		t.Helper()
		if _, opened, _ := legacyStart(t, f.srv, "198.51.100.9", f.user.Username, password); !opened {
			t.Fatalf("%s: the reset password no longer opens the record", when)
		}
	}

	// An upgrade waiting for its factor when the reset lands does not commit.
	w := legacySignIn(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	var mfa struct {
		MFAToken string `json:"mfaToken"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &mfa) != nil || mfa.MFAToken == "" {
		t.Fatalf("no factor step: %d %s", w.Code, w.Body)
	}
	reset("the-reset-password-1")
	if _, _, v, _ := f.store.LegacyCredential(f.user.ID); v != "" {
		t.Fatal("the reset left the legacy verifier in place")
	}
	restoreVerifier()
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": mfa.MFAToken, "code": testTOTPCode(t, secret)}); w.Code == http.StatusOK {
		t.Fatalf("a pending legacy upgrade replaced the reset password: %s", w.Body)
	}
	resetOpens("the-reset-password-1", "after a pending upgrade")

	// A new legacy proof is refused at issue, from a normal start and from a locked one.
	if w := legacySignIn(t, f.srv, "198.51.100.2", f.user.Username, f.pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy proof after a reset: %d %s", w.Code, w.Body)
	}
	recordFailures(t, f, store.MaxFailedLogins)
	if w := legacySignIn(t, f.srv, "198.51.100.3", f.user.Username, f.pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy proof through a locked start after a reset: %d %s", w.Code, w.Body)
	}
	if _, err := raw.Exec(`DELETE FROM login_failures WHERE user_id=?`, f.user.ID); err != nil {
		t.Fatal(err)
	}
	resetOpens("the-reset-password-1", "after refused legacy proofs")
}

// legacyFinish sends legacy/finish for a start handle as the browser would: H with the
// answered salt and a registration request of the same password.
func legacyFinish(t *testing.T, srv *Server, ip, handle string, salt *legacySalt, password string) *httptest.ResponseRecorder {
	t.Helper()
	rawSalt, err := opaqueB64.DecodeString(salt.Salt)
	if err != nil {
		t.Fatal(err)
	}
	h := argon2.IDKey([]byte(password), rawSalt, salt.Time, salt.MemoryKiB, uint8(salt.Threads), 32)
	var w *httptest.ResponseRecorder
	_, _ = testOpaque.Register([]byte(password), func(req []byte) ([]byte, error) {
		w = anonPostFrom(t, srv, ip, "/api/auth/opaque/legacy/finish", map[string]string{"handle": handle, "h": opaqueB64.EncodeToString(h), "registrationRequest": opaqueB64.EncodeToString(req)})
		return nil, errStopExchange
	})
	return w
}

// A handle from a start refused while the account was locked carries no user, so it can't
// show the account lacks an OPAQUE credential: after a reset, finishing it once the lock has
// lifted is still refused (H proven against a verifier some path failed to retire).
func TestLegacyLockedStartHandleAfterAReset(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	enrolTOTP(t, f)
	openLegacyWindow(t, f.srv)
	_, _, verifier, _ := f.store.LegacyCredential(f.user.ID)
	registerFixturePassword(t, f.srv, f.user.ID, "the-reset-password-1") // as a reset does
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE users SET legacy_verifier=? WHERE id=?`, verifier, f.user.ID); err != nil {
		t.Fatal(err)
	}
	recordFailures(t, f, store.MaxFailedLogins)
	handle, opened, salt := legacyStart(t, f.srv, "198.51.100.5", f.user.Username, f.pass)
	if opened || salt == nil {
		t.Fatalf("locked start: opened=%v salt=%v", opened, salt)
	}
	if _, err := raw.Exec(`DELETE FROM login_failures WHERE user_id=?`, f.user.ID); err != nil { // the lock lifts
		t.Fatal(err)
	}
	if w := legacyFinish(t, f.srv, "198.51.100.5", handle, salt, f.pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy/finish on a locked-start handle after a reset: %d %s", w.Code, w.Body)
	}
	if _, opened, _ := legacyStart(t, f.srv, "198.51.100.6", f.user.Username, "the-reset-password-1"); !opened {
		t.Fatal("the reset record was replaced")
	}
}

// A mailed code proves the verified address it went to: once the address changes (and so
// loses its verification), the pending upgrade commits no credential and no session.
func TestLegacyCodeEndsWhenTheAddressChanges(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	next := mailedCodes(t, f.srv)
	openLegacyWindow(t, f.srv)
	upgrade, w := codeStep(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	if upgrade == "" {
		t.Fatalf("no code step: %d %s", w.Code, w.Body)
	}
	code := regexp.MustCompile(`\b\d{8}\b`).FindString(next().body)
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	// The code's audit row is written after the mail, so the raw writer may wait for it.
	for i := 0; ; i++ {
		if _, err = raw.Exec(`UPDATE users SET email='moved@stepup.test', email_verified_at=NULL WHERE id=?`, f.user.ID); err == nil || i == 50 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	w = anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code})
	if w.Code == http.StatusOK || slices.ContainsFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == "kyidentity_session" && c.Value != "" }) {
		t.Fatalf("a code to the old address upgraded the account: %d %s", w.Code, w.Body)
	}
	assertNotUpgraded(t, f.srv, f.user.ID, "after the address changed")
}

// legacy/finish answers an unknown, replayed or expired start handle as a wrong password.
func TestLegacyFinishRefusesDeadHandles(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	enrolTOTP(t, f)
	openLegacyWindow(t, f.srv)
	handle, _, salt := legacyStart(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	if w := legacyFinish(t, f.srv, "198.51.100.1", strings.Repeat("ab", 32), salt, f.pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown handle: %d %s", w.Code, w.Body)
	}
	if w := legacyFinish(t, f.srv, "198.51.100.1", handle, salt, f.pass); w.Code != http.StatusOK {
		t.Fatalf("live handle: %d %s", w.Code, w.Body)
	}
	if w := legacyFinish(t, f.srv, "198.51.100.1", handle, salt, f.pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed handle: %d %s", w.Code, w.Body)
	}
	expired, _, _ := legacyStart(t, f.srv, "198.51.100.2", f.user.Username, f.pass)
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE opaque_logins SET expires_at=1`); err != nil {
		t.Fatal(err)
	}
	if w := legacyFinish(t, f.srv, "198.51.100.2", expired, salt, f.pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("expired handle: %d %s", w.Code, w.Body)
	}
}
