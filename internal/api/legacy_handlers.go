package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The self-hosted legacy upgrade (docs/superpowers/specs/2026-12-01-opaque-design.md §4.3).
// While the window is open, login/start answers every name with a legacy salt as well as
// KE2. A browser whose password does not open the envelope computes the old Argon2id H with
// that salt and sends it to legacy/finish. H proves only "this caller has the old hash": the
// new OPAQUE record is stored together with the session that a second live proof creates
// (the account's factor through the normal MFA step, or a code mailed to its verified
// address). The server compares only HMAC(K, H) with the keyed verifier it stores.

// legacyTTL bounds each step of an upgrade, and the mailed code's life.
const legacyTTL = 10 * time.Minute

// legacyUpgrades holds what the legacy routes need beyond the sign-in prover.
type legacyUpgrades struct {
	until     time.Time // window end; zero when closed (reset mode, hosted, or past)
	verifier  []byte    // K: verifier = HMAC(K, H)
	fakeSalt  []byte    // deterministic salts for names that never had a legacy hash
	ticketKey []byte    // seals the upgrade ticket the client carries between steps
	// mailer is the configured sender, or nil when mail is not set up.
	mailer func() (func(to, subject, body string) error, error)
}

func newLegacyUpgrades(encKey []byte, src mail.Source) *legacyUpgrades {
	return &legacyUpgrades{
		verifier:  crypto.DeriveKey(encKey, store.LegacyKeyLabel),
		fakeSalt:  crypto.DeriveKey(encKey, "kyidentity:legacy-fake-salt:v1"),
		ticketKey: encKey,
		mailer: func() (func(to, subject, body string) error, error) {
			settings, err := src()
			if err != nil || settings == nil {
				return nil, err
			}
			return settings.For(mail.Notice), nil
		},
	}
}

// SetLegacyWindow opens the upgrade window until until (zero closes it). Call it before Start.
func (s *Server) SetLegacyWindow(until time.Time) { s.legacy.until = until }

func (l *legacyUpgrades) open() bool {
	return l != nil && !l.until.IsZero() && time.Now().Before(l.until)
}

// salt is the legacy answer for a sign-in name: the account's own salt and parameters (kept
// after it upgrades, so the answer never changes; login/start's LoginSubject read them), or
// a deterministic fake of the same shape for a name that never had one.
func (l *legacyUpgrades) salt(salt, params, account string) (map[string]any, error) {
	m, t, p := auth.DefaultParams.Memory, auth.DefaultParams.Iterations, uint32(auth.DefaultParams.Parallelism)
	if salt == "" {
		mac := hmac.New(sha256.New, l.fakeSalt)
		mac.Write([]byte(strings.ToLower(strings.TrimSpace(account))))
		salt = base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:auth.DefaultParams.SaltLength])
	} else if _, err := fmt.Sscanf(params, "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return nil, err
	}
	return map[string]any{"salt": salt, "memoryKiB": m, "time": t, "threads": p}, nil
}

// legacyTicket is the sealed state the client carries between the legacy steps. Only the
// server can open it; it names the account, the verifier H matched and the credential
// version the new record is registered under, then the record and the mailed code's hash.
type legacyTicket struct {
	User     string `json:"u"`
	Verifier string `json:"v"`
	Next     int64  `json:"n"`
	Record   string `json:"r,omitempty"`
	Code     string `json:"c,omitempty"`
	Email    string `json:"m,omitempty"` // the verified address a code went to
	// Authority is the AuthorityStamp login/start read; each later step compares it.
	Authority string `json:"a,omitempty"`
	Expires   int64  `json:"e"`
}

func (l *legacyUpgrades) seal(t legacyTicket) (string, error) {
	t.Expires = time.Now().Add(legacyTTL).Unix()
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	return crypto.Seal(l.ticketKey, "legacy_upgrade", "ticket", raw)
}

func (l *legacyUpgrades) openTicket(sealed string) (legacyTicket, bool) {
	var t legacyTicket
	raw, err := crypto.Open(l.ticketKey, "legacy_upgrade", "ticket", sealed)
	if err != nil || json.Unmarshal(raw, &t) != nil || t.User == "" || t.Verifier == "" || time.Now().Unix() >= t.Expires {
		return legacyTicket{}, false
	}
	return t, true
}

// pending opens the upgrade an MFA token carries for userID: its record waits for the session.
func (l *legacyUpgrades) pending(sealed, userID string) (*store.LegacyUpgrade, bool) {
	t, ok := l.openTicket(sealed)
	if !ok || t.User != userID || t.Record == "" {
		return nil, false
	}
	record, err := opaqueB64.DecodeString(t.Record)
	if err != nil {
		return nil, false
	}
	return &store.LegacyUpgrade{Verifier: t.Verifier, Email: t.Email, Version: opaque.Version, Next: t.Next, Record: record}, true
}

func legacyClosed(w http.ResponseWriter) {
	writeAPIError(w, http.StatusNotFound, "not_found", "")
}

func legacyTicketInvalid(w http.ResponseWriter) {
	writeAPIError(w, http.StatusBadRequest, "invalid_upgrade", "Sign in again.")
}

// secondProof names the live proof an account can give: "factor" when it has enrolled
// MFA or a passkey, "email" when mail works and its address is verified, "" for neither.
func (h *AuthHandler) secondProof(user *store.User) (string, error) {
	methods, err := h.store.ListUserMFAMethods(user.ID)
	if err != nil {
		return "", err
	}
	passkeys, err := h.store.ListUserWebAuthnCredentials(user.ID)
	if err != nil {
		return "", err
	}
	if len(methods) > 0 || len(passkeys) > 0 {
		return "factor", nil
	}
	if user.Email == "" || user.EmailVerifiedAt == nil {
		return "", nil
	}
	send, err := h.legacy.mailer()
	if err != nil || send == nil {
		return "", err
	}
	return "email", nil
}

// LegacyFinish checks the old hash H for the account a login/start handle named:
// POST /api/auth/opaque/legacy/finish. Every failure answers as a wrong password, and start
// already counted the attempt. Success answers a registration for the next credential
// version and a sealed ticket; nothing is stored yet.
func (h *AuthHandler) LegacyFinish(w http.ResponseWriter, r *http.Request, p *opaqueProver) {
	if !h.legacy.open() {
		legacyClosed(w)
		return
	}
	var req struct {
		Handle  string `json:"handle"`
		H       string `json:"h"`
		Request string `json:"registrationRequest"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a password field is refused, never read
	err := dec.Decode(&req)
	var hraw, blinded []byte
	if err == nil {
		hraw, err = opaqueB64.DecodeString(req.H)
	}
	if err == nil {
		blinded, err = opaqueB64.DecodeString(req.Request)
	}
	if err != nil || req.Handle == "" || len(hraw) != 32 || len(blinded) == 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	ip, ua := h.middleware.ClientIP(r), r.UserAgent()
	l, err := p.store.TakeOpaqueLogin(store.Rates{}, crypto.HashSHA256(req.Handle), "login", time.Now())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		stepUpInternalError(w)
		return
	}
	var user *store.User
	var verifier, reason = "", "invalid_password"
	// A handle whose account has an OPAQUE record is not a legacy sign-in.
	if err == nil && l.UserID == "" {
		if user, err = h.store.GetUserByUsername(l.Account); err != nil {
			stepUpInternalError(w)
			return
		}
	}
	// The same read and MAC for every name, so timing tells no account from an unknown one.
	id := ""
	if user != nil {
		id = user.ID
	}
	if _, _, verifier, err = h.store.LegacyCredential(id); err != nil {
		stepUpInternalError(w)
		return
	}
	// An empty handle user also means a refused start, so eligibility is read here: an
	// account with an OPAQUE credential (a reset since the upgrade began) is never legacy.
	hasRecord, err := h.store.HasOpaqueRecord(id)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if mac := store.LegacyVerifier(h.legacy.verifier, hraw); user != nil && (hasRecord || verifier == "" || subtle.ConstantTimeCompare([]byte(mac), []byte(verifier)) != 1) {
		user = nil
	}
	// A matching H settles the attempt login/start reserved, as a proven password does at
	// step-up; then the refusals run, so this attempt's own reservation never locks it out.
	// The second proof that follows counts for the account from every address.
	if user != nil {
		source := h.middleware.rateLimitIP(r)
		if err := h.store.ReleaseFailedLogin(user.ID, source, store.AccountWideSource); err != nil {
			stepUpInternalError(w)
			return
		}
		if why, err := h.loginRefusal(user, source); err != nil {
			stepUpInternalError(w)
			return
		} else if why != "" {
			user, reason = nil, why
		}
	}
	if user == nil {
		p.failed(r, l)
		h.audit.Observe("auth.login", "", l.Account, "", "user", ip, ua, "failure", map[string]any{"reason": reason, "legacy": true})
		http.Error(w, invalidCredentials, http.StatusUnauthorized)
		return
	}
	if authorityMoved(l.Authority, user) {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "failure", map[string]any{"reason": "account_changed", "legacy": true})
		writeSignInAgain(w)
		return
	}
	// The answer below is an OPRF evaluation under the key the account's new record will
	// use. Whoever holds H (an old database copy) must not harvest them for later offline
	// guessing against that record: a few per account an hour, however many addresses ask.
	if !h.middleware.allowRateLimit("legacy_finish:"+user.ID, 5, 5.0/3600) {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "denied", map[string]any{"reason": "legacy_rate_limited"})
		rateLimited(w)
		return
	}
	proof, err := h.secondProof(user)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if proof == "" {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "denied", map[string]any{"reason": "legacy_reset_required"})
		writeAPIError(w, http.StatusForbidden, "reset_required", "Your password needs to be set again. Ask your administrator for a reset link.")
		return
	}
	answer, err := registrationAnswer(p.op, p.store, p.key, user.ID, blinded)
	if errors.Is(err, opaque.ErrInput) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err != nil {
		stepUpInternalError(w)
		return
	}
	next, ok := openRegistrationContext(p.key, user.ID, answer["registrationContext"].(string))
	if !ok {
		stepUpInternalError(w)
		return
	}
	ticket, err := h.legacy.seal(legacyTicket{User: user.ID, Verifier: verifier, Next: next, Authority: l.Authority})
	if err != nil {
		stepUpInternalError(w)
		return
	}
	answer["upgrade"], answer["proof"] = ticket, proof
	writeStepUpJSON(w, answer)
}

// LegacyUpgrade takes the new record and asks for the second proof:
// POST /api/auth/opaque/legacy/upgrade. An account with a factor gets the normal MFA step,
// whose token carries the pending record; otherwise a one-time code goes to its verified
// address. The record is stored only with the session that proof creates.
func (h *AuthHandler) LegacyUpgrade(w http.ResponseWriter, r *http.Request, p *opaqueProver) {
	if !h.legacy.open() {
		legacyClosed(w)
		return
	}
	var req struct {
		Upgrade     string `json:"upgrade"`
		Record      string `json:"registrationRecord"`
		Context     string `json:"registrationContext"`
		Interaction string `json:"interaction"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	t, ok := h.legacy.openTicket(req.Upgrade)
	record, err := opaqueB64.DecodeString(req.Record)
	if !ok || t.Record != "" || err != nil || p.op.CheckRecord(record) != nil {
		legacyTicketInvalid(w)
		return
	}
	if next, ok := openRegistrationContext(p.key, t.User, req.Context); !ok || next != t.Next {
		legacyTicketInvalid(w)
		return
	}
	user, err := h.store.PrincipalByID(t.User)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if user == nil || !user.CredentialPrincipal() || user.CredentialVersion != t.Next-1 {
		writeCredentialChanged(w)
		return
	}
	if authorityMoved(t.Authority, user) {
		writeSignInAgain(w)
		return
	}
	if hasRecord, err := h.store.HasOpaqueRecord(user.ID); err != nil {
		stepUpInternalError(w)
		return
	} else if hasRecord { // an OPAQUE credential was set since legacy/finish
		writeCredentialChanged(w)
		return
	}
	// A ticket from before a lockout asks for no factor and mails no code after it.
	if why, err := h.loginRefusal(user, h.middleware.rateLimitIP(r)); err != nil {
		stepUpInternalError(w)
		return
	} else if why != "" {
		writeAPIError(w, http.StatusTooManyRequests, "account_locked", "Too many failed attempts. Try again later.")
		return
	}
	proof, err := h.secondProof(user)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	t.Record = opaqueB64.EncodeToString(record)
	switch proof {
	case "factor":
		sealed, err := h.legacy.seal(t)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		facts, err := h.store.PrimaryFactsFor(user.ID)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		h.afterPrimary(w, r, user, facts, req.Interaction, sealed)
	case "email":
		// Codes per account, whichever address asks: a replayed ticket can't mail a stream.
		if !h.middleware.allowRateLimit("legacy_code:"+user.ID, 3, 3.0/3600) {
			rateLimited(w)
			return
		}
		code, err := crypto.GenerateRandomPIN(8)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		t.Code, t.Email = crypto.HashSHA256(t.User+":"+code), user.Email
		sealed, err := h.legacy.seal(t)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		send, err := h.legacy.mailer()
		if err != nil || send == nil {
			log.Printf("legacy upgrade: no mail for the code to %s: %v", user.ID, err)
			writeAPIError(w, http.StatusServiceUnavailable, "mail_failed", "The code could not be sent. Try again later.")
			return
		}
		writeStepUpJSON(w, map[string]any{"codeRequired": true, "upgrade": sealed})
		// After the answer: a slow relay never holds the request.
		ip, ua := h.middleware.ClientIP(r), r.UserAgent()
		h.outbox.goSend(r.Context(), func() *outgoing {
			return &outgoing{
				send: func() error {
					return send(user.MailTo(), "Your sign-in code",
						"Your one-time code to finish signing in is "+code+". It expires in 10 minutes.\n\nIf this wasn't you, change your password: someone knows it.")
				},
				done: func(err error) {
					outcome := "success"
					if err != nil {
						log.Printf("legacy upgrade: mailing the code to %s: %s", user.ID, mail.SafeError(err))
						outcome = "failure"
					}
					h.audit.Observe("auth.legacy_code_sent", user.ID, user.Username, user.ID, "user", ip, ua, outcome, nil)
				},
			}
		})
	default:
		writeAPIError(w, http.StatusForbidden, "reset_required", "Your password needs to be set again. Ask your administrator for a reset link.")
	}
}

// LegacyVerify takes the mailed code: POST /api/auth/opaque/legacy/verify. A wrong code
// counts as a failed sign-in. The right one stores the record and creates the session in
// one transaction.
func (h *AuthHandler) LegacyVerify(w http.ResponseWriter, r *http.Request) {
	if !h.legacy.open() {
		legacyClosed(w)
		return
	}
	var req struct {
		Upgrade     string `json:"upgrade"`
		Code        string `json:"code"`
		Interaction string `json:"interaction"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Code == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	t, ok := h.legacy.openTicket(req.Upgrade)
	if !ok || t.Code == "" || t.Email == "" {
		legacyTicketInvalid(w)
		return
	}
	pending, _ := h.legacy.pending(req.Upgrade, t.User)
	user, err := h.store.PrincipalByID(t.User)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	source := h.middleware.rateLimitIP(r)
	if user == nil || pending == nil {
		legacyTicketInvalid(w)
		return
	}
	// The code proved the address it went to; a changed or unverified address ends it. The
	// commit checks again inside its transaction.
	if user.Email != t.Email || user.EmailVerifiedAt == nil {
		writeCredentialChanged(w)
		return
	}
	if authorityMoved(t.Authority, user) {
		writeSignInAgain(w)
		return
	}
	accountLocked, err := h.store.IsAccountLocked(user.ID, "")
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if why, err := h.loginRefusal(user, source); err != nil {
		stepUpInternalError(w)
		return
	} else if why != "" || accountLocked {
		writeAPIError(w, http.StatusTooManyRequests, "account_locked", "Too many failed attempts. Try again later.")
		return
	}
	// A wrong code comes from someone who knew the old hash, so it counts for the account from
	// every address, as a wrong second factor does: a ticket can't be guessed from many.
	attempts, err := h.store.ReserveFailedLogin(user.ID, "")
	if err != nil {
		stepUpInternalError(w)
		return
	}
	ip, ua := h.middleware.ClientIP(r), r.UserAgent()
	if attempts == 0 || subtle.ConstantTimeCompare([]byte(crypto.HashSHA256(t.User+":"+strings.TrimSpace(req.Code))), []byte(t.Code)) != 1 {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "failure", map[string]any{"reason": "invalid_legacy_code"})
		writeAPIError(w, http.StatusUnauthorized, "invalid_code", "That code is wrong or expired.")
		return
	}
	interactionHash, _, ok := h.recordPrimary(w, r, user, req.Interaction, time.Now().UTC())
	if !ok {
		return
	}
	now := time.Now().UTC()
	h.createSessionAndRespond(w, r, user, store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, LegacyUpgrade: pending}, interactionHash)
}

// sessionAfterFactor creates the session a second factor earned. A token carrying a legacy
// upgrade stores the new record with that session, or creates none.
func (h *AuthHandler) sessionAfterFactor(w http.ResponseWriter, r *http.Request, user *store.User, evidence store.AuthenticationEvidence, token *store.MFAToken) {
	if token.LegacyUpgrade != "" {
		pending, ok := h.legacy.pending(token.LegacyUpgrade, user.ID)
		if !ok || !h.legacy.open() { // the window may have closed since the token was issued
			http.Error(w, `{"error":"invalid_mfa_token","error_description":"Second-factor token is invalid or expired"}`, http.StatusUnauthorized)
			return
		}
		evidence.LegacyUpgrade = pending
	}
	// The password step's stamp (proven_authority), not this request's read of the account:
	// a change since then, an older replica's included, ends this sign-in.
	if authorityMoved(token.ProvenAuthority, user) {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"reason": "account_changed"})
		writeSignInAgain(w)
		return
	}
	h.createSessionAndRespond(w, r, user, evidence, token.InteractionHash)
}

// legacyUpgraded tells the account it upgraded, after the session committed. Best effort.
func (h *AuthHandler) legacyUpgraded(r *http.Request, user *store.User) {
	h.audit.Observe("auth.legacy_upgraded", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if user.Email == "" || h.legacy == nil {
		return
	}
	const subject = "Your sign-in was upgraded"
	const body = "Your password now signs you in without KyIdentity ever receiving it. Nothing changes in how you sign in.\n\nIf this wasn't you, change your password and tell your administrator."
	if user.EmailUnsettled {
		if err := h.store.HoldNotice(user.ID, subject, body, time.Now()); err != nil {
			log.Printf("legacy upgrade: holding the notice to %s: %v", user.ID, err)
		}
		return
	}
	if send, err := h.legacy.mailer(); err == nil && send != nil {
		h.outbox.goSend(r.Context(), func() *outgoing {
			return &outgoing{send: func() error {
				err := send(user.MailTo(), subject, body)
				if err != nil {
					log.Printf("legacy upgrade: notice to %s: %s", user.ID, mail.SafeError(err))
				}
				return err
			}}
		})
	}
}
