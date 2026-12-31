package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/appversion"
	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type AuthHandler struct {
	store          *store.Store
	mfaEngine      *mfa.Engine
	audit          *audit.Logger
	middleware     *MiddlewareManager
	secureCookies  bool
	multiTenant    bool
	legacy         *legacyUpgrades // the legacy upgrade window; nil in handler-only tests
	office         *officeNetworks // nil in handler-only tests
	orgStepUpScope func(operation string) routeScope
	decoyKey       []byte // per process, never stored (decoyID)
	// later runs work after the answer (afterAnswer); tests replace it to hold that work.
	later      func(func())
	background sync.WaitGroup // work later started; tests wait on it
	outbox     *outbox
}

func NewAuthHandler(s *store.Store, mfaEngine *mfa.Engine, audit *audit.Logger, mm *MiddlewareManager, secureCookies bool) *AuthHandler {
	return &AuthHandler{
		store:         s,
		mfaEngine:     mfaEngine,
		audit:         audit,
		middleware:    mm,
		secureCookies: secureCookies,
		decoyKey:      decoyKey(),
	}
}

// afterAnswer runs f once the handler has answered: through later when a test set it, else
// on its own goroutine, which background tracks.
func (h *AuthHandler) afterAnswer(f func()) {
	if h.later != nil {
		h.later(f)
		return
	}
	h.background.Add(1)
	go func() {
		defer h.background.Done()
		f()
	}()
}

func decoyKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("login decoy key: " + err.Error())
	}
	return k
}

// Plain HTTP cookies are only for direct loopback development. A loopback
// Host header alone must never opt a remote client out of Secure.
func (h *AuthHandler) requireSecureCookie(r *http.Request) bool {
	if h.secureCookies || h.middleware.IsHTTPS(r) {
		return true
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(peer).IsLoopback() {
		return true
	}
	host := (&url.URL{Host: r.Host}).Hostname()
	return host != "localhost" && !net.ParseIP(host).IsLoopback()
}

// GetCSRFToken issues a random CSRF token cookie and returns it.
func (h *AuthHandler) GetCSRFToken(w http.ResponseWriter, r *http.Request) {
	var sessionToken string
	if c, err := r.Cookie("kyidentity_session"); err == nil {
		sessionToken = c.Value
	}
	csrfToken := h.middleware.IssueCSRFToken(sessionToken)
	if csrfToken == "" {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "kyidentity_csrf",
		Value:    csrfToken,
		Path:     "/",
		SameSite: http.SameSiteLaxMode,
		HttpOnly: false, // Accessible by frontend JavaScript for double-submit header
		Secure:   h.requireSecureCookie(r),
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": csrfToken})
}

type LoginResponse struct {
	RestartAuthorization bool     `json:"restartAuthorization,omitempty"`
	Success              bool     `json:"success"`
	MFARequired          bool     `json:"mfaRequired,omitempty"`
	MFAToken             string   `json:"mfaToken,omitempty"`
	MFAMethods           []string `json:"mfaMethods,omitempty"`
	ChallengeID          string   `json:"challengeId,omitempty"`
	MatchDigits          string   `json:"matchDigits,omitempty"`
	DecoyDigits          []string `json:"decoyDigits,omitempty"`
	User                 any      `json:"user,omitempty"`
}

// LoginStart is the first half of an OPAQUE sign-in: POST /api/auth/opaque/login/start.
// Unknown, refused and locked accounts get an answer of the same shape from the install's
// fake record and fail at finish exactly as a wrong password does. The attempt is counted
// here, not at finish: from this answer alone the client learns whether its guess opened
// the envelope. A finish that proves the password hands the lockout reservation back.
func (h *AuthHandler) LoginStart(w http.ResponseWriter, r *http.Request, p *opaqueProver) {
	var req struct {
		Username string `json:"username"`
		KE1      string `json:"ke1"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a password field is refused, never read
	err := dec.Decode(&req)
	var ke1 []byte
	if err == nil {
		ke1, err = opaqueB64.DecodeString(req.KE1)
	}
	if err != nil || len(ke1) == 0 {
		http.Error(w, `{"error":"invalid_request","error_description":"Malformed JSON body"}`, http.StatusBadRequest)
		return
	}
	req.Username = powAccount(r, req.Username)
	rates, ok := h.middleware.loginRates(r, req.Username)
	if !ok {
		rateLimited(w)
		return
	}
	ip := h.middleware.ClientIP(r)
	source := h.middleware.rateLimitIP(r)
	subject, err := h.store.LoginSubject(req.Username, source)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	user := subject.User
	reason, reserveFor := refusal(user, subject.Locked), ""
	if reason == "user_pending" && subject.GuidedResumable {
		// A pending guided holder may prove the password to resume setup (LoginFinish).
		reason = map[bool]string{true: "account_locked", false: ""}[subject.Locked]
	}
	if reason == "" {
		reserveFor = user.ID
	}
	// The shared rate limits, the lockout reservation and the account-wide count: one
	// statement on Postgres, each step only if the one before it passed. A name that may not
	// prove a password runs the same statement against login_decoys, which nothing reads, so
	// every name does the same work before the answer.
	decoy, decoySource := h.decoyID(req.Username), h.decoySource(ip)
	var attempts int
	if reserveFor != "" {
		attempts, err = h.store.ReservePasswordAttempt(rates, reserveFor, source)
	} else {
		err = h.store.ReserveDecoyAttempt(rates, decoy, decoySource)
	}
	if errors.Is(err, store.ErrRateLimited) {
		rateLimited(w)
		return
	}
	if err != nil {
		log.Printf("login start: rate limits and lockout: %v", err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if reason == "" && attempts == 0 {
		reason = "account_locked"
	}
	// A refused start's audit row is not written here: that would be a write a member's start
	// does not make. It travels in the handle, which every start writes in the same
	// statement, and the handle sweep (refreshSpray) records it once the handle is finished
	// or expired, with this start's time. The row is built on every path alike.
	proving, actor, outcome := user, "", "failure"
	if user != nil {
		actor, outcome = user.ID, "denied"
	}
	row := h.audit.Prepare("auth.login", actor, "", actor, "user", ip, "", outcome, map[string]any{"reason": reason}).Row
	deferred, err := store.EncodeDeferredAudit(row)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if reason == "" {
		deferred = ""
	} else {
		proving = nil
	}
	powSource := h.middleware.powSource(r, "login")
	handle, ke2, err := p.startWith(proving, subject.Record, subject.RecordVersion, req.Username, "login", ke1, p.pressure(req.Username, powSource), deferred)
	if err != nil {
		// No handle was stored, so nothing carries a refused start's row: it is recorded
		// once this answer, the same for every name, has been given.
		if deferred != "" {
			h.afterAnswer(func() { h.audit.ObserveRow(row) })
		}
		if errors.Is(err, opaque.ErrInput) {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	out := map[string]any{"handle": handle, "ke2": opaqueB64.EncodeToString(ke2), "ksf": opaqueKSF()}
	// While the legacy window is open every name gets a salt too (real, kept or fake), so
	// the answer never tells legacy, upgraded and unknown accounts apart.
	if h.legacy.open() {
		if out["legacy"], err = h.legacy.salt(subject.LegacySalt, subject.LegacyParams, req.Username); err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
	}
	writeStepUpJSON(w, out)
}

// decoyID keys login_decoys: an HMAC of the lowercased name under this process's random key,
// never stored, so a row names no account and no name.
func (h *AuthHandler) decoyID(name string) string {
	m := hmac.New(sha256.New, h.decoyKey)
	m.Write([]byte(strings.ToLower(name)))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// decoySource is the address part of a login_decoys row: its iphash bucket token (IPv6 by
// its /64), never the address.
func (h *AuthHandler) decoySource(ip string) string {
	if hs := h.store.IPHasher(); hs != nil {
		if token := hs.HashBucket(ip); token != "" {
			return token
		}
	}
	return "iph_unknown"
}

// LoginFinish completes an OPAQUE sign-in: POST /api/auth/opaque/login/finish. A wrong
// password, an unknown or refused account and a spent or expired handle answer alike.
func (h *AuthHandler) LoginFinish(w http.ResponseWriter, r *http.Request, p *opaqueProver) {
	var req struct {
		Handle      string `json:"handle"`
		KE3         string `json:"ke3"`
		Interaction string `json:"interaction"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a password field is refused, never read
	err := dec.Decode(&req)
	var ke3 []byte
	if err == nil {
		ke3, err = opaqueB64.DecodeString(req.KE3)
	}
	if err != nil || req.Handle == "" || len(ke3) == 0 {
		http.Error(w, `{"error":"invalid_request","error_description":"Malformed JSON body"}`, http.StatusBadRequest)
		return
	}
	ip := h.middleware.ClientIP(r)
	proof, err := p.finish(requestRates(r), req.Handle, "login", ke3)
	if errors.Is(err, store.ErrRateLimited) {
		rateLimited(w)
		return
	}
	if err != nil && !errors.Is(err, opaque.ErrAuth) {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	userID, account, reason := proof.UserID, proof.Account, "invalid_password"
	var user *store.User
	var facts store.PrimaryFacts
	if err == nil {
		// The name given at start finds the account; the proof must be for that account and
		// for the credential it holds now: a reset or change between start and finish ends it.
		if user, facts, err = h.store.SignInSubject(account); err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		if user != nil && (user.ID != userID || user.CredentialVersion != proof.Credential) {
			user, reason = nil, "credentials_changed"
		}
	}
	if user == nil {
		p.failed(r, proof)
		h.audit.Observe("auth.login", userID, "", userID, "user", ip, "", "failure", map[string]any{"reason": reason})
		http.Error(w, invalidCredentials, http.StatusUnauthorized)
		return
	}
	h.releasePasswordAttempt(r, user.ID)
	if authorityMoved(proof.Authority, user) {
		h.audit.Observe("auth.login", user.ID, "", user.ID, "user", ip, "", "failure", map[string]any{"reason": "account_changed"})
		writeSignInAgain(w)
		return
	}
	if refusal(user, false) == "user_pending" {
		h.resumeGuided(w, r, user)
		return
	}
	h.afterPrimary(w, r, user, facts, req.Interaction, "")
}

// resumeGuided answers a proven password of a pending guided holder: a fresh setup
// credential for the setup page and nothing else. It never creates a session, MFA token
// or app token. Any other pending account is refused like a wrong password. Once a factor is
// proved the password alone opens nothing, so a password attack doesn't stop the holder.
func (h *AuthHandler) resumeGuided(w http.ResponseWriter, r *http.Request, user *store.User) {
	proved, err := h.store.GuidedFactorProved(r.Context(), user.ID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !proved && !h.passwordAlone(w, r, user) {
		return
	}
	setup, err := h.store.ResumeGuided(r.Context(), user.ID)
	if errors.Is(err, store.ErrNotFound) {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "user_pending"})
		http.Error(w, invalidCredentials, http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, guidedSetupCookie(setup))
	writeStepUpJSON(w, map[string]any{"success": false, "guidedSetup": true})
}

// releasePasswordAttempt hands back what login/start reserved for a proven password: the
// address's attempt and the account-wide one.
func (h *AuthHandler) releasePasswordAttempt(r *http.Request, userID string) {
	if err := h.store.ReleaseFailedLogin(userID, h.middleware.rateLimitIP(r), store.AccountWideSource); err != nil {
		log.Printf("releasing a sign-in attempt for %s: %v", userID, err)
	}
}

// passwordAlone reports whether a proven password may sign in without a second factor. It
// answers and returns false once the account has met a password attack from many
// addresses (store.AccountWideFailures), until a reset: the owner then needs a second
// factor, a passkey sign-in or account recovery, never just the password. It never
// locks the account.
func (h *AuthHandler) passwordAlone(w http.ResponseWriter, r *http.Request, user *store.User) bool {
	hit, err := h.store.PasswordUnderAttack(user.ID)
	if err != nil {
		stepUpInternalError(w)
		return false
	}
	if hit {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "second_factor_required"})
		next := "Sign in with a passkey, or reset your password, to continue."
		if user.Pending { // an unfinished sign-up has neither
			next = "Continue in the browser where you started signing up."
		}
		writeAPIError(w, http.StatusForbidden, "second_factor_required", "Too many wrong passwords were tried on this account from other places. "+next)
		return false
	}
	return true
}

// recordPrimary checks the authorization interaction a sign-in continues and records that it
// saw the password step. Checked only after the password, so it cannot tell an existing
// account from an unknown one. ok is false once it has answered.
func (h *AuthHandler) recordPrimary(w http.ResponseWriter, r *http.Request, user *store.User, interactionRaw string, primaryAt time.Time) (string, *store.AuthorizationInteraction, bool) {
	if interactionRaw == "" {
		return "", nil, true
	}
	interactionHash := crypto.HashSHA256(interactionRaw)
	i, err := h.store.GetAuthorizationInteraction(interactionHash, h.middleware.authorizationBrowserHash(r))
	if err != nil || i.SessionID != "" || (i.UserID != "" && i.UserID != user.ID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_interaction", "Restart authorization with the original account and browser")
		return "", nil, false
	}
	// A require-password workstation app accepts only an interaction that saw this step.
	if err := h.store.RecordInteractionPassword(interactionHash, h.middleware.authorizationBrowserHash(r), user.ID, primaryAt); errors.Is(err, store.ErrAuthorizationInteraction) {
		writeAPIError(w, http.StatusBadRequest, "invalid_interaction", "Restart authorization with the original account and browser")
		return "", nil, false
	} else if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return "", nil, false
	}
	return interactionHash, i, true
}

// afterPrimary continues a sign-in whose password was proven: the authorization
// interaction, then a second factor or the session. facts are the user's, read after the
// proof (store.SignInSubject, PrimaryFactsFor). upgrade, when set, is a sealed pending
// legacy upgrade: a factor the policies allow is then required (never a session without
// one), and its token carries the upgrade.
func (h *AuthHandler) afterPrimary(w http.ResponseWriter, r *http.Request, user *store.User, facts store.PrimaryFacts, interactionRaw, upgrade string) {
	ip := h.middleware.ClientIP(r)
	// Failures clear only when the whole login succeeds (createSessionAndRespond); clearing
	// here would reset the lockout before every second-factor guess.
	primaryAt := time.Now().UTC()
	interactionHash, interaction, ok := h.recordPrimary(w, r, user, interactionRaw, primaryAt)
	if !ok {
		return
	}

	// Enrolled mfa_methods, then passkeys (their own table: a user may hold several).
	methodTypes := slices.Clone(facts.Factors)
	hasPush := slices.Contains(methodTypes, "push")
	if facts.Passkeys {
		methodTypes = append(methodTypes, "webauthn")
	}

	enrollment := facts.Enrollment
	if enrollment.Required && enrollment.Enrolled {
		filtered := []string{}
		for _, method := range methodTypes {
			if slices.Contains(enrollment.AllowedMethods, method) {
				filtered = append(filtered, method)
			}
		}
		if len(filtered) > 0 {
			methodTypes = filtered
			hasPush = slices.Contains(filtered, "push")
		}
	}
	if interaction != nil {
		q, err := url.ParseQuery(interaction.Request)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		requirements, err := oauth.ParseAuthenticationRequest(q)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		policy, err := h.store.ClientAuthenticationPolicy(q.Get("client_id"))
		if err != nil {
			stepUpInternalError(w)
			return
		}
		if policy.Factor == "passkey" {
			methodTypes = nil
			hasPush = false
			if facts.Passkeys {
				methodTypes = []string{"webauthn"}
			}
		}
		if len(methodTypes) == 0 && (policy.Factor != "password" || requirements.ACR == oauth.MFAACR) {
			// A disallowed factor is still an enrolled credential; it must not be bypassed.
			if upgrade == "" && enrollment.Required && len(facts.Factors) == 0 && !facts.Passkeys && enrollment.Deadline <= time.Now().Unix() {
				if !h.passwordAlone(w, r, user) {
					return
				}
				h.createSessionAndRespond(w, r, user, store.AuthenticationEvidence{PrimaryAuthenticatedAt: &primaryAt}, interactionHash)
				return
			}
			http.Error(w, `{"error":"factor_enrollment_required","error_description":"This application requires an enrolled authenticator, or a passkey for passkey-only policy. Sign in to your dashboard to enroll, then restart from the application."}`, 403)
			return
		}
	}

	if len(methodTypes) > 0 {
		resp := LoginResponse{
			Success:     false,
			MFARequired: true,
			MFAMethods:  methodTypes,
		}

		var challengeID string
		pushed := ""
		if hasPush {
			var challenge *store.MFAChallenge
			challenge, pushed = h.loginPush(r, user)
			if challenge != nil {
				challengeID = challenge.ID
				resp.ChallengeID = challenge.ID
				resp.MatchDigits = challenge.MatchDigits
				var decoys []string
				_ = json.Unmarshal([]byte(challenge.DecoyDigitsJSON), &decoys)
				resp.DecoyDigits = decoys
			}
		}

		// The token is persisted and bound to this user and challenge. The user identity is
		// read back from that record on completion; it is never parsed from client input.
		beforeSignInWrite(user.ID)
		mfaToken, err := h.mfaEngine.IssueUpgradeMFAToken(user.ID, challengeID, primaryAt, interactionHash, store.CredentialStamp(user.CredentialVersion), store.AuthorityStamp(user.AuthorityVersion), upgrade)
		if errors.Is(err, store.ErrSignInAgain) {
			h.audit.Observe("auth.login", user.ID, "", user.ID, "user", ip, "", "failure", map[string]any{"reason": "account_changed"})
			writeSignInAgain(w)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			h.audit.Observe("auth.login", user.ID, "", user.ID, "user", ip, "", "failure", map[string]any{"reason": "credentials_changed"})
			http.Error(w, invalidCredentials, http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		resp.MFAToken = mfaToken

		h.audit.Observe("auth.mfa_challenge", user.ID, "", user.ID, "user", ip, "", "success", map[string]any{"methods": methodTypes, "push": pushed})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	if upgrade != "" { // the factor went meanwhile: the upgrade has no second proof
		writeAPIError(w, http.StatusForbidden, "reset_required", "Your password needs to be set again. Ask your administrator for a reset link.")
		return
	}
	// No MFA enrolled, issue session directly
	if !h.passwordAlone(w, r, user) {
		return
	}
	h.createSessionAndRespond(w, r, user, store.AuthenticationEvidence{PrimaryAuthenticatedAt: &primaryAt}, interactionHash)
}

const invalidCredentials = `{"error":"invalid_credentials","error_description":"Invalid username or password"}`

// loginRefusal names why an account may not attempt a password from source, or "" if it
// may. The lockout is per account and address, so a stranger's failures never lock the
// owner out from elsewhere.
func (h *AuthHandler) loginRefusal(user *store.User, source string) (string, error) {
	if refusal(user, false) != "" {
		return refusal(user, false), nil
	}
	locked, err := h.store.IsAccountLocked(user.ID, source)
	if err != nil {
		return "", err
	}
	return refusal(user, locked), nil
}

// refusal is loginRefusal with the lock already read (store.LoginSubject).
func refusal(user *store.User, locked bool) string {
	switch {
	case user == nil:
		return "user_not_found"
	case !user.CredentialPrincipal() && user.Pending:
		return "user_pending"
	case !user.CredentialPrincipal():
		return "user_disabled"
	case locked:
		return "account_locked"
	}
	return ""
}

// beforeSignInWrite runs between a sign-in's read of the account and the write that starts
// its session or second-factor step. Tests only (TestSignInRacingAnAuthorityChange).
var beforeSignInWrite = func(userID string) {}

func (h *AuthHandler) createSessionAndRespond(w http.ResponseWriter, r *http.Request, user *store.User, evidence store.AuthenticationEvidence, interactionHash string) {
	h.respondWithSession(w, r, user, evidence, interactionHash, "")
}

func (h *AuthHandler) respondWithSession(w http.ResponseWriter, r *http.Request, user *store.User, evidence store.AuthenticationEvidence, interactionHash, hostedPasskeyID string) {
	rawToken, err := crypto.GenerateRandomHex(32)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	tokenHash := crypto.HashSHA256(rawToken)
	ip := h.middleware.ClientIP(r)
	ua := r.UserAgent()
	expiresAt := time.Now().UTC().Add(h.store.SessionLimits().AbsoluteTTL())

	sess := &store.Session{
		AuthenticationEvidence: evidence,
		ID:                     uuid.New().String(),
		UserID:                 user.ID,
		SessionTokenHash:       tokenHash,
		ExpiresAt:              expiresAt,
		ProvenCredential:       store.CredentialStamp(user.CredentialVersion),
		ProvenAuthority:        store.AuthorityStamp(user.AuthorityVersion),
		ProvenHostedPasskey:    hostedPasskeyID,
		Org:                    user.Org(),
	}
	var browser passkeyBrowser
	if evidence.PasskeyID != "" {
		if browser, err = passkeyBrowserFrom(r); err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		sess.PasskeyBrowser = browser.hash(user.ID)
	}
	// A full proof clears the address's failed sign-ins (ClearFailedLogins), and the
	// sign-in's audit row commits with the session.
	success := h.audit.Prepare("auth.login_success", user.ID, user.Username, user.ID, "user", ip, ua, "success", nil)
	sess.SignIn = &store.SessionSignIn{Source: h.middleware.rateLimitIP(r), Audit: success.Row}
	// Office-network evidence or last_seen_on, matched in memory, written with the session.
	sess.Office = h.office.signIn(r, user, evidence)

	restartAuthorization := false
	beforeSignInWrite(user.ID)
	err = h.store.CreateSessionForInteraction(sess, interactionHash, h.middleware.authorizationBrowserHash(r))
	if errors.Is(err, store.ErrAuthorizationInteraction) {
		// Proof has already succeeded and may have spent a recovery code. Preserve
		// that login without granting the cancelled/expired authorization request.
		err = h.store.CreateSession(sess)
		restartAuthorization = true
	}
	if errors.Is(err, store.ErrOrgSuspended) {
		// Every factor passed, so only a holder of the credentials learns this (owner answer 4).
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "denied", map[string]any{"reason": "org_suspended"})
		writeAPIError(w, http.StatusForbidden, "org_suspended", "Your organisation is suspended")
		return
	}
	if errors.Is(err, store.ErrSignInAgain) {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "failure", map[string]any{"reason": "account_changed"})
		writeSignInAgain(w)
		return
	}
	if errors.Is(err, store.ErrAppAccessDenied) {
		h.audit.Observe("auth.login", user.ID, user.Username, user.ID, "user", ip, ua, "failure", map[string]any{"reason": "credentials_changed"})
		http.Error(w, invalidCredentials, http.StatusUnauthorized)
		return
	}
	if errors.Is(err, store.ErrCredentialChanged) { // a legacy upgrade already completed or was wiped
		writeCredentialChanged(w)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if evidence.LegacyUpgrade != nil {
		h.legacyUpgraded(r, user)
	}
	success.Committed()
	h.office.signedIn(user, sess)

	enrollment := sess.Enrollment
	http.SetCookie(w, &http.Cookie{
		Name:     "kyidentity_session",
		Value:    rawToken,
		Path:     "/",
		Expires:  sess.ExpiresAt,
		SameSite: http.SameSiteLaxMode,
		HttpOnly: true,
		Secure:   h.requireSecureCookie(r),
	})

	if sess.PasskeyBrowserRecorded {
		browser.remember(w)
	}

	// Rebind the CSRF token to the new session; one issued before login belongs to nobody.
	http.SetCookie(w, &http.Cookie{
		Name:     "kyidentity_csrf",
		Value:    h.middleware.IssueCSRFToken(rawToken),
		Path:     "/",
		Expires:  sess.ExpiresAt,
		SameSite: http.SameSiteLaxMode,
		HttpOnly: false, // read by the frontend for the double-submit header
		Secure:   h.requireSecureCookie(r),
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(LoginResponse{
		RestartAuthorization: restartAuthorization,
		Success:              true,
		User: map[string]any{
			"enrollment":             enrollment,
			"passwordChangeRequired": user.PasswordChangeRequired,
			"id":                     user.ID,
			"username":               user.Username,
			"displayName":            user.DisplayName,
			"email":                  user.Email,
			"role":                   user.Role,
			"status":                 user.Status,
		},
	})
}

type MFAVerifyRequest struct {
	MFAToken string `json:"mfaToken"`
	Code     string `json:"code"`
}

// resolveMFAToken exchanges a raw second-factor token for the user it was issued to.
// The identity comes from the stored record, so a forged token resolves to nothing.
func (h *AuthHandler) resolveMFAToken(w http.ResponseWriter, r *http.Request, rawToken string) (*store.MFAToken, *store.User, bool) {
	token, err := h.mfaEngine.ValidateMFAToken(rawToken)
	if err != nil {
		http.Error(w, `{"error":"invalid_mfa_token","error_description":"Second-factor token is invalid or expired"}`, http.StatusUnauthorized)
		return nil, nil, false
	}

	user, err := h.store.PrincipalByID(token.UserID)
	if err != nil || user == nil || !user.CredentialPrincipal() {
		http.Error(w, `{"error":"invalid_user"}`, http.StatusUnauthorized)
		return nil, nil, false
	}

	locked, err := h.store.IsAccountLocked(user.ID, h.middleware.rateLimitIP(r))
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return nil, nil, false
	}
	if locked {
		http.Error(w, `{"error":"account_locked","error_description":"Too many failed attempts. Try again later."}`, http.StatusTooManyRequests)
		return nil, nil, false
	}

	return token, user, true
}

// factorAttempt is one second-factor proof reserved against its token and its account.
type factorAttempt struct {
	h        *AuthHandler
	userID   string
	attempts int // the token's, including this one
	failures int // the account's second-factor failures, including this one
	failed   bool
	settled  bool
}

// settle hands the account reservation back unless the proof failed. Call it as soon as a
// proof succeeds, and defer it so an internal error never counts as a guess.
func (a *factorAttempt) settle() {
	if a.failed || a.settled {
		return
	}
	a.settled = true
	if err := a.h.store.ReleaseFailedLogin(a.userID, ""); err != nil {
		log.Printf("releasing a second-factor attempt for %s: %v", a.userID, err)
	}
}

// reserveMFAAttempt spends one of the token's attempts, and reserves one of the account's
// second-factor failures, before the proof is checked. Both are single statements, so
// concurrent proofs over many tokens cannot outrun the account lockout.
func (h *AuthHandler) reserveMFAAttempt(w http.ResponseWriter, token *store.MFAToken, user *store.User) (*factorAttempt, bool) {
	attempts, err := h.mfaEngine.ReserveMFAAttempt(token.ID)
	if errors.Is(err, mfa.ErrMFAAttemptsExhausted) {
		http.Error(w, `{"error":"invalid_mfa_token","error_description":"Second-factor token is invalid or expired"}`, http.StatusUnauthorized)
		return nil, false
	}
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return nil, false
	}
	failures, err := h.store.ReserveFailedLogin(user.ID, "")
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return nil, false
	}
	if failures == 0 {
		http.Error(w, `{"error":"account_locked","error_description":"Too many failed attempts. Try again later."}`, http.StatusTooManyRequests)
		return nil, false
	}
	return &factorAttempt{h: h, userID: user.ID, attempts: attempts, failures: failures}, true
}

// mfaFailure keeps a rejected login second factor counted against the account from every
// address, so lockout sees guesses spread over fresh logins and addresses made with a
// known password.
func (h *AuthHandler) mfaFailure(w http.ResponseWriter, r *http.Request, user *store.User, att *factorAttempt, action string, details map[string]any, status int, body string) {
	att.failed = true
	details["attempts"], details["consecutiveFailures"] = att.attempts, att.failures
	h.audit.Observe(action, user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", details)
	http.Error(w, body, status)
}

// Login push limits: a known password must not buy a stream of approval prompts.
const (
	loginPushesPerHour   = 5
	pushFatigueThreshold = 3 // denied or unanswered login pushes within an hour
)

// loginPush sends a login push unless one is already live or the user's hourly allowance
// is spent. The outcome lands in the challenge audit row.
func (h *AuthHandler) loginPush(r *http.Request, user *store.User) (*store.MFAChallenge, string) {
	return h.loginPushTo(r, user.ID, user.Username, "")
}

// loginPushTo is loginPush that rings only the device deviceID ("" for every one).
func (h *AuthHandler) loginPushTo(r *http.Request, userID, username, deviceID string) (*store.MFAChallenge, string) {
	pending, err := h.store.HasPendingLoginPush(userID)
	if err != nil {
		return nil, "error"
	}
	if pending {
		return nil, "pending"
	}
	if !h.middleware.allowRateLimit("login_push:"+userID, loginPushesPerHour, loginPushesPerHour/3600.0) {
		return nil, "capped"
	}
	h.auditPushFatigue(r, userID, username)
	challenge, err := h.mfaEngine.CreatePushChallengeTo(userID, "login", deviceID)
	if errors.Is(err, mfa.ErrPushPending) {
		return nil, "pending"
	}
	if err != nil {
		return nil, "error"
	}
	return challenge, "sent"
}

// auditPushFatigue records auth.mfa_push_fatigue (alert rule push_fatigue) once a user's
// denied or expired login pushes in the last hour reach pushFatigueThreshold.
func (h *AuthHandler) auditPushFatigue(r *http.Request, userID, username string) {
	n, err := h.store.CountUnansweredLoginPushes(userID, time.Now().UTC().Add(-time.Hour))
	if err != nil || n < pushFatigueThreshold {
		return
	}
	h.audit.Observe("auth.mfa_push_fatigue", userID, username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"count": n})
}

// argonBusy answers 503 when password hashing is saturated. Callers check it before
// reading an error as a wrong password, so load never counts towards lockout.
func argonBusy(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, auth.ErrBusy) {
		return false
	}
	w.Header().Set("Retry-After", "5")
	http.Error(w, `{"error":"temporarily_unavailable","error_description":"Server is busy. Try again shortly."}`, http.StatusServiceUnavailable)
	return true
}

// spendMFAToken consumes the token exactly once. A losing racer gets no session.
func (h *AuthHandler) spendMFAToken(w http.ResponseWriter, token *store.MFAToken) bool {
	spent, err := h.mfaEngine.ConsumeMFAToken(token.ID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return false
	}
	if !spent {
		http.Error(w, `{"error":"invalid_mfa_token","error_description":"Second-factor token already used"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

// VerifyTOTP verifies a TOTP code and finishes login.
func (h *AuthHandler) VerifyTOTP(w http.ResponseWriter, r *http.Request) {
	var req MFAVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.MFAToken == "" || req.Code == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	token, user, ok := h.resolveMFAToken(w, r, req.MFAToken)
	if !ok {
		return
	}

	att, ok := h.reserveMFAAttempt(w, token, user)
	if !ok {
		return
	}
	defer att.settle()
	valid, err := h.mfaEngine.VerifyUserTOTP(user.ID, req.Code)
	if err != nil || !valid {
		h.mfaFailure(w, r, user, att, "auth.mfa_totp", map[string]any{},
			http.StatusUnauthorized, `{"error":"invalid_totp_code","error_description":"Invalid 6-digit TOTP code"}`)
		return
	}
	att.settle()

	factorAt := time.Now().UTC()
	if !h.spendMFAToken(w, token) {
		return
	}

	h.sessionAfterFactor(w, r, user, store.AuthenticationEvidence{PrimaryAuthenticatedAt: token.PrimaryAuthenticatedAt, FactorAuthenticatedAt: &factorAt, FactorMethod: "totp"}, token)
}

// VerifyRecoveryCode verifies a one-time recovery code and finishes login.
func (h *AuthHandler) VerifyRecoveryCode(w http.ResponseWriter, r *http.Request) {
	var req MFAVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.MFAToken == "" || req.Code == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	token, user, ok := h.resolveMFAToken(w, r, req.MFAToken)
	if !ok {
		return
	}

	att, ok := h.reserveMFAAttempt(w, token, user)
	if !ok {
		return
	}
	defer att.settle()
	consumed := h.audit.Prepare("auth.mfa_recovery_consumed", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	valid, err := h.mfaEngine.VerifyAndConsumeRecoveryCode(user.ID, req.Code, consumed.Row)
	if err != nil {
		log.Printf("recovery code check for user %s failed: %v", user.ID, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if !valid {
		h.mfaFailure(w, r, user, att, "auth.mfa_recovery", map[string]any{},
			http.StatusUnauthorized, `{"error":"invalid_recovery_code","error_description":"Invalid or already used recovery code"}`)
		return
	}
	consumed.Committed()
	att.settle()

	factorAt := time.Now().UTC()
	if !h.spendMFAToken(w, token) {
		return
	}

	h.sessionAfterFactor(w, r, user, store.AuthenticationEvidence{PrimaryAuthenticatedAt: token.PrimaryAuthenticatedAt, FactorAuthenticatedAt: &factorAt, FactorMethod: "recovery"}, token)
}

type PushPollRequest struct {
	MFAToken    string `json:"mfaToken"`
	ChallengeID string `json:"challengeId"`
}

// PollPushChallenge checks the status of a pending push challenge. It requires the token
// issued alongside that challenge, so a challenge ID alone reveals nothing.
func (h *AuthHandler) PollPushChallenge(w http.ResponseWriter, r *http.Request) {
	var req PushPollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ChallengeID == "" || req.MFAToken == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	token, _, ok := h.resolveMFAToken(w, r, req.MFAToken)
	if !ok {
		return
	}
	if token.ChallengeID == "" || token.ChallengeID != req.ChallengeID {
		http.Error(w, `{"error":"challenge_mismatch","error_description":"Token was not issued for this challenge"}`, http.StatusUnauthorized)
		return
	}

	status, _, err := h.mfaEngine.CheckPushChallenge(req.ChallengeID)
	if err != nil {
		http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
}

type PushFinishRequest struct {
	MFAToken    string `json:"mfaToken"`
	ChallengeID string `json:"challengeId"`
}

// FinishPushLogin establishes a session after a push challenge is approved. The token, the
// challenge, and the user must all agree before anything is issued.
func (h *AuthHandler) FinishPushLogin(w http.ResponseWriter, r *http.Request) {
	var req PushFinishRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.MFAToken == "" || req.ChallengeID == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	token, user, ok := h.resolveMFAToken(w, r, req.MFAToken)
	if !ok {
		return
	}
	if token.ChallengeID == "" || token.ChallengeID != req.ChallengeID {
		http.Error(w, `{"error":"challenge_mismatch","error_description":"Token was not issued for this challenge"}`, http.StatusUnauthorized)
		return
	}

	challenge, err := h.store.GetMFAChallenge(req.ChallengeID)
	if err != nil || challenge == nil || challenge.Status != "approved" || challenge.VerifiedAt == nil || !challenge.ExpiresAt.After(time.Now().UTC()) {
		http.Error(w, `{"error":"mfa_not_approved","error_description":"Push challenge is not approved"}`, http.StatusUnauthorized)
		return
	}
	if challenge.UserID != user.ID {
		h.audit.Observe("auth.mfa_push_mismatch", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied",
			map[string]any{"reason": "challenge_owner_mismatch", "challengeId": req.ChallengeID})
		http.Error(w, `{"error":"mfa_not_approved","error_description":"Push challenge is not approved"}`, http.StatusUnauthorized)
		return
	}

	// Before the token is spent, so another factor can still finish this sign-in.
	if used, err := h.store.UseMFAApproval(challenge.ID, user.ID); err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	} else if !used { // the phone was removed since, or another request was faster
		http.Error(w, `{"error":"mfa_not_approved","error_description":"Push challenge is not approved"}`, http.StatusUnauthorized)
		return
	}
	if !h.spendMFAToken(w, token) {
		return
	}

	h.audit.Observe("auth.mfa_push_approved", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	h.sessionAfterFactor(w, r, user, store.AuthenticationEvidence{PrimaryAuthenticatedAt: token.PrimaryAuthenticatedAt, FactorAuthenticatedAt: challenge.VerifiedAt, FactorMethod: "push"}, token)
}

type PushRespondRequest struct {
	ChallengeID    string `json:"challengeId"`
	DeviceID       string `json:"deviceId"`
	SelectedDigits string `json:"selectedDigits"`
	Approve        bool   `json:"approve"`
	Signature      string `json:"signature"`
}

// RespondPush handles a signed response from a paired mobile authenticator. This endpoint has
// no session; the device signature over the challenge is what authenticates it.
func (h *AuthHandler) RespondPush(w http.ResponseWriter, r *http.Request) {
	var req PushRespondRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ChallengeID == "" || req.DeviceID == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if req.Signature == "" {
		http.Error(w, `{"error":"signature_required","error_description":"Push responses must be signed by a paired device"}`, http.StatusUnauthorized)
		return
	}

	approved, deviceID, err := h.mfaEngine.RespondPushChallenge(req.ChallengeID, req.DeviceID, req.SelectedDigits, req.Approve, req.Signature)
	if err != nil {
		ip := h.middleware.ClientIP(r)
		if errors.Is(err, mfa.ErrUnsignedDevice) {
			h.audit.Observe("auth.mfa_push_respond", "", "", req.ChallengeID, "mfa_challenge", ip, r.UserAgent(), "denied",
				map[string]any{"reason": "no_signing_device"})
			http.Error(w, `{"error":"device_not_enrolled_for_signing","error_description":"Re-pair your authenticator to approve sign-ins"}`, http.StatusUnauthorized)
			return
		}
		h.audit.Observe("auth.mfa_push_respond", "", "", req.ChallengeID, "mfa_challenge", ip, r.UserAgent(), "failure",
			map[string]any{"reason": err.Error()})
		http.Error(w, `{"error":"challenge_error","error_description":"Challenge could not be answered"}`, http.StatusBadRequest)
		return
	}

	outcome := "denied"
	if approved {
		outcome = "success"
	}
	h.audit.Observe("auth.mfa_push_respond", "", "", req.ChallengeID, "mfa_challenge", h.middleware.ClientIP(r), r.UserAgent(), outcome,
		map[string]any{"deviceId": deviceID})
	if !approved {
		if ch, err := h.store.GetMFAChallenge(req.ChallengeID); err == nil && ch != nil && ch.Purpose == "login" {
			h.auditPushFatigue(r, ch.UserID, "")
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": approved})
}

// Logout revokes active session.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	sess := GetSessionFromContext(r.Context())
	user := GetUserFromContext(r.Context())

	if sess != nil && user != nil {
		pending := h.audit.Prepare("auth.logout", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
		if err := h.store.Org(user.Org()).SignOut(user.ID, sess.ID, pending.Row); err != nil && !errors.Is(err, store.ErrNotFound) {
			log.Printf("logout for user %s failed: %v", user.ID, err)
			stepUpInternalError(w)
			return
		} else if err == nil {
			pending.Committed()
		}
	}

	clearSessionCookies(w)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// Me returns the current authenticated user profile.
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	enrollment, ok := enrollmentFromContext(r.Context())
	if !ok {
		stepUpInternalError(w)
		return
	}
	// One read for the factors, the legacy recovery codes and the two-step prompt.
	hostedSessionID := ""
	if h.multiTenant {
		hostedSessionID = GetSessionFromContext(r.Context()).ID
	}
	facts, err := h.store.Org(user.Org()).AccountFacts(user.ID, hostedSessionID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	access, err := accessFor(h.store, user)
	if err != nil {
		stepUpInternalError(w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	// The security notice is optional display data: a failed lookup omits it, never /me.
	// Only a guided account can have one.
	notice := ""
	if facts.Guided {
		if notice, err = h.store.Org(user.Org()).RecoveryNotice(user.ID); err != nil {
			log.Print("me: cannot read the account security notice")
			notice = ""
		}
	}
	response := map[string]any{
		"access":                        access,
		"enrollment":                    enrollment,
		"recoveryCodesNeedRegeneration": facts.LegacyRecovery, // unkeyed codes still work until regenerated
		"passwordChangeRequired":        user.PasswordChangeRequired,
		"id":                            user.ID,
		"username":                      user.Username,
		"displayName":                   user.DisplayName,
		"email":                         user.Email,
		"role":                          user.Role,
		"status":                        user.Status,
		"mfaMethods":                    facts.MFAMethods,
		"createdAt":                     user.CreatedAt,
		"version":                       appversion.String(),
	}
	if h.multiTenant {
		response["keyringEligible"] = facts.KeyringEligible
		response["customDomains"] = facts.CustomDomains
		if facts.RecoveryState != "" {
			response["recoveryReadiness"] = facts.RecoveryState
		}
		if user.Role == "admin" {
			// A notice only: a failed lookup omits it, never /me.
			if unmailed, err := h.store.StaffAlertsUnmailed(user.Org()); err != nil {
				log.Print("me: cannot read the alert recipients")
			} else if unmailed {
				response["alertsUnmailed"] = true
			}
		}
	}
	if notice != "" {
		response["securityNotice"] = notice
	}
	_ = json.NewEncoder(w).Encode(response)
}
