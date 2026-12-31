package api

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/webauthn"
	"github.com/google/uuid"
)

const guidedCookie = "__Host-kyidentity_onboarding"

// Guided routes never take a password. The credential step completes only through
// store.CompleteGuidedCredential, called by OPAQUE register/finish. Each later step runs
// through store.ApplyGuidedSetupStep: same origin, the setup credential and its bound
// CSRF token, then the step and the completion check in one write. A step that does not
// complete onboarding rotates the setup credential.
//
// A holder who comes back with the password after proving a second factor holds a credential
// that only the four confirming routes and status accept. A fresh proof of that factor
// trades it for a setup credential (store.ConfirmGuidedFactor).
type guidedHandler struct {
	s  *Server
	wh *WebAuthnHandler
}

const (
	guidedRegistration = "guided_register"
	guidedAssertion    = "guided_assert"
)

func (s *Server) addGuidedRoutes(mux *http.ServeMux, wh *WebAuthnHandler) {
	g := guidedHandler{s: s, wh: wh}
	mux.HandleFunc("GET /api/onboarding/brand", func(w http.ResponseWriter, _ *http.Request) {
		out := map[string]any{"hosted": s.hosted}
		if s.cfg.SignupURL != "" {
			out["signup"] = s.cfg.SignupURL
		}
		writePlatformJSON(w, http.StatusOK, out)
	})
	mux.Handle("GET /api/onboarding/status", s.middleware.RateLimit("guided_status", 30, 0.5)(http.HandlerFunc(g.status)))
	mux.Handle("GET /api/onboarding/recovery/mail", s.middleware.RateLimit("guided_mail", 30, 0.5)(http.HandlerFunc(g.recoveryMail)))
	step := s.middleware.RateLimit("guided_step", 30, 0.5)
	for path, fn := range map[string]func(http.ResponseWriter, *http.Request, string, *store.GuidedState){
		"recovery/start":  g.recoveryOpen(g.recoveryStart),
		"recovery/verify": g.recoveryOpen(g.recoveryVerify),
		"passkey/begin":   g.factorOpen(g.extending(g.passkeyBegin)),
		"passkey/finish":  g.factorOpen(g.passkeyFinish),
		"kyauth/pair":     g.factorOpen(g.extending(g.kyauthPair)),
		"keyring":         g.keyring,
	} {
		mux.Handle("POST /api/onboarding/"+path, step(g.setup(false, fn)))
	}
	for path, fn := range map[string]guidedStep{
		"passkey/assert/begin":  onlyFactor("passkey", g.extending(g.assertBegin)),
		"passkey/assert/finish": onlyFactor("passkey", g.assertFinish),
		"kyauth/challenge":      onlyFactor("kyauth", g.extending(g.kyauthChallenge)),
		"kyauth/finish":         onlyFactor("kyauth", g.kyauthFinish),
	} {
		mux.Handle("POST /api/onboarding/"+path, step(g.setup(true, fn)))
	}
}

func guidedSetupCookie(value string) *http.Cookie {
	return &http.Cookie{Name: guidedCookie, Value: value, Path: "/", MaxAge: int(store.GuidedSessionTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (g guidedHandler) csrf(setup string) string {
	return g.s.middleware.IssueCSRFToken("guided:" + setup)
}

func (g guidedHandler) status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cookie, err := r.Cookie(guidedCookie)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	// The page asks again while the holder works on a step that calls nothing (the kit).
	if err := g.s.store.ExtendGuidedSession(r.Context(), cookie.Value); err == nil {
		http.SetCookie(w, guidedSetupCookie(cookie.Value))
	}
	st, err := g.state(r, cookie.Value, true)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if st == nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	if st.Confirm != "" {
		writePlatformJSON(w, http.StatusOK, map[string]any{
			"state": "confirm_factor", "csrfToken": g.csrf(cookie.Value), "factor": st.Confirm, "address": st.Address,
		})
		return
	}
	writePlatformJSON(w, http.StatusOK, map[string]any{
		"state": "setting_up", "csrfToken": g.csrf(cookie.Value), "steps": st, "sms": g.s.recoverySMSAvailable(), "voice": g.s.verify != nil, "countries": g.countries(),
		"issuer": g.s.cfg.IssuerURL,
	})
}

// countries is where a recovery number may be from, for the page to name them.
func (g guidedHandler) countries() []string {
	if g.s.cfg.Verify == nil {
		return []string{"US"}
	}
	return g.s.cfg.Verify.Countries
}

// state is the holder a guided cookie names: by a setup credential or, where confirming is
// allowed, by one that still has to prove the factor. nil means neither is live.
func (g guidedHandler) state(r *http.Request, raw string, confirming bool) (*store.GuidedState, error) {
	st, err := g.s.store.GuidedSetupState(r.Context(), raw)
	if st == nil && err == nil && confirming {
		return g.s.store.GuidedConfirmState(r.Context(), raw)
	}
	return st, err
}

// setup admits a step: same origin, a live setup credential and its bound CSRF token.
// confirming also admits a credential that only proves the factor already set up.
func (g guidedHandler) setup(confirming bool, fn guidedStep) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		cookie, err := r.Cookie(guidedCookie)
		if err != nil || r.Header.Get("Origin") != g.s.cfg.Origin ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(g.csrf(cookie.Value))) != 1 {
			writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
			return
		}
		st, err := g.state(r, cookie.Value, confirming)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		if st == nil {
			writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
			return
		}
		fn(w, r, cookie.Value, st)
	})
}

type guidedStep = func(http.ResponseWriter, *http.Request, string, *store.GuidedState)

// recoveryOpen and factorOpen refuse a step that would replace a proved contact or
// factor with new material: a setup credential finishes the missing steps. Proving the
// factor already held again stays allowed.
func (g guidedHandler) recoveryOpen(fn guidedStep) guidedStep {
	return func(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
		if st.Recovery {
			guidedStepError(w, store.ErrGuidedOrder)
			return
		}
		fn(w, r, setup, st)
	}
}

func (g guidedHandler) factorOpen(fn guidedStep) guidedStep {
	return func(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
		if st.Factor {
			guidedStepError(w, store.ErrGuidedOrder)
			return
		}
		fn(w, r, setup, st)
	}
}

// onlyFactor refuses proving a factor of kind once one of the other kind is proved.
func onlyFactor(kind string, fn guidedStep) guidedStep {
	return func(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
		if st.FactorKind != "" && st.FactorKind != kind {
			guidedStepError(w, store.ErrGuidedFactor)
			return
		}
		fn(w, r, setup, st)
	}
}

// extending slides the setup credential's expiry before a step that creates a challenge
// (a passkey ceremony, the pairing code, the approval push) and refreshes the cookie.
// A confirming credential isn't extended.
func (g guidedHandler) extending(fn guidedStep) guidedStep {
	return func(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
		if st.Confirm != "" {
			fn(w, r, setup, st)
			return
		}
		if err := g.s.store.ExtendGuidedSession(r.Context(), setup); !guidedStepError(w, err) {
			return
		}
		http.SetCookie(w, guidedSetupCookie(setup))
		fn(w, r, setup, st)
	}
}

func guidedJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return false
	}
	return true
}

// apply runs one step for st's holder and answers. extra is merged into the answer.
func (g guidedHandler) apply(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState, step func(*sql.Tx, time.Time, store.OrgID) error, extra map[string]any) bool {
	run := func(tx *sql.Tx, now time.Time, org store.OrgID, user string) error {
		if user != st.UserID {
			return store.ErrNotFound
		}
		return step(tx, now, org)
	}
	var completed bool
	var next string
	var err error
	if st.Confirm != "" {
		next, err = g.s.store.ConfirmGuidedFactor(r.Context(), setup, run)
	} else {
		completed, next, err = g.s.store.ApplyGuidedSetupStep(r.Context(), setup, run)
	}
	if !guidedStepError(w, err) {
		return false
	}
	out := map[string]any{"completed": completed}
	for k, v := range extra {
		out[k] = v
	}
	if completed {
		http.SetCookie(w, &http.Cookie{Name: guidedCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	} else {
		http.SetCookie(w, guidedSetupCookie(next))
		out["csrfToken"] = g.csrf(next)
	}
	writePlatformJSON(w, http.StatusOK, out)
	return true
}

func guidedStepError(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
	case errors.Is(err, store.ErrProofRejected):
		writeAPIError(w, http.StatusBadRequest, "proof_rejected", "That did not match. Try again.")
	case errors.Is(err, store.ErrRecoveryContactRefused):
		writeAPIError(w, http.StatusBadRequest, "invalid_contact", "Use an email address you hold elsewhere, or a mobile number in an enabled country.")
	case errors.Is(err, store.ErrRecoveryBudget):
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "Too many codes were sent. Try again later.")
	case errors.Is(err, store.ErrGuidedOrder):
		writeAPIError(w, http.StatusConflict, "step_order", "Finish the earlier steps first.")
	case errors.Is(err, store.ErrGuidedFactor):
		writeAPIError(w, http.StatusConflict, "wrong_factor", "Use the passkey or the phone you already set up here, not another one.")
	case errors.Is(err, store.ErrKeyringConflict):
		writeAPIError(w, http.StatusConflict, "keyring_conflict", "")
	default:
		log.Print("guided step: store error")
		stepUpInternalError(w)
	}
	return false
}

// recoveryStart sends a code to a pending alternate email or US mobile number. Zentri,
// Krotri and every proved custom mail domain are refused (#347 owner decision 5).
func (g guidedHandler) recoveryStart(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
	var req struct {
		Kind     string `json:"kind"`
		Contact  string `json:"contact"`
		Delivery string `json:"delivery,omitempty"`
	}
	if !guidedJSON(w, r, &req) {
		return
	}
	var to string
	var ok bool
	switch req.Kind {
	case "email":
		if to, ok = canonicalRecoveryEmail(req.Contact); ok {
			blocked, err := g.s.store.RecoveryEmailBlocked(to)
			if err != nil {
				stepUpInternalError(w)
				return
			}
			ok = !blocked
		}
	case "sms":
		to, ok = g.s.recoveryPhone(req.Contact)
		if country := sms.Country(req.Contact); !ok && country != "" && g.s.verify != nil && !slices.Contains(g.s.cfg.Verify.Countries, country) {
			writeAPIError(w, http.StatusBadRequest, "country_unsupported", "We can't send codes to numbers from this country. Use a recovery email instead.")
			return
		}
		ok = ok && g.s.recoverySMSAvailable() && validRecoveryDelivery(req.Delivery)
		if ok && req.Delivery == "call" && !g.s.recoveryCallAllowed(to) {
			writeAPIError(w, http.StatusBadRequest, "call_unsupported", "We can't call numbers in this country. Use the text message or a recovery email.")
			return
		}
	}
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid_contact", "Use an email address you hold elsewhere, or a mobile number in an enabled country.")
		return
	}
	code, err := crypto.GenerateRandomPIN(6)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	id := uuid.NewString()
	ttl := recoveryEmailCodeTTL
	if req.Kind == "sms" {
		ttl = recoverySMSCodeTTL
	}
	sealed, err := crypto.Seal(g.s.cfg.EncryptionKey, "recovery_contact", id, []byte(to))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	expires := time.Now().UTC().Add(ttl)
	m, err := g.s.sealRecoveryMessage(req.Kind, recoveryEnvelope{To: to, Subject: "Your verification code", Code: code, ProofID: id, Kind: mail.SignupCode, Proof: g.s.recoveryCodeMAC(id, code),
		Body: "Your verification code is " + code + ". It expires in " + map[bool]string{true: "5", false: "15"}[req.Kind == "sms"] + " minutes. Never share it."}, expires)
	m.Voice = req.Kind == "sms" && req.Delivery == "call"
	if err != nil {
		stepUpInternalError(w)
		return
	}
	source := g.s.middleware.rateLimitIP(r) // rotating address token, never the address (#477)
	p := store.RecoveryProof{ID: id, Kind: req.Kind, Sealed: sealed, Digest: m.Dest, Proof: g.s.recoveryCodeMAC(id, code), Expires: expires}
	g.apply(w, r, setup, st, func(tx *sql.Tx, now time.Time, org store.OrgID) error {
		p.Org, p.User = org.String(), st.UserID
		return g.s.store.StartGuidedRecoveryTx(tx, now, p, store.RecoverySend{Channel: req.Kind, Dest: m.Dest, Source: source, Country: sms.Country(to)}, m)
	}, map[string]any{"sent": true, "call": req.Kind == "sms" && g.s.recoveryCallAllowed(to)})
	g.s.deliverRecoverySoon(r)
}

// recoveryMail says what became of the mail with the holder's code: delivered, undelivered or
// nothing yet. The page asks while it waits for the code, so this neither extends the setup nor
// sets its cookie, which a step may be changing at that moment.
func (g guidedHandler) recoveryMail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cookie, err := r.Cookie(guidedCookie)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	st, err := g.s.store.GuidedSetupState(r.Context(), cookie.Value)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if st == nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	result, err := g.s.store.SignupCodeResult(st.UserID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (g guidedHandler) recoveryVerify(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
	var req struct {
		Code string `json:"code"`
	}
	if !guidedJSON(w, r, &req) {
		return
	}
	var proved store.RecoveryProof
	check := g.s.codeMatches(req.Code)
	ok := g.apply(w, r, setup, st, func(tx *sql.Tx, now time.Time, org store.OrgID) error {
		return store.VerifyGuidedRecoveryTx(tx, now, org, st.UserID, func(p store.RecoveryProof) bool {
			if check(p) {
				proved = p
				return true
			}
			return false
		}, g.s.openContact)
	}, nil)
	if ok {
		g.s.onboarding.outbox.goSend(r.Context(), func() *outgoing { return g.s.verifiedCodeReport(proved, req.Code) })
	}
}

func (g guidedHandler) passkeyBegin(w http.ResponseWriter, _ *http.Request, _ string, st *store.GuidedState) {
	known, err := g.s.store.ListUserWebAuthnCredentials(st.UserID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if len(known) >= maxPasskeysPerUser {
		writeAPIError(w, http.StatusConflict, "too_many_passkeys", "This sign-up already has too many passkeys. Use one of them, or your phone.")
		return
	}
	exclude := []string{}
	for _, c := range known {
		exclude = append(exclude, c.CredentialID)
	}
	challenge, err := g.wh.issueChallenge(st.UserID, guidedRegistration)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, beginRegistrationResponse{
		Challenge: challenge, RPID: g.wh.rpID, RPName: "KyIdentity", Username: st.Address,
		UserHandle: passkeyB64.EncodeToString([]byte(st.UserID)), Exclude: exclude, SignIn: true,
	})
}

// passkeyFinish stores a user-verified passkey. It becomes the factor only after a fresh
// assertion with it (passkey/assert).
func (g guidedHandler) passkeyFinish(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
	var req finishRegistrationRequest
	if !guidedJSON(w, r, &req) {
		return
	}
	clientData, challenge, ok := hostedClientData(req.ClientDataJSON)
	attestation, attestErr := passkeyB64.DecodeString(req.AttestationObject)
	id, idErr := passkeyB64.DecodeString(req.CredentialID)
	if !ok || attestErr != nil || idErr != nil || len(id) == 0 || len(id) > 1023 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if !g.wh.spendHostedChallenge(w, challenge, guidedRegistration, st.UserID) {
		return
	}
	reg, err := webauthn.VerifyRegistration(webauthn.RegistrationInput{
		CredentialID: id, AttestationObject: attestation, ClientDataJSON: clientData,
		UserHandle: []byte(st.UserID), Challenge: challenge, Origin: g.wh.origin, RPID: g.wh.rpID,
	})
	if err != nil || !reg.UserVerified() {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "Use a passkey with device verification")
		return
	}
	cred := &store.WebAuthnCredential{ID: uuid.NewString(), CredentialID: passkeyB64.EncodeToString(id),
		PublicKeySPKI: passkeyB64.EncodeToString(reg.PublicKeySPKI), SignCount: reg.SignCount,
		Name: "Passkey", BackupEligible: reg.BackupEligible(), BackupState: reg.BackupState()}
	g.apply(w, r, setup, st, func(tx *sql.Tx, now time.Time, org store.OrgID) error {
		return store.GuidedPasskeyRegisteredTx(tx, now, org, st.UserID, cred)
	}, nil)
}

func (g guidedHandler) assertBegin(w http.ResponseWriter, _ *http.Request, _ string, st *store.GuidedState) {
	creds, err := g.s.store.ListUserWebAuthnCredentials(st.UserID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	allow := []string{}
	for _, c := range creds {
		if st.FactorID == "" || c.ID == st.FactorID {
			allow = append(allow, c.CredentialID)
		}
	}
	challenge, err := g.wh.issueChallenge(st.UserID, guidedAssertion)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, beginLoginResponse{Challenge: challenge, RPID: g.wh.rpID, AllowCredentials: allow})
}

func (g guidedHandler) assertFinish(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
	var req finishLoginRequest
	if !guidedJSON(w, r, &req) {
		return
	}
	cred, ok := g.wh.verifyUserAssertion(w, st.UserID, guidedAssertion, req, "")
	if !ok {
		return
	}
	g.apply(w, r, setup, st, func(tx *sql.Tx, now time.Time, org store.OrgID) error {
		return store.GuidedPasskeyProvedTx(tx, now, org, st.UserID, cred.ID, cred.SignCount, cred.BackupState)
	}, nil)
}

// kyauthPair mints a 90-second pairing code for a new KyAuth, as the signed-in route does.
func (g guidedHandler) kyauthPair(w http.ResponseWriter, r *http.Request, _ string, st *store.GuidedState) {
	generated := g.s.audit.Prepare("device.pairing_token_generated", st.UserID, st.Address, st.UserID, "user", g.s.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"source": "guided_onboarding"})
	token, pin, expiresAt, err := g.s.mfaEngine.GenerateDevicePairingToken(st.UserID, false, generated.Row)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	generated.Committed()
	qr, _ := json.Marshal(map[string]any{"type": "kyidentity_device_pairing", "serverUrl": g.s.cfg.IssuerURL, "pairingToken": token,
		"pinCode": pin, "userId": st.UserID, "username": st.Address, "expiresAt": expiresAt.Unix()})
	writePlatformJSON(w, http.StatusOK, map[string]any{"pairingToken": token, "pinCode": pin, "expiresAt": expiresAt, "qrPayload": string(qr)})
}

// kyauthChallenge sends a number-matching push to the holder's paired KyAuth. Coming back
// proves only the password first, so it is a sign-in's push: to the phone that is the factor,
// one open at a time, under the sign-in's hourly limit and push fatigue alert.
func (g guidedHandler) kyauthChallenge(w http.ResponseWriter, r *http.Request, _ string, st *store.GuidedState) {
	devices, err := g.s.store.ListUserNativeDevices(st.UserID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	paired := false
	for _, d := range devices {
		paired = paired || (d.IsMFAApprover && d.PublicKey != "" && (st.FactorID == "" || d.ID == st.FactorID))
	}
	if !paired {
		message := "Pair KyAuth first."
		if st.FactorID != "" {
			message = "The phone you set up is no longer paired. Continue in the browser where you started signing up."
		}
		writeAPIError(w, http.StatusConflict, "not_paired", message)
		return
	}
	var challenge *store.MFAChallenge
	if st.Confirm == "" {
		if challenge, err = g.s.mfaEngine.CreatePushChallengeTo(st.UserID, "step_up", st.FactorID); err != nil {
			stepUpInternalError(w)
			return
		}
	} else {
		var outcome string
		switch challenge, outcome = g.s.auth.loginPushTo(r, st.UserID, st.Address, st.FactorID); outcome {
		case "sent":
		case "pending":
			writeAPIError(w, http.StatusConflict, "push_pending", "A request is already open on your phone. Decline it there or wait five minutes, then send a new one.")
			return
		case "capped":
			writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests were sent to your phone. Wait a few minutes, then try again.")
			return
		default:
			stepUpInternalError(w)
			return
		}
	}
	writePlatformJSON(w, http.StatusOK, map[string]any{"challengeId": challenge.ID, "matchDigits": challenge.MatchDigits, "expiresAt": challenge.ExpiresAt})
}

// kyauthFinish records an approved, number-matched push as the factor. Until the phone
// answers it reads as proof_rejected, so the page can call it again.
func (g guidedHandler) kyauthFinish(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
	var req struct {
		ChallengeID string `json:"challengeId"`
	}
	if !guidedJSON(w, r, &req) {
		return
	}
	purpose := "step_up"
	if st.Confirm != "" {
		purpose = "login"
	}
	g.apply(w, r, setup, st, func(tx *sql.Tx, now time.Time, org store.OrgID) error {
		return store.GuidedKyAuthProvedTx(tx, now, org, st.UserID, req.ChallengeID, purpose)
	}, nil)
}

// keyring is the last step: the browser posts the device and recovery wrappers after the
// holder saved the Emergency Kit and reopened its recovery wrapper locally (KEYRING.md).
func (g guidedHandler) keyring(w http.ResponseWriter, r *http.Request, setup string, st *store.GuidedState) {
	var body struct {
		Version  string              `json:"keyring_version"`
		Org      string              `json:"org_id"`
		User     string              `json:"user_id"`
		Device   keyringWrapperInput `json:"device"`
		Recovery keyringWrapperInput `json:"recovery"`
		// Passkey opens with the passkey this setup proved. All three are stored, or none.
		Passkey *keyringWrapperInput `json:"passkey"`
	}
	if !guidedJSON(w, r, &body) {
		return
	}
	if body.User != st.UserID || !keyringID(body.Version) || body.Device.Kind != "device" || !body.Device.valid() || body.Recovery.Kind != "recovery" || !body.Recovery.valid() ||
		(body.Passkey != nil && (!g.wh.dataPasskeys || !body.Passkey.validForPasskey())) {
		keyringInvalid(w)
		return
	}
	var passkey *store.KeyringWrapper
	var browser passkeyBrowser
	if body.Passkey != nil {
		var err error
		if browser, err = passkeyBrowserFrom(r); err != nil {
			stepUpInternalError(w)
			return
		}
		v := body.Passkey.value()
		passkey = &v
	}
	g.apply(w, r, setup, st, func(tx *sql.Tx, now time.Time, org store.OrgID) error {
		if body.Org != org.String() {
			return store.ErrNotFound
		}
		err := store.GuidedKeyringTx(tx, now, org, st.UserID, body.Version, body.Device.value(), body.Recovery.value(), passkey, browser.hash(st.UserID))
		if err == nil && passkey != nil {
			browser.remember(w)
		}
		return err
	}, nil)
}
