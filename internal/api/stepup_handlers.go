package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/webauthn"
	"github.com/google/uuid"
)

// Read-only enrollment preparation shares its grant with the final mutation.
func stepUpOperation(operation string) string {
	switch operation {
	case "POST /api/user/mfa/totp/setup":
		return "POST /api/user/mfa/totp/enable"
	case "POST /api/user/passkeys/register/begin":
		return "POST /api/user/passkeys/register/finish"
	}
	return operation
}

// The path is decoded URL.Path, so spaces and URL punctuation can be literal
// characters in an existing client ID. Only the exact consuming path can spend it.
func validStepUpOperation(operation string) bool {
	method, path, ok := strings.Cut(operation, " ")
	return ok && len(operation) <= 2048 && slices.Contains([]string{"GET", "POST", "PUT", "DELETE"}, method) && strings.HasPrefix(path, "/api/") && !strings.ContainsAny(path, "\x00\r\n")
}

func recoveryOperation(operation string) bool {
	return operation == "POST /api/user/mfa/totp/enable" || operation == "POST /api/user/passkeys/register/finish"
}

func (h *AuthHandler) stepUpMethods(userID, operation string) ([]string, error) {
	enrolled, err := h.store.ListUserMFAMethods(userID)
	if err != nil {
		return nil, err
	}
	methods := []string{}
	for _, m := range enrolled {
		if m.MethodType == "totp" || m.MethodType == "push" {
			methods = append(methods, m.MethodType)
		}
	}
	keys, err := h.store.ListUserWebAuthnCredentials(userID)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		methods = append(methods, "webauthn")
	}
	if len(methods) > 0 && recoveryOperation(operation) {
		methods = append(methods, "recovery")
	}
	return methods, nil
}

func (h *AuthHandler) hostedStepUp(user *store.User) (bool, error) {
	if user.HasPassword {
		return false, nil
	}
	return h.store.Org(user.Org()).IsHostedPasskeyOnly(user.ID)
}

func (h *AuthHandler) StepUpMethods(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	hosted, err := h.hostedStepUp(user)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if hosted {
		writeStepUpJSON(w, map[string]any{"methods": []string{"webauthn"}, "passwordless": true})
		return
	}
	methods, err := h.stepUpMethods(user.ID, stepUpOperation(r.URL.Query().Get("operation")))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writeStepUpJSON(w, map[string]any{"methods": methods})
}

type stepUpRequest struct {
	// Handle and KE3 finish the OPAQUE proof that StepUpStart began; no password is sent.
	Handle    string `json:"handle"`
	KE3       string `json:"ke3"`
	Code      string `json:"code"`
	Method    string `json:"method"`
	Operation string `json:"operation"`
}

// stepUpPurpose binds a password proof to its session and the one operation (and org) it is for.
func stepUpPurpose(sessionID, boundOperation string) string {
	return "step_up:" + sessionID + ":" + boundOperation
}

// stepUpTargetOrg resolves the X-Ky-Org header when operation names an org-scoped admin
// route in multi-tenant mode, matching staffOrgRequest's validation.
func (h *AuthHandler) stepUpTargetOrg(w http.ResponseWriter, r *http.Request, user *store.User, operation string) (string, bool) {
	if h.orgStepUpScope == nil {
		return "", true
	}
	scope := h.orgStepUpScope(operation)
	if scope != orgRoute && scope != staffOrgRoute {
		return "", true
	}
	staff, err := h.store.IsStaffOrg(user.Org())
	if err != nil {
		stepUpInternalError(w)
		return "", false
	}
	if !staff {
		writeForbidden(w)
		return "", false
	}
	raw := r.Header.Get(OrgHeader)
	if raw == "" {
		writeAPIError(w, http.StatusBadRequest, "org_required", "Select an organisation.")
		return "", false
	}
	org, customer, err := h.store.StaffOrg(raw)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "unknown_org", "No such organisation.")
		return "", false
	}
	if err != nil {
		stepUpInternalError(w)
		return "", false
	}
	if scope == staffOrgRoute && customer {
		writeAPIError(w, http.StatusForbidden, "customer_credentials_protected", "Select the staff organisation: this setting never applies to a customer organisation.")
		return "", false
	}
	return org.String(), true
}

func stepUpAuditDetails(base map[string]any, operation, targetOrg string) map[string]any {
	base["operation"] = operation
	if targetOrg != "" {
		base["org_id"] = targetOrg
	}
	return base
}

// stepUpPasswordBurst and stepUpPasswordRate bound step-up password starts per account,
// from any address: two lockouts' worth at once, then the lockout's pace.
const stepUpPasswordBurst, stepUpPasswordRate = 2 * store.MaxFailedLogins, float64(store.MaxFailedLogins) / float64(store.LockoutDuration/time.Second)

// StepUpStart is the first half of a password step-up: the OPAQUE KE1 for the signed-in
// account, answered with a handle bound to this session for RequestStepUp.
func (h *AuthHandler) StepUpStart(w http.ResponseWriter, r *http.Request, p *opaqueProver) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	var req struct {
		KE1       string `json:"ke1"`
		Operation string `json:"operation"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a password field is refused, never read
	err := dec.Decode(&req)
	var ke1 []byte
	if err == nil {
		ke1, err = opaqueB64.DecodeString(req.KE1)
	}
	if err != nil || len(ke1) == 0 || !validStepUpOperation(req.Operation) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	// The checks RequestStepUp makes come first, so a refused step-up spends no attempt.
	hosted, err := h.hostedStepUp(user)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if hosted {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "This account has no password; use its passkey.")
		return
	}
	enrollment, err := h.store.SessionEnrollmentStatus(user.ID, sess.ID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	op := stepUpOperation(req.Operation)
	if user.PasswordChangeRequired && !passwordChangeOperationAllowed(op) {
		writePasswordChangeRequired(w)
		return
	}
	if enrollment.Restricted && !enrollmentOperationAllowed(op) {
		http.Error(w, `{"error":"enrollment_required"}`, 403)
		return
	}
	targetOrg, ok := h.stepUpTargetOrg(w, r, user, op)
	if !ok {
		return
	}
	boundOp := stepUpBoundOperation(op, targetOrg)
	// The address lockout below counts per replica (#477) and never bounded a guesser with
	// many addresses; this shared bucket on the account is the fleet bound. It slows, never
	// locks: once spent, one try comes back every LockoutDuration/MaxFailedLogins.
	if !h.middleware.allowRateLimit("step_up_password:"+user.ID, stepUpPasswordBurst, stepUpPasswordRate) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "Too many requests")
		return
	}
	// Count the attempt now: the answer alone tells the client whether its guess was right.
	// A proof that finishes hands it back.
	source := h.middleware.rateLimitIP(r)
	locked, err := h.store.IsAccountLocked(user.ID, source)
	attempts := 0
	if err == nil && !locked {
		attempts, err = h.store.ReserveFailedLogin(user.ID, source)
	}
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if locked || attempts == 0 {
		h.stepUpLocked(w, r, op)
		return
	}
	handle, ke2, err := p.start(user, user.Username, stepUpPurpose(sess.ID, boundOp), ke1, store.OpaquePressure{})
	if errors.Is(err, opaque.ErrInput) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writeStepUpJSON(w, map[string]any{"handle": handle, "ke2": opaqueB64.EncodeToString(ke2), "ksf": opaqueKSF()})
}

func (h *AuthHandler) RequestStepUp(w http.ResponseWriter, r *http.Request, wh *WebAuthnHandler, p *opaqueProver) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	hosted, err := h.hostedStepUp(user)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	var req stepUpRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a password field is refused, never read
	ke3, ke3Err := []byte(nil), error(nil)
	err = dec.Decode(&req)
	if err == nil && !hosted {
		ke3, ke3Err = opaqueB64.DecodeString(req.KE3)
	}
	// A passkey-only step-up never authorizes a password change: that account has none.
	if err != nil || ke3Err != nil || !validStepUpOperation(req.Operation) ||
		(hosted && (req.Handle != "" || req.Method != "webauthn" || stepUpOperation(req.Operation) == "POST /api/user/password")) || (!hosted && (req.Handle == "" || len(ke3) == 0)) {
		http.Error(w, `{"error":"invalid_request","error_description":"A password proof and target operation are required"}`, 400)
		return
	}
	enrollment, err := h.store.SessionEnrollmentStatus(user.ID, sess.ID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	op := stepUpOperation(req.Operation)
	if user.PasswordChangeRequired && !passwordChangeOperationAllowed(op) {
		writePasswordChangeRequired(w)
		return
	}
	if enrollment.Restricted && !enrollmentOperationAllowed(op) {
		http.Error(w, `{"error":"enrollment_required"}`, 403)
		return
	}
	targetOrg, ok := h.stepUpTargetOrg(w, r, user, op)
	if !ok {
		return
	}
	boundOp := stepUpBoundOperation(op, targetOrg)
	var valid bool
	if !hosted {
		proof, err := p.finish(store.Rates{}, req.Handle, stepUpPurpose(sess.ID, boundOp), ke3)
		if err != nil && !errors.Is(err, opaque.ErrAuth) {
			stepUpInternalError(w)
			return
		}
		if err != nil || proof.UserID != user.ID || proof.Credential != user.CredentialVersion {
			h.audit.Observe("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "bad_password"})
			http.Error(w, `{"error":"invalid_credentials","error_description":"Re-authentication failed"}`, 401)
			return
		}
		if err := h.store.ReleaseFailedLogin(user.ID, h.middleware.rateLimitIP(r)); err != nil {
			stepUpInternalError(w)
			return
		}
	}
	// The password proof was counted at StepUpStart and is settled above, so this attempt's
	// own reservation never locks it out. The lock is checked for every step-up: a handle
	// opened before a lockout must not fund a second-factor guess after it.
	locked, err := h.store.IsAccountLocked(user.ID, h.middleware.rateLimitIP(r))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if locked {
		h.stepUpLocked(w, r, op)
		return
	}
	primaryAt := time.Now().UTC()
	req.Operation = op
	methods, err := h.stepUpMethods(user.ID, op)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if len(methods) > 0 && !slices.Contains(methods, req.Method) {
		h.audit.Observe("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", stepUpAuditDetails(map[string]any{"reason": "mfa_required", "method": req.Method}, op, targetOrg))
		http.Error(w, `{"error":"mfa_required","error_description":"Choose an enrolled factor; recovery codes only authorize replacement factor enrollment"}`, 400)
		return
	}
	if len(methods) == 0 && req.Method != "" {
		http.Error(w, `{"error":"invalid_method"}`, 400)
		return
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	expires := primaryAt.Add(StepUpTTL)
	if sess.ExpiresAt.Before(expires) {
		expires = sess.ExpiresAt
	}
	grant := &store.StepUpToken{ID: uuid.NewString(), UserID: user.ID, SessionID: sess.ID, TokenHash: crypto.HashSHA256(raw), Operation: boundOp, FactorMethod: req.Method, ExpiresAt: expires}
	switch req.Method {
	case "totp", "recovery":
		att, ok := h.reserveStepUpFactor(w, r, op)
		if !ok {
			return
		}
		defer att.settle()
		if req.Method == "totp" {
			valid, err = h.mfaEngine.VerifyUserTOTP(user.ID, req.Code)
		} else {
			valid, err = h.mfaEngine.VerifyAndConsumeRecoveryCode(user.ID, req.Code, nil) // the grant commits its own audit
		}
		if err != nil {
			stepUpInternalError(w)
			return
		}
		if !valid {
			att.failed = true
			h.stepUpFailure(w, r, "bad_second_factor")
			return
		}
	case "push", "webauthn":
		c := &store.StepUpChallenge{TokenHash: grant.TokenHash, UserID: user.ID, SessionID: sess.ID, Operation: boundOp, Method: req.Method, PrimaryAuthenticatedAt: primaryAt, ExpiresAt: expires}
		response := map[string]any{"kind": "challenge", "challengeToken": raw, "method": req.Method, "expiresAt": expires}
		if req.Method == "push" {
			challenge, err := h.mfaEngine.CreatePushChallenge(user.ID, "step_up")
			if err != nil {
				stepUpInternalError(w)
				return
			}
			c.Proof = challenge.ID
			response["matchDigits"] = challenge.MatchDigits
		} else {
			c.Proof, err = crypto.GenerateRandomHex(32)
			if err != nil {
				stepUpInternalError(w)
				return
			}
			keys, err := h.store.ListUserWebAuthnCredentials(user.ID)
			if err != nil {
				stepUpInternalError(w)
				return
			}
			ids := make([]string, 0, len(keys))
			for _, key := range keys {
				// Without a password, another passkey must prove a deletion (store.ErrOtherPasskeyRequired).
				if hosted && op == "DELETE /api/user/passkeys/"+key.ID {
					continue
				}
				ids = append(ids, key.CredentialID)
			}
			if len(ids) == 0 {
				enrollmentError(w, store.ErrLastCompliantFactor)
				return
			}
			response["passkey"] = beginLoginResponse{Challenge: c.Proof, RPID: wh.rpID, AllowCredentials: ids}
		}
		issued := h.audit.Prepare("auth.step_up_challenge", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", stepUpAuditDetails(map[string]any{"reason": "challenge_issued", "method": req.Method}, op, targetOrg))
		if err := h.store.CreateStepUpChallenge(c, issued.Row); err != nil {
			stepUpInternalError(w)
			return
		}
		issued.Committed()
		writeStepUpJSON(w, response)
		return
	}
	event := h.audit.Prepare("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", stepUpAuditDetails(map[string]any{"method": req.Method, "recovery": req.Method == "recovery"}, op, targetOrg))
	if err := h.store.CreateStepUpToken(grant, event.Row); err != nil {
		stepUpInternalError(w)
		return
	}
	event.Committed()
	_ = h.store.ClearFailedLogins(user.ID, h.middleware.rateLimitIP(r))
	writeStepUpJSON(w, map[string]any{"kind": "grant", "stepUpToken": raw, "expiresAt": expires})
}

type finishStepUpRequest struct {
	ChallengeToken string             `json:"challengeToken"`
	Assertion      finishLoginRequest `json:"assertion"`
}

func (h *AuthHandler) FinishStepUp(w http.ResponseWriter, r *http.Request, wh *WebAuthnHandler) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	var req finishStepUpRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ChallengeToken == "" {
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	c, err := h.store.GetStepUpChallenge(crypto.HashSHA256(req.ChallengeToken), user.ID, sess.ID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if c == nil {
		http.Error(w, `{"error":"invalid_challenge","error_description":"Restart re-authentication"}`, 400)
		return
	}
	locked, err := h.store.IsAccountLocked(user.ID, h.middleware.rateLimitIP(r))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	op, targetOrg := splitStepUpOperation(c.Operation)
	if locked {
		h.audit.Observe("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", stepUpAuditDetails(map[string]any{"reason": "account_locked", "method": c.Method}, op, targetOrg))
		http.Error(w, `{"error":"account_locked"}`, 429)
		return
	}
	// Enrollment may have changed since the password step. A removed method cannot finish.
	methods, err := h.stepUpMethods(user.ID, op)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !slices.Contains(methods, c.Method) {
		http.Error(w, `{"error":"invalid_method"}`, 400)
		return
	}
	provedBy := ""
	switch c.Method {
	case "push":
		challenge, err := h.store.GetMFAChallenge(c.Proof)
		if err != nil {
			stepUpInternalError(w)
			return
		}
		if challenge != nil && challenge.UserID == user.ID && challenge.ExpiresAt.After(time.Now().UTC()) {
			if challenge.Status == "pending" {
				writeStepUpJSON(w, map[string]any{"kind": "pending"})
				return
			}
			if challenge.Status == "approved" && challenge.VerifiedAt != nil {
				break
			}
		}
		_ = h.store.CancelStepUp(c.TokenHash, user.ID, sess.ID)
		http.Error(w, `{"error":"push_denied","error_description":"Approval was denied or expired; restart re-authentication"}`, 400)
		return
	case "webauthn":
		att, ok := h.reserveStepUpFactor(w, r, op)
		if !ok {
			return
		}
		defer att.settle()
		if provedBy, err = wh.verifyStepUpAssertion(user.ID, c.Proof, req.Assertion, !user.HasPassword, op); err != nil {
			if err := h.store.FailStepUpChallenge(c.TokenHash); err != nil {
				stepUpInternalError(w)
				return
			}
			att.failed = true
			h.stepUpFailure(w, r, "bad_second_factor")
			return
		}
	default:
		http.Error(w, `{"error":"invalid_method"}`, 400)
		return
	}
	grant := &store.StepUpToken{ID: uuid.NewString(), UserID: user.ID, SessionID: sess.ID, TokenHash: c.TokenHash, Operation: c.Operation, FactorMethod: c.Method, ProvedBy: provedBy, ExpiresAt: c.ExpiresAt}
	event := h.audit.Prepare("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", stepUpAuditDetails(map[string]any{"method": c.Method}, op, targetOrg))
	completed, err := h.store.CompleteStepUpChallenge(c, grant, event.Row)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !completed && c.Method == "push" { // the approval doesn't stand (any more), or was used
		http.Error(w, `{"error":"push_denied","error_description":"This approval no longer counts; try again to get a new request on your phone"}`, 400)
		return
	}
	if !completed {
		http.Error(w, `{"error":"invalid_challenge"}`, 400)
		return
	}
	event.Committed()
	_ = h.store.ClearFailedLogins(user.ID, h.middleware.rateLimitIP(r))
	writeStepUpJSON(w, map[string]any{"kind": "grant", "stepUpToken": req.ChallengeToken, "expiresAt": c.ExpiresAt})
}

// verifyStepUpAssertion returns the record ID of the passkey that proved itself. For the
// operation that lets this very passkey open the keyring it must have verified its holder:
// ConfirmDataPasskey then asks for no second assertion.
func (h *WebAuthnHandler) verifyStepUpAssertion(userID, challenge string, req finishLoginRequest, requireUV bool, operation string) (string, error) {
	cred, err := h.store.GetWebAuthnCredential(userID, req.CredentialID)
	if err != nil {
		return "", err
	}
	if cred == nil {
		return "", errors.New("unknown credential")
	}
	authData, e1 := base64.RawURLEncoding.DecodeString(req.AuthenticatorData)
	clientData, e2 := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
	signature, e3 := base64.RawURLEncoding.DecodeString(req.Signature)
	key, e4 := base64.RawURLEncoding.DecodeString(cred.PublicKeySPKI)
	credentialID, e5 := base64.RawURLEncoding.DecodeString(cred.CredentialID)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return "", errors.New("invalid assertion encoding")
	}
	ad, err := webauthn.VerifyAssertion(webauthn.AssertionInput{CredentialID: credentialID, UserHandle: []byte(userID), AuthenticatorData: authData, ClientDataJSON: clientData, Signature: signature, PublicKeySPKI: key, Challenge: challenge, Origin: h.origin, RPID: h.rpID, StoredSignCount: cred.SignCount, BackupEligible: cred.BackupEligible})
	if err != nil {
		return "", err
	}
	if (requireUV || operation == "POST "+dataPasskeyPath+cred.ID) && !ad.UserVerified() {
		return "", errors.New("passkey must verify the user")
	}
	return cred.ID, h.store.RecordWebAuthnUse(cred.ID, ad.SignCount, ad.BackupState(), false, time.Now().UTC())
}

func (h *AuthHandler) CancelStepUp(w http.ResponseWriter, r *http.Request) {
	var req finishStepUpRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ChallengeToken == "" {
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	if err := h.store.CancelStepUp(crypto.HashSHA256(req.ChallengeToken), GetUserFromContext(r.Context()).ID, GetSessionFromContext(r.Context()).ID); err != nil {
		stepUpInternalError(w)
		return
	}
	writeStepUpJSON(w, map[string]bool{"success": true})
}

func (h *AuthHandler) stepUpLocked(w http.ResponseWriter, r *http.Request, operation string) {
	user := GetUserFromContext(r.Context())
	h.audit.Observe("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "account_locked", "operation": operation})
	http.Error(w, `{"error":"account_locked"}`, 429)
}

// reserveStepUpFactor counts a step-up second factor against the account from every
// address before it is checked, as sign-in does (factorAttempt): check and count are one
// statement, so concurrent guesses cannot all pass a lockout none has filled (audit U1-2).
// A wrong second factor comes from someone who passed the password, so it counts for the
// account from every address. Defer settle; set failed when the proof is wrong.
func (h *AuthHandler) reserveStepUpFactor(w http.ResponseWriter, r *http.Request, operation string) (*factorAttempt, bool) {
	user := GetUserFromContext(r.Context())
	failures, err := h.store.ReserveFailedLogin(user.ID, "")
	if err != nil {
		stepUpInternalError(w)
		return nil, false
	}
	if failures == 0 {
		h.stepUpLocked(w, r, operation)
		return nil, false
	}
	return &factorAttempt{h: h, userID: user.ID, failures: failures}, true
}

// stepUpFailure answers a wrong step-up second factor; reserveStepUpFactor already counted it.
func (h *AuthHandler) stepUpFailure(w http.ResponseWriter, r *http.Request, reason string) {
	user := GetUserFromContext(r.Context())
	h.audit.Observe("auth.step_up", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": reason})
	http.Error(w, `{"error":"invalid_credentials","error_description":"Re-authentication failed"}`, 401)
}

func stepUpInternalError(w http.ResponseWriter) { http.Error(w, `{"error":"internal_error"}`, 500) }
func writeStepUpJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}
