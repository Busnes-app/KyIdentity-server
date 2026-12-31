package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/webauthn"
	"github.com/google/uuid"
)

const hostedRegistration = "hosted_register"
const hostedAuthentication = "hosted_authenticate"

var passkeyB64 = base64.RawURLEncoding

func (h *WebAuthnHandler) beginHostedPasskey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Grant     string
		Agreement *store.Agreement
	}
	if !readHostedCeremony(w, r, &req) {
		return
	}
	u, err := h.store.HostedPasskeyHolder(req.Grant)
	if !hostedCeremonyAccount(w, u, err) {
		return
	}
	// Before the device makes a passkey, which a refusal at the finish would leave there unused.
	if err := h.store.CheckAgreement(u.ID, req.Agreement); errors.Is(err, store.ErrAgreementRequired) {
		writeAgreementRequired(w)
		return
	} else if err != nil {
		stepUpInternalError(w)
		return
	}
	challenge, err := h.issueChallenge(u.ID, hostedRegistration)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, beginRegistrationResponse{
		Challenge: challenge, RPID: h.rpID, RPName: "KyIdentity", Username: u.Username,
		UserHandle: passkeyB64.EncodeToString([]byte(u.ID)), Exclude: []string{}, SignIn: true,
	})
}

func (h *WebAuthnHandler) activateHostedPasskey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		finishRegistrationRequest
		Grant     string
		Agreement *store.Agreement
	}
	if !readHostedCeremony(w, r, &req) {
		return
	}
	u, err := h.store.HostedPasskeyHolder(req.Grant)
	if !hostedCeremonyAccount(w, u, err) {
		return
	}
	clientData, challenge, ok := hostedClientData(req.ClientDataJSON)
	attestation, attestErr := passkeyB64.DecodeString(req.AttestationObject)
	id, idErr := passkeyB64.DecodeString(req.CredentialID)
	if !ok || attestErr != nil || idErr != nil || len(id) == 0 || len(id) > 1023 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if !h.spendHostedChallenge(w, challenge, hostedRegistration, u.ID) {
		return
	}
	reg, err := webauthn.VerifyRegistration(webauthn.RegistrationInput{
		CredentialID: id, AttestationObject: attestation, ClientDataJSON: clientData,
		UserHandle: []byte(u.ID), Challenge: challenge, Origin: h.origin, RPID: h.rpID,
	})
	if err != nil || !reg.UserVerified() {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "Use a passkey with device verification")
		return
	}
	enrolled := h.audit.Prepare("mfa.passkey_enrol", u.ID, u.Username, u.ID, "user",
		h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"source": "hosted_signup"})
	err = h.store.Org(u.Org()).ActivateHostedPasskey(req.Grant, &store.WebAuthnCredential{
		ID: uuid.NewString(), UserID: u.ID, CredentialID: passkeyB64.EncodeToString(id),
		PublicKeySPKI: passkeyB64.EncodeToString(reg.PublicKeySPKI), SignCount: reg.SignCount,
		Name: "Passkey", BackupEligible: reg.BackupEligible(), BackupState: reg.BackupState(),
	}, req.Agreement, enrolled.Row)
	if errors.Is(err, store.ErrAgreementRequired) {
		writeAgreementRequired(w)
		return
	}
	if !hostedCeremonyAccount(w, u, err) {
		return
	}
	enrolled.Committed()
	h.passkeyOnly.set(true, h.middleware.now())
	writePlatformJSON(w, http.StatusOK, map[string]bool{"success": true})
}

// passkeyOnlyCache holds whether the sign-in page offers a sign-in by passkey alone. The
// page asks on every load, so a yes is kept for a minute. A no is kept only for seconds: the
// first such account may just have been made on another replica.
type passkeyOnlyCache struct {
	mu   sync.Mutex
	used bool
	at   time.Time
}

func (c *passkeyOnlyCache) set(used bool, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.used, c.at = used, at
}

// inUse reads the database without holding the lock. When it can't, the page offers the
// button: one too many leads nowhere, a missing one locks its account out.
func (c *passkeyOnlyCache) inUse(m *MiddlewareManager) bool {
	now := m.now()
	c.mu.Lock()
	used, at := c.used, c.at
	c.mu.Unlock()
	keep := 5 * time.Second
	if used {
		keep = time.Minute
	}
	if !at.IsZero() && !now.Before(at) && now.Sub(at) <= keep {
		return used
	}
	used, err := m.store.HostedPasskeyInUse()
	if err != nil {
		log.Printf("passkey sign-in: %v", err)
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// An answer read before somebody else's newer one doesn't replace it.
	if used || c.at.Equal(at) {
		c.used, c.at = used, now
	}
	return c.used
}

func (h *WebAuthnHandler) beginHostedPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Address string }
	if !readHostedCeremony(w, r, &req) {
		return
	}
	u, err := h.store.HostedPasskeyUser(strings.ToLower(strings.TrimSpace(req.Address)))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	var challenge string
	if u != nil {
		challenge, err = h.issueSignInChallenge(u.ID, hostedAuthentication, store.AuthorityStamp(u.AuthorityVersion))
	} else {
		challenge, err = h.decoyChallenge()
	}
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, beginLoginResponse{Challenge: challenge, RPID: h.rpID, AllowCredentials: []string{}})
}

func (h *WebAuthnHandler) finishHostedPasskeyLogin(w http.ResponseWriter, r *http.Request, auth *AuthHandler) {
	var req struct {
		finishLoginRequest
		Address, Interaction, UserHandle string
	}
	if !readHostedCeremony(w, r, &req) {
		return
	}
	u, err := h.store.HostedPasskeyUser(strings.ToLower(strings.TrimSpace(req.Address)))
	if !hostedCeremonyAccount(w, u, err) {
		return
	}
	clientData, challenge, ok := hostedClientData(req.ClientDataJSON)
	authData, authErr := passkeyB64.DecodeString(req.AuthenticatorData)
	sig, sigErr := passkeyB64.DecodeString(req.Signature)
	if !ok || authErr != nil || sigErr != nil || req.UserHandle != passkeyB64.EncodeToString([]byte(u.ID)) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return
	}
	spent, authority, err := h.store.ConsumeSignInChallenge(challenge, hostedAuthentication, u.ID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !spent {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return
	}
	cred, err := h.store.GetWebAuthnCredential(u.ID, req.CredentialID)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if cred == nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return
	}
	key, keyErr := passkeyB64.DecodeString(cred.PublicKeySPKI)
	id, idErr := passkeyB64.DecodeString(cred.CredentialID)
	if keyErr != nil || idErr != nil {
		stepUpInternalError(w)
		return
	}
	assertion, err := webauthn.VerifyAssertion(webauthn.AssertionInput{
		CredentialID: id, UserHandle: []byte(u.ID), AuthenticatorData: authData, ClientDataJSON: clientData,
		Signature: sig, PublicKeySPKI: key, Challenge: challenge, Origin: h.origin, RPID: h.rpID,
		StoredSignCount: cred.SignCount, BackupEligible: cred.BackupEligible,
	})
	if err != nil || !assertion.UserVerified() {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return
	}
	// Proven, but for the rights the account had when the challenge was issued.
	if authorityMoved(authority, u) {
		writeSignInAgain(w)
		return
	}
	now := time.Now().UTC()
	if err := h.store.RecordWebAuthnUse(cred.ID, assertion.SignCount, assertion.BackupState(), true, now); err != nil {
		stepUpInternalError(w)
		return
	}
	var interactionHash string
	if req.Interaction != "" {
		interactionHash = crypto.HashSHA256(req.Interaction)
	}
	auth.respondWithSession(w, r, u, store.AuthenticationEvidence{
		PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "webauthn",
	}, interactionHash, cred.ID)
}

func readHostedCeremony(w http.ResponseWriter, r *http.Request, req any) bool {
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return false
	}
	return true
}

func hostedCeremonyAccount(w http.ResponseWriter, u *store.User, err error) bool {
	if errors.Is(err, store.ErrNotFound) || (err == nil && u == nil) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return false
	}
	if err != nil {
		stepUpInternalError(w)
		return false
	}
	return true
}

func hostedClientData(encoded string) ([]byte, string, bool) {
	data, err := passkeyB64.DecodeString(encoded)
	var cd struct{ Challenge string }
	if err != nil || json.Unmarshal(data, &cd) != nil || cd.Challenge == "" {
		return nil, "", false
	}
	return data, cd.Challenge, true
}

func (h *WebAuthnHandler) spendHostedChallenge(w http.ResponseWriter, challenge, purpose, userID string) bool {
	spent, err := h.store.ConsumeWebAuthnChallenge(challenge, purpose, userID)
	if err != nil {
		stepUpInternalError(w)
		return false
	}
	if !spent {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
	}
	return spent
}
