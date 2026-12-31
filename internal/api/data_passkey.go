package api

import (
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/webauthn"
)

// dataPasskeyPath + a passkey's record ID is where a passkey the account already has is
// allowed to open its keyring (docs/KEYRING.md, Data passkeys).
const dataPasskeyPath = keyringPath + "/passkeys/"

// An assertion may carry an ML-DSA-65 signature of 3309 bytes.
const maxDataPasskeyBody = 16 << 10

// passkeyBrowserCookie is a random name for this browser, so that a data passkey used in
// a new one can be told from one used where it was before (store.passkey_browsers).
const passkeyBrowserCookie = "__Host-kyidentity_passkey_browser"

type passkeyBrowser struct{ value string }

// passkeyBrowserFrom reads the browser's name, or makes one: only remember sends it.
func passkeyBrowserFrom(r *http.Request) (passkeyBrowser, error) {
	if c, err := r.Cookie(passkeyBrowserCookie); err == nil && keyringHash(c.Value) {
		return passkeyBrowser{c.Value}, nil
	}
	b, err := crypto.GenerateRandomBytes(32)
	return passkeyBrowser{hex.EncodeToString(b)}, err
}

// hash is what the server stores: one browser's hashes for two accounts cannot be matched.
func (b passkeyBrowser) hash(userID string) string {
	return crypto.HashSHA256("ky passkey browser v1\x00" + userID + "\x00" + b.value)
}

func (b passkeyBrowser) remember(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: passkeyBrowserCookie, Value: b.value, Path: "/",
		MaxAge: int(store.PasskeyBrowserLife.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// ownPasskey answers for h's caller, or with not_found: another person's looks the same.
func (h keyringHandler) ownPasskey(w http.ResponseWriter, r *http.Request, a keyringAccount) *store.WebAuthnCredential {
	if !h.s.cfg.DataPasskeysEnabled {
		http.NotFound(w, r)
		return nil
	}
	creds, err := h.s.store.ListUserWebAuthnCredentials(a.login.UserID)
	if err != nil {
		keyringError(w, err)
		return nil
	}
	for i := range creds {
		if creds[i].ID == r.PathValue("id") {
			return &creds[i]
		}
	}
	writeAPIError(w, http.StatusNotFound, "not_found", "This passkey is unavailable.")
	return nil
}

// passkeyChallenge begins the assertion confirmPasskey asks for when the step-up was made
// with something other than this passkey.
func (h keyringHandler) passkeyChallenge(w http.ResponseWriter, r *http.Request, a keyringAccount) {
	if !keyringNoBody(w, r) {
		return
	}
	cred := h.ownPasskey(w, r, a)
	if cred == nil {
		return
	}
	challenge, err := h.wh.issueChallenge(a.login.UserID, store.DataPasskeyChallenge)
	if err != nil {
		keyringError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, beginLoginResponse{Challenge: challenge, RPID: h.wh.rpID, AllowCredentials: []string{cred.CredentialID}})
}

// confirmPasskey links a passkey of the account with a wrapper its PRF result opens. It
// takes a step-up for this very passkey and an assertion with it, or a step-up made with it.
func (h keyringHandler) confirmPasskey(w http.ResponseWriter, r *http.Request, a keyringAccount) {
	var body struct {
		Version   string              `json:"keyring_version"`
		Wrapper   keyringWrapperInput `json:"wrapper"`
		Assertion *finishLoginRequest `json:"assertion"`
	}
	if !keyringJSONUpTo(w, r, maxDataPasskeyBody, &body) {
		return
	}
	cred := h.ownPasskey(w, r, a)
	if cred == nil {
		return
	}
	if !keyringID(body.Version) || !body.Wrapper.validForPasskey() || body.Wrapper.CredentialID != cred.CredentialID {
		keyringInvalid(w)
		return
	}
	var assertion *store.PasskeyAssertion
	if body.Assertion != nil {
		if assertion = h.wh.verifyDataPasskey(a.login.UserID, cred, *body.Assertion); assertion == nil {
			keyringError(w, store.ErrPasskeyProof)
			return
		}
	}
	browser, err := passkeyBrowserFrom(r)
	if err != nil {
		keyringError(w, err)
		return
	}
	wrapper := body.Wrapper.value()
	wrapper.SignInCredential = cred.ID
	p := h.audit(r, "passkey_confirmed", cred.ID)
	err = a.org.ConfirmDataPasskey(a.login, body.Version, wrapper, assertion, browser.hash(a.login.UserID), a.grant, p.Row)
	if err == nil {
		browser.remember(w)
	}
	keyringWritten(w, p, err)
}

// verifyDataPasskey checks an assertion of cred with user verification, or returns nil. It
// writes nothing: ConfirmDataPasskey spends the challenge and stores the counter.
func (h *WebAuthnHandler) verifyDataPasskey(userID string, cred *store.WebAuthnCredential, req finishLoginRequest) *store.PasskeyAssertion {
	clientData, e1 := passkeyB64.DecodeString(req.ClientDataJSON)
	authData, e2 := passkeyB64.DecodeString(req.AuthenticatorData)
	signature, e3 := passkeyB64.DecodeString(req.Signature)
	key, e4 := passkeyB64.DecodeString(cred.PublicKeySPKI)
	id, e5 := passkeyB64.DecodeString(cred.CredentialID)
	var cd struct {
		Challenge string `json:"challenge"`
	}
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || req.CredentialID != cred.CredentialID ||
		json.Unmarshal(clientData, &cd) != nil || cd.Challenge == "" {
		return nil
	}
	ad, err := webauthn.VerifyAssertion(webauthn.AssertionInput{
		CredentialID: id, UserHandle: []byte(userID), AuthenticatorData: authData, ClientDataJSON: clientData,
		Signature: signature, PublicKeySPKI: key, Challenge: cd.Challenge, Origin: h.origin, RPID: h.rpID,
		StoredSignCount: cred.SignCount, BackupEligible: cred.BackupEligible,
	})
	if err != nil || !ad.UserVerified() {
		return nil
	}
	return &store.PasskeyAssertion{Challenge: cd.Challenge, StoredSignCount: cred.SignCount, SignCount: ad.SignCount, BackupState: ad.BackupState()}
}
