package api

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type keyringHandoffContext struct {
	interaction *store.AuthorizationInteraction
	browserHash string
	query       url.Values
	client      *store.OAuthClient
	redirectURI string
	state       string
	keyringPK   string
	user        *store.User
	session     *store.Session
}

func validHandoffToken(raw string) bool {
	if len(raw) != 64 {
		return false
	}
	_, err := hex.DecodeString(raw)
	return err == nil
}

func (h *OAuthHandler) loadKeyringHandoff(r *http.Request) (*keyringHandoffContext, int, string) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	if user == nil || sess == nil {
		return nil, http.StatusUnauthorized, "Authentication required"
	}
	if user.Role != "user" && !h.multiTenant {
		return nil, http.StatusForbidden, "Keyring is not available for this account"
	}
	raw := r.PathValue("id")
	if !validHandoffToken(raw) {
		return nil, http.StatusNotFound, "Keyring handoff expired or not found"
	}
	browserHash := h.middleware.authorizationBrowserHash(r)
	if browserHash == "" {
		return nil, http.StatusNotFound, "Keyring handoff expired or not found"
	}
	i, err := h.store.GetAuthorizationInteraction(crypto.HashSHA256(raw), browserHash)
	if err != nil || i.SessionID != sess.ID || i.UserID != user.ID {
		return nil, http.StatusNotFound, "Keyring handoff expired or not found"
	}
	q, err := url.ParseQuery(i.Request)
	if err != nil {
		return nil, http.StatusNotFound, "Keyring handoff expired or not found"
	}
	keyringPK := q.Get("keyring_pk")
	if len(q["keyring_pk"]) != 1 || !keyringHandoffKey(keyringPK) {
		return nil, http.StatusNotFound, "Keyring handoff expired or not found"
	}
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	client, err := h.store.GetOAuthClientByID(clientID)
	if err != nil || client == nil || !client.Enabled || !h.oauthEngine.ValidateRedirectURI(client, redirectURI) {
		return nil, http.StatusNotFound, "Keyring handoff expired or not found"
	}
	if user.Role != "user" && clientID != "kycalendar" {
		return nil, http.StatusForbidden, "Keyring is not available for this account"
	}
	if err := h.checkCalendarKeyringAccess(sess.ID, clientID); err != nil {
		if errors.Is(err, store.ErrAppAccessDenied) {
			return nil, http.StatusForbidden, "Access to this application is not permitted"
		}
		return nil, http.StatusInternalServerError, "Could not check keyring access"
	}
	return &keyringHandoffContext{
		interaction: i,
		browserHash: browserHash,
		query:       q,
		client:      client,
		redirectURI: redirectURI,
		state:       q.Get("state"),
		keyringPK:   keyringPK,
		user:        user,
		session:     sess,
	}, 0, ""
}

func writeHandoffError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// KeyringHandoffDetails returns the binding context and keyring metadata needed by
// /keyring-handoff to unlock and seal an app subkey for the requesting OIDC client.
func (h *OAuthHandler) KeyringHandoffDetails(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	ctx, status, msg := h.loadKeyringHandoff(r)
	if status != 0 {
		writeHandoffError(w, status, msg)
		return
	}
	enrollment, err := h.store.SessionEnrollmentStatus(ctx.user.ID, ctx.session.ID)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check enrollment")
		return
	}
	if enrollment.Restricted || ctx.user.PasswordChangeRequired {
		writeHandoffError(w, http.StatusForbidden, "Complete account setup before continuing")
		return
	}
	allowed, err := h.store.ClientAccessAllowed(ctx.user.ID, ctx.client.ID)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check application access")
		return
	}
	if !allowed {
		writeHandoffError(w, http.StatusForbidden, "Access to this application is not permitted")
		return
	}
	org := orgStore(r)
	login := store.KeyringSession{UserID: ctx.user.ID, SessionID: ctx.session.ID}
	st, err := org.KeyringStatus(login)
	if err != nil {
		keyringError(w, err)
		return
	}
	type appKeyPayload struct {
		KeyVersion int    `json:"key_version"`
		Sealed     string `json:"sealed"`
	}
	var appKey *appKeyPayload
	if st.Version != "" {
		app, err := org.KeyringAppKey(login, ctx.client.ID)
		if err == nil {
			appKey = &appKeyPayload{KeyVersion: app.Version, Sealed: app.Sealed}
		} else if !errors.Is(err, sql.ErrNoRows) {
			keyringError(w, err)
			return
		}
	}
	wrappers := st.Wrappers
	if wrappers == nil {
		wrappers = []store.KeyringWrapperInfo{}
	}
	appName := clientDisplayName(config.HostedBuild, *ctx.client)
	if appName == "" {
		appName = ctx.client.ID
	}
	expiresInMS := max(int64(0), time.Until(ctx.interaction.ExpiresAt).Milliseconds())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":          h.oauthEngine.GetOIDCConfiguration().Issuer,
		"org_id":          org.ID().String(),
		"user_id":         ctx.user.ID,
		"client_id":       ctx.client.ID,
		"app_name":        appName,
		"redirect_uri":    ctx.redirectURI,
		"state":           ctx.state,
		"keyring_pk":      ctx.keyringPK,
		"nonce":           ctx.query.Get("nonce"),
		"keyring_version": st.Version,
		"wrappers":        wrappers,
		"app_key":         appKey,
		"native_callback": isNativeAppLinkRedirectURI(ctx.redirectURI),
		"expires_in_ms":   expiresInMS,
	})
}

// KeyringHandoffComplete atomically consumes the handoff interaction and mints a fresh
// OIDC authorization code so the SPA can bind the sealed app subkey to that exact code.
func (h *OAuthHandler) KeyringHandoffComplete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	ctx, status, msg := h.loadKeyringHandoff(r)
	if status != 0 {
		writeHandoffError(w, status, msg)
		return
	}
	q := ctx.query
	scope := q.Get("scope")
	nonce := q.Get("nonce")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	grantedScope, err := h.oauthEngine.GrantedScope(ctx.client.ID, scope)
	if err != nil {
		writeHandoffError(w, http.StatusBadRequest, "No requested scope is permitted for this client")
		return
	}
	requirements, err := oauth.ParseAuthenticationRequest(q)
	if err != nil {
		writeHandoffError(w, http.StatusBadRequest, "Invalid authorization request")
		return
	}
	policy, err := h.store.ClientAuthenticationPolicy(ctx.client.ID)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check authentication policy")
		return
	}
	requirements = requirements.WithAppPolicy(policy)
	// Authentication freshness was established when Authorize created this interaction.
	requirements.Fresh = false

	enrollment, err := h.store.SessionEnrollmentStatus(ctx.user.ID, ctx.session.ID)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check enrollment")
		return
	}
	if enrollment.Restricted || ctx.user.PasswordChangeRequired {
		writeHandoffError(w, http.StatusForbidden, "Complete account setup before continuing")
		return
	}
	allowed, err := h.store.ClientAccessAllowed(ctx.user.ID, ctx.client.ID)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check application access")
		return
	}
	if !allowed {
		writeHandoffError(w, http.StatusForbidden, "Access to this application is not permitted")
		return
	}
	if !requirements.Satisfied(ctx.session.AuthenticationEvidence, time.Now().UTC()) {
		writeHandoffError(w, http.StatusConflict, "Authentication no longer meets application requirements; restart sign-in")
		return
	}

	claim, err := h.keyringClaim(r, ctx)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check keyring delivery")
		return
	}
	code, claim, err := h.oauthEngine.CreateKeyringAuthorizationCode(
		ctx.client.ID, ctx.session.ID, ctx.redirectURI, grantedScope, codeChallenge, codeChallengeMethod, nonce, requirements, ctx.interaction.Hash, claim)
	if err != nil {
		if errors.Is(err, store.ErrAuthorizationInteraction) {
			writeHandoffError(w, http.StatusNotFound, "Keyring handoff expired or already completed")
			return
		}
		if errors.Is(err, store.ErrAppAuthentication) {
			writeHandoffError(w, http.StatusConflict, "Application requirements changed; restart sign-in")
			return
		}
		if errors.Is(err, store.ErrAppAccessDenied) {
			writeHandoffError(w, http.StatusForbidden, "Access to this application is not permitted")
			return
		}
		writeHandoffError(w, http.StatusInternalServerError, "Could not issue an authorization code")
		return
	}

	h.audit.Observe("oauth.authorize", ctx.user.ID, ctx.user.Username, ctx.client.ID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
		"scope":          grantedScope,
		"requestedScope": scope,
		"keyringHandoff": true,
		"delivered":      claim.Delivered,
	})
	if claim.Proof == store.KeyringPasskeyProof {
		// For its holder to read: neither address nor browser.
		h.audit.Observe("keyring.opened_with_passkey", ctx.user.ID, "", ctx.client.ID, "client", "", "", "success", nil)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"redirect_uri": ctx.redirectURI,
		"code":         code,
		"state":        ctx.state,
	})
}

// KeyringHandoffCancel drops the pending handoff interaction and returns the validated
// redirect_uri + state so the browser can return error=access_denied to the application.
func (h *OAuthHandler) KeyringHandoffCancel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	ctx, status, msg := h.loadKeyringHandoff(r)
	if status != 0 {
		writeHandoffError(w, status, msg)
		return
	}
	if _, err := h.store.CancelAuthorizationInteraction(ctx.interaction.Hash, ctx.browserHash); errors.Is(err, store.ErrAuthorizationInteraction) {
		writeHandoffError(w, http.StatusNotFound, "Keyring handoff expired or not found") // completed first
		return
	} else if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not cancel keyring handoff")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"redirect_uri": ctx.redirectURI,
		"state":        ctx.state,
	})
}

func (h *OAuthHandler) checkCalendarKeyringAccess(sessionID, clientID string) error {
	if !h.multiTenant || clientID != "kycalendar" {
		return nil
	}
	allowed, err := h.store.CalendarKeyringAllowed(sessionID)
	if err != nil {
		return err
	}
	if !allowed {
		return store.ErrAppAccessDenied
	}
	return nil
}

// keyringHandoffDue reports whether authorize shows the handoff page. An export-only
// session only reads (Vault keyring design §5.4), so it sees the page only when this app
// has a live key to deliver; otherwise it gets its code at once, as before.
func (h *OAuthHandler) keyringHandoffDue(org *store.OrgStore, login store.KeyringSession, client string) (bool, error) {
	if err := h.checkCalendarKeyringAccess(login.SessionID, client); err != nil {
		return false, err
	}
	st, err := org.KeyringStatus(login)
	if errors.Is(err, store.ErrKeyringDenied) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if exportOnly, err := h.store.SessionExportOnly(login.SessionID); err != nil || !exportOnly {
		return err == nil, err
	}
	if st.Version == "" {
		return false, nil
	}
	app, err := org.KeyringAppKey(login, client)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrKeyringDenied) {
		return false, nil
	}
	return err == nil && app.Sealed != "", err
}

// handoffEvidence reads the capabilities the request carries, of a trusted browser and of a
// data passkey. Beside them only a step-up grant bound to this exact route counts
// (handoffGrant). The client never states the result.
func (h *OAuthHandler) handoffEvidence(r *http.Request) store.KeyringEvidence {
	ev := store.KeyringEvidence{Device: keyringDeviceHash(r)}
	if h.dataPasskeys {
		ev.Passkey = keyringCapabilityHash(r, "X-Ky-Keyring-Passkey")
	}
	return ev
}

func handoffGrant(r *http.Request) *store.KeyringGrant {
	raw := r.Header.Get(StepUpHeader)
	if raw == "" {
		return nil
	}
	return &store.KeyringGrant{Hash: crypto.HashSHA256(raw), Operation: r.Method + " " + r.URL.Path}
}

// keyringClaim is the claim the code will carry. An export-only session can prove
// delivery with a capability, but it cannot spend a step-up grant.
func (h *OAuthHandler) keyringClaim(r *http.Request, ctx *keyringHandoffContext) (store.KeyringClaim, error) {
	session := store.KeyringSession{UserID: ctx.user.ID, SessionID: ctx.session.ID}
	evidence := h.handoffEvidence(r)
	proof, err := orgStore(r).KeyringDeliveryEvidence(session, evidence, handoffGrant(r))
	if err != nil && !errors.Is(err, store.ErrKeyringDenied) {
		return store.KeyringClaim{}, err
	}
	claim, err := orgStore(r).KeyringHandoffClaim(session, ctx.client.ID, proof != store.KeyringNoProof)
	if errors.Is(err, store.ErrKeyringDenied) {
		return store.KeyringClaim{Handoff: true}, nil
	}
	claim.Evidence, claim.Proof = evidence, proof
	return claim, err
}

// KeyringHandoffProvisionApp creates an app's first key (v1) for this handoff. It needs
// the same delivery evidence as /complete and never overwrites, rotates or un-revokes.
func (h *OAuthHandler) KeyringHandoffProvisionApp(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	ctx, status, msg := h.loadKeyringHandoff(r)
	if status != 0 {
		writeHandoffError(w, status, msg)
		return
	}
	var body struct {
		Ring    string `json:"keyring_version"`
		Version int    `json:"key_version"`
		Sealed  string `json:"sealed"`
	}
	if !keyringJSON(w, r, &body) {
		return
	}
	if !keyringID(body.Ring) || body.Version != 1 || keyringBase64(body.Sealed, 60, 60) == nil {
		keyringInvalid(w)
		return
	}
	allowed, err := h.store.ClientAccessAllowed(ctx.user.ID, ctx.client.ID)
	if err != nil {
		writeHandoffError(w, http.StatusInternalServerError, "Could not check application access")
		return
	}
	if !allowed {
		writeHandoffError(w, http.StatusForbidden, "Access to this application is not permitted")
		return
	}
	session := store.KeyringSession{UserID: ctx.user.ID, SessionID: ctx.session.ID}
	pending := h.audit.Prepare("keyring.app_key_provisioned", ctx.user.ID, "", ctx.client.ID, "keyring", h.middleware.ClientIP(r), r.UserAgent(), "success",
		map[string]any{"source": "handoff_auto", "key_version": 1})
	// A capability, else a step-up grant; either is checked in the insert's own transaction.
	evidence, grant := h.handoffEvidence(r), handoffGrant(r)
	err = store.ErrKeyringStepUp
	if evidence != (store.KeyringEvidence{}) {
		err = orgStore(r).ProvisionKeyringAppKey(session, body.Ring, ctx.client.ID, body.Sealed, evidence, nil, pending.Row)
	}
	if errors.Is(err, store.ErrKeyringStepUp) && grant != nil {
		err = orgStore(r).ProvisionKeyringAppKey(session, body.Ring, ctx.client.ID, body.Sealed, store.KeyringEvidence{}, grant, pending.Row)
	}
	if err != nil {
		keyringError(w, err)
		return
	}
	pending.Committed()
	w.WriteHeader(http.StatusNoContent)
}
