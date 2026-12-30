package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type OAuthHandler struct {
	store        *store.Store
	oauthEngine  *oauth.Engine
	audit        *audit.Logger
	middleware   *MiddlewareManager
	discovery    oauth.OIDCConfiguration
	multiTenant  bool // hosted: provision-app exists
	hosted       bool
	dataPasskeys bool // KYIDENTITY_DATA_PASSKEYS_ENABLED
}

func NewOAuthHandler(s *store.Store, oauthEngine *oauth.Engine, audit *audit.Logger, mm *MiddlewareManager) *OAuthHandler {
	return &OAuthHandler{
		store:       s,
		oauthEngine: oauthEngine,
		audit:       audit,
		middleware:  mm,
		discovery:   oauthEngine.GetOIDCConfiguration(),
	}
}

// OIDCConfiguration returns OIDC discovery metadata.
func (h *OAuthHandler) OIDCConfiguration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(h.discovery)
}

// JWKS returns the public keys for ID token verification.
func (h *OAuthHandler) JWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(h.oauthEngine.GetJWKS())
}

// errorTarget is redirectURI with an OAuth error and the client's state on it. Like
// redirectError, it needs a redirectURI validated against the client's registration.
func errorTarget(redirectURI, state, code, description string) (*url.URL, error) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		return nil, err
	}
	q := target.Query()
	for _, stale := range []string{"code", "state", "error_description", "error_uri"} {
		q.Del(stale) // a registered callback may carry its own; the app must see this answer only
	}
	q.Set("error", code)
	if description != "" {
		q.Set("error_description", description)
	}
	if state != "" {
		q.Set("state", state)
	}
	target.RawQuery = q.Encode()
	return target, nil
}

// redirectError returns an OAuth error to the client's registered redirect URI. It is only
// safe to call once redirectURI has been validated against the client's registration.
func redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	target, err := errorTarget(redirectURI, state, code, description)
	if err != nil {
		http.Error(w, `{"error":"invalid_redirect_uri"}`, http.StatusBadRequest)
		return
	}
	if isNativeAppLinkRedirectURI(redirectURI) {
		detail := description
		if detail == "" {
			detail = "Sign-in could not be completed. Tap below to return to the app."
		}
		writeNativeCallbackPage(w, target, "Return to app", detail, "Return to app")
		return
	}
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// Authorize handles OIDC/OAuth2 authorization request.
func (h *OAuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if len(r.URL.RawQuery) > 8192 {
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	q, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil {
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	interactionRaw, interactionHash := "", ""
	if raw := q.Get("interaction"); raw != "" {
		if len(q) != 1 || len(q["interaction"]) != 1 || len(raw) != 64 {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
		interactionRaw = raw
		interactionHash = crypto.HashSHA256(raw)
		i, err := h.store.GetAuthorizationInteraction(interactionHash, h.middleware.authorizationBrowserHash(r))
		sess := GetSessionFromContext(r.Context())
		if err != nil || sess == nil || i.SessionID != sess.ID {
			http.Error(w, `{"error":"invalid_interaction","error_description":"Sign-in expired or changed in another tab; restart authorization"}`, 400)
			return
		}
		q, parseErr = url.ParseQuery(i.Request)
		if parseErr != nil {
			stepUpInternalError(w)
			return
		}
	}
	// Reject duplicate routing parameters before trusting a redirect destination.
	for _, key := range []string{"client_id", "redirect_uri", "response_type"} {
		if len(q[key]) != 1 {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
	}
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	scope := q.Get("scope")
	state := q.Get("state")
	nonce := q.Get("nonce")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	if clientID == "" || redirectURI == "" || responseType != "code" {
		http.Error(w, `{"error":"invalid_request","error_description":"Missing client_id, redirect_uri, or response_type=code"}`, http.StatusBadRequest)
		return
	}

	client, err := h.store.GetOAuthClientByID(clientID)
	if err != nil || client == nil || !client.Enabled {
		http.Error(w, `{"error":"unauthorized_client","error_description":"Client not found or disabled"}`, http.StatusUnauthorized)
		return
	}

	// Until this passes, the redirect URI is attacker-controlled and errors must not be
	// sent to it.
	if !h.oauthEngine.ValidateRedirectURI(client, redirectURI) {
		h.audit.Observe("oauth.authorize", "", "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "denied",
			map[string]any{"clientId": clientID, "reason": "redirect_uri_not_registered"})
		http.Error(w, `{"error":"invalid_redirect_uri","error_description":"Redirect URI does not match a registered URI for this client"}`, http.StatusBadRequest)
		return
	}

	// Validate the callback before rate-limit errors enter the OIDC error channel.
	// Keep shared limiter keys address-derived: rotating browser identities must
	// neither reset the source allowance nor allocate additional buckets.
	if !h.middleware.allowPerIP(r, "authorize:ip", 300, 5) {
		redirectError(w, r, redirectURI, state, "temporarily_unavailable", "Too many authorization requests; try again shortly")
		return
	}

	if codeChallenge == "" || codeChallengeMethod != "S256" {
		redirectError(w, r, redirectURI, state, "invalid_request", "PKCE with code_challenge_method S256 is required")
		return
	}

	if len(q["keyring_pk"]) > 1 {
		redirectError(w, r, redirectURI, state, "invalid_request", "Duplicate keyring_pk parameter")
		return
	}
	keyringPK := q.Get("keyring_pk")
	if q.Has("keyring_pk") && !keyringHandoffKey(keyringPK) {
		redirectError(w, r, redirectURI, state, "invalid_request", "Invalid keyring_pk parameter")
		return
	}

	grantedScope, err := h.oauthEngine.GrantedScopeForClient(client, scope)
	if err != nil {
		redirectError(w, r, redirectURI, state, "invalid_scope", "No requested scope is permitted for this client")
		return
	}

	requirements, err := oauth.ParseAuthenticationRequest(q)
	if err != nil {
		redirectError(w, r, redirectURI, state, "invalid_request", err.Error())
		return
	}
	if keyringPK != "" && requirements.Silent {
		redirectError(w, r, redirectURI, state, "interaction_required", "Keyring handoff cannot be used with prompt=none")
		return
	}
	policy, err := h.store.ClientAuthenticationPolicy(clientID)
	if err != nil {
		redirectError(w, r, redirectURI, state, "server_error", "Could not check authentication policy")
		return
	}
	requirements = requirements.WithAppPolicy(policy)
	// A require-password app never takes an existing session: the person types a password.
	if need, err := h.oauthEngine.RequiresPassword(clientID); err != nil {
		redirectError(w, r, redirectURI, state, "server_error", "Could not check authentication policy")
		return
	} else if need {
		requirements.Fresh = true
	}
	if interactionHash != "" {
		requirements.Fresh = false
	}
	user, session := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	if user == nil || session == nil {
		if requirements.Silent {
			redirectError(w, r, redirectURI, state, "login_required", "Sign-in is required")
			return
		}
		h.beginInteraction(w, r, q)
		return
	}

	enrollment, ok := enrollmentFromContext(r.Context())
	if !ok {
		var err error
		enrollment, err = h.store.SessionEnrollmentStatus(user.ID, session.ID)
		if err != nil {
			redirectError(w, r, redirectURI, state, "server_error", "Could not check enrollment")
			return
		}
	}
	if enrollment.Restricted {
		redirectError(w, r, redirectURI, state, "interaction_required", "Complete MFA enrollment at your account dashboard and sign in again")
		return
	}
	if user.PasswordChangeRequired {
		redirectError(w, r, redirectURI, state, "interaction_required", "password_change_required: choose a new password at your account dashboard, then sign in to this app again")
		return
	}
	allowed, err := h.store.ClientAccessAllowed(user.ID, clientID)
	if err != nil {
		redirectError(w, r, redirectURI, state, "server_error", "Could not check application access")
		return
	}
	if !allowed {
		h.denyAccess(w, r, user, clientID, redirectURI, state)
		return
	}
	if !requirements.Satisfied(session.AuthenticationEvidence, time.Now().UTC()) {
		if requirements.Silent || interactionHash != "" {
			redirectError(w, r, redirectURI, state, "login_required", "Authentication does not meet the requested age or assurance")
			return
		}
		h.beginInteraction(w, r, q)
		return
	}
	if keyringPK != "" && (user.Role == "user" || h.multiTenant && clientID == "kycalendar") {
		due, err := h.keyringHandoffDue(orgStore(r), store.KeyringSession{UserID: user.ID, SessionID: session.ID}, clientID)
		if errors.Is(err, store.ErrAppAccessDenied) {
			h.denyAccess(w, r, user, clientID, redirectURI, state)
			return
		}
		if err != nil {
			redirectError(w, r, redirectURI, state, "server_error", "Could not check suite keyring")
			return
		}
		if due {
			h.beginKeyringHandoff(w, r, q, user, session, interactionRaw, interactionHash)
			return
		}
	}
	// A keyring_pk flow that skips the handoff page (no keyring for this account) still
	// gets the claim, never delivered.
	exportOnly := enrollment.ExportOnly
	code, _, err := h.oauthEngine.CreateKeyringAuthorizationCodeFor(
		oauth.CodePreload{Client: client, Session: session, Policy: &policy, ExportOnly: &exportOnly},
		clientID, session.ID, redirectURI, grantedScope, codeChallenge, codeChallengeMethod, nonce, requirements, interactionHash, store.KeyringClaim{Handoff: keyringPK != ""})
	if err != nil {
		if errors.Is(err, store.ErrOAuthClientDisabled) {
			http.Error(w, `{"error":"unauthorized_client","error_description":"Client not found or disabled"}`, http.StatusUnauthorized)
			return
		}
		if errors.Is(err, store.ErrInvalidRedirectURI) {
			h.audit.Observe("oauth.authorize", user.ID, user.Username, clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "denied",
				map[string]any{"clientId": clientID, "reason": "redirect_uri_not_registered"})
			http.Error(w, `{"error":"invalid_redirect_uri","error_description":"Redirect URI does not match a registered URI for this client"}`, http.StatusBadRequest)
			return
		}
		if errors.Is(err, store.ErrAppAuthentication) || errors.Is(err, store.ErrAuthorizationInteraction) {
			redirectError(w, r, redirectURI, state, "login_required", "Application requirements changed; restart sign-in")
			return
		}
		if errors.Is(err, store.ErrAppAccessDenied) {
			h.denyAccess(w, r, user, clientID, redirectURI, state)
			return
		}
		redirectError(w, r, redirectURI, state, "server_error", "Could not issue an authorization code")
		return
	}

	h.audit.Observe("oauth.authorize", user.ID, user.Username, clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
		"scope":          grantedScope,
		"requestedScope": scope,
	})

	targetURL, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, `{"error":"invalid_redirect_uri"}`, http.StatusBadRequest)
		return
	}
	params := targetURL.Query()
	params.Set("code", code)
	if state != "" {
		params.Set("state", state)
	}
	targetURL.RawQuery = params.Encode()

	if isNativeAppLinkRedirectURI(redirectURI) {
		writeNativeCallbackPage(w, targetURL, "Continue to app", "Tap below to finish signing in.", "Continue to app")
		return
	}
	http.Redirect(w, r, targetURL.String(), http.StatusFound)
}

// deviceSignOn answers the jwt-bearer grant for a paired KyAuth device.
func (h *OAuthHandler) deviceSignOn(w http.ResponseWriter, r *http.Request, assertion, clientID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if assertion == "" || clientID == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": "assertion and client_id are required"})
		return
	}
	ip := h.middleware.ClientIP(r)
	if !h.middleware.allowRateLimit("device_signon:"+h.middleware.rateLimitIP(r), 10, 0.2) {
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "slow_down"})
		return
	}
	tokenResp, who, err := h.oauthEngine.ExchangeDeviceAssertion(assertion, clientID, ip, r.UserAgent())
	if err != nil {
		// The precise reason is audit-only; pre-signature failures stay generic.
		h.audit.Observe("device.signon", who.UserID, who.Username, who.DeviceID, "device", ip, r.UserAgent(), "failure", map[string]any{"clientId": clientID, "origin": who.Origin, "error": err.Error()})
		if store.IsUnavailable(err) {
			oauthUnavailable(w, err, "The server could not complete the sign-in. Try again shortly with a new assertion.")
			return
		}
		description := "The device assertion is invalid"
		// Both reasons arise only after the signature verified, so only the key holder learns them.
		if errors.Is(err, oauth.ErrDeviceSignOnDisabled) {
			description = "device_signon_disabled"
		} else if errors.Is(err, oauth.ErrDeviceSignOnNotPermitted) {
			description = "signon_not_permitted"
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": description})
		return
	}
	h.audit.Observe("device.signon", who.UserID, who.Username, who.DeviceID, "device", ip, r.UserAgent(), "success", map[string]any{"clientId": clientID, "origin": who.Origin})
	_ = json.NewEncoder(w).Encode(tokenResp)
}

// Token handles authorization code exchange for tokens.
func (h *OAuthHandler) Token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"invalid_request","error_description":"POST required"}`, http.StatusMethodNotAllowed)
		return
	}

	grantType := r.FormValue("grant_type")
	code := r.FormValue("code")
	clientID := r.FormValue("client_id")
	clientSecret := r.FormValue("client_secret")
	redirectURI := r.FormValue("redirect_uri")
	codeVerifier := r.FormValue("code_verifier")

	// Also check Basic Auth for confidential client credentials
	if u, p, ok := r.BasicAuth(); ok {
		clientID = u
		clientSecret = p
	}

	// No client_secret here: the signed device assertion is the client authentication.
	if grantType == "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		h.deviceSignOn(w, r, r.FormValue("assertion"), clientID)
		return
	}
	if grantType == oauth.DeviceCodeGrantType {
		h.deviceCodeGrant(w, r, r.FormValue("device_code"), clientID)
		return
	}
	if grantType == "refresh_token" {
		h.refresh(w, r, r.FormValue("refresh_token"), clientID, clientSecret, r.FormValue("scope"))
		return
	}
	if grantType != "authorization_code" || code == "" || clientID == "" {
		http.Error(w, `{"error":"invalid_request","error_description":"grant_type=authorization_code, code, and client_id are required"}`, http.StatusBadRequest)
		return
	}

	tokenResp, err := h.oauthEngine.ExchangeAuthorizationCode(code, clientID, clientSecret, redirectURI, codeVerifier)
	if errors.Is(err, oauth.ErrClaimsTooLarge) {
		// A configuration problem, not a guess about credentials: name it so the app's
		// administrator can fix the mappings.
		h.audit.Observe("oauth.token_exchange", "", "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"error": err.Error()})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": err.Error()})
		return
	}
	if err != nil {
		// The precise reason goes to the audit log, not to the caller: distinguishing
		// "client mismatch" from "invalid PKCE verifier" tells an attacker which half of
		// their guess was right.
		h.audit.Observe("oauth.token_exchange", "", "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{
			"error": err.Error(),
		})
		if store.IsUnavailable(err) {
			oauthUnavailable(w, err, "The server could not complete the exchange. Try again shortly, or sign in again.")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_grant",
			"error_description": "The authorization code, client credentials, redirect URI, or PKCE verifier is invalid",
		})
		return
	}

	h.audit.Observe("oauth.token_exchange", "", "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(tokenResp)
}

// refresh answers the refresh_token grant. Every refused grant is the same invalid_grant,
// the client's signal to sign in again; the reason, and a detected replay, go to the audit
// log. A server-side failure before the token was spent (oauth.ErrTemporarilyUnavailable)
// is 503 temporarily_unavailable with Retry-After instead: the token is still good.
func (h *OAuthHandler) refresh(w http.ResponseWriter, r *http.Request, token, clientID, clientSecret, scope string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if token == "" || clientID == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": "refresh_token and client_id are required"})
		return
	}
	tokenResp, userID, err := h.oauthEngine.ExchangeRefreshToken(token, clientID, clientSecret, scope)
	if err != nil {
		action := "oauth.token_refresh"
		if errors.Is(err, oauth.ErrRefreshReuse) {
			action = "oauth.refresh_reuse"
		}
		h.audit.Observe(action, userID, "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"error": err.Error()})
		if errors.Is(err, oauth.ErrTemporarilyUnavailable) {
			oauthUnavailable(w, err, "The server could not complete the refresh. Keep the refresh token and try again shortly.")
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "The refresh token or client credentials are invalid"})
		return
	}
	h.audit.Observe("oauth.token_refresh", userID, "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	_ = json.NewEncoder(w).Encode(tokenResp)
}

// oauthRetryAfter is the Retry-After, in seconds, of an OAuth request the server could not
// complete (docs/refresh-tokens-and-reauth.md).
const oauthRetryAfter = "5"

// oauthUnavailable answers an OAuth request that failed on the server's side: 503, never the
// refusal that makes an app end a session that is fine.
func oauthUnavailable(w http.ResponseWriter, err error, description string) {
	log.Printf("oauth: server failure, answered 503: %v", err)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", oauthRetryAfter)
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "temporarily_unavailable", "error_description": description})
}

// Userinfo returns claims for an authenticated access token.
func (h *OAuthHandler) Userinfo(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
		http.Error(w, `{"error":"invalid_token","error_description":"Bearer token required"}`, http.StatusUnauthorized)
		return
	}

	tokenString := strings.TrimPrefix(authHeader, "Bearer ")
	claims, err := h.oauthEngine.GetUserinfo(tokenString)
	if store.IsUnavailable(err) {
		oauthUnavailable(w, err, "The server could not check the token. Keep it and try again shortly.")
		return
	}
	if err != nil {
		// err may name the exact failed check; echoing it back into the response would
		// build an oracle out of the error string.
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, `{"error":"invalid_token","error_description":"The access token is invalid, expired, or revoked"}`, http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(claims)
}

// Revoke implements RFC 7009 token revocation. The caller must authenticate as the client
// the token was issued to.
func (h *OAuthHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"invalid_request","error_description":"POST required"}`, http.StatusMethodNotAllowed)
		return
	}

	token := r.FormValue("token")
	clientID := r.FormValue("client_id")
	clientSecret := r.FormValue("client_secret")
	if u, p, ok := r.BasicAuth(); ok {
		clientID = u
		clientSecret = p
	}

	if token == "" || clientID == "" {
		http.Error(w, `{"error":"invalid_request","error_description":"token and client_id are required"}`, http.StatusBadRequest)
		return
	}

	if err := h.oauthEngine.RevokeToken(token, clientID, clientSecret); err != nil {
		h.audit.Observe("oauth.revoke", "", "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "failure",
			map[string]any{"error": err.Error()})
		if store.IsUnavailable(err) {
			oauthUnavailable(w, err, "The token may still be valid. Try again shortly.")
			return
		}
		http.Error(w, `{"error":"invalid_client","error_description":"Client authentication failed"}`, http.StatusUnauthorized)
		return
	}

	h.audit.Observe("oauth.revoke", "", "", clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)

	// RFC 7009 §2.2: 200 regardless of whether the token was live, so the response is
	// not an oracle for token validity.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// denyAccess audits an access denial with the reason and policy revisions of this
// moment, so an old denial is never explained with today's policy, and tells a user of
// a requestable app where to ask.
func (h *OAuthHandler) denyAccess(w http.ResponseWriter, r *http.Request, user *store.User, clientID, redirectURI, state string) {
	details := map[string]any{"reason": "app_access_denied"}
	// Relying parties may show only this text, so it names the next step.
	description := "You do not have access to this application. Ask an administrator for access"
	if e, err := h.store.Org(user.Org()).ExplainClientAccess(user.ID, clientID); err == nil {
		details = map[string]any{"reason": e.Reason, "revision": e.Revision, "authenticationRevision": e.AuthRevision, "roleRevision": e.RoleRevision}
		if e.Requestable {
			description = "You do not have access to this application. You can request it from your " + identityBrandName(h.hosted) + " dashboard"
		}
	}
	h.audit.Observe("oauth.authorize", user.ID, user.Username, clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "denied", details)
	redirectError(w, r, redirectURI, state, "access_denied", description)
}
