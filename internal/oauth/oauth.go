package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// AccessTokenTTL bounds how long an access token is honoured. Downstream services that
// validate tokens offline against JWKS cannot observe a revocation until it elapses, so
// this is deliberately short. Services that need immediate revocation must call
// /oauth/userinfo, which consults the revocation list on every request.
const AccessTokenTTL = 15 * time.Minute

// longExportClient is the app whose export needs KyIdentity for as long as it runs: KyDrive
// reads the seen-heads record whenever it opens a workspace. An export-only session gets no
// refresh token, so this app's access token lives as long as the session, an hour at most.
// It opens reads only (ReadingAccessToken), and every one rechecks the session and the org.
const longExportClient = "kydrive"

// AuthorizationCodeTTL bounds the window between the authorize redirect and the exchange.
const AuthorizationCodeTTL = 60 * time.Second

type Engine struct {
	store      *store.Store
	keyManager *crypto.JWTKeyManager
	issuerURL  string
	// userCodeKey hashes device-grant user codes; see SetUserCodeKey.
	userCodeKey []byte
	// multiTenant adds org_id to every token (tenancy design D4); see SetMultiTenant.
	multiTenant bool
}

// exportOnly reports a multi-tenant export-only session (tenancy design, Views): its
// tokens carry export_only, its scope is cut to exportScopes, and it gets no refresh token
// or workstation login.
func (e *Engine) exportOnly(sessionID string) (bool, error) {
	if !e.multiTenant || sessionID == "" {
		return false, nil
	}
	return e.store.SessionExportOnly(sessionID)
}

var exportScopes = []string{"openid", "email", "profile"}

func exportScope(scope string) string {
	var out []string
	for _, s := range strings.Fields(scope) {
		if slices.Contains(exportScopes, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// keyringClaim is the keyring_handoff ID-token claim for a code issued by a keyring
// handoff, in multi-tenant mode only: a single-tenant token never changes. delivered
// came from the server's own evidence check when the code was issued.
func (e *Engine) keyringClaim(user *store.User, k store.KeyringClaim) map[string]any {
	if !e.multiTenant || !k.Handoff {
		return nil
	}
	return map[string]any{
		"org_id": user.Org().String(), "keyring_version": k.Version, "key_version": k.KeyVersion, "delivered": k.Delivered,
	}
}

// SetMultiTenant turns on the org_id claim. Call it before serving.
func (e *Engine) SetMultiTenant(on bool) { e.multiTenant = on }

// addOrg sets org_id, the org's opaque ID read from the user row, in multi-tenant mode
// only: a single-tenant relying party sees no new claim.
func (e *Engine) addOrg(claims map[string]any, org string) {
	if e.multiTenant {
		claims["org_id"] = org
	}
}

// addMailbox sets mailbox_address in the hosted Calendar's ID token: the address colleagues
// know the member by, while email stays the sign-in address, which may be a private one. It
// is left out when the member has none, or without the email scope.
func (e *Engine) addMailbox(claims map[string]any, user *store.User, clientID, scope string) {
	if e.multiTenant && clientID == "kycalendar" && hasScope(scope, "email") && user.MailboxAddress != "" {
		claims["mailbox_address"] = user.MailboxAddress
	}
}

func NewEngine(s *store.Store, km *crypto.JWTKeyManager, issuerURL string) *Engine {
	return &Engine{
		store:      s,
		keyManager: km,
		issuerURL:  issuerURL,
	}
}

// OIDCConfiguration returns RFC 8414 / OpenID Connect Discovery metadata.
type OIDCConfiguration struct {
	ACRValuesSupported                []string `json:"acr_values_supported"`
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JwksURI                           string   `json:"jwks_uri"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	DeviceAuthorizationEndpoint       string   `json:"device_authorization_endpoint"`
	EndSessionEndpoint                string   `json:"end_session_endpoint"`
	BackchannelLogoutSupported        bool     `json:"backchannel_logout_supported"`
	BackchannelLogoutSessionSupported bool     `json:"backchannel_logout_session_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	TokenEndpointAuthMethods          []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
}

// SupportsRevocation reports whether /oauth/revoke actually invalidates a token. Discovery
// only advertises the endpoint when this is true.
func (e *Engine) SupportsRevocation() bool { return true }

func (e *Engine) GetOIDCConfiguration() OIDCConfiguration {
	cfg := OIDCConfiguration{
		ACRValuesSupported:                []string{PasswordACR, MFAACR},
		Issuer:                            e.issuerURL,
		AuthorizationEndpoint:             e.issuerURL + "/oauth/authorize",
		TokenEndpoint:                     e.issuerURL + "/oauth/token",
		UserinfoEndpoint:                  e.issuerURL + "/oauth/userinfo",
		JwksURI:                           e.issuerURL + "/.well-known/jwks.json",
		ResponseTypesSupported:            []string{"code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  e.keyManager.SupportedSigningAlgs(),
		ScopesSupported:                   []string{"openid", "profile", "email"},
		TokenEndpointAuthMethods:          []string{"client_secret_post", "client_secret_basic", "none"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer", DeviceCodeGrantType},
		DeviceAuthorizationEndpoint:       e.issuerURL + "/oauth/device_authorization",
		EndSessionEndpoint:                e.issuerURL + "/oauth/logout",
		BackchannelLogoutSupported:        true,
		BackchannelLogoutSessionSupported: true,
		ClaimsSupported: []string{"sub", "iss", "aud", "exp", "iat", "jti", "nonce", "auth_time", "amr", "acr", "sid",
			"preferred_username", "name", "email", "email_verified", "roles", "groups", "role"},
	}
	if e.multiTenant {
		cfg.ClaimsSupported = append(cfg.ClaimsSupported, "org_id", "export_only", "mailbox_address")
	}
	if e.SupportsRevocation() {
		cfg.RevocationEndpoint = e.issuerURL + "/oauth/revoke"
	}
	return cfg
}

func (e *Engine) GetJWKS() crypto.JWKS {
	return e.keyManager.GetJWKS()
}

// ValidatePKCE checks a code_verifier against the recorded challenge. Only S256 is
// accepted: under "plain" the challenge is the verifier, so anyone who observes the
// authorize request can complete the exchange.
func ValidatePKCE(verifier, challenge, method string) bool {
	if method != "S256" || verifier == "" || challenge == "" {
		return false
	}
	h := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// ValidateRedirectURI reports whether uri is byte-for-byte one of the client's registered
// redirect URIs.
//
// There are deliberately no host aliases, no port families, no trailing-slash tolerance,
// and no per-client fallbacks. Every one of those turns registration into a suggestion,
// and a redirect URI is the only thing deciding who receives an authorization code. A
// deployment that needs three ports registers three URIs.
func (e *Engine) ValidateRedirectURI(client *store.OAuthClient, uri string) bool {
	if client == nil {
		return false
	}
	return registeredExactly(client.RedirectURIsJSON, uri)
}

// ValidatePostLogoutRedirectURI applies the same exact-match rule to the URIs a client
// registered for RP-initiated logout.
func (e *Engine) ValidatePostLogoutRedirectURI(client *store.OAuthClient, uri string) bool {
	if client == nil {
		return false
	}
	return registeredExactly(client.PostLogoutRedirectURIsJSON, uri)
}

func registeredExactly(registeredJSON, uri string) bool {
	if uri == "" {
		return false
	}
	var registered []string
	if err := json.Unmarshal([]byte(registeredJSON), &registered); err != nil {
		return false
	}
	for _, candidate := range registered {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(uri)) == 1 {
			return true
		}
	}
	return false
}

// GrantedScope intersects the requested scope with the client's registered allowlist and
// returns what may actually be granted. Requesting a scope a client is not entitled to
// never widens the grant.
func (e *Engine) GrantedScope(clientID, requested string) (string, error) {
	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return "", err
	}
	if client == nil {
		return "", errors.New("unknown client")
	}
	return e.GrantedScopeForClient(client, requested)
}

// GrantedScopeForClient is GrantedScope when the caller has already loaded client.
func (e *Engine) GrantedScopeForClient(client *store.OAuthClient, requested string) (string, error) {
	if client == nil {
		return "", errors.New("unknown client")
	}

	var allowed []string
	if err := json.Unmarshal([]byte(client.AllowedScopesJSON), &allowed); err != nil {
		return "", fmt.Errorf("client %s has a malformed scope allowlist: %w", client.ID, err)
	}
	permitted := make(map[string]bool, len(allowed))
	for _, s := range allowed {
		permitted[strings.TrimSpace(s)] = true
	}

	var granted []string
	seen := map[string]bool{}
	for _, s := range strings.Fields(requested) {
		if permitted[s] && !seen[s] {
			seen[s] = true
			granted = append(granted, s)
		}
	}
	if len(granted) == 0 {
		return "", errors.New("none of the requested scopes are permitted for this client")
	}
	return strings.Join(granted, " "), nil
}

// CreateAuthorizationCode creates a short-lived, single-use authorization code.
func (e *Engine) CreateAuthorizationCode(clientID, sessionID, redirectURI, scope, challenge, method string) (string, error) {
	return e.CreateAuthorizationCodeWithNonce(clientID, sessionID, redirectURI, scope, challenge, method, "")
}

// CreateAuthorizationCodeWithNonce is CreateAuthorizationCode plus the OIDC nonce, which
// is echoed into the ID token so a client can detect replay.
func (e *Engine) CreateAuthorizationCodeWithNonce(clientID, sessionID, redirectURI, scope, challenge, method, nonce string) (string, error) {
	return e.CreateAuthorizationCodeForInteraction(clientID, sessionID, redirectURI, scope, challenge, method, nonce, AuthenticationRequest{}, "")
}

func (e *Engine) CreateAuthorizationCodeForInteraction(clientID, sessionID, redirectURI, scope, challenge, method, nonce string, requirements AuthenticationRequest, interactionHash string) (string, error) {
	code, _, err := e.CreateKeyringAuthorizationCode(clientID, sessionID, redirectURI, scope, challenge, method, nonce, requirements, interactionHash, store.KeyringClaim{})
	return code, err
}

// CodePreload carries already-loaded authorization context into CreateKeyringAuthorizationCodeFor
// to avoid redundant read queries on /oauth/authorize. Any nil field is loaded from the store;
// CreateAuthorizationCode still rechecks every security invariant inside its write transaction.
type CodePreload struct {
	Client     *store.OAuthClient
	Session    *store.Session
	Policy     *store.AppAuthenticationPolicy
	ExportOnly *bool
}

// CreateKeyringAuthorizationCode is CreateAuthorizationCodeForInteraction for a keyring
// handoff: the code remembers the server-derived claim its ID token will carry.
// It returns that claim as stored: evidence that no longer held there delivers nothing.
func (e *Engine) CreateKeyringAuthorizationCode(clientID, sessionID, redirectURI, scope, challenge, method, nonce string, requirements AuthenticationRequest, interactionHash string, keyring store.KeyringClaim) (string, store.KeyringClaim, error) {
	return e.CreateKeyringAuthorizationCodeFor(CodePreload{}, clientID, sessionID, redirectURI, scope, challenge, method, nonce, requirements, interactionHash, keyring)
}

// CreateKeyringAuthorizationCodeFor is CreateKeyringAuthorizationCode using any preloaded
// client, session, policy or export-only flag supplied by the caller.
func (e *Engine) CreateKeyringAuthorizationCodeFor(pre CodePreload, clientID, sessionID, redirectURI, scope, challenge, method, nonce string, requirements AuthenticationRequest, interactionHash string, keyring store.KeyringClaim) (string, store.KeyringClaim, error) {
	client := pre.Client
	if client == nil || client.ID != clientID {
		var err error
		client, err = e.store.GetOAuthClientByID(clientID)
		if err != nil {
			return "", store.KeyringClaim{}, err
		}
	}
	if client == nil || !client.Enabled {
		return "", store.KeyringClaim{}, store.ErrOAuthClientDisabled
	}
	if !e.ValidateRedirectURI(client, redirectURI) {
		return "", store.KeyringClaim{}, store.ErrInvalidRedirectURI
	}

	// S256 PKCE for every client: a client secret does not stop an injected code (RFC 9700 2.1.1).
	if challenge == "" || method != "S256" {
		return "", store.KeyringClaim{}, fmt.Errorf("PKCE with S256 is required, got method %q", method)
	}

	session := pre.Session
	if session == nil || session.ID != sessionID {
		var err error
		session, err = e.store.GetSessionByID(sessionID)
		if err != nil {
			return "", store.KeyringClaim{}, err
		}
	}
	if session == nil {
		return "", store.KeyringClaim{}, errors.New("active session required")
	}
	var policy store.AppAuthenticationPolicy
	if pre.Policy != nil {
		policy = *pre.Policy
	} else {
		var err error
		policy, err = e.store.ClientAuthenticationPolicy(clientID)
		if err != nil {
			return "", store.KeyringClaim{}, err
		}
	}
	requirements = requirements.WithAppPolicy(policy)
	if interactionHash != "" {
		requirements.Fresh = false
	}
	if !requirements.Satisfied(session.AuthenticationEvidence, time.Now().UTC()) {
		return "", store.KeyringClaim{}, store.ErrAppAuthentication
	}
	var exportOnly bool
	if e.multiTenant && session.ID != "" {
		if pre.ExportOnly != nil {
			exportOnly = *pre.ExportOnly
		} else {
			var err error
			exportOnly, err = e.exportOnly(session.ID)
			if err != nil {
				return "", store.KeyringClaim{}, err
			}
		}
	}
	if exportOnly {
		scope = exportScope(scope)
	}
	rawCode, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", store.KeyringClaim{}, err
	}

	item := &store.AuthorizationCode{
		InteractionHash:        interactionHash,
		SessionID:              session.ID,
		AuthenticationEvidence: session.AuthenticationEvidence,
		ID:                     uuid.New().String(),
		CodeHash:               crypto.HashSHA256(rawCode),
		ClientID:               clientID,
		UserID:                 session.UserID,
		RedirectURI:            redirectURI,
		Scope:                  scope,
		CodeChallenge:          challenge,
		CodeChallengeMethod:    method,
		Nonce:                  nonce,
		Keyring:                keyring,
		ExportOnly:             exportOnly,
		ExpiresAt:              time.Now().UTC().Add(AuthorizationCodeTTL),
	}
	if requirements.MaxAge != nil {
		until := session.PrimaryAuthenticatedAt.Add(time.Duration(*requirements.MaxAge) * time.Second)
		item.AuthenticationExpiresAt = &until
	}
	if err := e.store.CreateAuthorizationCode(item); err != nil {
		return "", store.KeyringClaim{}, err
	}
	return rawCode, item.Keyring, nil
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// authenticateClient verifies the caller is entitled to act as clientID.
func (e *Engine) authenticateClient(client *store.OAuthClient, clientSecret string) error {
	switch client.ClientType {
	case "confidential":
		if client.ClientSecretHash == "" {
			return errors.New("confidential client has no secret configured; re-register it")
		}
		presented := crypto.HashSHA256(clientSecret)
		if subtle.ConstantTimeCompare([]byte(presented), []byte(client.ClientSecretHash)) != 1 {
			return errors.New("invalid client secret")
		}
		return nil
	case "public":
		return nil
	default:
		return fmt.Errorf("unknown client type %q", client.ClientType)
	}
}

// ErrInvalidClient is any failed confidential-client authentication; the reason is not told.
var ErrInvalidClient = errors.New("invalid_client")

// AuthenticateConfidentialClient returns the enabled confidential client the credentials name.
func (e *Engine) AuthenticateConfidentialClient(clientID, clientSecret string) (*store.OAuthClient, error) {
	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return nil, err
	}
	if client == nil || !client.Enabled || client.ClientType != "confidential" || e.authenticateClient(client, clientSecret) != nil {
		return nil, ErrInvalidClient
	}
	return client, nil
}

// ExchangeAuthorizationCode validates the code, the client, the redirect URI and the PKCE
// verifier, then issues an access token and, for the openid scope, an ID token.
func (e *Engine) ExchangeAuthorizationCode(codeStr, clientID, clientSecret, redirectURI, codeVerifier string) (*TokenResponse, error) {
	authCode, err := e.store.GetValidAuthorizationCode(crypto.HashSHA256(codeStr))
	if err != nil {
		return nil, err
	}
	if authCode == nil {
		return nil, errors.New("invalid or expired authorization code")
	}

	// Every binding is checked before the code is spent. Consuming first would let anyone
	// holding the code burn it with a junk verifier, denying the legitimate client its
	// login; single-use is preserved by the compare-and-swap below, not by ordering.
	if subtle.ConstantTimeCompare([]byte(authCode.ClientID), []byte(clientID)) != 1 {
		return nil, errors.New("client mismatch")
	}

	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return nil, err
	}
	if client == nil || !client.Enabled {
		return nil, errors.New("invalid or disabled client")
	}
	if err := e.authenticateClient(client, clientSecret); err != nil {
		return nil, err
	}

	if subtle.ConstantTimeCompare([]byte(authCode.RedirectURI), []byte(redirectURI)) != 1 {
		return nil, errors.New("redirect uri mismatch")
	}

	// Every client proves possession of the verifier; a code stored without a challenge never redeems.
	if !ValidatePKCE(codeVerifier, authCode.CodeChallenge, authCode.CodeChallengeMethod) {
		return nil, errors.New("invalid PKCE code verifier")
	}

	// Now that the caller has proven entitlement, spend the code. The compare-and-swap is
	// what makes this single-use; a read followed by an unconditional write is a race that
	// hands the same code to every concurrent caller.
	spent, err := e.store.ConsumeAuthorizationCode(authCode.ID)
	if err != nil {
		return nil, err
	}
	if !spent {
		return nil, errors.New("authorization code has already been redeemed")
	}

	user, err := e.store.PrincipalByID(authCode.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Status != "active" {
		return nil, errors.New("user not found or inactive")
	}

	now := time.Now().UTC()
	exp := now.Add(AccessTokenTTL)
	exportOnly, err := e.exportOnly(authCode.SessionID)
	if err != nil {
		return nil, err
	}
	policy, _, err := e.store.ClientAuthenticationPolicyBinding(clientID)
	if err != nil {
		return nil, err
	}
	if exportOnly {
		// No token outlives the export; KyDrive's lasts as long as it does.
		end, err := e.store.ExportOnlySessionEnd(authCode.SessionID)
		if err != nil {
			return nil, err
		}
		if clientID == longExportClient && end.After(exp) {
			// A sign-in the app or this request wants renewed sooner keeps its shorter end,
			// but no less than an ordinary token's life.
			long := end
			for _, at := range []*time.Time{authCode.AuthenticationExpiresAt, policy.Deadline(authCode.AuthenticationEvidence)} {
				if at != nil && at.Before(long) {
					long = *at
				}
			}
			if long.After(exp) {
				exp = long
			}
		}
		if end.Before(exp) {
			exp = end
		}
	}
	// A token never outlives the access it carries: the union's end or the account's.
	if end, err := e.store.AccessEndsAt(user.ID, clientID); err != nil {
		return nil, err
	} else if end != nil && end.Before(exp) {
		exp = *end
	}
	accessJTI := uuid.New().String()
	ws, err := e.store.GetWorkstationApp(clientID)
	if err != nil {
		return nil, err
	}
	if exportOnly && ws != nil {
		return nil, store.ErrAppAccessDenied
	}
	clientAuth := store.ClientAuthBinding{
		Checked:     true,
		ClientType:  client.ClientType,
		RedirectURI: redirectURI,
		Scope:       authCode.Scope,
	}
	if client.ClientType == "confidential" {
		clientAuth.ClientSecretHash = crypto.HashSHA256(clientSecret)
	}
	if ws != nil && ws.OfflineWindow > 0 {
		return e.workstationCodeTokens(authCode, user, ws, clientAuth, now)
	}
	var family *store.RefreshFamily
	var rawRefresh, refreshHash string
	if policy.RefreshEnabled() && client.ClientType == "confidential" && !exportOnly {
		if family, err = e.newRefreshFamily(authCode, policy, now); err != nil {
			return nil, err
		}
		if rawRefresh, err = crypto.GenerateRandomHex(32); err != nil {
			return nil, err
		}
		refreshHash = crypto.HashSHA256(rawRefresh)
	}
	issued := &store.IssuedToken{AuthorizationCodeID: authCode.ID, JTI: accessJTI, UserID: user.ID, ClientID: clientID, ExpiresAt: exp, SessionID: authCode.SessionID, ClientAuth: clientAuth}
	if family != nil {
		issued.FamilyJTI = family.JTI
	}
	// Register the access token (and refresh family when enabled) in one transaction before
	// handing them out, so revocation has something to revoke.
	if err := e.store.RecordIssuedTokenWithRefresh(issued, family, refreshHash); err != nil {
		return nil, fmt.Errorf("failed to record issued token: %w", err)
	}
	resp, err := e.tokenResponseWith(nil, &exportOnly, user, clientID, authCode.SessionID, authCode.Scope, authCode.AuthenticationEvidence, authCode.Nonce, accessJTI, exp, now, e.keyringClaim(user, authCode.Keyring))
	if err != nil {
		return nil, err
	}
	if family != nil {
		resp.RefreshToken = rawRefresh
	}
	return resp, nil
}

// RequiresPassword reports whether clientID is a workstation app that needs a password
// typed in each sign-in.
func (e *Engine) RequiresPassword(clientID string) (bool, error) {
	ws, err := e.store.GetWorkstationApp(clientID)
	return ws != nil && ws.RequirePassword, err
}

// workstationCodeTokens answers a spent code for a workstation app with an offline
// window: a workstation session and refresh family, as a device-code redemption makes.
func (e *Engine) workstationCodeTokens(code *store.AuthorizationCode, user *store.User, ws *store.WorkstationApp, clientAuth store.ClientAuthBinding, now time.Time) (*TokenResponse, error) {
	sessionEnd, err := e.workstationSessionEnd(ws, user.ID, code.AuthenticationEvidence, now)
	if err != nil {
		return nil, err
	}
	exp := now.Add(AccessTokenTTL)
	if sessionEnd.Before(exp) {
		exp = sessionEnd
	}
	secret, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return nil, err
	}
	refresh, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return nil, err
	}
	sess := &store.Session{ID: uuid.NewString(), SessionTokenHash: crypto.HashSHA256("workstation:" + secret), ExpiresAt: sessionEnd}
	access := &store.IssuedToken{JTI: uuid.NewString(), UserID: user.ID, ClientID: code.ClientID, ExpiresAt: exp, ClientAuth: clientAuth}
	family := &store.RefreshFamily{JTI: uuid.NewString(), UserID: user.ID, ClientID: code.ClientID, Scope: code.Scope,
		AuthenticationEvidence: code.AuthenticationEvidence,
		Policy:                 store.AppPolicyBinding{AppID: code.AuthenticationAppID, AuthRevision: code.AuthenticationPolicyRevision, RoleRevision: code.RoleRevision},
		Idle:                   sessionEnd.Sub(now), ExpiresAt: sessionEnd}
	access.FamilyJTI = family.JTI
	if err := e.store.StartCodeWorkstationSession(code, sess, access, family, crypto.HashSHA256(refresh)); err != nil {
		return nil, fmt.Errorf("workstation session: %w", err)
	}
	resp, err := e.tokenResponse(user, code.ClientID, sess.ID, code.Scope, code.AuthenticationEvidence, code.Nonce, access.JTI, exp, now, nil)
	if err != nil {
		return nil, err
	}
	resp.RefreshToken = refresh
	return resp, nil
}

// workstationSessionEnd is now + the offline window (or one access token's life when the
// window is 0), never past the user's access end or the app policy's re-auth deadline.
func (e *Engine) workstationSessionEnd(ws *store.WorkstationApp, userID string, ev store.AuthenticationEvidence, now time.Time) (time.Time, error) {
	end := now.Add(AccessTokenTTL)
	if ws.OfflineWindow > 0 {
		window := ws.OfflineWindow
		if e.multiTenant && window > store.HostedOfflineWindowMax {
			window = store.HostedOfflineWindowMax
		}
		end = now.Add(time.Duration(window) * time.Second)
	}
	if until, err := e.store.AccessEndsAt(userID, ws.ClientID); err != nil {
		return end, err
	} else if until != nil && until.Before(end) {
		end = *until
	}
	policy, err := e.store.ClientAuthenticationPolicy(ws.ClientID)
	if err != nil {
		return end, err
	}
	if at := policy.Deadline(ev); at != nil {
		if !at.After(now) {
			return end, store.ErrAppAuthentication
		}
		if at.Before(end) {
			end = *at
		}
	}
	return end, nil
}

// newRefreshFamily ends a family at the earliest of the app's refresh lifetime, the
// browser session's end, the login's re-auth deadline and the user's access end.
func (e *Engine) newRefreshFamily(code *store.AuthorizationCode, policy store.AppAuthenticationPolicy, now time.Time) (*store.RefreshFamily, error) {
	session, err := e.store.GetSessionByID(code.SessionID)
	if err != nil {
		return nil, err
	}
	if session == nil {
		return nil, errors.New("active session required")
	}
	idle := time.Duration(policy.RefreshIdle) * time.Second
	lifetime := time.Duration(policy.RefreshLifetime) * time.Second
	if e.multiTenant {
		if maxIdle := time.Duration(store.HostedMaxRefreshIdle) * time.Second; idle > maxIdle {
			idle = maxIdle
		}
		if maxLife := time.Duration(store.HostedMaxRefreshLifetime) * time.Second; lifetime > maxLife {
			lifetime = maxLife
		}
	}
	end := now.Add(lifetime)
	bounds := []*time.Time{&session.ExpiresAt, code.AuthenticationExpiresAt}
	if !session.CreatedAt.IsZero() {
		sessionCap := session.CreatedAt.Add(e.store.SessionLimits().AbsoluteTTL())
		bounds = append(bounds, &sessionCap)
	}
	for _, at := range bounds {
		if at != nil && at.Before(end) {
			end = *at
		}
	}
	if until, err := e.store.AccessEndsAt(code.UserID, code.ClientID); err != nil {
		return nil, err
	} else if until != nil && until.Before(end) {
		end = *until
	}
	return &store.RefreshFamily{
		JTI: uuid.New().String(), UserID: code.UserID, ClientID: code.ClientID, SessionID: code.SessionID, Scope: code.Scope,
		AuthenticationEvidence: code.AuthenticationEvidence,
		Policy:                 store.AppPolicyBinding{AppID: code.AuthenticationAppID, AuthRevision: code.AuthenticationPolicyRevision, RoleRevision: code.RoleRevision},
		Idle:                   idle, ExpiresAt: end,
	}, nil
}

// ErrRefreshReuse reports a replayed refresh token; the family has been revoked.
var ErrRefreshReuse = store.ErrRefreshReuse

// ErrTemporarilyUnavailable marks a refresh that failed on the server's side before the
// presented token was spent: the database could not be reached, timed out or was busy
// (store.IsUnavailable), or the server could not draw randomness. The token is still good,
// so the client retries later instead of signing the user in again. A refused grant never
// carries it.
var ErrTemporarilyUnavailable = errors.New("temporarily unavailable")

type unavailableError struct{ err error }

func (u *unavailableError) Error() string   { return "temporarily unavailable: " + u.err.Error() }
func (u *unavailableError) Unwrap() []error { return []error{ErrTemporarilyUnavailable, u.err} }

// serverFault marks err as ErrTemporarilyUnavailable only when store.IsUnavailable
// recognises it as the database failing to serve. Every other error, including each grant
// refusal the store answers, is returned unchanged and stays invalid_grant.
func serverFault(err error) error {
	if store.IsUnavailable(err) {
		return &unavailableError{err}
	}
	return err
}

// ExchangeRefreshToken rotates a refresh token for a confidential client, or for a
// workstation app (the one public-client exception: its families slide by the app's
// offline window), and reports the token's user when known, for the audit. Every check
// runs again in the store transaction; the ID token keeps the original login's
// auth_time, amr and acr, and carries no nonce (OIDC Core 12.2). scope may narrow only.
func (e *Engine) ExchangeRefreshToken(raw, clientID, clientSecret, scope string) (*TokenResponse, string, error) {
	userID := ""
	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return nil, userID, serverFault(err)
	}
	ws, err := e.store.GetWorkstationApp(clientID)
	if err != nil {
		return nil, userID, serverFault(err)
	}
	if client == nil || !client.Enabled || (client.ClientType != "confidential" && ws == nil) {
		return nil, userID, errors.New("refresh requires an enabled confidential client")
	}
	if ws != nil && ws.OfflineWindow == 0 {
		return nil, userID, errors.New("workstation app has no offline window")
	}
	if err := e.authenticateClient(client, clientSecret); err != nil {
		return nil, userID, err
	}
	oldHash := crypto.HashSHA256(raw)
	peek, err := e.store.LookupRefreshFamily(oldHash)
	if err != nil {
		return nil, userID, serverFault(err)
	}
	userID = peek.UserID
	granted := peek.Scope
	if requested := strings.Fields(scope); len(requested) > 0 {
		for _, s := range requested {
			if !hasScope(peek.Scope, s) {
				return nil, userID, errors.New("refresh scope exceeds the original grant")
			}
		}
		granted = strings.Join(requested, " ")
	}
	now := time.Now().UTC()
	exp := now.Add(AccessTokenTTL)
	if end, err := e.store.AccessEndsAt(peek.UserID, clientID); err != nil {
		return nil, userID, serverFault(err)
	} else if end != nil && end.Before(exp) {
		exp = *end
	}
	next, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return nil, userID, &unavailableError{err}
	}
	clientAuth := store.ClientAuthBinding{
		Checked:    true,
		ClientType: client.ClientType,
		Scope:      granted,
	}
	if client.ClientType == "confidential" {
		clientAuth.ClientSecretHash = crypto.HashSHA256(clientSecret)
	}
	access := &store.IssuedToken{JTI: uuid.New().String(), ExpiresAt: exp, ClientAuth: clientAuth}
	var family *store.RefreshFamily
	if ws != nil {
		window := ws.OfflineWindow
		if e.multiTenant && window > store.HostedOfflineWindowMax {
			window = store.HostedOfflineWindowMax
		}
		slide := now.Add(time.Duration(window) * time.Second)
		if end, err := e.store.AccessEndsAt(peek.UserID, clientID); err != nil {
			return nil, userID, serverFault(err)
		} else if end != nil && end.Before(slide) {
			slide = *end
		}
		// Sliding never outlives the app's re-authentication deadline for the original login.
		policy, perr := e.store.ClientAuthenticationPolicy(clientID)
		if perr != nil {
			return nil, userID, serverFault(perr)
		}
		if at := policy.Deadline(peek.AuthenticationEvidence); at != nil && at.Before(slide) {
			slide = *at
		}
		if !slide.After(now) {
			return nil, userID, errors.New("workstation login is past its re-authentication deadline")
		}
		family, err = e.store.RotateWorkstationRefreshToken(oldHash, clientID, crypto.HashSHA256(next), access, slide)
	} else {
		family, err = e.store.RotateRefreshToken(oldHash, clientID, crypto.HashSHA256(next), access)
	}
	if err != nil {
		// A failed rotation rolled back, so the presented token is unspent and a retry is
		// sound. Past this point the token is spent: a later failure stays invalid_grant,
		// because presenting the spent token again would be reuse and end the family.
		return nil, userID, serverFault(err)
	}
	resp, err := e.tokenResponseWith(family, nil, family.User, clientID, family.SessionID, granted, family.AuthenticationEvidence, "", access.JTI, access.ExpiresAt, now, nil)
	if err != nil {
		return nil, userID, err
	}
	resp.RefreshToken = next
	return resp, userID, nil
}

// tokenResponse signs an access token already registered under accessJTI and, for the
// openid scope, an ID token describing the login that established sessionID.
func (e *Engine) tokenResponse(user *store.User, clientID, sessionID, scope string, evidence store.AuthenticationEvidence, nonce, accessJTI string, exp, now time.Time, keyring map[string]any) (*TokenResponse, error) {
	return e.tokenResponseWith(nil, nil, user, clientID, sessionID, scope, evidence, nonce, accessJTI, exp, now, keyring)
}

// tokenResponseWith is tokenResponse with the app's claims and the sid as the refresh rotation
// read them; nil reads them now. export is what the grant found about its session, so a resume
// in between never leaves a token with an export's scope unmarked; nil reads it now.
func (e *Engine) tokenResponseWith(rotated *store.RefreshFamily, export *bool, user *store.User, clientID, sessionID, scope string, evidence store.AuthenticationEvidence, nonce, accessJTI string, exp, now time.Time, keyring map[string]any) (*TokenResponse, error) {
	access := map[string]any{
		"iss":       e.issuerURL,
		"sub":       user.ID,
		"aud":       clientID,
		"exp":       exp.Unix(),
		"iat":       now.Unix(),
		"jti":       accessJTI,
		"scope":     scope,
		"token_use": "access_token",
	}
	e.addOrg(access, user.Org().String())
	var exportOnly bool
	var err error
	if export != nil {
		exportOnly = *export
	} else if exportOnly, err = e.exportOnly(sessionID); err != nil {
		return nil, err
	}
	if exportOnly {
		access["export_only"] = true
	}
	alg, err := e.clientSigningAlg(clientID)
	if err != nil {
		return nil, err
	}
	accessToken, err := e.keyManager.SignJWTWithAlg(alg, "JWT", access)
	if err != nil {
		return nil, fmt.Errorf("failed to sign access token: %w", err)
	}

	var idToken string
	if hasScope(scope, "openid") {
		var sid string
		var claims map[string]any
		if rotated == nil {
			if sid, err = e.store.EnsureClientSession(clientID, sessionID, user.ID); err != nil {
				return nil, fmt.Errorf("failed to bind session to client: %w", err)
			}
			claims, err = e.identityClaims(user, clientID, scope)
		} else {
			sid = rotated.SID
			claims, err = e.identityClaimsFor(user, rotated.Claims, scope)
		}
		if err != nil {
			return nil, err
		}
		e.addMailbox(claims, user, clientID, scope)
		claims["sid"] = sid
		claims["iss"] = e.issuerURL
		claims["aud"] = clientID
		claims["exp"] = min(exp.Unix(), now.Add(AccessTokenTTL).Unix())
		claims["iat"] = now.Unix()
		claims["jti"] = uuid.New().String()
		claims["token_use"] = "id_token"
		if exportOnly {
			claims["export_only"] = true
		}
		addAuthenticationClaims(claims, evidence)
		if keyring != nil {
			claims["keyring_handoff"] = keyring
		}
		if nonce != "" {
			claims["nonce"] = nonce
		}
		idToken, err = e.keyManager.SignJWTWithAlg(alg, "JWT", claims)
		if err != nil {
			return nil, fmt.Errorf("failed to sign ID token: %w", err)
		}
	}

	return &TokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int(exp.Sub(now).Seconds()),
		IDToken:     idToken,
		Scope:       scope,
	}, nil
}

// clientSigningAlg returns the JWS algorithm configured for clientID (RS256 when unset).
func (e *Engine) clientSigningAlg(clientID string) (string, error) {
	if clientID == "" || e.store == nil {
		return crypto.AlgRS256, nil
	}
	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return "", fmt.Errorf("failed to load client signing algorithm: %w", err)
	}
	if client == nil || client.IDTokenSignedResponseAlg == "" {
		return crypto.AlgRS256, nil
	}
	return crypto.NormalizeSigningAlg(client.IDTokenSignedResponseAlg)
}

// hasScope reports whether scope contains the exact space-delimited value. A substring
// test would match "not-openid-really".
func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

// verifyAccessToken validates a bearer token as an access token issued by this server and
// still present on the revocation list.
func (e *Engine) verifyAccessToken(tokenString string) (map[string]any, error) {
	claims, err := e.keyManager.VerifyJWT(tokenString, e.issuerURL, "access_token")
	if err != nil {
		return nil, err
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, errors.New("token has no jti claim")
	}
	revoked, err := e.store.IsTokenRevoked(jti)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, errors.New("token has been revoked")
	}
	return claims, nil
}

// KeyringAccessToken verifies the signature and purpose. The keyring store checks the
// registered token, exact audience, user and session together with current app access;
// the platform API's member writes check the holder's the same way (CheckHolderToken).
func (e *Engine) KeyringAccessToken(raw string) (sub, client, jti, org string, valid bool) {
	sub, client, jti, org, exportOnly, valid := e.ReadingAccessToken(raw)
	if exportOnly {
		return "", "", "", "", false
	}
	return sub, client, jti, org, valid
}

// ReadingAccessToken is KeyringAccessToken for a route that also serves an export-only
// token: the caller must answer one with reads only.
func (e *Engine) ReadingAccessToken(raw string) (sub, client, jti, org string, exportOnly, valid bool) {
	claims, err := e.keyManager.VerifyJWT(raw, e.issuerURL, "access_token")
	if err != nil {
		return "", "", "", "", false, false
	}
	sub, _ = claims["sub"].(string)
	client, _ = claims["aud"].(string)
	jti, _ = claims["jti"].(string)
	org, _ = claims["org_id"].(string)
	return sub, client, jti, org, claims["export_only"] == true, sub != "" && client != "" && jti != "" && (!e.multiTenant || org != "")
}

// ExpiredAccessTokenClient is the audience of a validly signed access token of this issuer whose
// time is over, and "" for any other token: enough to not count it as a failure, never to admit it.
func (e *Engine) ExpiredAccessTokenClient(raw string) string {
	claims, err := e.keyManager.VerifyExpiredJWT(raw, e.issuerURL, "access_token")
	if err != nil {
		return ""
	}
	exp, err := jwt.MapClaims(claims).GetExpirationTime()
	if err != nil || exp == nil || time.Now().Before(exp.Time) {
		return ""
	}
	aud, _ := claims["aud"].(string)
	return aud
}

// AccessTokenClient is the audience of a validly signed access token of this issuer,
// without the revocation lookup: enough to choose a rate limit, never to authorize.
func (e *Engine) AccessTokenClient(raw string) (string, bool) {
	claims, err := e.keyManager.VerifyJWT(raw, e.issuerURL, "access_token")
	if err != nil {
		return "", false
	}
	aud, _ := claims["aud"].(string)
	return aud, aud != ""
}

// GetUserinfo returns OIDC profile claims for a valid, unrevoked access token.
func (e *Engine) GetUserinfo(tokenString string) (map[string]any, error) {
	claims, err := e.verifyAccessToken(tokenString)
	if err != nil {
		return nil, err
	}

	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return nil, errors.New("missing sub claim in token")
	}

	user, err := e.store.PrincipalByID(sub)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Status != "active" {
		return nil, errors.New("user not found or inactive")
	}

	aud, _ := claims["aud"].(string)
	scope, _ := claims["scope"].(string)
	info, err := e.identityClaims(user, aud, scope)
	if err == nil && e.multiTenant && claims["export_only"] == true {
		info["export_only"] = true
	}
	return info, err
}

// ErrClaimsTooLarge means the roles and groups mapped for this user and app do not fit
// in a token. It is a configuration problem for the administrator to fix, so it is
// reported rather than silently truncated.
var ErrClaimsTooLarge = errors.New("identity claims exceed the token size limit; reduce the roles or groups mapped for this user")

// identityClaims are the claims about the user an ID token and UserInfo share, gated by
// the granted scope: profile for names, email for the address, and always the app's own
// roles (plus its assigned groups when it asks) and the legacy global role only while
// the app keeps it on. Nothing about another app ever appears.
func (e *Engine) identityClaims(user *store.User, clientID, scope string) (map[string]any, error) {
	app, err := e.store.UserAppClaims(user.ID, clientID)
	if err != nil {
		return nil, err
	}
	return e.identityClaimsFor(user, app, scope)
}

func (e *Engine) identityClaimsFor(user *store.User, app store.AppClaims, scope string) (map[string]any, error) {
	if e.multiTenant && app.Username == "" {
		return nil, errors.New("the account is gone") // deleted since user was read
	}
	claims := map[string]any{"sub": user.ID}
	e.addOrg(claims, user.Org().String())
	if hasScope(scope, "profile") {
		username := user.Username
		if e.multiTenant {
			username = app.Username // never the sign-in address of a customer's member
		}
		claims["username"] = username
		claims["preferred_username"] = username
		claims["name"] = user.DisplayName
	}
	if hasScope(scope, "email") {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerifiedAt != nil
	}
	if app.Roles == nil {
		app.Roles = []string{}
	}
	claims["roles"] = app.Roles
	if app.GroupsClaim {
		if app.Groups == nil {
			app.Groups = []string{}
		}
		claims["groups"] = app.Groups
	}
	if app.LegacyRole {
		claims["role"] = user.Role
	}
	encoded, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	if len(encoded) > store.MaxIdentityClaimBytes {
		return nil, fmt.Errorf("%w (%d roles, %d groups)", ErrClaimsTooLarge, len(app.Roles), len(app.Groups))
	}
	return claims, nil
}

// RevokeToken implements RFC 7009. The caller must authenticate as the client the token
// was issued to; otherwise anyone could revoke anyone else's sessions.
func (e *Engine) RevokeToken(tokenString, clientID, clientSecret string) error {
	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return err
	}
	if client == nil || !client.Enabled {
		return errors.New("invalid or disabled client")
	}
	if err := e.authenticateClient(client, clientSecret); err != nil {
		return err
	}

	// RFC 7009 §2.2: an invalid token is not an error, to avoid an oracle. Only an
	// unauthenticated caller is rejected, and that already happened above.
	claims, err := e.keyManager.VerifyJWT(tokenString, e.issuerURL, "access_token")
	if err != nil {
		// Not an access token: perhaps a refresh token, which ends its whole family.
		return e.store.RevokeRefreshFamily(crypto.HashSHA256(tokenString), clientID)
	}
	if claims["aud"] != clientID {
		return nil
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil
	}
	return e.store.RevokeToken(jti)
}
