package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// deviceAssertionHybridAlg is the JWS alg header for ky-primitives/hybridsig
// (ML-DSA-65+Ed25519) device sign-on assertions.
const deviceAssertionHybridAlg = "MLDSA65+Ed25519"

type deviceAssertionHybridMethod struct{}

func (deviceAssertionHybridMethod) Alg() string { return deviceAssertionHybridAlg }

func (deviceAssertionHybridMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*hybridsig.PublicKey)
	if !ok || pub == nil {
		return jwt.ErrInvalidKeyType
	}
	if err := pub.Verify(crypto.DeviceAssertionLabel, []byte(signingString), sig); err != nil {
		return jwt.ErrTokenSignatureInvalid
	}
	return nil
}

func (deviceAssertionHybridMethod) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(*hybridsig.PrivateKey)
	if !ok || priv == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	return priv.Sign(crypto.DeviceAssertionLabel, []byte(signingString))
}

var signingMethodHybridSig jwt.SigningMethod = deviceAssertionHybridMethod{}

func init() {
	jwt.RegisterSigningMethod(deviceAssertionHybridAlg, func() jwt.SigningMethod {
		return signingMethodHybridSig
	})
}

// deviceAssertion is the RFC 7523 assertion a paired KyAuth device signs with its
// enrolled signing key (P-256 or ML-DSA-65+Ed25519) to sign in to a suite app.
type deviceAssertion struct {
	DeviceID  string
	Subject   string
	Audience  string
	ClientID  string
	Origin    string // canonical
	CnfThumb  string // optional spki#S256 the consumer's sign-on key; "" when absent
	JTI       string
	IssuedAt  int64
	ExpiresAt int64
}

const (
	// A hybridsig (ML-DSA-65+Ed25519) signature is 3389 raw bytes (~4519 base64url chars)
	// plus compact JWS header and claims.
	maxAssertionLen = 8192
	maxOriginLen    = 256
)

// canonicalOrigin accepts only a bare https origin and returns it as
// https://host[:port] with a lowercase host and the default port dropped.
func canonicalOrigin(raw string) (string, bool) {
	if len(raw) > maxOriginLen || strings.ContainsAny(raw, "?#") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Path != "" && u.Path != "/") {
		return "", false
	}
	return originOf(u)
}

// originOf derives the canonical origin of an absolute https URL, ignoring its path.
func originOf(u *url.URL) (string, bool) {
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil || host == "" {
		return "", false
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if u.Port() == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", false
		}
		return "https://" + host, true
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	if port == 443 {
		return "https://" + host, true
	}
	return "https://" + host + ":" + strconv.Itoa(port), true
}

// registeredOrigin reports whether origin is the origin of one of the client's
// registered redirect URIs.
func registeredOrigin(redirectURIsJSON, origin string) bool {
	var registered []string
	if err := json.Unmarshal([]byte(redirectURIsJSON), &registered); err != nil {
		return false
	}
	for _, candidate := range registered {
		u, err := url.Parse(strings.TrimSpace(candidate))
		if err != nil {
			continue
		}
		if o, ok := originOf(u); ok && o == origin {
			return true
		}
	}
	return false
}

type assertionClaims struct {
	jwt.RegisteredClaims
	ClientID string          `json:"client_id"`
	Origin   string          `json:"origin"`
	Cnf      json.RawMessage `json:"cnf"`
}

var spkiThumb = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// cnfThumb returns the spki#S256 of an optional cnf claim: absent is "", anything
// but exactly {"spki#S256": <43-char base64url>} is refused.
func cnfThumb(raw json.RawMessage) (string, error) {
	if raw == nil {
		return "", nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != 1 || !spkiThumb.MatchString(m["spki#S256"]) {
		return "", errAssertionCnf
	}
	return m["spki#S256"], nil
}

// parseDeviceAssertion verifies a compact JWS against the key that key returns for its
// kid and subject, pinning the header to exactly what KyAuth emits. exp and iat are
// checked against now with deviceAssertionSkew; aud must be audience.
func parseDeviceAssertion(compact, audience string, now time.Time, key func(kid, sub string) (any, error)) (*deviceAssertion, error) {
	if len(compact) > maxAssertionLen {
		return nil, errors.New("assertion too long")
	}
	var c assertionClaims
	var kid, origin string
	_, err := jwt.ParseWithClaims(compact, &c, func(t *jwt.Token) (any, error) {
		kid, _ = t.Header["kid"].(string)
		if t.Header["typ"] != "JWT" || kid == "" || len(t.Header) != 3 {
			return nil, errors.New("header must be exactly alg, typ=JWT, kid")
		}
		if c.Issuer != "device:"+kid {
			return nil, errors.New("iss does not name the kid device")
		}
		if c.Subject == "" || c.ClientID == "" || c.ID == "" || c.IssuedAt == nil || c.IssuedAt.Unix() == 0 || len(c.Audience) != 1 {
			return nil, errors.New("missing claim")
		}
		var ok bool
		if origin, ok = canonicalOrigin(c.Origin); !ok {
			return nil, errors.New("origin must be a bare https origin")
		}
		return key(kid, c.Subject)
	},
		jwt.WithValidMethods([]string{"ES256", deviceAssertionHybridAlg}),
		jwt.WithStrictDecoding(),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(deviceAssertionSkew),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	// The checks below run only once the signature verified, so the reasons stay audit-only.
	switch {
	case err == nil:
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrInvalidKeyType):
		return nil, errAssertionSignature
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return nil, errAssertionAudience
	case errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return nil, errAssertionFuture
	case errors.Is(err, jwt.ErrTokenExpired):
		return nil, errAssertionExpired
	default:
		return nil, err
	}
	thumb, err := cnfThumb(c.Cnf)
	if err != nil {
		return nil, err
	}
	return &deviceAssertion{DeviceID: kid, Subject: c.Subject, Audience: c.Audience[0], ClientID: c.ClientID, Origin: origin, CnfThumb: thumb, JTI: c.ID, IssuedAt: c.IssuedAt.Unix(), ExpiresAt: c.ExpiresAt.Unix()}, nil
}

const (
	deviceAssertionMaxWindow = 300 * time.Second
	deviceAssertionSkew      = 60 * time.Second
)

// DeviceSignOnActor names the authenticated device and its user, and the relay
// origin it signed, for audit.
type DeviceSignOnActor struct {
	DeviceID string
	UserID   string
	Username string
	Origin   string
}

var ErrDeviceSignOnDisabled = errors.New("device sign-on is disabled")

// ErrDeviceSignOnNotPermitted: the device verified, but policy refuses this sign-in.
var ErrDeviceSignOnNotPermitted = errors.New("device sign-on not permitted")

// Refusal reasons. The handler maps all of them to invalid_grant; they exist for
// audit and tests.
var (
	errAssertionClient    = errors.New("client_id does not match the assertion")
	errAssertionAudience  = errors.New("assertion audience is not this token endpoint")
	errAssertionFuture    = errors.New("assertion issued in the future")
	errAssertionExpired   = errors.New("assertion expired")
	errAssertionWindow    = errors.New("assertion validity window invalid")
	errUnknownDevice      = errors.New("unknown device for subject")
	errAssertionSignature = errors.New("assertion signature invalid")
	errAssertionReplay    = errors.New("assertion replayed")
	errUnknownClient      = errors.New("unknown client")
	errAssertionOrigin    = errors.New("assertion origin is not a registered origin of the client")
	errUserInactive       = errors.New("user not found or inactive")
	errAppPolicy          = fmt.Errorf("%w: app sign-in policy not satisfied", ErrDeviceSignOnNotPermitted)
	errNoOpenIDScope      = errors.New("client may not be granted the openid scope")
	errAssertionCnf       = errors.New(`assertion cnf is not exactly {"spki#S256": thumbprint}`)
)

// beforeDeviceTokenRecord is a test seam between policy evaluation and token registration.
var beforeDeviceTokenRecord = func() {}

// ExchangeDeviceAssertion is the RFC 7523 jwt-bearer grant for a paired KyAuth device.
// The assertion is the client authentication: the device's enrolled key is the only
// thing that can produce it, so no client_secret is required for this grant. The
// returned identity is empty until the signature has verified, and Username is
// filled once the user row is loaded.
func (e *Engine) ExchangeDeviceAssertion(compact, clientID, ip, userAgent string) (*TokenResponse, DeviceSignOnActor, error) {
	now := time.Now().UTC()
	var dev *store.NativeDevice
	a, err := parseDeviceAssertion(compact, e.issuerURL+"/oauth/token", now, func(kid, sub string) (any, error) {
		d, err := e.store.GetNativeDevice(kid)
		if err != nil {
			return nil, err
		}
		if d == nil || d.UserID != sub || d.PublicKey == "" {
			return nil, errUnknownDevice
		}
		pub, err := crypto.ParseDevicePublicKey(d.PublicKey)
		if err != nil {
			return nil, errAssertionSignature
		}
		dev = d
		if pub.Hybrid != nil {
			return pub.Hybrid, nil
		}
		return pub.P256, nil
	})
	if err != nil {
		return nil, DeviceSignOnActor{}, err
	}
	iat, assertionExp := time.Unix(a.IssuedAt, 0), time.Unix(a.ExpiresAt, 0)
	switch {
	case a.ClientID != clientID:
		return nil, DeviceSignOnActor{}, errAssertionClient
	case !assertionExp.After(iat) || assertionExp.Sub(iat) > deviceAssertionMaxWindow:
		return nil, DeviceSignOnActor{}, errAssertionWindow
	}
	// Past this point the device is authenticated, so its identity is safe to audit.
	who := DeviceSignOnActor{DeviceID: dev.ID, UserID: dev.UserID, Origin: a.Origin}
	if !dev.CanSignOn || !dev.IsMFAApprover {
		return nil, who, ErrDeviceSignOnDisabled
	}
	client, err := e.store.GetOAuthClientByID(clientID)
	if err != nil {
		return nil, who, err
	}
	if client == nil || !client.Enabled {
		return nil, who, errUnknownClient
	}
	// A workstation app signs in only through its device grant or its own login page.
	if ws, err := e.store.GetWorkstationApp(clientID); err != nil {
		return nil, who, err
	} else if ws != nil {
		return nil, who, errAppPolicy
	}
	// The relay names the client_id; only a registered origin stops one relay from
	// minting a token for another.
	if !registeredOrigin(client.RedirectURIsJSON, a.Origin) {
		return nil, who, errAssertionOrigin
	}
	fresh, err := e.store.ConsumeDeviceSignOnJTI(a.JTI, assertionExp.Add(deviceAssertionSkew))
	if err != nil {
		return nil, who, err
	}
	if !fresh {
		return nil, who, errAssertionReplay
	}
	user, err := e.store.PrincipalByID(a.Subject)
	if err != nil {
		return nil, who, err
	}
	if user == nil || user.Status != "active" {
		return nil, who, errUserInactive
	}
	who.Username = user.Username
	scope, err := e.GrantedScope(clientID, "openid profile email")
	if err != nil {
		return nil, who, err
	}
	if !hasScope(scope, "openid") {
		return nil, who, errNoOpenIDScope
	}
	// A Keystore-attested key is hardware-bound and user-verified per use: two factors.
	// App Attest proves the app, not the key or user presence, so it stays single factor.
	// Multi-tenant (hosted) grades every device none until attestation is verified on real
	// hardware (D14, docs/attestation-verification-plan.md).
	attested := (dev.AttestedLevel == "tee" || dev.AttestedLevel == "strongbox") && !e.multiTenant
	// The per-use authentication happened when the phone signed, not at exchange.
	authAt := iat.UTC()
	if authAt.After(now) {
		authAt = now // a fast phone clock must not yield future evidence
	}
	evidence := store.AuthenticationEvidence{PrimaryAuthenticatedAt: &authAt}
	if attested {
		evidence.FactorAuthenticatedAt, evidence.FactorMethod = &authAt, "push"
	}
	policy, binding, err := e.store.ClientAuthenticationPolicyBinding(clientID)
	if err != nil {
		return nil, who, err
	}
	// fresh and max_age mean "password entered recently"; only an attested device is allowed past them.
	modeOK := attested || policy.Mode == "reuse"
	if !policy.Valid() || !modeOK || policy.EvidenceReason(evidence, now) != "" {
		return nil, who, errAppPolicy
	}
	exp := now.Add(AccessTokenTTL)
	if end, err := e.store.AccessEndsAt(user.ID, clientID); err != nil {
		return nil, who, err
	} else if end != nil && end.Before(exp) {
		exp = *end
	}
	if at := policy.Deadline(evidence); at != nil && at.Before(exp) {
		exp = *at
	}
	if !exp.After(now) {
		return nil, who, errAppPolicy
	}

	// A device login session: no browser holds its token (the hash preimage is
	// discarded); it exists so sid, EnsureClientSession and back-channel logout
	// treat this sign-in like any other.
	sess := &store.Session{
		ID: uuid.NewString(), UserID: user.ID, SessionTokenHash: crypto.HashSHA256(uuid.NewString()),
		ExpiresAt: now.Add(AccessTokenTTL), CreatedAt: now, LastActiveAt: now,
		AuthenticationEvidence: evidence,
		// A role, delegation or holder change since the user was read refuses the session.
		ProvenAuthority: store.AuthorityStamp(user.AuthorityVersion),
	}
	if err := e.store.CreateSession(sess); errors.Is(err, store.ErrOrgSuspended) {
		return nil, who, fmt.Errorf("%w: %w", ErrDeviceSignOnNotPermitted, err)
	} else if err != nil {
		return nil, who, err
	}
	issued := false
	defer func() {
		if !issued {
			_ = e.store.DeleteSession(sess.ID)
		}
	}()
	// An export-only session reaches apps only through the code flow, with its claim.
	if exportOnly, err := e.exportOnly(sess.ID); err != nil {
		return nil, who, err
	} else if exportOnly {
		return nil, who, fmt.Errorf("%w: %w", ErrDeviceSignOnNotPermitted, store.ErrOrgSuspended)
	}
	accessJTI := uuid.NewString()
	beforeDeviceTokenRecord()
	// Binding the evaluated revisions and device refuses the token if a policy or role
	// edit, MFA reset, sign-on toggle, device delete or key change landed since.
	if err := e.store.RecordIssuedToken(&store.IssuedToken{JTI: accessJTI, UserID: user.ID, ClientID: clientID, ExpiresAt: exp, SessionID: sess.ID, Policy: binding, ClientAuth: store.ClientAuthBinding{Scope: scope}, Device: store.DeviceBinding{ID: dev.ID, UserID: dev.UserID, PublicKey: dev.PublicKey, AttestedLevel: dev.AttestedLevel}}); errors.Is(err, store.ErrAppAccessDenied) {
		// The user's remedy for a device that lost eligibility is the devices page.
		if cur, rerr := e.store.GetNativeDevice(dev.ID); rerr == nil && (cur == nil || cur.UserID != dev.UserID || cur.PublicKey != dev.PublicKey || !cur.CanSignOn || !cur.IsMFAApprover || cur.AttestedLevel != dev.AttestedLevel) {
			return nil, who, fmt.Errorf("%w: %w", ErrDeviceSignOnDisabled, err)
		}
		return nil, who, fmt.Errorf("%w: %w", ErrDeviceSignOnNotPermitted, err)
	} else if err != nil {
		return nil, who, fmt.Errorf("failed to record issued token: %w", err)
	}
	alg, err := e.clientSigningAlg(clientID)
	if err != nil {
		return nil, who, err
	}
	access := map[string]any{
		"iss": e.issuerURL, "sub": user.ID, "aud": clientID, "exp": exp.Unix(), "iat": now.Unix(),
		"jti": accessJTI, "scope": scope, "token_use": "access_token",
	}
	e.addOrg(access, user.Org().String())
	accessToken, err := e.keyManager.SignJWTWithAlg(alg, "JWT", access)
	if err != nil {
		return nil, who, fmt.Errorf("failed to sign access token: %w", err)
	}
	sid, err := e.store.EnsureClientSession(clientID, sess.ID, user.ID)
	if err != nil {
		return nil, who, fmt.Errorf("failed to bind session to client: %w", err)
	}
	claims, err := e.identityClaims(user, clientID, scope)
	if err != nil {
		return nil, who, err
	}
	e.addMailbox(claims, user, clientID, scope)
	claims["sid"] = sid
	claims["iss"] = e.issuerURL
	claims["aud"] = clientID
	claims["exp"] = exp.Unix()
	claims["iat"] = now.Unix()
	claims["jti"] = uuid.NewString()
	claims["token_use"] = "id_token"
	claims["auth_time"] = authAt.Unix()
	if attested {
		claims["amr"] = []string{"hwk", "user", "mfa"}
		claims["acr"] = "urn:kysignon:acr:mfa"
		claims["attested"] = dev.AttestedLevel
	} else {
		claims["amr"] = []string{"pop"}
		claims["acr"] = DeviceACR
	}
	claims["signon_method"] = "device"
	claims["device_id"] = dev.ID
	claims["origin"] = a.Origin
	// Sign-on token binding: the consumer proves this key; KyIdentity only passes it on.
	if a.CnfThumb != "" {
		claims["cnf"] = map[string]string{"spki#S256": a.CnfThumb}
	}
	idToken, err := e.keyManager.SignJWTWithAlg(alg, "JWT", claims)
	if err != nil {
		return nil, who, fmt.Errorf("failed to sign ID token: %w", err)
	}
	issued = true
	_ = e.store.TouchNativeDeviceLastSeen(dev.ID, now)
	return &TokenResponse{AccessToken: accessToken, TokenType: "Bearer", ExpiresIn: int(exp.Sub(now).Seconds()), IDToken: idToken, Scope: scope}, who, nil
}
