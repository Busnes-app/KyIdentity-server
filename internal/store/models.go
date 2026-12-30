package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	DisplayName  string `json:"displayName"`
	Email        string `json:"email"`
	PasswordHash string `json:"-"`
	// CredentialVersion moves on with every password registration or reset; a token proven
	// against an older one is refused (spec §4.6).
	CredentialVersion int64 `json:"-"`
	// AuthorityVersion moves on with every role, delegation and account-holder change
	// (user_authority, raised by database triggers, migration 59); a sign-in proven against an older one starts nothing.
	AuthorityVersion int64 `json:"-"`
	// HasPassword: an OPAQUE record, or a legacy hash until the upgrade window closes.
	HasPassword bool   `json:"-"`
	Role        string `json:"role"`   // "user", "admin"
	Status      string `json:"status"` // "active", "disabled"
	// Pending accounts were invited but have no password yet; they stay disabled until
	// an activation link sets one.
	Pending bool `json:"pending"`
	// PasswordChangeRequired restricts every session of the account to choosing a new
	// password: set for the bootstrap administrator and for passwords an administrator set.
	PasswordChangeRequired bool `json:"passwordChangeRequired"`
	// EmailVerifiedAt records primary-address proof. Internal provenance separates
	// emailed, installer-owned and suite-allocated proof.
	EmailVerifiedAt *time.Time `json:"emailVerifiedAt,omitempty"`
	// SourceConnectorID names the inbound SCIM connector that owns the profile; empty
	// for local accounts. ExternalID is the upstream's immutable key for the account.
	SourceConnectorID string `json:"sourceConnectorId,omitempty"`
	ExternalID        string `json:"externalId,omitempty"`
	// SourceActive is the upstream's active flag; LocallyDisabled is a local
	// administrator's override that the upstream cannot lift. ApplySourceState derives
	// Status from them.
	SourceActive    bool `json:"sourceActive"`
	LocallyDisabled bool `json:"locallyDisabled"`
	// EndsAt is the account end date; once passed the account reads as disabled
	// everywhere and the expiry follow-up ends it for real.
	EndsAt    *time.Time `json:"endsAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
	// MailboxAddress is a hosted member's mailbox (multi-tenant only), separate from the
	// sign-in Email. Only SetMailboxAddress writes it.
	MailboxAddress string `json:"mailboxAddress,omitempty"`
	// EmailUnsettled: an upstream or an administrator named another email and Email was kept.
	// Whoever has that address by now may be somebody else, so it is unverified and gets no
	// link until the upstream names it again, or an administrator confirms it or another one.
	EmailUnsettled bool `json:"emailUnsettled,omitempty"`
	// EmailNamed is the other email EmailUnsettled was last set for. An upstream sends it with
	// every full update, so once an administrator has decided, only another one unsettles Email.
	EmailNamed string `json:"-"`
	// EraseAfter is set while a deleted account waits for its erasure (user_deletion.go). It is
	// disabled, whatever an upstream says, until an administrator gives it back.
	DeletedAt, EraseAfter *time.Time `json:"-"`
	// emailRefused is the email an upstream's update named and lost to the stored one.
	emailRefused string
	// MailAddressConfirmed is set by an administrator's edit to change Email although Mail has
	// the account (checkMailEmailTx), or to say that an unsettled Email is right. Never stored.
	MailAddressConfirmed bool `json:"-"`
	// orgID is set only by the store, so Org cannot name an org a caller chose.
	orgID string
}

// MailTo is the address mail to the account goes to, "" when there is none it may go to.
// Everything that mails an account asks here.
func (u *User) MailTo() string {
	if u.EmailUnsettled {
		return ""
	}
	return u.Email
}

// AuthenticationEvidence records server-verified login facts. Nil timestamps mean
// unknown (legacy sessions), never the time a session or token happened to be issued.
type AuthenticationEvidence struct {
	PrimaryAuthenticatedAt *time.Time `json:"-"`
	FactorAuthenticatedAt  *time.Time `json:"-"`
	FactorMethod           string     `json:"-"` // "", "totp", "push", "webauthn", "recovery"
	// LegacyUpgrade, when set, is a legacy account's new record; creating the session
	// stores it in the same transaction (legacy upgrade, second proof passed). Not persisted.
	LegacyUpgrade *LegacyUpgrade `json:"-"`
	// PasskeyID is the webauthn_credentials.id this sign-in verified, alone or as second
	// factor, and PasskeyUserVerified whether the authenticator verified its holder. Set
	// only with KYIDENTITY_DATA_PASSKEYS_ENABLED; a step-up never sets it.
	PasskeyID           string `json:"-"`
	PasskeyUserVerified bool   `json:"-"`
}

type Session struct {
	AuthenticationEvidence
	ID               string    `json:"id"`
	UserID           string    `json:"userId"`
	SessionTokenHash string    `json:"-"`
	IPAddress        string    `json:"ipAddress"`
	UserAgent        string    `json:"userAgent"`
	ExpiresAt        time.Time `json:"expiresAt"`
	CreatedAt        time.Time `json:"createdAt"`
	LastActiveAt     time.Time `json:"lastActiveAt"`
	// WorkstationClientID names the workstation app of a workstation session; empty for a browser.
	WorkstationClientID string `json:"workstationClientId,omitempty"`
	WorkstationApp      string `json:"workstationApp,omitempty"`
	// ProvenCredential (CredentialStamp), when set, creates the session only while the
	// account still has the credential the sign-in proved. Not persisted.
	ProvenCredential string `json:"-"`
	// ProvenAuthority (AuthorityStamp), when set, creates the session only while the
	// account's rights are those the sign-in read with its proof. Not persisted.
	ProvenAuthority string `json:"-"`
	// ProvenHostedPasskey must still belong to a passwordless account when a session starts.
	ProvenHostedPasskey string `json:"-"`
	// Org, when set from the user the sign-in loaded (users.org_id never changes), spares
	// session creation the read that finds its write lock's org. Not persisted.
	Org OrgID `json:"-"`
	// Enrollment is SessionEnrollmentStatus of the new session, read by its creating
	// transaction. Not persisted.
	Enrollment EnrollmentStatus `json:"-"`
	// SignIn, when set, is the sign-in's bookkeeping that commits with the session (on
	// Postgres, one round trip with its other writes). Not persisted.
	SignIn *SessionSignIn `json:"-"`
	// Office, when set, records an office-network evidence row or last_seen_on with the
	// session (office networks spec §2.2, §2.4). Skipped for a restricted or export-only
	// session. Not persisted.
	Office *OfficeSignIn `json:"-"`
	// PasskeyBrowser is the hash of this browser's passkey cookie (passkey_browsers), and
	// PasskeyBrowserRecorded whether the sign-in recorded it, so that the cookie goes out.
	// Not persisted with the session.
	PasskeyBrowser         string `json:"-"`
	PasskeyBrowserRecorded bool   `json:"-"`
}

// SessionSignIn clears the account's failed sign-ins from Source, as ClearFailedLogins,
// and records Audit.
type SessionSignIn struct {
	Source string
	Audit  *AuditEvent
}

type PairedSystem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	SystemType  string `json:"systemType"` // "kypost", "kypasswords", "kybookmarks", "kynotes", "scim", "custom"
	Description string `json:"description,omitempty"`
	IconURL     string `json:"iconUrl,omitempty"`
	CallbackURL string `json:"callbackUrl"`
	// HMACSecretEncrypted holds the Bearer API token/signing secret under the deployment encryption key.
	HMACSecretEncrypted string     `json:"-"`
	Status              string     `json:"status"` // "active", "failing", "disabled"
	LastSyncedAt        *time.Time `json:"lastSyncedAt,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
	// GroupsEnabled delivers SCIM Groups; only generic SCIM connectors may opt in.
	GroupsEnabled bool `json:"groupsEnabled"`
	// ReconcileHours schedules a repair reconciliation at this interval; 0 disables it.
	ReconcileHours int `json:"reconcileHours"`
	// ProvisioningHold stops outbound delivery until a repair reconciliation has
	// compared this connector with what is really there. A restore sets it.
	ProvisioningHold bool `json:"provisioningHold"`
}

type AccountSyncEvent struct {
	ClaimToken  string `json:"-"`
	ID          string `json:"id"`
	UserID      string `json:"userId"`
	SystemID    string `json:"systemId"`
	EventType   string `json:"eventType"` // user.created|updated|deleted|mfa_reset, group.updated|deleted
	PayloadJSON string `json:"payloadJson"`
	// Revision is the resource's monotonic desired-state counter when this event was queued.
	Revision int `json:"revision"`
	// DeliveryRevision orders wire effects independently of desired-state supersession.
	DeliveryRevision int `json:"-"`
	// OrgID is the org of the event's user or group, carried in signed suite webhooks in
	// multi-tenant mode.
	OrgID       string     `json:"-"`
	Attempts    int        `json:"attempts"`
	Status      string     `json:"status"` // "pending", "delivered", "failed"
	LastError   string     `json:"lastError,omitempty"`
	NextAttempt *time.Time `json:"nextAttemptAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
}

// Push transports a device can register.
const (
	PushTransportFCM         = "fcm"
	PushTransportUnifiedPush = "unifiedpush"
	PushTransportUbuntuPush  = "ubuntupush"
)

type NativeDevice struct {
	ID                   string     `json:"id"`
	UserID               string     `json:"userId"`
	DeviceName           string     `json:"deviceName"`
	DeviceIdentifier     string     `json:"deviceIdentifier"`
	Platform             string     `json:"platform"`
	PublicKey            string     `json:"publicKey,omitempty"`
	PushToken            string     `json:"pushToken,omitempty"`
	PushTokenUpdatedAtMS int64      `json:"-"`
	PushTransport        string     `json:"pushTransport"` // fcm | unifiedpush
	PushP256dh           string     `json:"-"`             // unifiedpush receiver key, base64url
	PushAuth             string     `json:"-"`             // unifiedpush auth secret, base64url
	IsMFAApprover        bool       `json:"isMfaApprover"`
	CanSignOn            bool       `json:"canSignOn"`
	AttestedLevel        string     `json:"attestedLevel"` // none | tee | strongbox | appattest
	AttestedAt           *time.Time `json:"attestedAt,omitempty"`
	BootState            string     `json:"bootState"` // locked-verified | locked-selfsigned | unlocked | unknown
	AttestationSerials   []string   `json:"-"`
	AttestationReason    string     `json:"-"` // transient: why grading fell short, for the audit row
	LastSeenAt           *time.Time `json:"lastSeenAt,omitempty"`
	CreatedAt            time.Time  `json:"createdAt"`
}

type DevicePairingToken struct {
	ID        string     `json:"id"`
	UserID    string     `json:"userId"`
	TokenHash string     `json:"-"`
	PINHash   string     `json:"-"`
	ProofKey  string     `json:"-"` // pairing proof key, sealed (SealPairingProof)
	SignOn    bool       `json:"signOn"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

type MFAMethod struct {
	ID              string    `json:"id"`
	UserID          string    `json:"userId"`
	MethodType      string    `json:"methodType"` // "totp", "push"
	EncryptedSecret string    `json:"-"`
	IsPrimary       bool      `json:"isPrimary"`
	CreatedAt       time.Time `json:"createdAt"`
}

type MFAChallenge struct {
	VerifiedAt      *time.Time `json:"-"`
	ID              string     `json:"id"`
	UserID          string     `json:"userId"`
	MethodType      string     `json:"methodType"`
	MatchDigits     string     `json:"matchDigits"`
	DecoyDigitsJSON string     `json:"decoyDigitsJson"`
	Status          string     `json:"status"`  // "pending", "approved", "denied", "expired"
	Purpose         string     `json:"purpose"` // "login" or "step_up"
	ExpiresAt       time.Time  `json:"expiresAt"`
	CreatedAt       time.Time  `json:"createdAt"`
}

// MFAToken is a single-use, server-side bearer token issued after primary password
// verification and redeemed by exactly one second-factor completion.
type MFAToken struct {
	// ProvenCredential (CredentialStamp), when set, stores the token only while the account
	// is active and still has the credential the sign-in proved. Not persisted.
	ProvenCredential string `json:"-"`
	// ProvenAuthority (AuthorityStamp) is the account's authority as the sign-in's first step
	// (the OPAQUE start) read it. Set, the token is stored only while the account still has
	// it, and kept (proven_authority) so the second factor's session is held to it too.
	ProvenAuthority        string     `json:"-"`
	InteractionHash        string     `json:"-"`
	PrimaryAuthenticatedAt *time.Time `json:"-"`
	ID                     string     `json:"id"`
	UserID                 string     `json:"userId"`
	TokenHash              string     `json:"-"`
	ChallengeID            string     `json:"challengeId,omitempty"`
	Attempts               int        `json:"-"`
	ExpiresAt              time.Time  `json:"expiresAt"`
	UsedAt                 *time.Time `json:"usedAt,omitempty"`
	CreatedAt              time.Time  `json:"createdAt"`
	// LegacyUpgrade is the sealed pending legacy upgrade this second factor completes, or "".
	LegacyUpgrade string `json:"-"`
}

type RecoveryCode struct {
	ID        string     `json:"id"`
	UserID    string     `json:"userId"`
	CodeHash  string     `json:"-"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

type OAuthClient struct {
	ID                string `json:"id"`
	ClientName        string `json:"clientName"`
	ClientType        string `json:"clientType"` // "public", "confidential"
	ClientSecretHash  string `json:"-"`
	RedirectURIsJSON  string `json:"redirectUrisJson"`
	AllowedScopesJSON string `json:"allowedScopesJson"`
	// PostLogoutRedirectURIsJSON lists where RP-initiated logout may send the browser.
	PostLogoutRedirectURIsJSON string `json:"postLogoutRedirectUrisJson"`
	// BackchannelLogoutURI receives signed logout tokens when a login ends; empty means unsupported.
	BackchannelLogoutURI string `json:"backchannelLogoutUri"`
	LaunchURL            string `json:"launchUrl,omitempty"`
	Description          string `json:"description,omitempty"`
	IconName             string `json:"iconName,omitempty"`
	// LauncherName replaces ClientName on launcher cards; empty means unset.
	LauncherName string `json:"launcherName"`
	// LauncherAudience is who sees the card: "" (unset) or LauncherEveryone, or
	// LauncherAdmins. Display only: it never changes access.
	LauncherAudience string `json:"launcherAudience"`
	// IDTokenSignedResponseAlg chooses the JWS signing algorithm for tokens issued to this
	// client: "" (default RS256 for third parties), "RS256", or "ML-DSA-65" (RFC 9964 for Ky RPs).
	IDTokenSignedResponseAlg string    `json:"idTokenSignedResponseAlg,omitempty"`
	Enabled                  bool      `json:"enabled"`
	CreatedAt                time.Time `json:"createdAt"`
}

type AuthorizationCode struct {
	AuthenticationAppID          string       `json:"-"`
	AuthenticationPolicyRevision int          `json:"-"`
	RoleRevision                 int          `json:"-"`
	ExportOnly                   bool         `json:"-"` // Its scope was cut for an export: refused once the session is an ordinary one.
	InteractionHash              string       `json:"-"`
	Keyring                      KeyringClaim `json:"-"`
	AuthenticationExpiresAt      *time.Time   `json:"-"`
	AuthenticationEvidence
	SessionID           string     `json:"-"`
	ID                  string     `json:"id"`
	CodeHash            string     `json:"-"`
	ClientID            string     `json:"clientId"`
	UserID              string     `json:"userId"`
	RedirectURI         string     `json:"redirectUri"`
	Scope               string     `json:"scope"`
	CodeChallenge       string     `json:"codeChallenge"`
	CodeChallengeMethod string     `json:"codeChallengeMethod"`
	Nonce               string     `json:"-"`
	ExpiresAt           time.Time  `json:"expiresAt"`
	UsedAt              *time.Time `json:"usedAt,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
}

// IssuedToken records an access token so it can be revoked before it expires.
type IssuedToken struct {
	AuthorizationCodeID string            `json:"-"` // Checked at registration, not stored.
	Policy              AppPolicyBinding  `json:"-"` // Code-less grants: checked at registration, not stored.
	Device              DeviceBinding     `json:"-"` // Device sign-on: checked at registration, not stored.
	ClientAuth          ClientAuthBinding `json:"-"` // Client state checked inside the token write transaction.
	FamilyJTI           string            `json:"-"` // Refresh family the token belongs to; revoked with it.
	SessionID           string            `json:"-"`
	JTI                 string            `json:"jti"`
	UserID              string            `json:"userId"`
	ClientID            string            `json:"clientId"`
	ExpiresAt           time.Time         `json:"expiresAt"`
	RevokedAt           *time.Time        `json:"revokedAt,omitempty"`
	CreatedAt           time.Time         `json:"createdAt"`
}

// ClientAuthBinding binds token registration to the live OAuth client state verified by
// the token endpoint. When Checked is true, recordIssuedTokenTx rechecks inside its write
// transaction that the client is still enabled, still has ClientType, still matches
// ClientSecretHash (for confidential clients), and (when RedirectURI is non-empty) still
// allows RedirectURI. When Scope is non-empty, Checked or not, it also requires the client
// to be enabled and every scope in Scope to be on its current allowed_scopes_json.
type ClientAuthBinding struct {
	Checked          bool
	ClientType       string
	ClientSecretHash string
	RedirectURI      string
	Scope            string
}

// DeviceBinding names the native device a sign-on token was verified against.
// RecordIssuedToken refuses the token unless that device still belongs to the user,
// holds the same key and may sign on.
type DeviceBinding struct {
	ID, UserID, PublicKey string
	AttestedLevel         string // the level the grant evaluated; the INSERT refuses if it changed
}

func (d *NativeDevice) setAttestation(at sql.NullTime, serials string) error {
	if at.Valid {
		t := at.Time.UTC()
		d.AttestedAt = &t
	}
	return json.Unmarshal([]byte(serials), &d.AttestationSerials)
}

type Application struct {
	// Source is derived when the launcher is assembled, not stored: "custom" for a row in
	// this table, "client" for a card synthesised from a registered OAuth client. The
	// dashboard needs it to know which endpoint edits the card.
	Source string `json:"source,omitempty"`
	// Key is Source:ID. Client and custom ids are separate spaces, so ID alone can collide.
	Key         string    `json:"key,omitempty"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	IconName    string    `json:"iconName"`
	Description string    `json:"description,omitempty"`
	SortOrder   int       `json:"sortOrder"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"createdAt"`
	// Portal: the billing portal, which holds nothing to export. Derived, not stored.
	Portal bool `json:"portal,omitempty"`
}

// LauncherIcon is an admin-uploaded image a launcher card names as "icon:<id>".
type LauncherIcon struct {
	ID          string
	ContentType string
	Data        []byte
	CreatedAt   time.Time
}

type AuditEvent struct {
	ID            string `json:"id"`
	ActorID       string `json:"actorId,omitempty"`
	ActorUsername string `json:"actorUsername,omitempty"`
	// PersonUsername is who the event is about, looked up when the log is read: never stored,
	// never exported, empty once the account is gone.
	PersonUsername string    `json:"personUsername,omitempty"`
	Action         string    `json:"action"`
	TargetID       string    `json:"targetId,omitempty"`
	TargetType     string    `json:"targetType,omitempty"`
	IPAddress      string    `json:"ipAddress"`
	UserAgent      string    `json:"userAgent"`
	Outcome        string    `json:"outcome"` // "success", "failure", "denied"
	DetailsJSON    string    `json:"detailsJson,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

// StepUpToken is a short-lived, single-use grant proving the live session just re-proved the
// account's own credentials.
type StepUpToken struct {
	Operation    string     `json:"-"`
	FactorMethod string     `json:"-"`
	ProvedBy     string     `json:"-"` // the webauthn_credentials.id whose assertion it rests on, if any
	ID           string     `json:"id"`
	UserID       string     `json:"userId"`
	SessionID    string     `json:"sessionId"`
	TokenHash    string     `json:"-"`
	ExpiresAt    time.Time  `json:"expiresAt"`
	UsedAt       *time.Time `json:"usedAt,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
}

// WebAuthnCredential is one enrolled passkey. The public key is stored SPKI DER,
// base64url-encoded; there is no secret here, so it is not encrypted at rest.
type WebAuthnCredential struct {
	ID            string `json:"id"`
	UserID        string `json:"userId"`
	CredentialID  string `json:"credentialId"`
	PublicKeySPKI string `json:"-"`
	SignCount     uint32 `json:"-"`
	Name          string `json:"name"`
	// BackupEligible reports whether the authenticator may sync this credential to a
	// provider cloud; BackupState whether it currently is. Every assertion must report the
	// enrolled BackupEligible, which also gates signature-counter enforcement at login
	// (internal/webauthn.VerifyAssertion): backup-eligible credentials are exempt so a
	// sibling device reporting a lower counter after a cloud sync isn't locked out permanently.
	BackupEligible bool       `json:"backupEligible"`
	BackupState    bool       `json:"backupState"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
}

// WebAuthnChallenge is a single-use nonce bound to one user and one ceremony.
type WebAuthnChallenge struct {
	ID        string     `json:"id"`
	UserID    string     `json:"userId"`
	Challenge string     `json:"-"`
	Purpose   string     `json:"purpose"` // "register", "authenticate"
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	// Authority is the AuthorityStamp a sign-in challenge was issued with ("" for none).
	Authority string `json:"-"`
}
