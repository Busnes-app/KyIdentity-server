package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/netallow"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/purgeorder"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/webauthn"
)

// KeyLength is the required size, in bytes, of the secret and encryption keys.
const KeyLength = 32

// Browser session limits. Apps keep their own sessions and return here only to sign in,
// so the idle limit must outlast the gap between app sign-ins (issue #77).
const (
	DefaultSessionTTL     = 24 * time.Hour
	DefaultSessionIdleTTL = 8 * time.Hour
	// Bounds an administrator or environment cannot exceed.
	MinSessionTTL     = time.Hour
	MaxSessionTTL     = 7 * 24 * time.Hour
	MinSessionIdleTTL = 5 * time.Minute
	MaxSessionIdleTTL = 24 * time.Hour
	// Hosted (multi-tenant) browser session ceilings.
	HostedMaxSessionTTL     = 24 * time.Hour
	HostedMaxSessionIdleTTL = 8 * time.Hour
)

// How long audit events, resolved alerts and finished alert mails are kept.
const (
	DefaultAuditRetention = 180 * 24 * time.Hour
	// MinAuditRetention is also the longest window an alert rule may count over
	// (store.SetAlertSettings), so no rule looks for events that are already deleted.
	MinAuditRetention = 24 * time.Hour
)

// MaxSessionLimits returns the upper bounds on browser session lifetimes for the mode.
func MaxSessionLimits(multiTenant bool) (absolute, idle time.Duration) {
	if multiTenant {
		return HostedMaxSessionTTL, HostedMaxSessionIdleTTL
	}
	return MaxSessionTTL, MaxSessionIdleTTL
}

// ValidSessionLimits reports whether absolute and idle are within bounds, idle no longer
// than absolute.
func ValidSessionLimits(absolute, idle time.Duration) bool {
	return ValidSessionLimitsForTenancy(absolute, idle, false)
}

// ValidSessionLimitsForTenancy reports whether absolute and idle are within bounds for
// single-tenant or hosted multi-tenant mode, idle no longer than absolute.
func ValidSessionLimitsForTenancy(absolute, idle time.Duration, multiTenant bool) bool {
	maxAbs, maxIdle := MaxSessionLimits(multiTenant)
	return absolute >= MinSessionTTL && absolute <= maxAbs && idle >= MinSessionIdleTTL && idle <= maxIdle && idle <= absolute
}

// MinBackupDepositInterval is the shortest deposit schedule accepted: each run snapshots the
// whole database and uploads it, and KyRecovery admits 60 deposits per token per 15 minutes.
const MinBackupDepositInterval = 15 * time.Minute

// DefaultAppName is the stable KyRecovery pairing and capsule identity, not the product
// display name. Existing KySignOn pairings and capsule filenames must remain usable.
const DefaultAppName = "KySignOn"

// ProductName is what people call this service: Krotri Account on hosted, KyIdentity on self-hosted.
func ProductName(hosted bool) string {
	if hosted {
		return "Krotri Account"
	}
	return "KyIdentity"
}

// VAPIDKeyFile is the UnifiedPush VAPID private key, under the data directory.
const VAPIDKeyFile = "push-vapid-private.key"

// MLDSAKeyFile is the post-quantum ML-DSA-65 OIDC signing key, under the data directory by default.
const MLDSAKeyFile = "jwt_mldsa65.key"

// DefaultBackupKeep is how many sealed capsules a local backup directory retains.
const DefaultBackupKeep = 7

// Config represents runtime application configuration.
type Config struct {
	Port       string
	ListenHost string
	IssuerURL  string
	// RPID and Origin are the WebAuthn relying party identity, derived from IssuerURL at
	// load so a malformed issuer fails startup rather than the first passkey ceremony.
	RPID   string
	Origin string
	DBPath string
	// DatabaseURL is the postgres:// URL of a shared database. Empty means the SQLite file
	// at DBPath. It holds a password: never log it or put it in an error.
	DatabaseURL   string
	PostgresPools PostgresPoolConfig
	// MaxInflightRequests (KYIDENTITY_MAX_INFLIGHT_REQUESTS) caps concurrent DB-backed HTTP
	// requests in the admission queue, decoupled from the SQL connection budget. Zero uses
	// DefaultMaxInflightRequests(PostgresPools.MaxOpen) when loaded via Load().
	MaxInflightRequests int
	DataDir             string
	SecretKey           []byte
	EncryptionKey       []byte
	RSAKeyPath          string
	MLDSAKeyPath        string
	// VAPIDKeyPath is the UnifiedPush VAPID private key. VAPIDKeyMounted is set when the
	// operator named the path (a mounted Secret) rather than leaving it in the data directory.
	VAPIDKeyPath    string
	VAPIDKeyMounted bool
	// Replicated says this process is one of several behind a load balancer. Every replica
	// must hold the same keys, so none may generate its own.
	Replicated        bool
	TrustedProxyCIDRs []string
	// ForwardedHeader names the single header a trusted proxy uses to report the client
	// address. Exactly one header is honoured per deployment: trying several in turn means
	// the one the edge does not overwrite is the one an attacker gets to choose.
	ForwardedHeader string
	// RateLimitExemptCIDRs is RATE_LIMIT_EXEMPT_CIDRS in netallow's canonical form: office
	// networks whose requests skip per-IP limits. The admin setting adds to it.
	RateLimitExemptCIDRs string
	BootstrapUser        string
	BootstrapPass        string
	// SecureCookies forces the Secure flag on session cookies. Needed when TLS terminates
	// at a proxy that does not forward X-Forwarded-Proto.
	SecureCookies bool
	// SessionTTL caps a browser login even if it remains active.
	SessionTTL time.Duration
	// SessionIdleTTL requires a fresh login after inactivity anywhere in the suite.
	SessionIdleTTL time.Duration
	// AuditRetention is how long audit events, resolved alerts and finished alert mails are kept.
	AuditRetention time.Duration
	// AllowPrivateCallbacks permits operator-supplied URLs on private LAN ranges (never
	// loopback, link-local or metadata). Needed for single-host deployments where every
	// service shares a container network; it widens an attacker-chosen callback into a
	// request forgery primitive aimed at the internal network, so it is off by default.
	AllowPrivateCallbacks bool
	PushRelayURL          string
	PushRelayKey          string
	APNSRelayURL          string
	APNSRelayKey          string
	// FCMServiceAccount is the Google service-account JSON (FCMServiceAccountFileEnv) that
	// Android pushes are sent to FCM with directly, in place of the FCM relay.
	FCMServiceAccount string
	// UbuntuPushURL is the Lomiri push service notify endpoint; UbuntuPushAppID is KyAuth's
	// click app id there. Configuration only, never device input.
	UbuntuPushURL   string
	UbuntuPushAppID string
	// AppName is the service name KyRecovery knows this instance by.
	AppName string
	// BackupDepositInterval is the default backup schedule when the admin has not set one in
	// the UI. Zero disables the schedule; backups then happen only on request.
	BackupDepositInterval time.Duration
	// BackupDir, when set, receives a copy of every sealed capsule. It is how an instance with
	// no KyRecovery keeps backups at all, and a second copy for one that has.
	BackupDir string
	// BackupKeep is how many local capsules BackupDir retains; older ones are pruned.
	BackupKeep int
	// RecoveryKeyID, when set, is the only recovery key this server pins or seals a backup
	// to. Replicas need it: it is what lets one trust the key kept in the database.
	RecoveryKeyID string
	// BackupAllowPrivateRecovery lets the KyRecovery URL resolve to a private or carrier-grade
	// NAT address: a KyRecovery on the operator's own LAN behind a TLS proxy with split DNS.
	// HTTPS stays mandatory; only the address rule is relaxed. Off by default because it turns
	// every scheduled deposit into an unattended request into the internal network.
	BackupAllowPrivateRecovery bool
	// AttestationExtraRoots is an optional PEM file of extra attestation roots.
	AttestationExtraRoots string
	// AttestationStatusURL is Google's revocation list; empty disables the check.
	AttestationStatusURL string
	// KyAuthCertSHA256 lists accepted KyAuth signing-certificate digests (lowercase hex).
	KyAuthCertSHA256 []string
	// AppAttestAppIDs lists `<TeamID>.<bundleID>` values accepted for iOS App Attest; empty disables grading.
	AppAttestAppIDs []string
	// AppAttestAllowDevelopment also accepts the development App Attest environment.
	AppAttestAllowDevelopment bool
	// Tenancy is KYIDENTITY_TENANCY: "single" (the default), or "multi" for the hosted
	// multi-tenant service, which this release refuses. The database records the mode, and
	// a start with the other one refuses.
	Tenancy string
	// PlatformListen is KYIDENTITY_PLATFORM_LISTEN, the platform provisioning API's own
	// listener (an IP literal and port). Empty means no platform API; multi-tenant only.
	PlatformListen string
	// PlatformEventsURL is KYIDENTITY_PLATFORM_EVENTS_URL, where events to billing are
	// POSTed (multi-tenant only): https, or http to a loopback or private IP literal.
	PlatformEventsURL string
	// SignupURL is KYIDENTITY_SIGNUP_URL, the public https page where a new customer signs up
	// (multi-tenant only). The setup page links to it once a setup can't be finished.
	SignupURL string
	// PlatformPortalClientID is KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID, the customer portal's
	// OAuth client: a member write needs the account holder's access token issued to it
	// (multi-tenant only). Empty refuses every member write.
	PlatformPortalClientID string
	// TerminationGrantsEnabled is KYIDENTITY_TERMINATION_GRANTS_ENABLED (default false):
	// opts in POST /api/auth/termination/request and suspended kyt_ redemption when billing
	// has a live redemption path (multi-tenant only; requires platform listener and portal client).
	TerminationGrantsEnabled bool
	// EraseEarlierDeletions is KYIDENTITY_ERASE_EARLIER_DELETIONS (default false): also erase the
	// data of people deleted before schema version 71. Only a hosted server has any.
	EraseEarlierDeletions bool
	// OrgOfficeNetworks is KYIDENTITY_ORG_OFFICE_NETWORKS (on/off, default off): customer
	// office networks (docs/OFFICE-NETWORKS.md), multi-tenant only. Off is the kill switch:
	// declared ranges are kept but nothing matches them and no route accepts a new one.
	OrgOfficeNetworks bool
	// OfficeEdgeCIDRs is KYIDENTITY_OFFICE_EDGE_CIDRS in netallow's canonical form: the cell's
	// load-balancer and egress ranges, refused as office ranges together with
	// TRUSTED_PROXY_CIDRS (multi-tenant only).
	OfficeEdgeCIDRs string
	// HostedSMTP and HostedDKIM are the SMTP server for system mail and the key that signs it
	// (KYIDENTITY_HOSTED_SMTP_FILE, KYIDENTITY_HOSTED_SMTP_DKIM_FILE), multi-tenant only. They
	// hold a password and a private key.
	HostedSMTP, HostedDKIM string
	// Email is the Twilio Email sender (KYIDENTITY_EMAIL_*_FILE), multi-tenant only. A hosted
	// build requires either it or HostedSMTP with HostedDKIM, never both.
	Email *EmailConfig
	// PurgeKeys signs the orders with which KyPost erases mail (KYIDENTITY_PURGE_KEYS_FILE),
	// multi-tenant only. nil: none is signed.
	PurgeKeys *purgeorder.Signer
	// SMSSender selects no sender, the .test-only sink, or deployment-configured Twilio Verify.
	SMSSender string
	// RecoveryTextsPerDay is how many recovery texts and calls this install sends a UTC day,
	// all customers together (KYIDENTITY_RECOVERY_TEXTS_PER_DAY).
	RecoveryTextsPerDay int
	// ActivationSink returns activation links for .test recipients instead of mailing them
	// (KYIDENTITY_ACTIVATION_SINK=test-recipients). Staging and e2e builds only.
	ActivationSink bool
	Verify         *sms.Config
	// DomainResolver is KYIDENTITY_DOMAIN_RESOLVER, the host:port of the validating DNS
	// resolver custom-domain proofs use (multi-tenant only). Empty means no proof can pass.
	DomainResolver string
	// DKIMSuffix is the zone customers' DKIM CNAMEs point into (DKIMSuffixEnv), multi-tenant
	// only. KyPost must have the same one.
	DKIMSuffix string
	// MailCells is MailCellsEnv, checked; ParseMailCells reads it. Multi-tenant only.
	MailCells string
	// EULAVersion and PrivacyVersion are the "Last updated" dates of the documents that people in a
	// customer organisation agree to at first setup (EULAVersionEnv, PrivacyVersionEnv). Multi-tenant
	// only; empty asks nobody.
	EULAVersion, PrivacyVersion string
	// PoWEnabled (KYIDENTITY_POW, on unless "off") puts the proof-of-work check in front of
	// password sign-in, link redemption, recovery codes and mail-sending routes. PoWBase and
	// PoWCeiling (KYIDENTITY_POW_BASE, KYIDENTITY_POW_CEILING) bound the puzzle size: the
	// number of SHA-256 candidates a client may have to try.
	PoWEnabled bool
	PoWBase    int
	PoWCeiling int
	// PoWBusy (KYIDENTITY_POW_BUSY) is the puzzle size from which the page shows a visible
	// check and holds the submit button until it is solved. Above the ceiling: never.
	PoWBusy int
	// PoWSpray (KYIDENTITY_POW_SPRAY) is how many distinct sign-in names failing within ten
	// minutes, install-wide, put every sign-in challenge at PoWBusy until it is quiet again.
	PoWSpray int
	// LegacyMode (KYIDENTITY_LEGACY_PASSWORDS) is what happens to password hashes from
	// before OPAQUE: "upgrade" (the default) lets each account upgrade at its next sign-in
	// until LegacyUntil; "reset" drops them all at start, and those accounts need a
	// reset link. A hosted build is always "reset" (design §4.1).
	LegacyMode string
	// LegacyUntil (KYIDENTITY_LEGACY_PASSWORD_UNTIL, YYYY-MM-DD, UTC) ends the upgrade
	// window; empty is 90 days after the first start that keyed the hashes. Startup checks it
	// lies 30 to 180 days after that start.
	LegacyUntil string
}

// Proof-of-work puzzle sizes. A mid-range phone's JavaScript SHA-256 runs roughly 60-100k
// hashes a second, so the base averages about 100-250 ms there and the ceiling 2-4 s.
const (
	DefaultPoWBase    = 25_000
	DefaultPoWCeiling = 300_000
	// Two doublings above the base: slots full, or repeated failures.
	DefaultPoWBusy = 100_000
	maxPoWCeiling  = 2_000_000
	// Well above an install's normal typos, well below a spray's hundreds an hour.
	DefaultPoWSpray = 30
)

var certDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DefaultKyAuthCertSHA256 is every key that signs a KyAuth release. Play re-signs uploads with its
// own keys, and Android 17+ installs carry the v3.2 hybrid signer, so Play needs all three.
var DefaultKyAuthCertSHA256 = []string{
	"52f61684029401fcb0137b334ad41907f83948fa1ec1377834f3b4291765fd7b", // release key (GitHub builds)
	"d419c37003033b87630a67f0f27f2295546ebd134956d3f37b20282964317f41", // Play App Signing
	"c3b2a095228c2b80d4646b162dc3478542ff36c692619c0da6a8aa49f8fb11e5", // Play v3.2, classical
	"293d7cd424179eed61003a2d4e1f21f1fb9e41faafc666837c5bf1fab330bc7f", // Play v3.2, ML-DSA
	// F-Droid: add its digest once F-Droid has built and signed KyAuth.
}

// DefaultAppAttestAppIDs is KyAuth iOS, so App Attest grading is on unless an operator turns it off.
var DefaultAppAttestAppIDs = []string{"TATYN4X57D.org.kysecurity.authenticator"}

// FCMServiceAccountFileEnv names the service-account key file for direct FCM sends.
const FCMServiceAccountFileEnv = "KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE"

// The Busnes.app relays KyAuth's published builds are wired to, so FCM and APNs push work
// without operator setup. The APNs relay is KyAuth's own: APNs rejects a token for another
// app's bundle ID, so KyPost's relay cannot deliver to KyAuth.
const (
	DefaultPushRelayURL = "https://fcm.relay.kyauth.busnes.app"
	DefaultAPNSRelayURL = "https://apn.relay.kyauth.busnes.app"
)

var recoveryKeyIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

var ubuntuAppIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*_[a-z0-9][a-z0-9+.-]*$`)

// appIDRE is an Apple App ID: a ten-character Team ID, a dot, and a bundle ID.
var appIDRE = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`)

// Load loads configuration from environment variables. Anything malformed is an error:
// a server that silently downgrades a misconfigured key is worse than one that will not start.
func Load() (*Config, error) {
	if err := rejectLegacyEnvironment(); err != nil {
		return nil, err
	}
	dataDir := getEnv("KYIDENTITY_DATA_DIR", "./data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}

	dbPath := databasePath(dataDir)
	replicated, err := loadBool("KYIDENTITY_REPLICATED")
	if err != nil {
		return nil, err
	}
	rsaKeyPath := getEnv("KYIDENTITY_RSA_KEY_PATH", filepath.Join(dataDir, "jwt_rs256.key"))
	mldsaKeyPath := strings.TrimSpace(os.Getenv("KYIDENTITY_MLDSA_KEY_PATH"))
	mldsaKeyMounted := mldsaKeyPath != ""
	if !mldsaKeyMounted {
		mldsaKeyPath = filepath.Join(dataDir, MLDSAKeyFile)
	}
	vapidKeyPath := strings.TrimSpace(os.Getenv("KYIDENTITY_VAPID_KEY_PATH"))
	vapidKeyMounted := vapidKeyPath != ""
	if !vapidKeyMounted {
		vapidKeyPath = filepath.Join(dataDir, VAPIDKeyFile)
	}
	if replicated {
		required := []struct{ name, path string }{
			{"KYIDENTITY_RSA_KEY_PATH", rsaKeyPath},
			{"KYIDENTITY_VAPID_KEY_PATH", vapidKeyPath},
		}
		if mldsaKeyMounted {
			required = append(required, struct{ name, path string }{"KYIDENTITY_MLDSA_KEY_PATH", mldsaKeyPath})
		}
		for _, k := range required {
			if _, err := os.Stat(k.path); err != nil {
				return nil, fmt.Errorf("KYIDENTITY_REPLICATED is set and the key at %s is unreadable (%v); every replica must load the same key, so none is generated: mount it and set %s", k.path, err, k.name)
			}
		}
	}

	// A hosted build has no single-tenant mode to fall back to (ky-kubernetes docs/HOSTED-BUILD.md).
	if HostedBuild && os.Getenv("KYIDENTITY_TENANCY") != "multi" {
		return nil, errors.New("this is a hosted build: KYIDENTITY_TENANCY=multi is required")
	}
	port := getEnv("KYIDENTITY_PORT", "5867")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return nil, fmt.Errorf("KYIDENTITY_PORT must be a port number from 1 to 65535, got %q", port)
	}
	listenHost := os.Getenv("KYIDENTITY_LISTEN_HOST")
	if listenHost != "" && net.ParseIP(listenHost) == nil {
		return nil, errors.New("KYIDENTITY_LISTEN_HOST must be a literal IP address")
	}
	issuerURL := strings.TrimRight(getEnv("KYIDENTITY_ISSUER_URL", "http://localhost:"+port), "/")
	issuer, err := url.Parse(issuerURL)
	if err != nil || issuer.Hostname() == "" || (issuer.Scheme != "https" && !issuerIsLocal(issuer)) {
		return nil, fmt.Errorf("KYIDENTITY_ISSUER_URL must be an https URL (http is allowed only on loopback)")
	}
	// A test build serves only the reserved .test domain (RFC 2606), never a real issuer.
	if multiTenantBuild && !HostedBuild && !strings.HasSuffix(strings.ToLower(issuer.Hostname()), ".test") {
		return nil, errors.New("this is an end-to-end test build: KYIDENTITY_ISSUER_URL must be a host under .test")
	}
	if HostedBuild && !hostedIssuer(issuer) {
		return nil, errors.New("this is a hosted build: KYIDENTITY_ISSUER_URL must be https://" + strings.Join(hostedIssuerHosts, " or https://"))
	}
	smsSender, err := loadSMSSender(issuer)
	if err != nil {
		return nil, err
	}
	recoveryTexts, err := loadRecoveryTexts()
	if err != nil {
		return nil, err
	}
	activationSink, err := loadActivationSink(issuer, HostedBuild, multiTenantBuild)
	if err != nil {
		return nil, err
	}
	rpID, rpOrigin, err := webauthn.RPIDFromIssuer(issuerURL)
	if err != nil {
		return nil, fmt.Errorf("KYIDENTITY_ISSUER_URL cannot be used as a WebAuthn relying party: %w", err)
	}

	secretKey, err := loadKey("KYIDENTITY_SECRET_KEY", filepath.Join(dataDir, "secret.key"), !replicated)
	if err != nil {
		return nil, err
	}

	encKey, err := loadKey("KYIDENTITY_ENCRYPTION_KEY", filepath.Join(dataDir, "encryption.key"), !replicated)
	if err != nil {
		return nil, err
	}

	trustedCIDRs, err := loadTrustedProxies()
	if err != nil {
		return nil, err
	}
	forwardedHeader, err := loadForwardedHeader()
	if err != nil {
		return nil, err
	}
	if err := validateProxyTrust(trustedCIDRs, forwardedHeader); err != nil {
		return nil, err
	}
	exemptCIDRs, err := netallow.Parse(os.Getenv("RATE_LIMIT_EXEMPT_CIDRS"))
	if err != nil {
		return nil, fmt.Errorf("RATE_LIMIT_EXEMPT_CIDRS: %w", err)
	}
	sessionTTL, err := loadPositiveDuration("KYIDENTITY_SESSION_TTL", DefaultSessionTTL)
	if err != nil {
		return nil, err
	}
	sessionIdleTTL, err := loadPositiveDuration("KYIDENTITY_SESSION_IDLE_TTL", DefaultSessionIdleTTL)
	if err != nil {
		return nil, err
	}
	if sessionIdleTTL > sessionTTL {
		return nil, fmt.Errorf("KYIDENTITY_SESSION_IDLE_TTL must not exceed KYIDENTITY_SESSION_TTL")
	}
	if !ValidSessionLimits(sessionTTL, sessionIdleTTL) {
		return nil, fmt.Errorf("KYIDENTITY_SESSION_TTL must be %v to %v and KYIDENTITY_SESSION_IDLE_TTL %v to %v", MinSessionTTL, MaxSessionTTL, MinSessionIdleTTL, MaxSessionIdleTTL)
	}
	auditRetention, err := loadPositiveDuration("KYIDENTITY_AUDIT_RETENTION", DefaultAuditRetention)
	if err != nil {
		return nil, err
	}
	if auditRetention < MinAuditRetention {
		return nil, fmt.Errorf("KYIDENTITY_AUDIT_RETENTION must be at least %v, the longest time an alert rule looks back", MinAuditRetention)
	}
	pushRelayURL, err := loadRelayURL("PUSH_RELAY_URL", DefaultPushRelayURL)
	if err != nil {
		return nil, err
	}
	apnsRelayURL, err := loadRelayURL("APNS_RELAY_URL", DefaultAPNSRelayURL)
	if err != nil {
		return nil, err
	}
	fcmAccount := ""
	if path := strings.TrimSpace(os.Getenv(FCMServiceAccountFileEnv)); path != "" {
		if fcmAccount, err = readPrivateFile(FCMServiceAccountFileEnv, path, "service account", 16<<10); err != nil {
			return nil, err
		}
		// Android goes direct, so the default FCM relay is off; one set on purpose is refused.
		if v, set := os.LookupEnv("PUSH_RELAY_URL"); set && strings.TrimSpace(v) != "" {
			return nil, errors.New(FCMServiceAccountFileEnv + " and PUSH_RELAY_URL are both set; keep one")
		}
		pushRelayURL = ""
	}
	// Hosted push stays off Cloudflare: direct to FCM, or none.
	if HostedBuild && (pushRelayURL != "" || apnsRelayURL != "") {
		return nil, errors.New("this is a hosted build: push never goes through a relay; set PUSH_RELAY_URL and APNS_RELAY_URL empty (Android pushes go direct with " + FCMServiceAccountFileEnv + ")")
	}
	ubuntuPushURL := strings.TrimSpace(getEnv("KYIDENTITY_UBUNTU_PUSH_URL", "https://push.ubports.com/notify"))
	if u, err := url.Parse(ubuntuPushURL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("KYIDENTITY_UBUNTU_PUSH_URL must be an https URL")
	}
	ubuntuPushAppID := strings.TrimSpace(getEnv("KYIDENTITY_UBUNTU_PUSH_APPID", "kyauth.busnes_kyauth"))
	if !ubuntuAppIDRE.MatchString(ubuntuPushAppID) {
		return nil, fmt.Errorf("KYIDENTITY_UBUNTU_PUSH_APPID %q is not a package_app id", ubuntuPushAppID)
	}
	depositInterval, err := loadDepositInterval()
	if err != nil {
		return nil, err
	}
	backupDir, backupKeep, err := loadBackupDir()
	if err != nil {
		return nil, err
	}
	recoveryKeyID := strings.TrimSpace(os.Getenv("KYIDENTITY_RECOVERY_KEY_ID"))
	if recoveryKeyID != "" && !recoveryKeyIDRE.MatchString(recoveryKeyID) {
		return nil, errors.New("KYIDENTITY_RECOVERY_KEY_ID must be the 64 lowercase hex characters of a recovery key ID")
	}

	attestationExtraRoots := strings.TrimSpace(os.Getenv("KYIDENTITY_ATTESTATION_EXTRA_ROOTS"))
	attestationStatusURL := "https://android.googleapis.com/attestation/status"
	if v, ok := os.LookupEnv("KYIDENTITY_ATTESTATION_STATUS_URL"); ok {
		attestationStatusURL = strings.TrimSpace(v)
	}
	if attestationStatusURL != "" && !strings.HasPrefix(attestationStatusURL, "https://") {
		return nil, errors.New("KYIDENTITY_ATTESTATION_STATUS_URL must be https")
	}
	kyAuthCertSHA256 := DefaultKyAuthCertSHA256
	if v := strings.TrimSpace(os.Getenv("KYIDENTITY_KYAUTH_CERT_SHA256")); v != "" {
		kyAuthCertSHA256 = nil
		for _, d := range strings.Split(v, ",") {
			d = strings.ToLower(strings.TrimSpace(d))
			if !certDigestRE.MatchString(d) {
				return nil, fmt.Errorf("KYIDENTITY_KYAUTH_CERT_SHA256: %q is not a 64-hex digest", d)
			}
			kyAuthCertSHA256 = append(kyAuthCertSHA256, d)
		}
	}

	appAttestAppIDs, appAttestAllowDevelopment, err := loadAppAttest()
	if err != nil {
		return nil, err
	}
	databaseURL, err := LoadDatabaseURL()
	if err != nil {
		return nil, err
	}
	postgresPools, err := loadPostgresPools(databaseURL)
	if err != nil {
		return nil, err
	}
	maxInflight, err := loadMaxInflightRequests(postgresPools.MaxOpen)
	if err != nil {
		return nil, err
	}
	tenancy := getEnv("KYIDENTITY_TENANCY", "single")
	switch tenancy {
	case "single":
	case "multi":
		// Multi-tenant runs as replicas: one PostgreSQL database and keys from outside the
		// data directory, so another replica can be added without moving either.
		if !replicated {
			return nil, errors.New("KYIDENTITY_TENANCY=multi requires KYIDENTITY_REPLICATED=true, with its PostgreSQL database and key files")
		}
		if !multiTenantBuild {
			return nil, errors.New("KYIDENTITY_TENANCY=multi is not available in this release; unset it or set single")
		}
		if err := validateMultiProxyTrust(trustedCIDRs, forwardedHeader); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("KYIDENTITY_TENANCY must be single or multi, not %q", tenancy)
	}
	if tenancy == "multi" && !ValidSessionLimitsForTenancy(sessionTTL, sessionIdleTTL, true) {
		return nil, fmt.Errorf("KYIDENTITY_SESSION_TTL must be %v to %v and KYIDENTITY_SESSION_IDLE_TTL %v to %v in multi-tenant mode", MinSessionTTL, HostedMaxSessionTTL, MinSessionIdleTTL, HostedMaxSessionIdleTTL)
	}
	platformListen := os.Getenv("KYIDENTITY_PLATFORM_LISTEN")
	if platformListen != "" {
		host, p, err := net.SplitHostPort(platformListen)
		if n, perr := strconv.Atoi(p); err != nil || net.ParseIP(host) == nil || perr != nil || n < 1 || n > 65535 {
			return nil, errors.New("KYIDENTITY_PLATFORM_LISTEN must be an IP literal and port, for example 10.0.0.5:5868")
		}
		if tenancy != "multi" || p == port && (host == listenHost || listenHost == "" || net.ParseIP(host).IsUnspecified()) {
			return nil, errors.New("KYIDENTITY_PLATFORM_LISTEN is for multi-tenant mode only, on its own port")
		}
	}
	platformEventsURL := os.Getenv("KYIDENTITY_PLATFORM_EVENTS_URL")
	if platformEventsURL != "" {
		u, err := url.Parse(platformEventsURL)
		if err != nil {
			u = &url.URL{}
		}
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() == "" || u.User != nil || !(u.Scheme == "https" || u.Scheme == "http" && ip != nil && (ip.IsLoopback() || ip.IsPrivate())) {
			return nil, errors.New("KYIDENTITY_PLATFORM_EVENTS_URL must be an https URL, or http to a loopback or private IP address")
		}
		if tenancy != "multi" {
			return nil, errors.New("KYIDENTITY_PLATFORM_EVENTS_URL is for multi-tenant mode only")
		}
	}
	signupURL := os.Getenv("KYIDENTITY_SIGNUP_URL")
	if signupURL != "" {
		if u, err := url.Parse(signupURL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("KYIDENTITY_SIGNUP_URL must be an https URL without user, query or fragment")
		}
		if tenancy != "multi" {
			return nil, errors.New("KYIDENTITY_SIGNUP_URL is for multi-tenant mode only")
		}
	}
	var verify *sms.Config
	if path := os.Getenv("KYIDENTITY_VERIFY_FILE"); path != "" {
		if tenancy != "multi" || smsSender != "twilio" {
			return nil, errors.New("KYIDENTITY_VERIFY_FILE requires multi-tenant mode and KYIDENTITY_SMS_SENDER=twilio")
		}
		verify, err = sms.LoadConfig(path)
		if err != nil {
			return nil, err
		}
	} else if smsSender == "twilio" {
		return nil, errors.New("KYIDENTITY_SMS_SENDER=twilio requires KYIDENTITY_VERIFY_FILE")
	}
	hostedSMTP, err := loadHostedSMTP(tenancy)
	if err != nil {
		return nil, err
	}
	hostedDKIM, err := loadHostedDKIM(tenancy)
	if err != nil {
		return nil, err
	}
	email, err := loadEmail(tenancy, verify)
	if err != nil {
		return nil, err
	}
	// Hosted system mail has exactly one way out, and through an SMTP server it is signed: no mail,
	// no start.
	switch {
	case email != nil && (hostedSMTP != "" || hostedDKIM != ""):
		return nil, errors.New(HostedSMTPFileEnv + " or " + HostedSMTPDKIMFileEnv + " and Twilio Email are both set; keep one")
	case HostedBuild && email == nil && (hostedSMTP == "" || hostedDKIM == ""):
		return nil, errors.New("this is a hosted build: system mail requires either " + EmailKeySIDFileEnv + ", " + EmailKeySecretFileEnv + " and " + EmailFromFileEnv +
			", or " + HostedSMTPFileEnv + " and " + HostedSMTPDKIMFileEnv)
	case hostedDKIM != "" && hostedSMTP == "":
		return nil, errors.New(HostedSMTPDKIMFileEnv + " needs " + HostedSMTPFileEnv)
	}
	purgeKeys, err := loadPurgeKeys(tenancy)
	if err != nil {
		return nil, err
	}
	domainResolver := strings.TrimSpace(os.Getenv("KYIDENTITY_DOMAIN_RESOLVER"))
	if domainResolver != "" {
		if tenancy != "multi" {
			return nil, errors.New("KYIDENTITY_DOMAIN_RESOLVER is for multi-tenant mode only")
		}
		if host, port, err := net.SplitHostPort(domainResolver); err != nil || host == "" || port == "" {
			return nil, errors.New("KYIDENTITY_DOMAIN_RESOLVER must be host:port")
		}
	}
	eulaVersion, privacyVersion, err := loadDocumentVersions(tenancy)
	if err != nil {
		return nil, err
	}
	dkimSuffix, err := loadDKIMSuffix(tenancy)
	if err != nil {
		return nil, err
	}
	mailCells, err := loadMailCells(tenancy)
	if err != nil {
		return nil, err
	}
	platformPortalClient := strings.TrimSpace(os.Getenv("KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID"))
	if platformPortalClient != "" && tenancy != "multi" {
		return nil, errors.New("KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID is for multi-tenant mode only")
	}
	terminationGrantsEnabled, err := loadTerminationGrantsEnabled(tenancy, platformListen, platformPortalClient)
	if err != nil {
		return nil, err
	}
	eraseEarlierDeletions, err := loadBool("KYIDENTITY_ERASE_EARLIER_DELETIONS")
	if err != nil {
		return nil, err
	}
	orgOfficeNetworks, officeEdge, err := loadOfficeNetworks(tenancy)
	if err != nil {
		return nil, err
	}
	powEnabled, powBase, powCeiling, powBusy, powSpray, err := loadPoW()
	if err != nil {
		return nil, err
	}
	legacyMode, legacyUntil, err := loadLegacyPasswords()
	if err != nil {
		return nil, err
	}
	if replicated && databaseURL == "" {
		return nil, errors.New("KYIDENTITY_REPLICATED is set but the database is a local SQLite file: replicas must share one database, so set KYIDENTITY_DATABASE_URL or KYIDENTITY_DATABASE_URL_FILE")
	}

	return &Config{
		Port:                       port,
		ListenHost:                 listenHost,
		IssuerURL:                  issuerURL,
		RPID:                       rpID,
		Origin:                     rpOrigin,
		DBPath:                     dbPath,
		DatabaseURL:                databaseURL,
		PostgresPools:              postgresPools,
		MaxInflightRequests:        maxInflight,
		DataDir:                    dataDir,
		SecretKey:                  secretKey,
		EncryptionKey:              encKey,
		RSAKeyPath:                 rsaKeyPath,
		MLDSAKeyPath:               mldsaKeyPath,
		VAPIDKeyPath:               vapidKeyPath,
		VAPIDKeyMounted:            vapidKeyMounted,
		Replicated:                 replicated,
		TrustedProxyCIDRs:          trustedCIDRs,
		ForwardedHeader:            forwardedHeader,
		RateLimitExemptCIDRs:       exemptCIDRs.String(),
		BootstrapUser:              getEnv("BOOTSTRAP_ADMIN_USER", "admin"),
		BootstrapPass:              os.Getenv("BOOTSTRAP_ADMIN_PASS"),
		SecureCookies:              issuer.Scheme == "https" || strings.EqualFold(os.Getenv("KYIDENTITY_SECURE_COOKIES"), "true"),
		SessionTTL:                 sessionTTL,
		AuditRetention:             auditRetention,
		SessionIdleTTL:             sessionIdleTTL,
		AllowPrivateCallbacks:      strings.EqualFold(os.Getenv("KYIDENTITY_ALLOW_PRIVATE_CALLBACKS"), "true"),
		PushRelayURL:               pushRelayURL,
		PushRelayKey:               strings.TrimSpace(os.Getenv("PUSH_RELAY_KEY")),
		APNSRelayURL:               apnsRelayURL,
		APNSRelayKey:               strings.TrimSpace(os.Getenv("APNS_RELAY_KEY")),
		FCMServiceAccount:          fcmAccount,
		UbuntuPushURL:              ubuntuPushURL,
		UbuntuPushAppID:            ubuntuPushAppID,
		AppName:                    getEnv("KYIDENTITY_APP_NAME", DefaultAppName),
		BackupDepositInterval:      depositInterval,
		BackupDir:                  backupDir,
		BackupKeep:                 backupKeep,
		RecoveryKeyID:              recoveryKeyID,
		BackupAllowPrivateRecovery: strings.EqualFold(os.Getenv("KYIDENTITY_BACKUP_ALLOW_PRIVATE_RECOVERY"), "true"),
		AttestationExtraRoots:      attestationExtraRoots,
		AttestationStatusURL:       attestationStatusURL,
		KyAuthCertSHA256:           kyAuthCertSHA256,
		AppAttestAppIDs:            appAttestAppIDs,
		AppAttestAllowDevelopment:  appAttestAllowDevelopment,
		Tenancy:                    tenancy,
		PoWEnabled:                 powEnabled,
		PoWBase:                    powBase,
		PoWCeiling:                 powCeiling,
		PoWBusy:                    powBusy,
		PoWSpray:                   powSpray,
		LegacyMode:                 legacyMode,
		LegacyUntil:                legacyUntil,
		PlatformListen:             platformListen,
		PlatformEventsURL:          platformEventsURL,
		SignupURL:                  signupURL,
		PlatformPortalClientID:     platformPortalClient,
		TerminationGrantsEnabled:   terminationGrantsEnabled,
		EraseEarlierDeletions:      eraseEarlierDeletions,
		OrgOfficeNetworks:          orgOfficeNetworks,
		OfficeEdgeCIDRs:            officeEdge,
		HostedSMTP:                 hostedSMTP,
		HostedDKIM:                 hostedDKIM,
		Email:                      email,
		PurgeKeys:                  purgeKeys,
		SMSSender:                  smsSender,
		RecoveryTextsPerDay:        recoveryTexts,
		ActivationSink:             activationSink,
		Verify:                     verify,
		DomainResolver:             domainResolver,
		DKIMSuffix:                 dkimSuffix,
		EULAVersion:                eulaVersion,
		PrivacyVersion:             privacyVersion,
		MailCells:                  mailCells,
	}, nil
}

func loadTerminationGrantsEnabled(tenancy, platformListen, platformPortalClient string) (bool, error) {
	enabled, err := loadBool("KYIDENTITY_TERMINATION_GRANTS_ENABLED")
	if err != nil {
		return false, err
	}
	if enabled && (tenancy != "multi" || platformListen == "" || platformPortalClient == "") {
		return false, errors.New("KYIDENTITY_TERMINATION_GRANTS_ENABLED requires multi-tenant mode, KYIDENTITY_PLATFORM_LISTEN and KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID")
	}
	return enabled, nil
}

// loadOfficeNetworks reads KYIDENTITY_ORG_OFFICE_NETWORKS (on or off; true and false are
// accepted too) and KYIDENTITY_OFFICE_EDGE_CIDRS. Both are multi-tenant only.
func loadOfficeNetworks(tenancy string) (bool, string, error) {
	var on bool
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("KYIDENTITY_ORG_OFFICE_NETWORKS"))); v {
	case "", "off", "false":
	case "on", "true":
		on = true
	default:
		return false, "", fmt.Errorf("KYIDENTITY_ORG_OFFICE_NETWORKS: %q is not on or off", v)
	}
	raw := strings.TrimSpace(os.Getenv("KYIDENTITY_OFFICE_EDGE_CIDRS"))
	if (on || raw != "") && tenancy != "multi" {
		return false, "", errors.New("KYIDENTITY_ORG_OFFICE_NETWORKS and KYIDENTITY_OFFICE_EDGE_CIDRS are for multi-tenant mode only")
	}
	if raw == "" {
		return on, "", nil
	}
	edge, err := netallow.Parse(raw)
	if err != nil {
		return false, "", fmt.Errorf("KYIDENTITY_OFFICE_EDGE_CIDRS: %w", err)
	}
	return on, edge.String(), nil
}

// LoadDatabaseURL reads KYIDENTITY_DATABASE_URL, or the file KYIDENTITY_DATABASE_URL_FILE
// names; "" means SQLite. The URL carries a password, so no error here repeats it.
func LoadDatabaseURL() (string, error) { return DatabaseURLFrom("KYIDENTITY_DATABASE_URL") }

// DatabaseURLFrom is LoadDatabaseURL for the variable name and its _FILE form.
func DatabaseURLFrom(name string) (string, error) {
	raw, file := strings.TrimSpace(os.Getenv(name)), strings.TrimSpace(os.Getenv(name+"_FILE"))
	if raw != "" && file != "" {
		return "", fmt.Errorf("%s and %s_FILE are both set; keep one", name, name)
	}
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		if raw = strings.TrimSpace(string(data)); raw == "" {
			return "", fmt.Errorf("%s_FILE: the file is empty", name)
		}
	}
	if raw == "" {
		return "", nil
	}
	if u, err := url.Parse(raw); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("%s must be a postgres:// URL", name)
	}
	return raw, nil
}

func loadAppAttest() ([]string, bool, error) {
	// Unset keeps the default; set but empty turns grading off.
	ids := DefaultAppAttestAppIDs
	if v, ok := os.LookupEnv("KYIDENTITY_APPATTEST_APP_IDS"); ok {
		ids = nil
		if v = strings.TrimSpace(v); v != "" {
			for _, id := range strings.Split(v, ",") {
				id = strings.TrimSpace(id)
				if len(id) > 255 || !appIDRE.MatchString(id) {
					return nil, false, fmt.Errorf("KYIDENTITY_APPATTEST_APP_IDS: %q is not <TeamID>.<bundleID>", id)
				}
				ids = append(ids, id)
			}
		}
	}
	var dev bool
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("KYIDENTITY_APPATTEST_ALLOW_DEVELOPMENT"))); v {
	case "", "false":
	case "true":
		dev = true
	default:
		return nil, false, fmt.Errorf("KYIDENTITY_APPATTEST_ALLOW_DEVELOPMENT: %q is not true or false", v)
	}
	return ids, dev, nil
}

func rejectLegacyEnvironment() error {
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "KYSIGNON_") && strings.TrimSpace(strings.TrimPrefix(entry, name+"=")) != "" {
			return fmt.Errorf("legacy environment variable %s is set; use %s instead", name, "KYIDENTITY_"+strings.TrimPrefix(name, "KYSIGNON_"))
		}
	}
	return nil
}

func databasePath(dataDir string) string {
	if path := strings.TrimSpace(os.Getenv("KYIDENTITY_DB_PATH")); path != "" {
		return path
	}
	// Prefer an existing legacy database during an in-place upgrade; fresh installs and
	// restored capsules use the current filename.
	current := filepath.Join(dataDir, "kyidentity.db")
	legacy := filepath.Join(dataDir, "kysignon.db")
	if _, err := os.Stat(current); os.IsNotExist(err) {
		if _, legacyErr := os.Stat(legacy); legacyErr == nil {
			return legacy
		}
	}
	return current
}

// loadDepositInterval reads KYIDENTITY_BACKUP_DEPOSIT_INTERVAL: a Go duration, default 24h,
// "0" disables, anything else below the minimum or negative fails startup.
func loadDepositInterval() (time.Duration, error) {
	const name = "KYIDENTITY_BACKUP_DEPOSIT_INTERVAL"
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s must be a non-negative Go duration (for example 24h; 0 disables)", name)
	}
	if d != 0 && d < MinBackupDepositInterval {
		return 0, fmt.Errorf("%s %s is below the %s minimum (0 disables)", name, d, MinBackupDepositInterval)
	}
	return d, nil
}

// loadBackupDir reads KYIDENTITY_BACKUP_DIR (absolute path, off when empty) and
// KYIDENTITY_BACKUP_KEEP (default 7, at least 1).
func loadBackupDir() (string, int, error) {
	dir := strings.TrimSpace(os.Getenv("KYIDENTITY_BACKUP_DIR"))
	if dir != "" {
		if !filepath.IsAbs(dir) {
			return "", 0, fmt.Errorf("KYIDENTITY_BACKUP_DIR must be an absolute path, got %q", dir)
		}
		dir = filepath.Clean(dir)
	}
	keep := DefaultBackupKeep
	if raw := strings.TrimSpace(os.Getenv("KYIDENTITY_BACKUP_KEEP")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return "", 0, fmt.Errorf("KYIDENTITY_BACKUP_KEEP must be a positive integer, got %q", raw)
		}
		keep = n
	}
	return dir, keep, nil
}

// loadRelayURL keeps defaultURL when name is unset; set but empty turns the relay off.
func loadRelayURL(name, defaultURL string) (string, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return defaultURL, nil
	}
	raw := strings.TrimRight(strings.TrimSpace(v), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" {
		return "", fmt.Errorf("%s must be an https URL", name)
	}
	return raw, nil
}

func loadPositiveDuration(name string, defaultValue time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return defaultValue, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive Go duration (for example 24h or 30m)", name)
	}
	return value, nil
}

func issuerIsLocal(u *url.URL) bool {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// loadBool reads a true/false variable; unset or empty is false, anything else is an error.
func loadBool(name string) (bool, error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv(name))); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s: %q is not true or false", name, v)
	}
}

// loadKey reads a 32-byte key: hex in envName, a file named by envName_FILE (a mounted
// Secret; 32 raw bytes or 64 hex characters), or the file at path, which is generated on
// first start only when generate is set. Every source is strict; there is no shortening,
// padding, or silent regeneration.
func loadKey(envName, path string, generate bool) ([]byte, error) {
	raw, file := os.Getenv(envName), strings.TrimSpace(os.Getenv(envName+"_FILE"))
	if raw != "" && file != "" {
		return nil, fmt.Errorf("%s and %s_FILE are both set; keep one", envName, envName)
	}
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("%s_FILE: %w", envName, err)
		}
		if len(data) == KeyLength {
			return data, nil
		}
		raw = string(data)
	}
	if raw != "" {
		key, err := hex.DecodeString(strings.TrimSpace(raw))
		if err != nil || len(key) != KeyLength {
			return nil, fmt.Errorf(
				"%s must be exactly %d hex characters (%d bytes); generate one with: openssl rand -hex %d",
				envName, KeyLength*2, KeyLength, KeyLength)
		}
		return key, nil
	}
	if !generate {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return nil, fmt.Errorf("KYIDENTITY_REPLICATED is set and there is no key at %s; every replica must load the same key, so none is generated: set %s_FILE to a mounted Secret", path, envName)
		}
	}
	return loadOrGenerateKeyFile(path)
}

func loadOrGenerateKeyFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(data) != KeyLength {
			return nil, fmt.Errorf(
				"key file %s holds %d bytes, expected %d; refusing to overwrite it, "+
					"since data encrypted under the original key would become unrecoverable",
				path, len(data), KeyLength)
		}
		return data, nil
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("failed to read key file %s: %w", path, err)
	}

	key := make([]byte, KeyLength)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("random source failed while generating %s: %w", path, err)
	}
	if err := crypto.CreateKeyFile(path, key); errors.Is(err, os.ErrExist) {
		return loadOrGenerateKeyFile(path) // a concurrent first start won; use its key
	} else if err != nil {
		return nil, fmt.Errorf("failed to persist generated key to %s: %w", path, err)
	}
	return key, nil
}

// DefaultForwardedHeader is the forwarding contract assumed when the operator names none.
const DefaultForwardedHeader = "X-Forwarded-For"

// loadForwardedHeader picks the one header a trusted proxy is believed on. Behind
// Cloudflare set KYIDENTITY_FORWARDED_HEADER=CF-Connecting-IP; behind most other proxies the
// default is correct.
func loadForwardedHeader() (string, error) {
	raw := strings.TrimSpace(os.Getenv("KYIDENTITY_FORWARDED_HEADER"))
	if raw == "" {
		return DefaultForwardedHeader, nil
	}
	// A header name with spaces or separators is a typo, and a typo here silently attributes
	// every request to the proxy instead of the client.
	if strings.ContainsAny(raw, " \t:,;\r\n") {
		return "", fmt.Errorf("KYIDENTITY_FORWARDED_HEADER %q is not a valid header name", raw)
	}
	return http.CanonicalHeaderKey(raw), nil
}

// loadTrustedProxies parses TRUSTED_PROXY_CIDRS. It defaults to empty: forwarding headers
// are only believed from peers an operator has explicitly named. Bare IPs are accepted
// and treated as single-host ranges.
func loadTrustedProxies() ([]string, error) {
	raw := os.Getenv("TRUSTED_PROXY_CIDRS")
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	var cidrs []string
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("TRUSTED_PROXY_CIDRS entry %q is not a valid IP or CIDR", entry)
			}
			if ip.To4() != nil {
				entry += "/32"
			} else {
				entry += "/128"
			}
		}
		if _, _, err := net.ParseCIDR(entry); err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXY_CIDRS entry %q is not a valid CIDR: %w", entry, err)
		}
		cidrs = append(cidrs, entry)
	}
	return cidrs, nil
}

// loadLegacyPasswords reads the legacy upgrade mode and deadline. A hosted build has no
// window: "upgrade" and a deadline are refused there, and the mode is "reset".
func loadLegacyPasswords() (mode, until string, err error) {
	mode = strings.ToLower(strings.TrimSpace(os.Getenv("KYIDENTITY_LEGACY_PASSWORDS")))
	until = strings.TrimSpace(os.Getenv("KYIDENTITY_LEGACY_PASSWORD_UNTIL"))
	switch {
	case mode == "" && HostedBuild:
		mode = "reset"
	case mode == "":
		mode = "upgrade"
	case mode != "upgrade" && mode != "reset":
		return "", "", fmt.Errorf("KYIDENTITY_LEGACY_PASSWORDS must be upgrade or reset, not %q", mode)
	}
	if HostedBuild && mode != "reset" {
		return "", "", errors.New("this is a hosted build: KYIDENTITY_LEGACY_PASSWORDS can only be reset")
	}
	if until != "" {
		if mode == "reset" {
			return "", "", errors.New("KYIDENTITY_LEGACY_PASSWORD_UNTIL is only for KYIDENTITY_LEGACY_PASSWORDS=upgrade")
		}
		if _, err := time.Parse(time.DateOnly, until); err != nil {
			return "", "", fmt.Errorf("KYIDENTITY_LEGACY_PASSWORD_UNTIL must be a date, YYYY-MM-DD: %w", err)
		}
	}
	return mode, until, nil
}

// LegacyWindow is the upgrade window's end for an install that first keyed its hashes at
// since, or the zero time when there is none (reset mode). A deadline outside 30 to 180 days
// after since refuses startup rather than being clamped.
func (c *Config) LegacyWindow(since time.Time) (time.Time, error) {
	if c.LegacyMode != "upgrade" {
		return time.Time{}, nil
	}
	if c.LegacyUntil == "" {
		return since.Add(90 * 24 * time.Hour), nil
	}
	since = since.UTC().Truncate(24 * time.Hour) // whole days: the deadline is a date
	until, err := time.Parse(time.DateOnly, c.LegacyUntil)
	if err != nil {
		return time.Time{}, err
	}
	if until.Before(since.Add(30*24*time.Hour)) || until.After(since.Add(180*24*time.Hour)) {
		return time.Time{}, fmt.Errorf("KYIDENTITY_LEGACY_PASSWORD_UNTIL %s must lie 30 to 180 days after the upgrade on %s", c.LegacyUntil, since.Format(time.DateOnly))
	}
	return until, nil
}

// loadPoW reads the proof-of-work settings: on by default, base <= ceiling <= maxPoWCeiling,
// base <= busy <= maxPoWCeiling, and a spray threshold of 5 to 100000 names.
func loadPoW() (enabled bool, base, ceiling, busy, spray int, err error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("KYIDENTITY_POW"))); v {
	case "", "on":
		enabled = true
	case "off":
	default:
		return false, 0, 0, 0, 0, fmt.Errorf("KYIDENTITY_POW must be on or off, not %q", v)
	}
	base, ceiling, busy, spray = DefaultPoWBase, DefaultPoWCeiling, DefaultPoWBusy, DefaultPoWSpray
	for _, v := range []struct {
		name string
		dst  *int
	}{{"KYIDENTITY_POW_BASE", &base}, {"KYIDENTITY_POW_CEILING", &ceiling}, {"KYIDENTITY_POW_BUSY", &busy}, {"KYIDENTITY_POW_SPRAY", &spray}} {
		if s := strings.TrimSpace(os.Getenv(v.name)); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 {
				return false, 0, 0, 0, 0, fmt.Errorf("%s must be a positive whole number", v.name)
			}
			*v.dst = n
		}
	}
	if base > ceiling || ceiling > maxPoWCeiling {
		return false, 0, 0, 0, 0, fmt.Errorf("KYIDENTITY_POW_BASE must not exceed KYIDENTITY_POW_CEILING, which must not exceed %d", maxPoWCeiling)
	}
	if busy < base || busy > maxPoWCeiling {
		return false, 0, 0, 0, 0, fmt.Errorf("KYIDENTITY_POW_BUSY must be from KYIDENTITY_POW_BASE to %d", maxPoWCeiling)
	}
	if spray < 5 || spray > 100_000 {
		return false, 0, 0, 0, 0, fmt.Errorf("KYIDENTITY_POW_SPRAY must be from 5 to 100000")
	}
	return enabled, base, ceiling, busy, spray, nil
}

// loadSMSSender reads KYIDENTITY_SMS_SENDER. The sink never runs in the hosted build or
// for a real issuer: it would hand every code to whoever reads the test endpoint.
func loadSMSSender(issuer *url.URL) (string, error) {
	switch v := os.Getenv("KYIDENTITY_SMS_SENDER"); v {
	case "":
		return "", nil
	case "sink":
		if HostedBuild || !strings.HasSuffix(strings.ToLower(issuer.Hostname()), ".test") {
			return "", errors.New("KYIDENTITY_SMS_SENDER=sink is for test builds with a .test issuer only")
		}
		return v, nil
	case "twilio":
		return v, nil
	case "aws":
		return "", errors.New("KYIDENTITY_SMS_SENDER=aws is not available: use the qualified Verify configuration")
	default:
		return "", errors.New(`KYIDENTITY_SMS_SENDER must be empty, "sink" or "twilio"`)
	}
}

// RecoveryTextsEnv sets the daily limit of recovery texts and calls (owner decision,
// 23 Dec 2026: 500). A start above MaxRecoveryTextsPerDay is refused, so that a slip in the
// setting can't open the provider's bill.
const (
	RecoveryTextsEnv           = "KYIDENTITY_RECOVERY_TEXTS_PER_DAY"
	DefaultRecoveryTextsPerDay = 500
	// DefaultRecoveryCountryPerDay is the part of them one country but the US gets, unless
	// the Verify file names another.
	DefaultRecoveryCountryPerDay = sms.DefaultCountryPerDay
	MaxRecoveryTextsPerDay       = 2000
)

func loadRecoveryTexts() (int, error) {
	raw := strings.TrimSpace(os.Getenv(RecoveryTextsEnv))
	if raw == "" {
		return DefaultRecoveryTextsPerDay, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxRecoveryTextsPerDay {
		return 0, fmt.Errorf("%s must be a whole number from 1 to %d", RecoveryTextsEnv, MaxRecoveryTextsPerDay)
	}
	return n, nil
}

// DKIMSuffixEnv sets the zone below which customers' DKIM CNAMEs point, so that staging has
// one of its own and never names a record in production's.
const (
	DKIMSuffixEnv     = "KYIDENTITY_DKIM_SUFFIX"
	DefaultDKIMSuffix = "dkim.krotrimail.com"
	// maxDKIMSuffix leaves room for "k1.", a label of 52 characters and its dot in a name of 253.
	maxDKIMSuffix = 253 - 3 - 52 - 1
)

var dkimSuffixRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func loadDKIMSuffix(tenancy string) (string, error) {
	raw := strings.TrimSpace(os.Getenv(DKIMSuffixEnv))
	switch {
	case raw == "":
		return DefaultDKIMSuffix, nil
	case tenancy != "multi":
		return "", errors.New(DKIMSuffixEnv + " is for multi-tenant mode only")
	case len(raw) > maxDKIMSuffix || !dkimSuffixRE.MatchString(raw):
		return "", fmt.Errorf("%s must be a lowercase DNS name of at most %d characters, without a dot at either end", DKIMSuffixEnv, maxDKIMSuffix)
	}
	return raw, nil
}

// ActivationSinkEnv switches the activation-link sink on, with ActivationSinkValue.
const (
	ActivationSinkEnv   = "KYIDENTITY_ACTIVATION_SINK"
	ActivationSinkValue = "test-recipients"
	stagingIssuerHost   = "id.staging.krotri.app"
)

// loadActivationSink reads KYIDENTITY_ACTIVATION_SINK. It starts only for the hosted
// build at exactly the staging issuer, or the end-to-end build at a .test issuer; every
// other build or issuer, production included, refuses to start.
func loadActivationSink(issuer *url.URL, hosted, multiTenant bool) (bool, error) {
	v := os.Getenv(ActivationSinkEnv)
	if v == "" {
		return false, nil
	}
	if v != ActivationSinkValue {
		return false, errors.New(ActivationSinkEnv + ` must be empty or "` + ActivationSinkValue + `"`)
	}
	host := strings.ToLower(issuer.Hostname())
	switch {
	case hosted && host == stagingIssuerHost && hostedIssuer(issuer):
		return true, nil
	case !hosted && multiTenant && strings.HasSuffix(host, ".test"):
		return true, nil
	}
	return false, errors.New(ActivationSinkEnv + " is for the staging cell (hosted build, " + stagingIssuerHost + ") and .test end-to-end builds only")
}
