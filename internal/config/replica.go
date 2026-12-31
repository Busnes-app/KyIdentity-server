package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// ReplicaConfigSetting is the system_settings row holding the shared-configuration
// fingerprint of PostgreSQL replicas. No API returns it, no log prints it, and a restore
// deletes it: each environment records its own on first start.
const ReplicaConfigSetting = "replica_config_fingerprint"

// EncryptionKeyField names the encryption key's check value. Every other value is keyed by a
// subkey of that key, so a different key is reported alone.
const EncryptionKeyField = "KYIDENTITY_ENCRYPTION_KEY"

// ReplicaKeys are the public halves of the key files every replica must hold the same:
// the RSA signing key (SPKI DER), optional ML-DSA-65 signing key (raw FIPS 204 bytes), and
// the VAPID key (uncompressed point). Paths differ per host; the keys may not.
type ReplicaKeys struct {
	RSAPublic, MLDSAPublic, VAPIDPublic []byte
}

// replicaShared names, by Config field, every setting all replicas must agree on and the
// variable a refusal reports. replicaPerHost is every field that may differ between hosts.
// TestEveryConfigFieldIsClassified holds the two lists to the struct in both directions.
var replicaShared = map[string]string{
	"IssuerURL":                  "KYIDENTITY_ISSUER_URL",
	"SecretKey":                  "KYIDENTITY_SECRET_KEY",
	"EncryptionKey":              EncryptionKeyField,
	"Replicated":                 "KYIDENTITY_REPLICATED",
	"SecureCookies":              "KYIDENTITY_SECURE_COOKIES",
	"SessionTTL":                 "KYIDENTITY_SESSION_TTL",
	"SessionIdleTTL":             "KYIDENTITY_SESSION_IDLE_TTL",
	"AuditRetention":             "KYIDENTITY_AUDIT_RETENTION",
	"RateLimitExemptCIDRs":       "RATE_LIMIT_EXEMPT_CIDRS",
	"AllowPrivateCallbacks":      "KYIDENTITY_ALLOW_PRIVATE_CALLBACKS",
	"PushRelayURL":               "PUSH_RELAY_URL",
	"PushRelayKey":               "PUSH_RELAY_KEY",
	"APNSRelayURL":               "APNS_RELAY_URL",
	"APNSRelayKey":               "APNS_RELAY_KEY",
	"FCMServiceAccount":          FCMServiceAccountFileEnv,
	"UbuntuPushURL":              "KYIDENTITY_UBUNTU_PUSH_URL",
	"UbuntuPushAppID":            "KYIDENTITY_UBUNTU_PUSH_APPID",
	"AppName":                    "KYIDENTITY_APP_NAME",
	"BackupDepositInterval":      "KYIDENTITY_BACKUP_DEPOSIT_INTERVAL",
	"BackupAllowPrivateRecovery": "KYIDENTITY_BACKUP_ALLOW_PRIVATE_RECOVERY",
	"AttestationStatusURL":       "KYIDENTITY_ATTESTATION_STATUS_URL",
	"AttestationExtraRoots":      "KYIDENTITY_ATTESTATION_EXTRA_ROOTS",
	"KyAuthCertSHA256":           "KYIDENTITY_KYAUTH_CERT_SHA256",
	"AppAttestAppIDs":            "KYIDENTITY_APPATTEST_APP_IDS",
	"AppAttestAllowDevelopment":  "KYIDENTITY_APPATTEST_ALLOW_DEVELOPMENT",
	"Tenancy":                    "KYIDENTITY_TENANCY",
	"PoWEnabled":                 "KYIDENTITY_POW",
	"PoWBase":                    "KYIDENTITY_POW_BASE",
	"PoWCeiling":                 "KYIDENTITY_POW_CEILING",
	"PoWBusy":                    "KYIDENTITY_POW_BUSY",
	"PoWSpray":                   "KYIDENTITY_POW_SPRAY",
	"LegacyMode":                 "KYIDENTITY_LEGACY_PASSWORDS",
	"LegacyUntil":                "KYIDENTITY_LEGACY_PASSWORD_UNTIL",
}

// Proxy trust, PlatformEventsURL, SignupURL, TerminationGrantsEnabled, OrgOfficeNetworks, OfficeEdgeCIDRs, HostedSMTP, HostedDKIM, DKIMSuffix, MailCells, SMSSender, RecoveryTextsPerDay, Verify, Email and PurgeKeys (its public halves) are compared only in multi-tenant mode.
// EULAVersion and PrivacyVersion are per host so that a new date rolls out without stopping every
// server. Meanwhile a page that got its versions from another server is only asked again.
// RSAKeyPath, MLDSAKeyPath and VAPIDKeyPath are paths, so per host; the keys they name are
// compared as RSAPublicKeyField, MLDSAPublicKeyField and VAPIDPublicKeyField. RecoveryKeyID
// stays per host so the documented rolling recovery-key replacement keeps working. RPID and
// Origin derive from the issuer.
var replicaPerHost = []string{
	"Port", "ListenHost", "RPID", "Origin", "DBPath", "DatabaseURL", "PostgresPools", "MaxInflightRequests", "DataDir",
	"RSAKeyPath", "MLDSAKeyPath", "VAPIDKeyPath", "VAPIDKeyMounted", "TrustedProxyCIDRs", "ForwardedHeader",
	"BootstrapUser", "BootstrapPass", "BackupDir", "BackupKeep", "RecoveryKeyID", "PlatformListen", "PlatformEventsURL", "SignupURL",
	"PlatformPortalClientID", "EraseEarlierDeletions", "TerminationGrantsEnabled", "OrgOfficeNetworks", "OfficeEdgeCIDRs", "HostedSMTP", "HostedDKIM", "DomainResolver", "DKIMSuffix", "EULAVersion", "PrivacyVersion", "MailCells", "SMSSender", "RecoveryTextsPerDay", "ActivationSink", "Verify", "Email", "PurgeKeys",
}

// The key files' public halves, reported under the variables that name the files.
const (
	RSAPublicKeyField   = "KYIDENTITY_RSA_KEY_PATH"
	MLDSAPublicKeyField = "KYIDENTITY_MLDSA_KEY_PATH"
	VAPIDPublicKeyField = "KYIDENTITY_VAPID_KEY_PATH"
)

// sharedValues is every shared field's canonical value under the name a refusal shows. The
// encryption key is absent: ReplicaFingerprint gives it a check value of its own.
func sharedValues(c *Config, k ReplicaKeys) ([][2]string, error) {
	b := strconv.FormatBool
	roots := ""
	if c.AttestationExtraRoots != "" {
		pem, err := os.ReadFile(c.AttestationExtraRoots)
		if err != nil {
			return nil, fmt.Errorf("KYIDENTITY_ATTESTATION_EXTRA_ROOTS: %w", err)
		}
		sum := sha256.Sum256(pem)
		roots = hex.EncodeToString(sum[:])
	}
	rsaSum := sha256.Sum256(k.RSAPublic)
	mldsaFP := ""
	if len(k.MLDSAPublic) > 0 {
		mldsaSum := sha256.Sum256(k.MLDSAPublic)
		mldsaFP = hex.EncodeToString(mldsaSum[:])
	}
	f := replicaShared
	values := [][2]string{
		{f["IssuerURL"], c.IssuerURL},
		{f["SecretKey"], hex.EncodeToString(c.SecretKey)},
		{RSAPublicKeyField, hex.EncodeToString(rsaSum[:])},
		{MLDSAPublicKeyField, mldsaFP},
		{VAPIDPublicKeyField, hex.EncodeToString(k.VAPIDPublic)},
		{f["Replicated"], b(c.Replicated)},
		{f["SecureCookies"], b(c.SecureCookies)},
		{f["SessionTTL"], c.SessionTTL.String()},
		{f["SessionIdleTTL"], c.SessionIdleTTL.String()},
		{f["AuditRetention"], c.AuditRetention.String()},
		{f["RateLimitExemptCIDRs"], c.RateLimitExemptCIDRs},
		{f["AllowPrivateCallbacks"], b(c.AllowPrivateCallbacks)},
		{f["PushRelayURL"], c.PushRelayURL},
		{f["PushRelayKey"], c.PushRelayKey},
		{f["APNSRelayURL"], c.APNSRelayURL},
		{f["APNSRelayKey"], c.APNSRelayKey},
		{f["FCMServiceAccount"], c.FCMServiceAccount},
		{f["UbuntuPushURL"], c.UbuntuPushURL},
		{f["UbuntuPushAppID"], c.UbuntuPushAppID},
		{f["AppName"], c.AppName},
		{f["BackupDepositInterval"], c.BackupDepositInterval.String()},
		{f["BackupAllowPrivateRecovery"], b(c.BackupAllowPrivateRecovery)},
		{f["AttestationStatusURL"], c.AttestationStatusURL},
		{f["AttestationExtraRoots"], roots},
		{f["KyAuthCertSHA256"], strings.Join(c.KyAuthCertSHA256, ",")},
		{f["AppAttestAppIDs"], strings.Join(c.AppAttestAppIDs, ",")},
		{f["AppAttestAllowDevelopment"], b(c.AppAttestAllowDevelopment)},
		{f["Tenancy"], c.Tenancy},
		{f["PoWEnabled"], b(c.PoWEnabled)},
		{f["PoWBase"], strconv.Itoa(c.PoWBase)},
		{f["PoWCeiling"], strconv.Itoa(c.PoWCeiling)},
		{f["PoWBusy"], strconv.Itoa(c.PoWBusy)},
		{f["PoWSpray"], strconv.Itoa(c.PoWSpray)},
		{f["LegacyMode"], c.LegacyMode},
		{f["LegacyUntil"], c.LegacyUntil},
	}
	if c.Tenancy == "multi" {
		// Replicas that disagree on proxy trust key one client's lockouts differently, and
		// two events URLs split billing's feed.
		values = append(values,
			[2]string{"TRUSTED_PROXY_CIDRS", strings.Join(slices.Sorted(slices.Values(c.TrustedProxyCIDRs)), ",")},
			[2]string{"KYIDENTITY_FORWARDED_HEADER", c.ForwardedHeader},
			[2]string{"KYIDENTITY_PLATFORM_EVENTS_URL", c.PlatformEventsURL},
			[2]string{"KYIDENTITY_SIGNUP_URL", c.SignupURL},
			[2]string{"KYIDENTITY_TERMINATION_GRANTS_ENABLED", b(c.TerminationGrantsEnabled)},
			[2]string{"KYIDENTITY_ORG_OFFICE_NETWORKS", b(c.OrgOfficeNetworks)},
			[2]string{"KYIDENTITY_OFFICE_EDGE_CIDRS", c.OfficeEdgeCIDRs},
			[2]string{HostedSMTPFileEnv, c.HostedSMTP},
			[2]string{DKIMSuffixEnv, c.DKIMSuffix},
			[2]string{MailCellsEnv, c.MailCells},
			[2]string{"KYIDENTITY_SMS_SENDER", c.SMSSender},
			[2]string{RecoveryTextsEnv, strconv.Itoa(c.RecoveryTextsPerDay)})
		verify := ""
		if c.Verify != nil {
			verify = c.Verify.FingerprintValue()
		}
		values = append(values, [2]string{"KYIDENTITY_VERIFY_FILE", verify})
		email, smtp, dkim := "", "", ""
		if c.Email != nil {
			email = c.Email.KeySID + "|" + c.Email.secret + "|" + c.Email.From
			smtp, dkim = c.Email.fallbackSMTP, c.Email.fallbackDKIM
		}
		values = append(values, [2]string{EmailKeySIDFileEnv, email}, [2]string{EmailFallbackSMTPFileEnv, smtp}, [2]string{EmailFallbackDKIMFileEnv, dkim})
		// Only when set, so that an install without it keeps the fingerprint it has.
		if c.HostedDKIM != "" {
			values = append(values, [2]string{HostedSMTPDKIMFileEnv, c.HostedDKIM})
		}
		purge := ""
		for _, k := range c.PurgeKeys.Public() {
			purge += k.Line() + "\n"
		}
		values = append(values, [2]string{PurgeKeysFileEnv, purge})
	}
	return values, nil
}

// ReplicaFingerprint maps each shared field to HMAC-SHA256 under a subkey of the encryption
// key over its name and value, so a database reader cannot test guesses for an issuer, a
// network list or a relay URL. The encryption key itself is a check value keyed by itself.
func ReplicaFingerprint(c *Config, k ReplicaKeys) (map[string]string, error) {
	values, err := sharedValues(c, k)
	if err != nil {
		return nil, err
	}
	check := hmac.New(sha256.New, c.EncryptionKey)
	check.Write([]byte("kyidentity:replica-config:encryption-key-check"))
	out := map[string]string{EncryptionKeyField: hex.EncodeToString(check.Sum(nil))}
	sub := crypto.DeriveKey(c.EncryptionKey, "kyidentity:replica-config")
	for _, f := range values {
		m := hmac.New(sha256.New, sub)
		m.Write([]byte(f[0] + "\x00" + f[1]))
		out[f[0]] = hex.EncodeToString(m.Sum(nil))
	}
	return out, nil
}

// DiffFingerprint names the fields whose values differ, sorted, never the values. A
// different encryption key is reported alone, since every other value is keyed by it. A
// name only one side has is no difference: an upgrade that adds a field records it.
func DiffFingerprint(stored, current map[string]string) []string {
	if !hmac.Equal([]byte(stored[EncryptionKeyField]), []byte(current[EncryptionKeyField])) {
		return []string{EncryptionKeyField}
	}
	var diff []string
	for name, v := range current {
		if old, ok := stored[name]; ok && !hmac.Equal([]byte(old), []byte(v)) {
			diff = append(diff, name)
		}
	}
	slices.Sort(diff)
	return diff
}
