package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Schema versions. Version 1 is the schema migrateLegacy produces; it is recorded the
// first time this code starts on a database, fresh or from any earlier release. Every
// later change is one entry in migrations, applied once, in order, in its own
// transaction together with its schema_migrations row. Append only: never edit, reorder
// or remove an entry that has shipped.
type migration struct {
	version int
	name    string
	up      func(tx *sql.Tx) error
	// pgUp, when set, replaces up on Postgres; leave it nil when up's SQL runs on both.
	pgUp func(tx *sql.Tx) error
}

var migrations = []migration{
	{version: 2, name: "forward_auth", up: migrateForwardAuth, pgUp: migrateForwardAuthPostgres},
	{version: 3, name: "hr_provisioning", up: migrateHR, pgUp: migrateHRPostgres},
	{version: 4, name: "suite_groups", up: migrateSuiteGroups, pgUp: migrateSuiteGroupsPostgres},
	{version: 5, name: "pairing_proof_key", up: migratePairingProofKey, pgUp: migratePairingProofKeyPostgres},
	{version: 6, name: "workstation_login", up: migrateWorkstationLogin, pgUp: migrateWorkstationLoginPostgres},
	{version: 7, name: "tenancy", up: migrateTenancy, pgUp: migrateTenancyPostgres},
	{version: 8, name: "active_directory", up: migrateAD, pgUp: migrateADPostgres},
	{version: 9, name: "staff_org", up: migrateStaffOrg, pgUp: migrateStaffOrgPostgres},
	{version: 10, name: "org_id_required", up: migrateOrgIDRequired, pgUp: migrateOrgIDRequiredPostgres},
	{version: 11, name: "workstation_password", up: migrateWorkstationPassword, pgUp: migrateWorkstationPasswordPostgres},
	{version: 12, name: "mailbox_address", up: migrateMailboxAddress, pgUp: migrateMailboxAddressPostgres},
	{version: 13, name: "erasure", up: migrateErasure, pgUp: migrateErasurePostgres},
	{version: 14, name: "export_only", up: migrateExportOnly, pgUp: migrateExportOnlyPostgres},
	{version: 15, name: "org_home_region", up: migrateHomeRegion, pgUp: migrateHomeRegionPostgres},
	{version: 16, name: "customer_kind", up: migrateCustomerKind, pgUp: migrateCustomerKindPostgres},
	{version: 17, name: "org_storage", up: migrateOrgStorage, pgUp: migrateOrgStoragePostgres},
	{version: 18, name: "keyring", up: migrateKeyring, pgUp: migrateKeyringPostgres},
	{version: 19, name: "keyring_xwing", up: migrateKeyringXwing, pgUp: migrateKeyringXwingPostgres},
	{version: 20, name: "org_enrollment_restore", up: migrateOrgEnrollment, pgUp: migrateOrgEnrollmentPostgres},
	{version: 21, name: "oauth_client_signing_alg", up: migrateOAuthClientSigningAlg, pgUp: migrateOAuthClientSigningAlgPostgres},
	{version: 22, name: "suite_group_revisions", up: migrateSuiteGroupRevisions, pgUp: migrateSuiteGroupRevisionsPostgres},
	{version: 23, name: "mfa_reset_requests", up: migrateMFAResetRequests, pgUp: migrateMFAResetRequestsPostgres},
	{version: 24, name: "termination_grants", up: migrateTerminationGrants, pgUp: migrateTerminationGrantsPostgres},
	{version: 25, name: "hosted_passkey", up: migrateHostedPasskey, pgUp: migrateHostedPasskeyPostgres},
	{version: 26, name: "reserved_names", up: migrateReservedNames, pgUp: migrateReservedNamesPostgres},
	{version: 27, name: "pow_spent", up: migratePoWSpent},
	{version: 28, name: "login_spray", up: migrateLoginSpray},
	{version: 29, name: "guided_onboarding", up: migrateGuidedOnboarding, pgUp: migrateGuidedOnboardingPostgres},
	{version: 30, name: "kypost_send_entitlements", up: migrateKyPostSendEntitlements},
	{version: 31, name: "suite_org_revision_index", up: migrateSuiteOrgRevisionIndex},
	{version: 32, name: "opaque", up: migrateOpaque, pgUp: migrateOpaquePostgres},
	{version: 33, name: "legacy_passwords", up: migrateLegacyPasswords, pgUp: migrateLegacyPasswordsPostgres},
	{version: 34, name: "custom_domains", up: migrateCustomDomains, pgUp: migrateCustomDomainsPostgres},
	{version: 35, name: "custom_domain_feed", up: migrateCustomDomainFeed, pgUp: migrateCustomDomainFeedPostgres},
	{version: 36, name: "opaque_login_pressure", up: migrateOpaqueLoginPressure, pgUp: migrateOpaqueLoginPressurePostgres},
	{version: 37, name: "recovery", up: migrateRecovery},
	{version: 38, name: "external_send_payment", up: migrateExternalSendPayment, pgUp: migrateExternalSendPaymentPostgres},
	{version: 39, name: "verify_delivery", up: migrateVerifyDelivery, pgUp: migrateVerifyDeliveryPostgres},
	{version: 40, name: "hosted_two_step", up: migrateHostedTwoStep},
	{version: 41, name: "delivery_status", up: migrateDeliveryStatus, pgUp: migrateDeliveryStatusPostgres},
	{version: 42, name: "keyring_handoff_delivery", up: migrateKeyringDelivery, pgUp: migrateKeyringDeliveryPostgres},
	{version: 43, name: "require_two_step", up: migrateRequireTwoStep},
	{version: 44, name: "hosted_session_ceiling", up: migrateHostedSessionCeiling},
	{version: 45, name: "suite_email_verification", up: migrateSuiteEmailVerification, pgUp: migrateSuiteEmailVerificationPostgres},
	{version: 46, name: "email_verification_source", up: migrateEmailVerificationSource, pgUp: migrateEmailVerificationSourcePostgres},
	{version: 47, name: "account_token_recipients", up: migrateAccountTokenRecipients, pgUp: migrateAccountTokenRecipientsPostgres},
	{version: 48, name: "email_verification_inserts", up: migrateEmailVerificationInserts, pgUp: migrateEmailVerificationInsertsPostgres},
	{version: 49, name: "account_recipient_local_case", up: migrateAccountRecipientLocalCase, pgUp: migrateAccountRecipientLocalCasePostgres},
	{version: 50, name: "keyring_kyt3", up: migrateKeyringKYT3, pgUp: migrateKeyringKYT3Postgres},
	{version: 51, name: "seen_heads", up: migrateSeenHeads},
	{version: 52, name: "scale_indexes_and_enrolled_factors", up: migrateScaleIndexes, pgUp: migrateScaleIndexesPostgres},
	{version: 53, name: "storage_fence", up: migrateStorageFence, pgUp: migrateStorageFencePostgres},
	{version: 54, name: "hosted_kydrive_refresh", up: migrateHostedKyDriveRefresh},
	{version: 55, name: "limiter_key_hashes", up: migrateLimiterKeyHashes},
	{version: 56, name: "login_start_same_work", up: migrateLoginStartWork, pgUp: migrateLoginStartWorkPostgres},
	{version: 57, name: "org_office_networks", up: migrateOfficeNetworks, pgUp: migrateOfficeNetworksPostgres},
	{version: 58, name: "live_token_pairs_index", up: migrateLiveTokenPairs, pgUp: migrateLiveTokenPairsPostgres},
	{version: 59, name: "authority_version", up: migrateAuthorityVersion, pgUp: migrateAuthorityVersionPostgres},
	{version: 60, name: "device_pairing_state", up: migrateDevicePairingState, pgUp: migrateDevicePairingStatePostgres},
	{version: 61, name: "app_session_links", up: migrateAppSessionLinks, pgUp: migrateAppSessionLinksPostgres},
	{version: 62, name: "logout_reason", up: migrateLogoutReason, pgUp: migrateLogoutReasonPostgres},
	{version: 63, name: "retired_mailbox_addresses", up: migrateRetiredAddresses},
	{version: 66, name: "mail_users", up: migrateMailUsers, pgUp: migrateMailUsersPostgres},
	{version: 67, name: "recovery_send_country", up: migrateRecoverySendCountry, pgUp: migrateRecoverySendCountryPostgres},
	{version: 68, name: "org_export_feed", up: migrateOrgExportFeed, pgUp: migrateOrgExportFeedPostgres},
	{version: 69, name: "deleted_accounts", up: migrateDeletedAccounts, pgUp: migrateDeletedAccountsPostgres},
	{version: 70, name: "audit_names", up: migrateAuditNames},
	{version: 71, name: "user_deletion", up: migrateUserDeletion, pgUp: migrateUserDeletionPostgres},
	{version: 72, name: "domain_dkim_records", up: migrateDomainDKIMRecords, pgUp: migrateDomainDKIMRecordsPostgres},
	{version: 73, name: "restore_holds", up: migrateRestoreHolds, pgUp: migrateRestoreHoldsPostgres},
	{version: auditFactsVersion, name: "audit_facts", up: migrateAuditFacts, pgUp: migrateAuditFactsPostgres},
	{version: 76, name: "unknown_orgs", up: migrateUnknownOrgs},
	{version: 77, name: "org_holder_feed", up: migrateOrgHolderFeed},
	{version: 78, name: "export_reminder", up: migrateExportReminder, pgUp: migrateExportReminderPostgres},
	{version: 79, name: "termination_waits", up: migrateTerminationWaits, pgUp: migrateTerminationWaitsPostgres},
	{version: 80, name: "earlier_deleted_accounts", up: migrateEarlierDeletedAccounts},
	{version: 81, name: "busy_receivers", up: migrateBusyReceivers, pgUp: migrateBusyReceiversPostgres},
	{version: 82, name: "recovery_readiness", up: migrateRecoveryReadiness, pgUp: migrateRecoveryReadinessPostgres},
	{version: restoredLogoutsVersion, name: "restored_logouts", up: migrateRestoredLogouts},
	{version: 84, name: "mail_results", up: migrateMailResults},
	{version: 85, name: "mail_second_tries", up: migrateMailSecondTries},
	{version: 86, name: "external_send_until", up: migrateExternalSendUntil, pgUp: migrateExternalSendUntilPostgres},
	{version: 87, name: "removal_replay", up: migrateRemovalReplay, pgUp: migrateRemovalReplayPostgres},
	{version: 88, name: "keyring_notices", up: migrateKeyringNotices, pgUp: migrateKeyringNoticesPostgres},
	{version: 89, name: "logout_repeats", up: migrateLogoutRepeats, pgUp: migrateLogoutRepeatsPostgres},
	{version: 90, name: "put_back_hold", up: migratePutBackHold, pgUp: migratePutBackHoldPostgres},
	{version: 91, name: "user_agreements", up: migrateUserAgreements, pgUp: migrateUserAgreementsPostgres},
}

// liveTokenPairsIndex lets the periodic expiry repair read the (user, app) pairs of live
// tokens from the index instead of the whole issued_tokens table.
const liveTokenPairsIndex = `idx_issued_tokens_live_pairs ON issued_tokens(user_id, client_id, expires_at) WHERE revoked_at IS NULL`

func migrateLiveTokenPairs(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE INDEX IF NOT EXISTS ` + liveTokenPairsIndex)
	return err
}

// migrateLiveTokenPairsPostgres does nothing in the migration transaction: the index is
// in pgOnlineIndexes and is built concurrently after it.
func migrateLiveTokenPairsPostgres(*sql.Tx) error { return nil }

const scaleIndexesSQL = `
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_codes_expires_at ON authorization_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_codes_session_id ON authorization_codes(session_id);
CREATE INDEX IF NOT EXISTS idx_issued_tokens_session_active ON issued_tokens(session_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_opaque_records_user ON opaque_records(user_id);
CREATE INDEX IF NOT EXISTS idx_step_up_tokens_session ON step_up_tokens(session_id);
CREATE INDEX IF NOT EXISTS idx_step_up_tokens_expires_at ON step_up_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_step_up_challenges_expires_at ON step_up_challenges(expires_at);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_expires_at ON mfa_challenges(expires_at);
CREATE INDEX IF NOT EXISTS idx_mfa_tokens_expires_at ON mfa_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_device_pairing_tokens_expires_at ON device_pairing_tokens(expires_at);
`

const enrolledFactorsBodySQL = `
 SELECT user_id, 1 AS bit FROM mfa_methods WHERE method_type='totp'
 UNION ALL SELECT DISTINCT user_id, 2 AS bit FROM native_devices WHERE is_mfa_approver AND public_key IS NOT NULL AND public_key<>''
 UNION ALL SELECT DISTINCT user_id, 4 AS bit FROM webauthn_credentials`

const mfaSessionAccessV2SQL = `
CREATE VIEW IF NOT EXISTS mfa_session_access_v2 AS
 SELECT sess.id,sess.user_id,NOT sess.enrollment_only AND (NOT r.required OR
 (sess.factor_method<>'recovery' AND r.due_at>unixepoch() AND NOT EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=sess.user_id AND (f.bit&r.allowed_mask)<>0)) OR
 (sess.primary_authenticated_at IS NOT NULL AND sess.factor_authenticated_at IS NOT NULL AND
 ((CASE sess.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 WHEN 'webauthn' THEN 4 ELSE 0 END)&r.allowed_mask)<>0 AND
 EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=sess.user_id AND f.bit=CASE sess.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 WHEN 'webauthn' THEN 4 ELSE 0 END))) allowed
 FROM sessions sess JOIN enrollment_requirements r ON r.user_id=sess.user_id;`

const mfaSessionAccessV2PostgresSQL = `CREATE VIEW mfa_session_access_v2 AS
 SELECT sess.id,sess.user_id,NOT sess.enrollment_only AND (NOT r.required OR
 (sess.factor_method<>'recovery' AND r.due_at>(floor(extract(epoch from statement_timestamp()))::bigint) AND NOT EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=sess.user_id AND (f.bit&r.allowed_mask)<>0)) OR
 (sess.primary_authenticated_at IS NOT NULL AND sess.factor_authenticated_at IS NOT NULL AND
 ((CASE sess.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 WHEN 'webauthn' THEN 4 ELSE 0 END)&r.allowed_mask)<>0 AND
 EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=sess.user_id AND f.bit=CASE sess.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 WHEN 'webauthn' THEN 4 ELSE 0 END))) allowed
 FROM sessions sess JOIN enrollment_requirements r ON r.user_id=sess.user_id`

type pgOnlineIndex struct {
	sinceVersion int
	name         string
	createSQL    string
}

// pgOnlineIndexes are built outside any transaction on PostgreSQL using
// CREATE INDEX CONCURRENTLY so upgrades never block live authentication writes.
var pgOnlineIndexes = []pgOnlineIndex{
	{52, "idx_sessions_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`},
	{52, "idx_auth_codes_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_auth_codes_expires_at ON authorization_codes(expires_at)`},
	{52, "idx_auth_codes_session_id", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_auth_codes_session_id ON authorization_codes(session_id)`},
	{52, "idx_issued_tokens_session_active", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_issued_tokens_session_active ON issued_tokens(session_id) WHERE revoked_at IS NULL`},
	{52, "idx_opaque_records_user", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_opaque_records_user ON opaque_records(user_id)`},
	{52, "idx_step_up_tokens_session", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_step_up_tokens_session ON step_up_tokens(session_id)`},
	{52, "idx_step_up_tokens_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_step_up_tokens_expires_at ON step_up_tokens(expires_at)`},
	{52, "idx_step_up_challenges_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_step_up_challenges_expires_at ON step_up_challenges(expires_at)`},
	{52, "idx_mfa_challenges_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mfa_challenges_expires_at ON mfa_challenges(expires_at)`},
	{52, "idx_mfa_tokens_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mfa_tokens_expires_at ON mfa_tokens(expires_at)`},
	{52, "idx_device_pairing_tokens_expires_at", `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_device_pairing_tokens_expires_at ON device_pairing_tokens(expires_at)`},
	{58, "idx_issued_tokens_live_pairs", `CREATE INDEX CONCURRENTLY IF NOT EXISTS ` + liveTokenPairsIndex},
	{62, "idx_logout_deliveries_reason", `CREATE INDEX CONCURRENTLY IF NOT EXISTS ` + logoutReasonIndex},
	{89, "idx_logout_deliveries_leased", `CREATE INDEX CONCURRENTLY IF NOT EXISTS ` + logoutLeasedIndex},
}

var (
	pgMigration52LockTimeout      = "500ms"
	pgOnlineIndexLockTimeout      = "5s"
	pgOnlineIndexMaxAttempts      = 5
	pgOnlineIndexRetryBackoff     = 100 * time.Millisecond
	pgOnlineIndexStartupBudget    = 10 * time.Second
	pgOnlineIndexBgInitialBackoff = 2 * time.Second
	pgOnlineIndexBgMaxBackoff     = 60 * time.Second
)

type pgOnlineIndexConfig struct {
	lockTimeout      string
	maxAttempts      int
	retryBackoff     time.Duration
	startupBudget    time.Duration
	bgInitialBackoff time.Duration
	bgMaxBackoff     time.Duration
}

func currentPGOnlineIndexConfig() pgOnlineIndexConfig {
	cfg := pgOnlineIndexConfig{
		lockTimeout:      pgOnlineIndexLockTimeout,
		maxAttempts:      max(1, pgOnlineIndexMaxAttempts),
		retryBackoff:     pgOnlineIndexRetryBackoff,
		startupBudget:    pgOnlineIndexStartupBudget,
		bgInitialBackoff: pgOnlineIndexBgInitialBackoff,
		bgMaxBackoff:     pgOnlineIndexBgMaxBackoff,
	}
	if cfg.lockTimeout == "" {
		cfg.lockTimeout = "5s"
	}
	if cfg.retryBackoff <= 0 {
		cfg.retryBackoff = 100 * time.Millisecond
	}
	if cfg.bgInitialBackoff <= 0 {
		cfg.bgInitialBackoff = 2 * time.Second
	}
	if cfg.bgMaxBackoff < cfg.bgInitialBackoff {
		cfg.bgMaxBackoff = cfg.bgInitialBackoff
	}
	return cfg
}

// migrateScaleIndexes adds indexes for expiry sweeps, session revocation and OPAQUE
// lookups, and adds additive enrolled_factors_v2 / mfa_session_access_v2 views using
// UNION ALL across disjoint factor bits (leaving the original views untouched for zero
// lock contention during rolling upgrades).
func migrateScaleIndexes(tx *sql.Tx) error {
	_, err := tx.Exec(scaleIndexesSQL + `
CREATE VIEW IF NOT EXISTS enrolled_factors_v2 AS` + enrolledFactorsBodySQL + `;` + mfaSessionAccessV2SQL)
	return err
}

// migrateScaleIndexesPostgres creates additive enrolled_factors_v2 and
// mfa_session_access_v2 views inside a short migration transaction guarded by a tight
// lock_timeout, leaving the existing enrolled_factors and mfa_session_access views
// untouched so live readers and older replicas never queue behind an AccessExclusiveLock.
// Its eleven indexes are built outside any transaction via ensurePostgresOnlineIndexes
// using CREATE INDEX CONCURRENTLY.
func migrateScaleIndexesPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	for _, v := range []struct{ name, ddl string }{
		{"enrolled_factors_v2", `CREATE VIEW enrolled_factors_v2 AS` + enrolledFactorsBodySQL},
		{"mfa_session_access_v2", mfaSessionAccessV2PostgresSQL},
	} {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_views WHERE schemaname=current_schema() AND viewname=?)`, v.name).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(v.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

type pgOnlineIndexError struct {
	index  string
	op     string
	pgCode string
	err    error
}

func newPGOnlineIndexError(index, op string, err error) pgOnlineIndexError {
	code := ""
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		code = pg.Code
	} else if errors.Is(err, errOnlineIndexLockBusy) {
		code = "lock_busy"
	} else if errors.Is(err, context.DeadlineExceeded) {
		code = "deadline_exceeded"
	} else if errors.Is(err, context.Canceled) {
		code = "canceled"
	}
	return pgOnlineIndexError{index: index, op: op, pgCode: code, err: err}
}

func (e pgOnlineIndexError) Error() string {
	if e.index == "" {
		return fmt.Sprintf("online index %s: %v", e.op, e.err)
	}
	return fmt.Sprintf("online index %s (%s): %v", e.index, e.op, e.err)
}

func (e pgOnlineIndexError) Unwrap() error { return e.err }

type pgOnlineIndexBatchError struct {
	errs []pgOnlineIndexError
}

func (e *pgOnlineIndexBatchError) Error() string {
	if len(e.errs) == 0 {
		return "online index build incomplete"
	}
	if len(e.errs) == 1 {
		return e.errs[0].Error()
	}
	return fmt.Sprintf("%s (and %d more)", e.errs[0].Error(), len(e.errs)-1)
}

func (e *pgOnlineIndexBatchError) Unwrap() error {
	if len(e.errs) == 0 {
		return nil
	}
	return e.errs[0].err
}

// logPostgresOnlineIndexWarning logs only opaque compile-time index names, operation tags,
// and SQLSTATE/context codes — never raw error messages or PII.
func logPostgresOnlineIndexWarning(phase string, err error, nextBackoff time.Duration) {
	var batch *pgOnlineIndexBatchError
	if errors.As(err, &batch) && len(batch.errs) > 0 {
		for _, item := range batch.errs {
			code := item.pgCode
			if code == "" {
				code = "transient"
			}
			if nextBackoff > 0 {
				log.Printf("database: online index deferred phase=%s index=%s op=%s code=%s next_backoff=%s", phase, item.index, item.op, code, nextBackoff)
			} else {
				log.Printf("database: online index deferred phase=%s index=%s op=%s code=%s retrying=background", phase, item.index, item.op, code)
			}
		}
		return
	}
	op := "prepare"
	if errors.Is(err, errOnlineIndexLockBusy) {
		op = "lock"
	}
	item := newPGOnlineIndexError("all", op, err)
	code := item.pgCode
	if code == "" {
		code = "transient"
	}
	if nextBackoff > 0 {
		log.Printf("database: online index deferred phase=%s index=%s op=%s code=%s next_backoff=%s", phase, item.index, item.op, code, nextBackoff)
	} else {
		log.Printf("database: online index deferred phase=%s index=%s op=%s code=%s retrying=background", phase, item.index, item.op, code)
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type pgContextQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func pendingPostgresOnlineIndexes(ctx context.Context, q pgContextQuerier) ([]pgOnlineIndex, error) {
	applied := map[int]bool{}
	rows, err := q.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, &pgOnlineIndexBatchError{errs: []pgOnlineIndexError{newPGOnlineIndexError("all", "migrations", err)}}
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return nil, &pgOnlineIndexBatchError{errs: []pgOnlineIndexError{newPGOnlineIndexError("all", "migrations", err)}}
		}
		applied[v] = true
	}
	if err := rows.Close(); err != nil {
		return nil, &pgOnlineIndexBatchError{errs: []pgOnlineIndexError{newPGOnlineIndexError("all", "migrations", err)}}
	}
	if err := rows.Err(); err != nil {
		return nil, &pgOnlineIndexBatchError{errs: []pgOnlineIndexError{newPGOnlineIndexError("all", "migrations", err)}}
	}
	var applicable []pgOnlineIndex
	for _, idx := range pgOnlineIndexes {
		if applied[idx.sinceVersion] {
			applicable = append(applicable, idx)
		}
	}
	if len(applicable) == 0 {
		return nil, nil
	}

	valid, err := pgIndexValidityMap(ctx, q)
	if err != nil {
		return nil, &pgOnlineIndexBatchError{errs: []pgOnlineIndexError{newPGOnlineIndexError("all", "inspect", err)}}
	}
	var pending []pgOnlineIndex
	for _, idx := range applicable {
		if isValid, exists := valid[idx.name]; !exists || !isValid {
			pending = append(pending, idx)
		}
	}
	return pending, nil
}

// ensurePostgresOnlineIndexes idempotently builds PostgreSQL indexes listed in
// pgOnlineIndexes outside any transaction using CREATE INDEX CONCURRENTLY. It runs a
// fast catalog check on Store.rdb (zero extra connections on warm startups) and, when
// any index is missing or INVALID, opens a dedicated standalone connection outside
// Store.db / Store.rdb / Store.free and takes a single-shot non-blocking advisory lock
// on s.onlineIndexKey (distinct from s.migrationKey) to drop any INVALID index and build
// concurrently with bounded lock_timeout and retry/backoff.
func (s *Store) ensurePostgresOnlineIndexes() error {
	return s.ensurePostgresOnlineIndexesWithConfig(context.Background(), currentPGOnlineIndexConfig())
}

func (s *Store) ensurePostgresOnlineIndexesWithConfig(ctx context.Context, cfg pgOnlineIndexConfig) error {
	if !s.postgres || s.ddlConnector == nil || len(pgOnlineIndexes) == 0 {
		return nil
	}
	// Fast path on warm startups and already-completed retries: inspect current_schema()
	// on the read pool (<1ms) and skip opening a dedicated DDL connection if all
	// applicable online indexes are already present and valid.
	checkPool := s.rdb
	if checkPool == nil {
		checkPool = s.db
	}
	pending, err := pendingPostgresOnlineIndexes(ctx, checkPool)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}

	return s.withPostgresDedicatedOnlineIndexLock(ctx, func(ddlConn *sql.Conn) error {
		// Re-check pending indexes under the online-index advisory lock in case another
		// replica finished building them before we acquired it.
		pending, err := pendingPostgresOnlineIndexes(ctx, ddlConn)
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			return nil
		}
		if _, err := ddlConn.ExecContext(ctx, `SET lock_timeout = '`+cfg.lockTimeout+`'`); err != nil {
			return &pgOnlineIndexBatchError{errs: []pgOnlineIndexError{newPGOnlineIndexError("all", "lock_timeout", err)}}
		}

		var failed []pgOnlineIndexError
		for i, idx := range pending {
			if err := ctx.Err(); err != nil {
				for _, rem := range pending[i:] {
					failed = append(failed, newPGOnlineIndexError(rem.name, "deferred", err))
				}
				break
			}
			if err := ensurePostgresOnlineIndex(ctx, ddlConn, idx, cfg); err != nil {
				var idxErr pgOnlineIndexError
				if errors.As(err, &idxErr) {
					failed = append(failed, idxErr)
				} else {
					failed = append(failed, newPGOnlineIndexError(idx.name, "create", err))
				}
				if ctx.Err() != nil {
					for _, rem := range pending[i+1:] {
						failed = append(failed, newPGOnlineIndexError(rem.name, "deferred", ctx.Err()))
					}
					break
				}
			}
		}
		if len(failed) > 0 {
			return &pgOnlineIndexBatchError{errs: failed}
		}
		return nil
	})
}

func (s *Store) startPostgresOnlineIndexRetry(cfg pgOnlineIndexConfig) {
	s.bgMu.Lock()
	if s.bgCancel != nil {
		s.bgMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.bgCancel = cancel
	s.bgWG.Add(1)
	s.bgMu.Unlock()
	go func() {
		defer s.bgWG.Done()
		defer cancel()
		s.runPostgresOnlineIndexRetry(ctx, cfg)
	}()
}

func (s *Store) stopBackground() {
	s.bgMu.Lock()
	cancel := s.bgCancel
	s.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.bgWG.Wait()
}

func (s *Store) runPostgresOnlineIndexRetry(ctx context.Context, cfg pgOnlineIndexConfig) {
	backoff := cfg.bgInitialBackoff
	for {
		if err := sleepContext(ctx, backoff); err != nil {
			return
		}
		err := s.ensurePostgresOnlineIndexesWithConfig(ctx, cfg)
		if err == nil {
			log.Printf("database: online index build completed in background")
			return
		}
		if ctx.Err() != nil {
			return
		}
		nextBackoff := min(backoff*2, cfg.bgMaxBackoff)
		logPostgresOnlineIndexWarning("background", err, nextBackoff)
		backoff = nextBackoff
	}
}

func pgIndexValidityMap(ctx context.Context, q pgContextQuerier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.relname, i.indisvalid
 FROM pg_class c
 JOIN pg_index i ON i.indexrelid = c.oid
 WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'i'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var isValid bool
		if err := rows.Scan(&name, &isValid); err != nil {
			return nil, err
		}
		out[name] = isValid
	}
	return out, rows.Err()
}

func pgIndexStatus(ctx context.Context, conn *sql.Conn, name string) (exists, valid bool, err error) {
	err = conn.QueryRowContext(ctx, `SELECT i.indisvalid
 FROM pg_class c
 JOIN pg_index i ON i.indexrelid = c.oid
 WHERE c.relnamespace = current_schema()::regnamespace AND c.relname = ? AND c.relkind = 'i'`, name).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, valid, nil
}

func isPostgresOnlineIndexRetryable(err error) bool {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return false
	}
	switch pg.Code {
	case "55P03", "40P01", "40001": // lock_not_available, deadlock_detected, serialization_failure
		return true
	}
	return false
}

func ensurePostgresOnlineIndex(ctx context.Context, conn *sql.Conn, idx pgOnlineIndex, cfg pgOnlineIndexConfig) error {
	maxAttempts := max(1, cfg.maxAttempts)
	backoff := cfg.retryBackoff
	if backoff <= 0 {
		backoff = 100 * time.Millisecond
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		exists, valid, err := pgIndexStatus(ctx, conn, idx.name)
		if err != nil {
			return newPGOnlineIndexError(idx.name, "check", err)
		}
		if exists && valid {
			return nil
		}
		if exists && !valid {
			log.Printf("database: dropping invalid index %s before rebuilding concurrently", idx.name)
			if _, err := conn.ExecContext(ctx, `DROP INDEX CONCURRENTLY IF EXISTS "`+idx.name+`"`); err != nil {
				if isPostgresOnlineIndexRetryable(err) && attempt < maxAttempts {
					if sleepErr := sleepContext(ctx, min(backoff<<(attempt-1), 2*time.Second)); sleepErr != nil {
						return newPGOnlineIndexError(idx.name, "drop", sleepErr)
					}
					continue
				}
				return newPGOnlineIndexError(idx.name, "drop", err)
			}
		}
		if _, err := conn.ExecContext(ctx, idx.createSQL); err != nil {
			if isPostgresOnlineIndexRetryable(err) && attempt < maxAttempts {
				if sleepErr := sleepContext(ctx, min(backoff<<(attempt-1), 2*time.Second)); sleepErr != nil {
					return newPGOnlineIndexError(idx.name, "create", sleepErr)
				}
				continue
			}
			return newPGOnlineIndexError(idx.name, "create", err)
		}
		exists, valid, err = pgIndexStatus(ctx, conn, idx.name)
		if err != nil {
			return newPGOnlineIndexError(idx.name, "verify", err)
		}
		if exists && valid {
			return nil
		}
		if attempt < maxAttempts {
			if sleepErr := sleepContext(ctx, min(backoff<<(attempt-1), 2*time.Second)); sleepErr != nil {
				return newPGOnlineIndexError(idx.name, "verify", sleepErr)
			}
		}
	}
	return newPGOnlineIndexError(idx.name, "verify", fmt.Errorf("index remained invalid after %d attempts", maxAttempts))
}

func migrateSuiteOrgRevisionIndex(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE INDEX IF NOT EXISTS orgs_revision_id ON orgs(revision,id)`)
	return err
}

// Give KyPost-visible orgs fresh revisions above every pre-upgrade checkpoint.
func migrateKyPostSendEntitlements(tx *sql.Tx) error {
	_, err := tx.Exec(`WITH replay AS (
 SELECT o.id, (SELECT COALESCE(MAX(revision),0) FROM orgs) + ROW_NUMBER() OVER (ORDER BY o.revision,o.id) AS revision
 FROM orgs o
 WHERE o.kind<>'default' AND (o.all_apps OR o.status='deleted' OR EXISTS (
  SELECT 1 FROM org_apps oa JOIN app_registry a ON a.id=oa.app_id WHERE oa.org_id=o.id AND a.client_id='kypost'))
 )
 UPDATE orgs SET revision=replay.revision FROM replay WHERE orgs.id=replay.id`)
	return err
}

// migrateOAuthClientSigningAlg records the per-client JWS signing algorithm preference
// ("" / "RS256" for third parties, "ML-DSA-65" for post-quantum Ky relying parties).
func migrateOAuthClientSigningAlg(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('oauth_clients') WHERE name = 'id_token_signed_response_alg'`).Scan(&n); err != nil || n == 1 {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE oauth_clients ADD COLUMN id_token_signed_response_alg TEXT NOT NULL DEFAULT ''`)
	return err
}

func migrateOAuthClientSigningAlgPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS id_token_signed_response_alg TEXT NOT NULL DEFAULT ''`)
	return err
}

// migratePairingProofKey adds the sealed pairing proof key; tokens issued before it have
// none and pair only by the legacy body or PIN. It reruns on an unversioned file that
// already has the column, like every migration.
func migratePairingProofKey(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('device_pairing_tokens') WHERE name = 'proof_key'`).Scan(&n); err != nil || n == 1 {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE device_pairing_tokens ADD COLUMN proof_key TEXT NOT NULL DEFAULT ''`)
	return err
}

func migratePairingProofKeyPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE device_pairing_tokens ADD COLUMN IF NOT EXISTS proof_key TEXT NOT NULL DEFAULT ''`)
	return err
}

// devicePairingStateColumns: which device approved a push challenge (NULL: approved by a
// replica from before this version, which no sign-in accepts; empty once the approval is used) and in which pairing
// (devicePairingSQL), when a device last paired (0: before this version), and which device a
// spent pairing code enrolled, in which pairing (empty: unknown).
var devicePairingStateColumns = [][3]string{
	{"mfa_challenges", "device_id", "TEXT"},
	{"mfa_challenges", "device_pairing", "TEXT"},
	{"native_devices", "paired_at_ms", "BIGINT NOT NULL DEFAULT 0"},
	{"device_pairing_tokens", "device_id", "TEXT NOT NULL DEFAULT ''"},
	{"device_pairing_tokens", "device_pairing", "TEXT NOT NULL DEFAULT ''"},
}

func migrateDevicePairingState(tx *sql.Tx) error {
	for _, c := range devicePairingStateColumns {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		} else if n == 1 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
	}
	return nil
}

// migrateDevicePairingStatePostgres waits at most pgMigration52LockTimeout for each lock, as
// migrateAuthorityVersionPostgres does: sign-ins queue behind a wait. A lock not free by then
// rolls the migration back and applyMigration tries again.
func migrateDevicePairingStatePostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	for _, c := range devicePairingStateColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
	}
	return nil
}

// logoutReasonIndex finds the few logouts that carry a reason by login.
const logoutReasonIndex = `idx_logout_deliveries_reason ON logout_deliveries(session_id) WHERE reason<>''`

// logoutReasonColumns: why a logout was queued (LogoutOrgNotActive, LogoutSignInAgain, else empty), and the
// login it ended, kept only with a reason; and the reason last sent with an inactive account
// update. A replica from before this version sets none of them.
var logoutReasonColumns = [][2]string{{"logout_deliveries", "reason"}, {"logout_deliveries", "session_id"}, {"sync_resource_state", "reason"}}

// ownAppAccessViewSQL is effective_app_access without the org gate and the app's own switch
// (ownAppAccessSQL).
func ownAppAccessViewSQL() string {
	return `CREATE VIEW own_app_access AS SELECT f.app_id,f.user_id FROM (` + appFactsSQL("unixepoch()") + `) f WHERE f.active AND (f.access_mode='all_active_users' OR f.direct OR f.group_assigned)`
}

func migrateLogoutReason(tx *sql.Tx) error {
	for _, c := range logoutReasonColumns {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		} else if n == 1 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`DROP VIEW IF EXISTS own_app_access; ` + ownAppAccessViewSQL() + `; CREATE INDEX IF NOT EXISTS ` + logoutReasonIndex)
	return err
}

// migrateLogoutReasonPostgres bounds its lock wait as migrateDevicePairingStatePostgres does:
// every sign-out writes this table. The index is built online (pgOnlineIndexes).
func migrateLogoutReasonPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	for _, c := range logoutReasonColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`DROP VIEW IF EXISTS own_app_access; ` + ownAppAccessViewSQL())
	return err
}

// legacyRuns counts migrateLegacy calls, so tests can prove a versioned start skips it.
var legacyRuns atomic.Int64

const schemaMigrationsSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
 version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at DATETIME NOT NULL)`

// initializeMultiTenantPostgres creates a fresh schema and records multi in one transaction.
// The caller holds the migration lock. Existing installations keep their recorded mode.
func (s *Store) initializeMultiTenantPostgres() error {
	var exists bool
	if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname=current_schema() AND tablename='users')`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	return s.retrySchemaChange(func() error {
		return s.inTx(func(tx *sql.Tx) error {
			if err := createPostgresSchemaTx(tx); err != nil {
				return err
			}
			return setSetting(tx, TenancySetting, "multi")
		})
	})
}

// migrate brings the database to the version this code knows, then runs the per-start
// reconciliation. New calls it under the migration lease.
func (s *Store) migrate() error {
	ddl := schemaMigrationsSQL
	if s.postgres {
		ddl = pgSchemaMigrationsSQL
	}
	if _, err := s.db.Exec(ddl); err != nil {
		return err
	}
	known := 1
	if len(migrations) > 0 {
		known = migrations[len(migrations)-1].version
	}
	applied := map[int]bool{}
	rows, err := s.db.Query(`SELECT version FROM schema_migrations`)
	if err != nil {
		return err
	}
	top := 0
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
		top = max(top, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if top > known {
		return fmt.Errorf("database schema is version %d but this binary knows only up to %d: run a release at least as new as the one that last migrated it", top, known)
	}
	if !applied[1] && s.postgres {
		if err := s.inTx(pgSchemaV1Tx); err != nil {
			return fmt.Errorf("creating the Postgres schema: %w", err)
		}
	} else if !applied[1] {
		if err := s.migrateLegacy(); err != nil {
			return err
		}
		if _, err := s.db.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(1, 'legacy', ?)`, time.Now().UTC()); err != nil {
			return err
		}
	}
	for _, m := range migrations {
		if applied[m.version] {
			continue
		}
		if err := s.applyMigration(m); err != nil {
			return fmt.Errorf("migration %d %s: %w", m.version, m.name, err)
		}
	}
	return s.reconcileOnStart(known)
}

func pgSchemaV1Tx(tx *sql.Tx) error {
	if _, err := tx.Exec(pgSchemaV1); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(1, 'postgres', ?)`, time.Now().UTC())
	return err
}

// createPostgresSchemaTx creates the whole current Postgres schema inside tx, for an
// import that must leave nothing behind when it fails.
func createPostgresSchemaTx(tx *sql.Tx) error {
	if _, err := tx.Exec(pgSchemaMigrationsSQL); err != nil {
		return err
	}
	if err := pgSchemaV1Tx(tx); err != nil {
		return err
	}
	for _, m := range migrations {
		up := m.up
		if m.pgUp != nil {
			up = m.pgUp
		}
		if err := up(tx); err != nil {
			return fmt.Errorf("migration %d %s: %w", m.version, m.name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`, m.version, m.name, time.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) applyMigration(m migration) error {
	return s.retrySchemaChange(func() error { return s.applyMigrationOnce(m) })
}

// retrySchemaChange runs change, one whole transaction, again when Postgres refused it a lock
// within the migrations' short timeout. A new schema needs this as well: on a busy server even
// that waits too long for a lock now and then.
func (s *Store) retrySchemaChange(change func() error) error {
	maxAttempts := 1
	if s.postgres {
		maxAttempts = max(1, pgOnlineIndexMaxAttempts)
	}
	backoff := pgOnlineIndexRetryBackoff
	if backoff <= 0 {
		backoff = 100 * time.Millisecond
	}
	for attempt := 1; ; attempt++ {
		err := change()
		if err == nil || !s.postgres || !isPostgresOnlineIndexRetryable(err) || attempt >= maxAttempts {
			return err
		}
		time.Sleep(min(backoff<<(attempt-1), 2*time.Second))
	}
}

func (s *Store) applyMigrationOnce(m migration) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	up := m.up
	if s.postgres && m.pgUp != nil {
		up = m.pgUp
	}
	if err := up(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`, m.version, m.name, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// reconcileOnStart is the data repair every start runs, whatever the schema version. It
// is not a migration: it corrects rows that can go wrong while the server runs, so it
// must keep running after version 1 is recorded.
func (s *Store) reconcileOnStart(known int) error {
	// Events whose connector is gone are dropped; exhausted or refused legacy pending rows fail.
	if err := s.reconcileSyncEvents(known >= 41); err != nil {
		return err
	}
	// Facts an earlier release wrote only to the audit trail. known is the newest version of
	// this binary, not of the database before the start: only a test with a shorter list is below.
	if known >= auditFactsVersion {
		if err := s.copyAuditFacts(time.Now().UTC()); err != nil {
			return err
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Expired interactions, ones whose session is gone, and per-account overages.
	if err := reconcileAuthorizationInteractionsTx(tx); err != nil {
		return err
	}
	// Every OAuth client, launcher card and paired system has an app record.
	if err := backfillAppRegistryTx(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) inTx(fn func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
