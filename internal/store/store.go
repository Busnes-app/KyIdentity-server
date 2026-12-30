package store

import (
	"cmp"
	"context"
	"crypto/subtle"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/google/uuid"
	"modernc.org/sqlite"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

type Store struct {
	db *sql.DB
	// rdb serves read-only snapshot transactions, which must not take the
	// IMMEDIATE write lock db's transactions begin with.
	rdb *sql.DB
	// limits caches the browser session limits every session lookup applies; limitsSeed and
	// limitsAt let SessionLimits re-read them, so another replica's change is picked up.
	limits     atomic.Pointer[SessionLimits]
	limitsSeed atomic.Pointer[SessionLimits]
	limitsAt   atomic.Int64
	// provisioningRepairs counts provisioning repair passes (ProvisioningRepairsForTest).
	provisioningRepairs atomic.Int64
	// lastMark is the time of the last databaseMark this process wrote (MarkDatabase).
	lastMark atomic.Int64
	// postgres is set on the shared Postgres backend (NewPostgres); migrationKey is its
	// schema migration advisory lock and onlineIndexKey is its separate advisory lock for
	// non-transactional CONCURRENTLY index builds.
	postgres       bool
	writerKey      int64
	migrationKey   int64
	onlineIndexKey int64
	// free is the Postgres pool without the writer lock (atomicDB); nil on SQLite.
	free *sql.DB
	// ddlConnector opens standalone single-use Postgres connections outside the
	// write/read/atomic pools for non-transactional CONCURRENTLY index builds;
	// nil on SQLite and in read-only inspection.
	ddlConnector driver.Connector
	// probe is readiness's own connection, so a full pool or a lock queue reads as busy,
	// never as unready; nil on SQLite and in read-only inspection.
	probe *sql.DB
	// probeDown is set while the probe fails; the next success drops every pool's idle
	// connections (idle holds each pool's limit), which may still reach the old primary.
	probeDown atomic.Bool
	idle      map[*sql.DB]int
	// path is what New was given; tests open more handles on it as replicas.
	path string
	// sealKey is the master key push_auth is sealed under (SetSealKey); nil refuses to
	// store one.
	sealKey []byte
	// recoveryTexts is SetRecoveryTextLimit's daily limit; 0 is the default.
	recoveryTexts int
	// dkimSuffix is SetDKIMSuffix's; empty is the default.
	dkimSuffix string
	// mailCells is SetMailCells'; a region without one shows no MX or SPF record.
	mailCells map[string]config.MailCell
	// recoveryCountry is SetRecoveryCountryLimit's; 0 is the default.
	recoveryCountry int
	// logoutTurn replaces logoutLongestDueTurn's chance in tests.
	logoutTurn func() bool

	// Background retry loop for deferred PostgreSQL CONCURRENTLY index builds.
	bgMu     sync.Mutex
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup

	// Ephemeral 24-hour rotating IP hasher for failure/denied audit events and alerts.
	ipHasherMu  sync.Mutex
	ipHasher    *iphash.Hasher
	ownIPHasher bool
	ipClosed    bool

	// refreshFault, set only by FailRefreshRotationForTest, is what every refresh
	// rotation returns before it begins its transaction.
	refreshFault atomic.Pointer[error]
}

var ErrLastActiveAdmin = errors.New("cannot remove the last active administrator")

// New opens the SQLite database and creates the schema.
func New(dbPath string) (*Store, error) {
	open := newSQLite
	if u := testDatabaseURL(); u != "" {
		open = func(path string) (*Store, error) { return newTestPostgres(u, path, true) }
	}
	s, err := open(dbPath)
	if s != nil {
		s.path = dbPath
	}
	return s, err
}

func newSQLite(dbPath string) (*Store, error) {
	// Enable WAL mode, busy timeout, and foreign keys in DSN. Transactions begin
	// IMMEDIATE: a deferred transaction that reads and then writes cannot wait out a
	// concurrent writer and fails with SQLITE_BUSY at the upgrade instead, which the
	// dispatcher, the reconcile worker and request handlers would otherwise hit.
	// _timezone=UTC writes every time in UTC: SQLite compares stored times as text, so a
	// time in another zone (a non-UTC server's time.Now()) sorts wrong against them.
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_txlock=immediate&_timezone=UTC", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	// WAL supports one writer alongside many concurrent readers. Capping the whole pool at
	// one connection serialised every request in the server behind the slowest handler,
	// including outbound webhook delivery and Argon2 verification.
	db.SetMaxOpenConns(runtime.NumCPU() + 4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(time.Hour)

	// Opening a connection sets journal_mode(WAL), which fails with SQLITE_BUSY at once,
	// without the busy timeout, while another process is creating the file. Retry the open
	// for as long as a busy statement would wait.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var busy *sqlite.Error
		if err = db.Ping(); err == nil || !errors.As(err, &busy) || busy.Code()&0xff != 5 || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	s := &Store{db: db, rdb: db}
	// Two processes starting on one database migrate one after the other.
	if err := s.withMigrationLease(s.migrate); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("schema creation failed: %w", err)
	}
	// A second :memory: connection would be a different, empty database.
	if dbPath != ":memory:" {
		rdb, err := sql.Open("sqlite", fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=query_only(1)&_timezone=UTC", dbPath))
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("failed to open sqlite read pool: %w", err)
		}
		rdb.SetMaxOpenConns(runtime.NumCPU() + 4)
		rdb.SetMaxIdleConns(4)
		rdb.SetConnMaxLifetime(time.Hour)
		s.rdb = rdb
	}
	return s, nil
}

func (s *Store) Close() error {
	s.stopBackground()
	s.closeIPHasher()
	if s.postgres {
		var free, probe error
		if s.free != nil {
			free = s.free.Close()
		}
		if s.probe != nil {
			probe = s.probe.Close()
		}
		return errors.Join(free, probe, s.rdb.Close(), s.db.Close())
	}
	if s.rdb != s.db {
		_ = s.rdb.Close()
	}
	return s.db.Close()
}

// migrateLegacy is the schema before versioning: every step probes and is idempotent. It
// runs only on a database without schema version 1 and lands it on version 1.
func (s *Store) migrateLegacy() error {
	legacyRuns.Add(1)
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE COLLATE NOCASE,
		display_name TEXT NOT NULL,
		email TEXT NOT NULL UNIQUE COLLATE NOCASE,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
		status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

 CREATE TABLE IF NOT EXISTS installer_setup_resources (
  kind TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, setup_id TEXT NOT NULL,
  object_id TEXT NOT NULL, contract TEXT NOT NULL, PRIMARY KEY(kind,name)
 );

 CREATE TABLE IF NOT EXISTS directory_groups (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
 );
 CREATE TABLE IF NOT EXISTS group_memberships (
  group_id TEXT NOT NULL REFERENCES directory_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id,user_id)
 );
 CREATE INDEX IF NOT EXISTS idx_group_memberships_user ON group_memberships(user_id,group_id);

	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		session_token_hash TEXT NOT NULL UNIQUE,
		ip_address TEXT NOT NULL,
		user_agent TEXT NOT NULL,
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_active_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(session_token_hash);
	CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

	CREATE TABLE IF NOT EXISTS login_failures (
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		source TEXT NOT NULL DEFAULT '',
		failures INTEGER NOT NULL DEFAULT 0,
		last_failure_at DATETIME NOT NULL,
		PRIMARY KEY (user_id, source)
	);

	CREATE TABLE IF NOT EXISTS paired_systems (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		system_type TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		icon_url TEXT NOT NULL DEFAULT '',
		callback_url TEXT NOT NULL,
		hmac_secret_encrypted TEXT NOT NULL,
		status TEXT NOT NULL CHECK (status IN ('active', 'failing', 'disabled')),
		last_synced_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS account_sync_events (
		id TEXT PRIMARY KEY,
		-- Deletion events must remain deliverable after their user has been removed.
		user_id TEXT NOT NULL,
		system_id TEXT NOT NULL,
		event_type TEXT NOT NULL,
		payload_json TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
		last_error TEXT,
		next_attempt_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_sync_events_status ON account_sync_events(status);

	` + nativeDevicesSchema + `

	CREATE TABLE IF NOT EXISTS device_pairing_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE,
		pin_hash TEXT NOT NULL,
		sign_on BOOLEAN NOT NULL DEFAULT 0,
		pin_failures INTEGER NOT NULL DEFAULT 0,
		expires_at DATETIME NOT NULL,
		used_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_device_pairing_tokens_hash ON device_pairing_tokens(token_hash);

	CREATE TABLE IF NOT EXISTS device_signon_jtis (
		jti TEXT PRIMARY KEY,
		expires_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS mfa_methods (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		method_type TEXT NOT NULL CHECK (method_type IN ('totp', 'push')),
		encrypted_secret TEXT,
		is_primary BOOLEAN NOT NULL DEFAULT 0,
		-- The highest TOTP time step accepted so far, so a code cannot be replayed inside
		-- its validity window.
		last_totp_counter INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(user_id, method_type)
	);

	CREATE TABLE IF NOT EXISTS mfa_challenges (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		method_type TEXT NOT NULL,
		match_digits TEXT NOT NULL,
		decoy_digits_json TEXT NOT NULL,
		status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_mfa_challenges_user ON mfa_challenges(user_id);

	CREATE TABLE IF NOT EXISTS mfa_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE,
		challenge_id TEXT,
		attempts INTEGER NOT NULL DEFAULT 0,
		expires_at DATETIME NOT NULL,
		used_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_mfa_tokens_hash ON mfa_tokens(token_hash);

	CREATE TABLE IF NOT EXISTS recovery_codes (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		code_hash TEXT NOT NULL,
		used_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes(user_id);

	CREATE TABLE IF NOT EXISTS oauth_clients (
		id TEXT PRIMARY KEY,
		client_name TEXT NOT NULL,
		client_type TEXT NOT NULL CHECK (client_type IN ('public', 'confidential')),
		client_secret_hash TEXT,
		redirect_uris_json TEXT NOT NULL,
		allowed_scopes_json TEXT NOT NULL,
		launch_url TEXT,
		description TEXT NOT NULL DEFAULT '',
		icon_name TEXT NOT NULL DEFAULT '',
		enabled BOOLEAN NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS authorization_codes (
		id TEXT PRIMARY KEY,
		code_hash TEXT NOT NULL UNIQUE,
		client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		redirect_uri TEXT NOT NULL,
		scope TEXT NOT NULL,
		code_challenge TEXT NOT NULL,
		code_challenge_method TEXT NOT NULL,
		nonce TEXT NOT NULL DEFAULT '',
		expires_at DATETIME NOT NULL,
		used_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_auth_codes_hash ON authorization_codes(code_hash);

	CREATE TABLE IF NOT EXISTS launcher_icons (
		id TEXT PRIMARY KEY,
		content_type TEXT NOT NULL,
		data BLOB NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS applications (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		url TEXT NOT NULL,
		icon_name TEXT NOT NULL,
		description TEXT,
		sort_order INTEGER NOT NULL DEFAULT 0,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	-- Every access token this server mints is registered here so it can be revoked before
	-- it expires. Services that validate tokens offline against JWKS will not observe a
	-- revocation until expiry; those needing immediate effect must call /oauth/userinfo.
	CREATE TABLE IF NOT EXISTS issued_tokens (
		jti TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		client_id TEXT NOT NULL,
		expires_at DATETIME NOT NULL,
		revoked_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_issued_tokens_user ON issued_tokens(user_id);
	CREATE INDEX IF NOT EXISTS idx_issued_tokens_expiry ON issued_tokens(expires_at);

	CREATE TABLE IF NOT EXISTS audit_events (
		id TEXT PRIMARY KEY,
		actor_id TEXT,
		actor_username TEXT,
		action TEXT NOT NULL,
		target_id TEXT,
		target_type TEXT,
		ip_address TEXT NOT NULL,
		user_agent TEXT NOT NULL,
		outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
		details_json TEXT,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);

	CREATE TABLE IF NOT EXISTS system_settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	-- A step-up token is proof that the live session just re-proved the account's own
	-- credentials. Account-security changes consume one, so a stolen session alone cannot
	-- replace MFA or reissue recovery codes.
	CREATE TABLE IF NOT EXISTS step_up_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		session_id TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		expires_at DATETIME NOT NULL,
		used_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_step_up_tokens_hash ON step_up_tokens(token_hash);

	CREATE TABLE IF NOT EXISTS webauthn_credentials (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		credential_id TEXT NOT NULL UNIQUE,
		public_key_spki TEXT NOT NULL,
		sign_count INTEGER NOT NULL DEFAULT 0,
		name TEXT NOT NULL,
		backup_eligible INTEGER NOT NULL DEFAULT 0,
		backup_state INTEGER NOT NULL DEFAULT 0,
		last_used_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id);

	CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		challenge TEXT NOT NULL UNIQUE,
		purpose TEXT NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_value ON webauthn_challenges(challenge);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	if err := s.migrateSyncEventsUserReference(); err != nil {
		return err
	}
	if err := s.migrateNativeDevicePlatform(); err != nil {
		return err
	}
	if err := s.migrateNativeDevicePushTokenReplayState(); err != nil {
		return err
	}
	if err := s.migrateNativeDeviceCanSignOn(); err != nil {
		return err
	}
	if err := s.migrateDevicePairingTokenSignOn(); err != nil {
		return err
	}
	if err := s.migrateDevicePairingTokenPINFailures(); err != nil {
		return err
	}
	if err := s.migrateNativeDeviceAttestation(); err != nil {
		return err
	}
	if err := s.migrateNativeDevicePushTransport(); err != nil {
		return err
	}
	if err := s.migrateNativeDeviceCHECKs(); err != nil {
		return err
	}
	if err := s.migrateSCIM(); err != nil {
		return err
	}
	if err := s.migratePairedSystemsMetadata(); err != nil {
		return err
	}
	if err := s.migrateOAuthClientLauncherMetadata(); err != nil {
		return err
	}

	if err := s.migrateSyncEventLease(); err != nil {
		return err
	}
	if err := s.migrateSyncDelivery(); err != nil {
		return err
	}
	if err := s.migrateLegacyDevicePairingTokens(); err != nil {
		return err
	}
	if err := s.migrateLegacyPairedSystems(); err != nil {
		return err
	}
	if err := s.migrateAuthenticationEvidence(); err != nil {
		return err
	}
	if err := s.migrateStepUpChallenges(); err != nil {
		return err
	}
	if err := s.migrateAppRegistry(); err != nil {
		return err
	}
	if err := s.migrateAppAccess(); err != nil {
		return err
	}
	if err := s.migrateAppAuthentication(); err != nil {
		return err
	}
	if err := s.migrateAuthorizationInteractions(); err != nil {
		return err
	}
	if err := s.migrateClientSessions(); err != nil {
		return err
	}
	if err := s.migrateOnboarding(); err != nil {
		return err
	}
	if err := s.migrateInboundSCIM(); err != nil {
		return err
	}
	if err := s.migrateInboundSCIMGroups(); err != nil {
		return err
	}
	if err := s.migrateAppRoles(); err != nil {
		return err
	}
	if err := s.migrateDelegations(); err != nil {
		return err
	}
	if err := s.migrateAccessRequests(); err != nil {
		return err
	}
	if err := s.migrateAuditIndexes(); err != nil {
		return err
	}
	if err := s.migrateLogoutDeliveries(); err != nil {
		return err
	}
	if err := s.migrateEnrollmentPolicy(); err != nil {
		return err
	}
	if err := s.migrateProvisioning(); err != nil {
		return err
	}
	if err := s.migrateReconcile(); err != nil {
		return err
	}
	if err := s.migrateAlerts(); err != nil {
		return err
	}
	if err := s.migrateRestoreHold(); err != nil {
		return err
	}
	if err := s.migrateLauncherPrefs(); err != nil {
		return err
	}
	if err := s.migrateRefreshTokens(); err != nil {
		return err
	}
	if err := s.migrateLoginFailuresBySource(); err != nil {
		return err
	}
	if err := s.migrateSharedState(); err != nil {
		return err
	}
	return s.migratePasswordChangeRequired()
}

// migrateLoginFailuresBySource rebuilds the account-keyed failure counter as one per
// account and client address. Its rows are short-lived counters, so they are dropped,
// not carried over: an upgrade at worst forgets a few recent failures.
func (s *Store) migrateLoginFailuresBySource() error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('login_failures') WHERE name='source'`).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := s.db.Exec(`DROP TABLE login_failures;
	CREATE TABLE login_failures (
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		source TEXT NOT NULL DEFAULT '',
		failures INTEGER NOT NULL DEFAULT 0,
		last_failure_at DATETIME NOT NULL,
		PRIMARY KEY (user_id, source)
	);`)
	return err
}

// migrateSyncEventLease adds the delivery lease column to pre-existing databases.
func (s *Store) migrateSyncEventLease() error {
	rows, err := s.db.Query(`PRAGMA table_info(account_sync_events)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == "lease_until" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE account_sync_events ADD COLUMN lease_until DATETIME`)
	return err
}

// migrateOAuthClientLauncherMetadata adds the admin-editable launcher description and icon
// to pre-existing databases. Both default to empty: a card an admin has never described
// shows no description rather than an invented one.
func (s *Store) migrateOAuthClientLauncherMetadata() error {
	for column, ddl := range map[string]string{
		"description":                    `ALTER TABLE oauth_clients ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
		"icon_name":                      `ALTER TABLE oauth_clients ADD COLUMN icon_name TEXT NOT NULL DEFAULT ''`,
		"post_logout_redirect_uris_json": `ALTER TABLE oauth_clients ADD COLUMN post_logout_redirect_uris_json TEXT NOT NULL DEFAULT '[]'`,
		"launcher_name":                  `ALTER TABLE oauth_clients ADD COLUMN launcher_name TEXT NOT NULL DEFAULT ''`,
		"launcher_audience":              `ALTER TABLE oauth_clients ADD COLUMN launcher_audience TEXT NOT NULL DEFAULT ''`,
	} {
		var count int
		if err := s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('oauth_clients') WHERE name = ?`, column).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			if _, err := s.db.Exec(ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) migratePairedSystemsMetadata() error {
	rows, err := s.db.Query(`PRAGMA table_info(paired_systems)`)
	if err != nil {
		return err
	}
	defer rows.Close()

	hasDesc := false
	hasIcon := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "description" {
			hasDesc = true
		}
		if name == "icon_url" {
			hasIcon = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasDesc {
		if _, err := s.db.Exec(`ALTER TABLE paired_systems ADD COLUMN description TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if !hasIcon {
		if _, err := s.db.Exec(`ALTER TABLE paired_systems ADD COLUMN icon_url TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateNativeDevicePlatform() error {
	rows, err := s.db.Query(`PRAGMA table_info(native_devices)`)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "platform" {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE native_devices ADD COLUMN platform TEXT NOT NULL DEFAULT 'android' CHECK (platform IN ('android', 'ios', 'macos'))`)
	return err
}

// migrateNativeDevicePushTokenReplayState adds the monotonic timestamp used to reject
// replayed device-signed push-token refreshes on databases created before that protocol.
func (s *Store) migrateNativeDevicePushTokenReplayState() error {
	rows, err := s.db.Query(`PRAGMA table_info(native_devices)`)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "push_token_updated_at_ms" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE native_devices ADD COLUMN push_token_updated_at_ms INTEGER NOT NULL DEFAULT 0`)
	return err
}

func (s *Store) migrateNativeDeviceCanSignOn() error {
	return s.addColumnIfMissing("native_devices", "can_sign_on", `ALTER TABLE native_devices ADD COLUMN can_sign_on BOOLEAN NOT NULL DEFAULT 0`)
}

func (s *Store) migrateDevicePairingTokenSignOn() error {
	return s.addColumnIfMissing("device_pairing_tokens", "sign_on", `ALTER TABLE device_pairing_tokens ADD COLUMN sign_on BOOLEAN NOT NULL DEFAULT 0`)
}

func (s *Store) migrateDevicePairingTokenPINFailures() error {
	return s.addColumnIfMissing("device_pairing_tokens", "pin_failures", `ALTER TABLE device_pairing_tokens ADD COLUMN pin_failures INTEGER NOT NULL DEFAULT 0`)
}

func (s *Store) migrateNativeDeviceAttestation() error {
	for _, m := range []struct{ col, alter string }{
		{"attested_level", `ALTER TABLE native_devices ADD COLUMN attested_level TEXT NOT NULL DEFAULT 'none'`},
		{"attested_at", `ALTER TABLE native_devices ADD COLUMN attested_at DATETIME`},
		{"boot_state", `ALTER TABLE native_devices ADD COLUMN boot_state TEXT NOT NULL DEFAULT 'unknown'`},
		{"attestation_serials", `ALTER TABLE native_devices ADD COLUMN attestation_serials TEXT NOT NULL DEFAULT '[]'`},
	} {
		if err := s.addColumnIfMissing("native_devices", m.col, m.alter); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateNativeDevicePushTransport() error {
	for _, m := range []struct{ col, alter string }{
		{"push_transport", `ALTER TABLE native_devices ADD COLUMN push_transport TEXT NOT NULL DEFAULT 'fcm' CHECK (push_transport IN ('fcm', 'unifiedpush'))`},
		{"push_p256dh", `ALTER TABLE native_devices ADD COLUMN push_p256dh TEXT`},
		{"push_auth", `ALTER TABLE native_devices ADD COLUMN push_auth TEXT`},
	} {
		if err := s.addColumnIfMissing("native_devices", m.col, m.alter); err != nil {
			return err
		}
	}
	return nil
}

// nativeDevicesSchema is shared by the base schema and migrateNativeDeviceCHECKs.
const nativeDevicesSchema = `
	CREATE TABLE IF NOT EXISTS native_devices (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		device_name TEXT NOT NULL,
		device_identifier TEXT NOT NULL,
		platform TEXT NOT NULL DEFAULT 'android' CHECK (platform IN ('android', 'ios', 'macos', 'linux')),
		public_key TEXT,
		push_token TEXT,
		push_token_updated_at_ms INTEGER NOT NULL DEFAULT 0,
		push_transport TEXT NOT NULL DEFAULT 'fcm' CHECK (push_transport IN ('fcm', 'unifiedpush', 'ubuntupush')),
		push_p256dh TEXT,
		push_auth TEXT,
		is_mfa_approver BOOLEAN NOT NULL DEFAULT 0,
		can_sign_on BOOLEAN NOT NULL DEFAULT 0,
		attested_level TEXT NOT NULL DEFAULT 'none',
		attested_at DATETIME,
		boot_state TEXT NOT NULL DEFAULT 'unknown',
		attestation_serials TEXT NOT NULL DEFAULT '[]',
		last_seen_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(user_id, device_identifier)
	);
	CREATE INDEX IF NOT EXISTS idx_native_devices_user ON native_devices(user_id);
`

// nativeDeviceColumns is every native_devices column, in schema order.
const nativeDeviceColumns = `id, user_id, device_name, device_identifier, platform, public_key, push_token, push_token_updated_at_ms, push_transport, push_p256dh, push_auth, is_mfa_approver, can_sign_on, attested_level, attested_at, boot_state, attestation_serials, last_seen_at, created_at`

// migrateNativeDeviceCHECKs widens the platform and push_transport CHECKs (linux, ubuntupush).
// SQLite cannot alter a CHECK, so the rows are copied out and the table is recreated under
// its own name: no RENAME, so the views that read it (enrolled_factors) are untouched.
func (s *Store) migrateNativeDeviceCHECKs() error {
	var definition string
	if err := s.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'native_devices'`).Scan(&definition); err != nil {
		return err
	}
	if strings.Contains(definition, "'ubuntupush'") {
		return nil
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Foreign keys are off on this connection only, as SQLite's table rebuild requires, so rows
	// are copied exactly: an orphan left by an older, unenforced database cannot stop startup.
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() {
		if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // never pool it unenforced
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TEMP TABLE native_devices_copy AS SELECT ` + nativeDeviceColumns + ` FROM native_devices;
		DROP TABLE native_devices;` + nativeDevicesSchema + `
		INSERT INTO native_devices (` + nativeDeviceColumns + `) SELECT ` + nativeDeviceColumns + ` FROM native_devices_copy;
		DROP TABLE native_devices_copy;`); err != nil {
		return err
	}
	return tx.Commit()
}

// addColumnIfMissing runs alter unless table already has column.
func (s *Store) addColumnIfMissing(table, column, alter string) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n); err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	_, err := s.db.Exec(alter)
	return err
}

// migrateLegacyDevicePairingTokens removes the pre-hash pin_code column. Pairing tokens
// expire in 90 seconds, so preserving plaintext credentials during a schema migration is
// strictly worse than forcing a fresh pairing attempt.
func (s *Store) migrateLegacyDevicePairingTokens() error {
	var definition string
	if err := s.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'device_pairing_tokens'`).Scan(&definition); err != nil {
		return err
	}
	if !strings.Contains(strings.ToUpper(definition), "PIN_CODE") {
		return nil
	}
	_, err := s.db.Exec(`
		DROP TABLE device_pairing_tokens;
		CREATE TABLE device_pairing_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT NOT NULL UNIQUE,
			pin_hash TEXT NOT NULL,
			sign_on BOOLEAN NOT NULL DEFAULT 0,
			pin_failures INTEGER NOT NULL DEFAULT 0,
			expires_at DATETIME NOT NULL,
			used_at DATETIME,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
		CREATE INDEX idx_device_pairing_tokens_hash ON device_pairing_tokens(token_hash);`)
	return err
}

// migrateLegacyPairedSystems removes what KySignOn-era databases still carry and current
// code no longer writes: the NOT NULL paired_systems.hmac_secret_hash, which fails every
// insert (it never held a usable secret; rows are kept), and the retired
// system_pairing_tokens table, whose foreign key without ON DELETE blocks deleting any
// user who issued a token. Those tokens expired after 90 seconds and nothing reads them.
func (s *Store) migrateLegacyPairedSystems() error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('paired_systems') WHERE name = 'hmac_secret_hash'`).Scan(&n); err != nil {
		return err
	}
	if n == 1 {
		if _, err := s.db.Exec(`ALTER TABLE paired_systems DROP COLUMN hmac_secret_hash`); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`DROP TABLE IF EXISTS system_pairing_tokens`)
	return err
}

// migrateSyncEventsUserReference removes the legacy foreign key that deleted a user's
// queued deletion event with the user record. SQLite requires rebuilding a table to
// change a foreign key definition.
func (s *Store) migrateSyncEventsUserReference() error {
	var definition string
	if err := s.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'account_sync_events'`).Scan(&definition); err != nil {
		return err
	}
	if !strings.Contains(strings.ToUpper(definition), "REFERENCES USERS") {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`
		CREATE TABLE account_sync_events_new (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			system_id TEXT NOT NULL,
			event_type TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
			last_error TEXT,
			next_attempt_at DATETIME,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
		INSERT INTO account_sync_events_new
			(id, user_id, system_id, event_type, payload_json, attempts, status, last_error, next_attempt_at, created_at, updated_at)
			SELECT id, user_id, system_id, event_type, payload_json, attempts, status, last_error, next_attempt_at, created_at, updated_at
			FROM account_sync_events;
		DROP TABLE account_sync_events;
		ALTER TABLE account_sync_events_new RENAME TO account_sync_events;
		CREATE INDEX idx_sync_events_status ON account_sync_events(status);`); err != nil {
		return err
	}
	return tx.Commit()
}

// User CRUD. A new user is in the handle's org; lookups by ID see only that org's users.
func (o *OrgStore) CreateUser(u *User) error {
	now := rowTime()
	u.CreatedAt, u.UpdatedAt = now, now
	_, err := o.s.db.Exec(insertUserSQL, o.org, u.ID, u.Username, u.DisplayName, u.Email, u.PasswordHash, u.Role, u.Status, u.Pending, u.PasswordChangeRequired, u.CreatedAt, u.UpdatedAt, adminSince(u.Role, now))
	if err == nil {
		u.orgID = o.org
	}
	return staffOrgError(err)
}

const insertUserSQL = `INSERT INTO users (org_id, id, username, display_name, email, password_hash, role, status, pending, password_change_required, created_at, updated_at, admin_since) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// CreateUserWithSyncEvents is the transactional outbox path for directory creation.
func (o *OrgStore) CreateUserWithSyncEvents(u *User, audit *AuditEvent) error {
	return o.createUserWithSyncEvents(u, audit, false, nil)
}

// CreateMemberWithSyncEvents is CreateUserWithSyncEvents plus a customer org member's app
// grants (admin.user_apps_assigned), in the same transaction.
func (o *OrgStore) CreateMemberWithSyncEvents(u *User, apps MemberApps, audit *AuditEvent) error {
	return o.createUserWithSyncEvents(u, audit, false, &apps)
}

// CreateBootstrapAdmin is for the local startup/CLI only. Its fixed operator labels
// do not grant an exception to a network caller or to a sign-in address.
func (o *OrgStore) CreateBootstrapAdmin(u *User, audit *AuditEvent) error {
	// Pending and without a password: its activation link sets one over OPAQUE.
	if u.Role != "admin" || u.Status != "disabled" || !u.Pending || u.PasswordHash != "" {
		return ErrStaffOnly
	}
	return o.createUserWithSyncEvents(u, audit, true, nil)
}

func (o *OrgStore) createUserWithSyncEvents(u *User, audit *AuditEvent, bootstrap bool, apps *MemberApps) error {
	tx, err := o.beginCustomerWrite()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	u.CreatedAt, u.UpdatedAt = now, now
	claims := accountNameClaims(nil, u)
	if bootstrap {
		claims = slices.DeleteFunc(claims, func(c NameClaim) bool {
			return c.Field == nameDisplay && c.Value == "Administrator" || c.Field == nameUsername && (c.Value == "admin" || c.Value == "root" || c.Value == "administrator")
		})
	}
	if err := o.s.checkNamesTx(tx, o.org, provisionalName("admin-create", u.Username), audit, claims...); err != nil {
		return err
	}
	if _, err := tx.Exec(insertUserSQL, o.org, u.ID, u.Username, u.DisplayName, u.Email, u.PasswordHash, u.Role, u.Status, u.Pending, u.PasswordChangeRequired, u.CreatedAt, u.UpdatedAt, adminSince(u.Role, now)); err != nil {
		if isUniqueViolation(err) {
			return ErrUserConflict
		}
		return staffOrgError(err)
	}
	if err := checkStaffNamesTx(tx, o.org, u.ID); err != nil {
		return err
	}
	if err := o.s.moveStaffNameTx(tx, o.org, u.ID, "", u.Username, false, now); err != nil {
		return err
	}
	if apps != nil && u.Role == "user" {
		granted := &AuditEvent{Action: "admin.user_apps_assigned", TargetID: u.ID, TargetType: "user"}
		if audit != nil {
			granted.ActorID = audit.ActorID
		}
		if err := grantMemberAppsTx(tx, o.org, u.ID, *apps, granted, now); err != nil {
			return err
		}
	}
	if err := reconcileOrgProvisioningTx(tx, now, o.org); err != nil {
		return err
	}
	if err := recordAuditInOrgTx(tx, o.org, audit); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	u.orgID = o.org
	return nil
}

// GetUserByID finds a user of the org; another org's user reads as missing (nil).
func (o *OrgStore) GetUserByID(id string) (*User, error) {
	return scanUser(o.s.rdb.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id = ? AND id = ?`, o.org, id))
}

// PrincipalByID loads the user a pre-org credential names: a session, an authorization
// code, a refresh family, an MFA or step-up token, a device sign-on or a verified token's
// sub. Never call it with an ID from a request: that is OrgStore.GetUserByID.
func (s *Store) PrincipalByID(id string) (*User, error) {
	return scanUser(s.rdb.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// GetUserByUsername and GetUserByEmail are the pre-org lookups of sign-in, forgot-password
// and the operator commands: username and email are unique across orgs (D5).
func (s *Store) GetUserByUsername(username string) (*User, error) {
	return scanUser(s.rdb.QueryRow(`SELECT `+userColumns+` FROM users WHERE username = ?`, username))
}

func (s *Store) GetUserByEmail(email string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE email = ?`, email))
}

// ListUsers is the org's directory, without the accounts that wait for their erasure
// (DeletedUsers).
func (o *OrgStore) ListUsers() ([]User, error) {
	rows, err := o.s.db.Query(`SELECT `+userColumns+` FROM users WHERE org_id = ? AND erase_after IS NULL ORDER BY username ASC`, o.org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, *u)
	}
	return users, rows.Err()
}

// EditUser applies one request's changes to the row as read under the write lock, so a
// field the request does not touch keeps whatever a concurrent write left there. edit
// may refuse; it reports whether the change must revoke the account's access.
func (o *OrgStore) EditUser(id string, audit *AuditEvent, edit func(u *User) (revokeAccess bool, err error)) (*User, error) {
	return o.updateUser(o.beginCustomerWrite, id, audit, func(_ *sql.Tx, u *User) (bool, error) {
		if u.EraseAfter != nil {
			return false, ErrUserDeleted
		}
		return edit(u)
	})
}

// updateUser is the one account-update transaction. edit changes a copy of the row read
// under the write lock, before anything is written, so no caller writes a stale field.
// A source-owned row's status is then re-derived from its source state.
func (o *OrgStore) updateUser(begin func() (*sql.Tx, error), id string, audit *AuditEvent, edit func(tx *sql.Tx, u *User) (revokeAccess bool, err error)) (*User, error) {
	tx, err := begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stored, err := o.s.updateUserTx(tx, o.org, id, audit, edit)
	if err != nil {
		return nil, err
	}
	return stored, tx.Commit()
}

func (s *Store) updateUserTx(tx *sql.Tx, org, id string, audit *AuditEvent, edit func(*sql.Tx, *User) (bool, error)) (*User, error) {
	current, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id = ? AND id = ?`, org, id))
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, sql.ErrNoRows
	}
	next := *current
	u := &next
	revokeAccess, err := edit(tx, u)
	if err != nil {
		return nil, err
	}
	u.ID = current.ID
	if err := s.checkNamesTx(tx, org, id, audit, accountNameClaims(current, u)...); err != nil {
		return nil, err
	}
	u.ApplySourceState()
	if err := checkMailEmailTx(tx, org, audit, current, u); err != nil {
		return nil, err
	}
	moved := current.Email != u.Email && !sameAccountRecipient(current.Email, u.Email)
	if moved || u.MailAddressConfirmed {
		u.EmailUnsettled = false
	}
	if current.EmailUnsettled && !u.EmailUnsettled {
		if err := addAuditDetail(audit, "emailSettled"); err != nil {
			return nil, err
		}
	}
	oldRole, oldStatus := current.Role, current.Status
	// A newly set end date is a schedule: it must lie ahead, and scheduling the last
	// administrator's end is refused like removing them would be. An end date the row
	// already carries is left alone so the account stays editable.
	schedulingEnd := u.EndsAt != nil && (current.EndsAt == nil || !u.EndsAt.Equal(*current.EndsAt))
	if schedulingEnd {
		if err := checkExpiry(u.EndsAt, time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	if oldRole == "admin" && oldStatus == "active" && (u.Role != "admin" || u.Status != "active" || schedulingEnd) {
		if err := requirePermanentAdminTx(tx, `id<>?`, u.ID); err != nil {
			return nil, err
		}
	}
	now := rowTime()
	// The role is named only when it changes: the triggers on it refuse an account whose
	// two-step rules share no factor, and that must not hold up a disable.
	setRole, roleArgs := "", []any(nil)
	if oldRole != u.Role {
		setRole, roleArgs = `role = ?, `, []any{u.Role}
	}
	if _, err := tx.Exec(`UPDATE users SET `+setRole+`username = ?, display_name = ?, email = ?, password_hash = ?, status = ?, pending = ?, password_change_required = ?, source_active = ?, locally_disabled = ?, ends_at = ?, email_unsettled = ?, email_named = ?, updated_at = ? WHERE org_id = ? AND id = ?`, append(roleArgs, u.Username, u.DisplayName, u.Email, u.PasswordHash, u.Status, u.Pending, u.PasswordChangeRequired, u.SourceActive, u.LocallyDisabled, unixOrNil(u.EndsAt), u.EmailUnsettled, u.EmailNamed, now, org, u.ID)...); err != nil {
		if org != DefaultOrgID && isUniqueViolation(err) {
			return nil, ErrUserConflict
		}
		return nil, staffOrgError(enrollmentMutationError(err))
	}
	if oldRole != u.Role && u.Role == "admin" || current.Username != u.Username {
		if err := checkStaffNamesTx(tx, org, u.ID); err != nil {
			return nil, err
		}
	}
	if err := s.moveStaffNameTx(tx, org, u.ID, current.Username, u.Username, !current.Pending, now); err != nil {
		return nil, err
	}
	if oldRole != u.Role {
		// An administrator's age counts from the promotion (MFA reset approvers, ApproverMinAge).
		if _, err := tx.Exec(`UPDATE users SET admin_since=? WHERE org_id=? AND id=?`, adminSince(u.Role, now), org, u.ID); err != nil {
			return nil, err
		}
	}
	if current.Email != u.Email {
		if err := expireTerminationGrantTx(tx, org, u.ID); err != nil {
			return nil, err
		}
	}
	if moved || u.EmailUnsettled && !current.EmailUnsettled {
		// A new address is unproven, and a link mailed to the old one must not act on it. One
		// that the account may have left proves nothing any more either.
		if _, err := tx.Exec(`UPDATE users SET email_verified_at = NULL, email_verified_source='' WHERE org_id = ? AND id = ?`, org, u.ID); err != nil {
			return nil, err
		}
		if err := expireAccountTokensTx(tx, now, `user_id=?`, u.ID); err != nil {
			return nil, err
		}
	}
	stored, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, org, u.ID))
	if err != nil {
		return nil, err
	}
	switch {
	case oldStatus == "active" && stored.Status == "disabled":
		if err := offboardUserTx(tx, stored, false, now); err != nil {
			return nil, err
		}
	case revokeAccess || oldRole != stored.Role:
		// Any role change ends the account's sessions, tokens and links, as a revocation
		// does, so no caller can forget it. The role is read live on every request, so a
		// session opened as an ordinary user would otherwise carry administrator rights
		// (and a demoted administrator's signed ID tokens keep "role":"admin"). Ending the
		// links also covers one a delegate issued while the account was ordinary:
		// delegates never act on administrators.
		if err := revokeUserAccessTx(tx, u.ID, logoutRightsChanged, now); err != nil {
			return nil, err
		}
	}
	// The role trigger raised the authority version; access is ended, so mark it.
	if _, err := endRaisedAuthorityTx(tx, now); err != nil {
		return nil, err
	}
	if err := queueUserUpdateTx(tx, stored, now); err != nil {
		return nil, err
	}
	if err := reconcileOrgProvisioningTx(tx, now, org); err != nil {
		return nil, err
	}
	if err := recordAuditInOrgTx(tx, org, audit); err != nil {
		return nil, err
	}
	return stored, nil
}

// CountAdmins counts active administrators in every org: the first-start bootstrap's
// question. Only the default or staff org can hold one (D8).
func (p *PlatformStore) CountAdmins() (int, error) {
	var count int
	err := p.s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE ` + activeAdminSQL).Scan(&count)
	return count, err
}

// Session Management
func (s *Store) CreateSession(sess *Session) error {
	return s.CreateSessionForInteraction(sess, "", "")
}

func (s *Store) CreateSessionForInteraction(sess *Session, interactionHash, browserHash string) error {
	var tx *sql.Tx
	var err error
	if sess.Org.id != "" {
		tx, err = s.beginNarrowWrite(sess.Org.id, "user:"+sess.UserID)
	} else {
		tx, err = s.beginSignInWrite(sess.UserID)
	}
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	id, renew := sess.ID, false
	if interactionHash != "" {
		// A re-authentication (prompt=login, max_age) from a signed-in browser renews that
		// session in place, so the apps signed in under it end when the user signs out
		// instead of living on in a session no browser holds.
		var original string
		if err := tx.QueryRow(`SELECT original_session_id FROM authorization_interactions WHERE hash=? AND browser_hash=?`, interactionHash, browserHash).Scan(&original); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if original != "" {
			// One opened under earlier rights is not renewed: its ID would bring its earlier
			// tokens and codes under the new version.
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sessions WHERE id=? AND user_id=? AND expires_at>? AND `+sessionAuthoritySQL("sessions")+`)`, original, sess.UserID, now).Scan(&renew); err != nil {
				return err
			}
			if renew {
				id = original
			}
		}
		result, err := tx.Exec(`UPDATE authorization_interactions SET session_id=?,user_id=? WHERE hash=? AND browser_hash=? AND session_id='' AND expires_at>? AND (user_id='' OR user_id=?) AND (SELECT COUNT(*) FROM authorization_interactions WHERE user_id=? AND hash<>?)<10 AND created_at<=? AND EXISTS(SELECT 1 FROM users WHERE id=? AND status='active') AND (original_session_id='' OR EXISTS(SELECT 1 FROM sessions WHERE id=authorization_interactions.original_session_id AND expires_at>?))`, id, sess.UserID, interactionHash, browserHash, now, sess.UserID, sess.UserID, interactionHash, sess.PrimaryAuthenticatedAt, sess.UserID, now)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrAuthorizationInteraction
		}
		if renew {
			// Another tab's interaction this session already satisfied was proven by the
			// session's earlier sign-in; it must be proven again, as it would be by a new session.
			if _, err := tx.Exec(`UPDATE authorization_interactions SET expires_at=? WHERE session_id=? AND hash<>?`, now, id, interactionHash); err != nil {
				return err
			}
		}
	}
	// A password change, reset or disable that committed after the sign-in read the
	// account has already ended its sessions; this one must not start after it.
	// The org must be active, or this be its one export-only exception.
	if sess.LegacyUpgrade != nil {
		// The second proof passed: the new record and the session commit together, and the
		// session proves the new credential.
		if err := upgradeLegacyTx(tx, sess.UserID, sess.LegacyUpgrade, now); err != nil {
			return err
		}
		sess.ProvenCredential = CredentialStamp(sess.LegacyUpgrade.Next)
	}
	// A role, delegation or holder change after the sign-in read the account has ended
	// its sessions too; this one would carry the new rights from the older proof.
	eligible := `EXISTS(SELECT 1 FROM users JOIN orgs o ON o.id=users.org_id WHERE users.id=? AND users.status='active' AND (?='' OR ('v' || CAST(users.credential_version AS TEXT))=?)
 AND ` + authorityMatchSQL + `
 AND (o.status='active' OR ` + exportOnlySQL("users", "o") + `))`
	args := []any{sess.UserID, sess.ProvenCredential, sess.ProvenCredential, sess.ProvenAuthority, sess.ProvenAuthority}
	if sess.Org.id != "" { // the write lock was taken for this org: it must be the user's
		eligible += ` AND EXISTS(SELECT 1 FROM users WHERE id=? AND org_id=?)`
		args = append(args, sess.UserID, sess.Org.id)
	}
	if sess.ProvenHostedPasskey != "" {
		eligible += ` AND EXISTS(SELECT 1 FROM users JOIN webauthn_credentials c ON c.user_id=users.id
 WHERE ` + hostedPasskeyLoginUser + ` AND users.id=? AND c.id=?)`
		args = append(args, sess.UserID, sess.ProvenHostedPasskey)
	}
	query := `INSERT INTO sessions (session_token_hash, ip_address, user_agent, expires_at, created_at, last_active_at, primary_authenticated_at, factor_authenticated_at, factor_method, passkey_credential, passkey_token_hash, id, user_id) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS TEXT), CAST(? AS TEXT), ?, ? WHERE ` + eligible
	if renew {
		// enrollment_only starts clear, as on a new session: the fresh login decides it below.
		query = `UPDATE sessions SET session_token_hash=?, ip_address=?, user_agent=?, expires_at=?, created_at=?, last_active_at=?, primary_authenticated_at=?, factor_authenticated_at=?, factor_method=?, passkey_credential=?, passkey_token_hash=?, enrollment_only=FALSE WHERE id=? AND user_id=? AND ` + eligible
	}
	// The passkey of this sign-in, or none: a renewal clears what an earlier one left.
	var passkey, passkeyToken any
	if sess.PasskeyID != "" && sess.PasskeyUserVerified {
		passkey, passkeyToken = sess.PasskeyID, sess.SessionTokenHash
	}
	sess.IPAddress, sess.UserAgent = "", ""
	result, err := tx.Exec(query, append([]any{sess.SessionTokenHash, "", "", sess.ExpiresAt, now, now, sess.PrimaryAuthenticatedAt, sess.FactorAuthenticatedAt, sess.FactorMethod, passkey, passkeyToken, id, sess.UserID}, args...)...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		if org, err := orgRefusedTx(tx, sess.UserID); err != nil || org {
			if err == nil {
				err = ErrOrgSuspended
			}
			return err
		}
		if again, err := signInAgainTx(tx, sess.UserID, sess.ProvenAuthority); err != nil || again {
			if err == nil {
				err = ErrSignInAgain
			}
			return err
		}
		return ErrAppAccessDenied
	}
	if err := recordSessionAuthorityTx(tx, id, sess.UserID, ""); err != nil {
		return err
	}
	script := []string{`UPDATE sessions SET enrollment_only=NOT (SELECT allowed FROM mfa_session_access_v2 WHERE id=?),
 export_only=EXISTS(SELECT 1 FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.id=sessions.user_id AND u.org_id=o.id AND o.status<>'active') WHERE id=?`}
	scriptArgs := [][]any{{id, id}}
	if in := sess.SignIn; in != nil {
		script = append(script, clearFailedLoginsSQL)
		scriptArgs = append(scriptArgs, []any{sess.UserID, in.Source, in.Source})
		if e := in.Audit; e != nil {
			if e.CreatedAt.IsZero() {
				e.CreatedAt = now
			}
			s.prepareAuditForWrite(e)
			script = append(script, insertAuditEventSQL)
			scriptArgs = append(scriptArgs, auditEventArgs("", e))
		}
	}
	if err := execScript(tx, s.postgres, script, scriptArgs); err != nil {
		return err
	}
	if sess.Enrollment, err = enrollmentStatus(tx.QueryRow(enrollmentStatusSQL, id, id, id, id, id, id, sess.UserID)); err != nil {
		return err
	}
	if sess.Office != nil && !sess.Enrollment.Restricted && !sess.Enrollment.ExportOnly {
		// The day comes from the database, not this replica: a fast clock must not date
		// evidence or last_seen_on ahead. Only a sign-in from an office range reads it.
		at, err := s.databaseClock(tx)
		if err != nil {
			return err
		}
		sess.Office.Day = officeDay(at)
		if err := recordOfficeSignInTx(tx, sess.UserID, sess.Office, at); err != nil {
			return err
		}
	}
	if sess.Enrollment.ExportOnly {
		if capAt := now.Add(ExportOnlySessionTTL); capAt.Before(sess.ExpiresAt) {
			if _, err := tx.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, capAt, id); err != nil {
				return err
			}
			sess.ExpiresAt = capAt
		}
	}
	if err := recordPasskeySignInTx(tx, sess, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	sess.ID, sess.CreatedAt, sess.LastActiveAt = id, now, now
	return nil
}

// GetSessionByTokenHash returns a session within both its absolute and idle lifetime, or
// nil. The current absolute limit also applies, so shortening it ends older sessions. Both limits live in the query so callers cannot accidentally authenticate a stale
// session by forgetting either check. Like every grant, it also holds only while its
// user's org is active or the session is export-only now (sessionOrgSQL), so a full
// session never outlives a suspension or a scheduled deletion.
func (s *Store) GetSessionByTokenHash(tokenHash string, idleTTL time.Duration) (*Session, error) {
	now := time.Now().UTC()
	query := `SELECT id, user_id, session_token_hash, ip_address, user_agent, expires_at, created_at, last_active_at, primary_authenticated_at, factor_authenticated_at, factor_method FROM sessions WHERE session_token_hash = ? AND expires_at > ? AND last_active_at > ? AND created_at > ? AND workstation_client_id IS NULL AND ` + sessionOrgSQL("sessions") + ` AND ` + exportOnlyAgeSQL("sessions")
	sess := &Session{}
	err := s.rdb.QueryRow(query, tokenHash, now, now.Add(-idleTTL), now.Add(-s.SessionLimits().AbsoluteTTL()), now.Add(-ExportOnlySessionTTL)).Scan(&sess.ID, &sess.UserID, &sess.SessionTokenHash, &sess.IPAddress, &sess.UserAgent, &sess.ExpiresAt, &sess.CreatedAt, &sess.LastActiveAt, &sess.PrimaryAuthenticatedAt, &sess.FactorAuthenticatedAt, &sess.FactorMethod)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return sess, err
}

func (s *Store) TouchSession(sessionID string) error {
	query := `UPDATE sessions SET last_active_at = ? WHERE id = ?`
	_, err := s.atomicDB().Exec(query, time.Now().UTC(), sessionID)
	return err
}

func (s *Store) DeleteSession(sessionID string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, sessionID)
	return err
}

// HasAnySession reports whether userID (anyone, when empty) holds a session, used to decide
// when the first-run credentials file has served its purpose.
func (s *Store) HasAnySession(userID string) (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE ?='' OR user_id=?`, userID, userID).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) CleanupExpiredSessions() error {
	return s.deleteExpiredBatched(
		`DELETE FROM sessions WHERE expires_at < ?`,
		`DELETE FROM sessions WHERE ctid IN (SELECT ctid FROM sessions WHERE expires_at < ? LIMIT 1000)`,
		time.Now().UTC())
}

// Account lockout
//
// MaxFailedLogins failures within LockoutDuration lock the account for LockoutDuration.
// Wrong passwords count per account and client address (an IPv6 /64), so nobody can lock
// the owner out from elsewhere; a spray across many hosts is the per-account
// login_failures alert's job. Wrong second factors count for the account from every
// address (source ""): only someone holding the password can make them, and spreading
// them over addresses must not multiply the guesses.
const (
	MaxFailedLogins = 10
	LockoutDuration = 15 * time.Minute
)

// Every password attempt also counts under AccountWideSource, from any address. That
// counter never locks (IsAccountLocked ignores it), so a stranger cannot lock the owner
// out. Once it reaches AccountWideFailures with no LockoutDuration gap, it sticks: a
// spray may have found the password (login/start tells the client), so a proven password
// alone no longer signs in until a reset or administrator set clears every counter.
const (
	AccountWideSource   = "*"
	AccountWideFailures = 50
)

// RecordAccountWideFailure counts a password attempt for userID from any address. Below
// AccountWideFailures a quiet LockoutDuration starts a new count, as RecordFailedLogin;
// at or above it the count never restarts.
func (s *Store) RecordAccountWideFailure(userID string) error {
	return s.recordAccountWide(failureCounters, userID)
}

func (s *Store) recordAccountWide(t attemptTable, id string) error {
	now := time.Now().UTC()
	_, err := s.atomicDB().Exec(t.accountWideSQL, id, AccountWideSource, now, AccountWideFailures, now.Add(-LockoutDuration))
	return err
}

// PasswordUnderAttack reports whether userID's account-wide password failures have
// reached AccountWideFailures. It does not lapse with time.
func (s *Store) PasswordUnderAttack(userID string) (bool, error) {
	var hit bool
	err := s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM login_failures WHERE user_id = ? AND source = ? AND failures >= ?)`,
		userID, AccountWideSource, AccountWideFailures).Scan(&hit)
	return hit, err
}

// RecordFailedLogin counts a failure for userID from source ("" for a second factor) and
// returns the count in the current window. A failure after a quiet LockoutDuration starts
// a new window.
func (s *Store) RecordFailedLogin(userID, source string) (int, error) {
	now := time.Now().UTC()
	var failures int
	err := s.atomicDB().QueryRow(`
		INSERT INTO login_failures (user_id, source, failures, last_failure_at)
		VALUES (?, ?, 1, ?)
		ON CONFLICT(user_id, source) DO UPDATE SET
			failures = CASE WHEN login_failures.last_failure_at <= ? THEN 1 ELSE login_failures.failures + 1 END,
			last_failure_at = excluded.last_failure_at
		RETURNING failures`, userID, source, now, now.Add(-LockoutDuration)).Scan(&failures)
	return failures, err
}

// ReserveFailedLogin counts an attempt for userID from source before its proof is checked,
// as RecordFailedLogin does, but only while that counter is under MaxFailedLogins; it
// returns the new count, or 0 when the counter is already full. Check and count are one
// statement, so concurrent attempts cannot all pass a limit none of them has filled yet.
// An attempt that turns out not to be a failure hands its reservation back with
// ReleaseFailedLogin.
func (s *Store) ReserveFailedLogin(userID, source string) (int, error) {
	return s.reserveFailed(failureCounters, userID, source)
}

func (s *Store) reserveFailed(t attemptTable, id, source string) (int, error) {
	now := time.Now().UTC()
	cutoff := now.Add(-LockoutDuration)
	var failures int
	err := s.atomicDB().QueryRow(t.reserveSQL, id, source, now, cutoff, cutoff, MaxFailedLogins).Scan(&failures)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return failures, err
}

// ReservePasswordAttempt is login/start's bookkeeping before a password proof: it spends
// rates, then, if they allowed and userID is set, reserves an attempt from source
// (ReserveFailedLogin), and, if that reserved, counts it account-wide
// (RecordAccountWideFailure). Each step runs only if the one before it passed, as the
// separate calls did; on Postgres they are one statement. attempts is 0 when the counter
// was full or userID is empty; ErrRateLimited is a refusal by rates.
func (s *Store) ReservePasswordAttempt(rates Rates, userID, source string) (attempts int, err error) {
	return s.reserveAttempt(rates, failureCounters, userID, source)
}

// ReserveDecoyAttempt is ReservePasswordAttempt for a login/start whose name finds no
// account that may prove a password: the same rates and the same statements, against
// login_decoys under decoyID. Nothing reads login_decoys, so its rows lock, release and
// unlock nothing; they only make this start do the same work as a member's.
func (s *Store) ReserveDecoyAttempt(rates Rates, decoyID, source string) error {
	_, err := s.reserveAttempt(rates, decoyCounters, decoyID, source)
	return err
}

func (s *Store) reserveAttempt(rates Rates, t attemptTable, id, source string) (attempts int, err error) {
	if len(rates.Spend) == 0 && id == "" {
		return 0, nil
	}
	if !s.postgres {
		if err := s.spend(rates); err != nil || id == "" {
			return 0, err
		}
		if attempts, err = s.reserveFailed(t, id, source); err != nil || attempts == 0 {
			return attempts, err
		}
		return attempts, s.recordAccountWide(t, id)
	}
	steps, args, last := rates.ctes()
	allowed := "TRUE"
	if last != "" {
		allowed = "EXISTS(SELECT 1 FROM " + last + ")"
	}
	if id != "" {
		now := time.Now().UTC()
		cutoff := now.Add(-LockoutDuration)
		steps = append(steps, strings.ReplaceAll(t.reserveCTE, "@allowed", allowed), t.accountCTE)
		args = append(args, id, source, now, cutoff, cutoff, MaxFailedLogins,
			id, AccountWideSource, now, AccountWideFailures, cutoff)
	} else {
		steps = append(steps, `reserve AS (SELECT 0 AS failures WHERE FALSE)`)
	}
	var ok bool
	err = s.atomicDB().QueryRow(`WITH `+strings.Join(steps, ",\n")+`
		SELECT `+allowed+`, COALESCE((SELECT failures FROM reserve), 0)`, args...).Scan(&ok, &attempts)
	if err == nil && !ok {
		err = ErrRateLimited
	}
	return attempts, err
}

// ReleaseFailedLogin hands back one attempt ReserveFailedLogin counted for each source, for
// a proof that succeeded or could not be checked. On Postgres several sources go as one
// pipeline: one round trip.
func (s *Store) ReleaseFailedLogin(userID string, sources ...string) error {
	script, args := make([]string, len(sources)), make([][]any, len(sources))
	for i, source := range sources {
		script[i], args[i] = `UPDATE login_failures SET failures = failures - 1 WHERE user_id = ? AND source = ? AND failures > 0`, []any{userID, source}
	}
	return execScript(s.atomicDB(), s.postgres, script, args)
}

// IsAccountLocked reports whether the account is locked for source: its failures from
// that address, or its second-factor failures, have reached the limit inside the window.
func (s *Store) IsAccountLocked(userID, source string) (bool, error) {
	var locked bool
	err := s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM login_failures WHERE user_id = ? AND source IN (?, '') AND failures >= ? AND last_failure_at > ?)`,
		userID, source, MaxFailedLogins, time.Now().UTC().Add(-LockoutDuration)).Scan(&locked)
	return locked, err
}

// DeleteExpiredLoginFailures drops counters whose window has passed, except a stuck
// account-wide one (at most one per account); with one row per account and address,
// nothing else bounds the table. It sweeps login_decoys on the same window.
func (s *Store) DeleteExpiredLoginFailures() error {
	cutoff := time.Now().UTC().Add(-LockoutDuration)
	if _, err := s.atomicDB().Exec(`DELETE FROM login_failures WHERE last_failure_at <= ? AND NOT (source = ? AND failures >= ?)`,
		cutoff, AccountWideSource, AccountWideFailures); err != nil {
		return err
	}
	// Decoy counters never stick: nothing reads them, so a lapsed one is only space.
	_, err := s.atomicDB().Exec(`DELETE FROM login_decoys WHERE last_failure_at <= ?`, cutoff)
	return err
}

// ClearFailedLogins forgets userID's failures from source and its second-factor failures
// after a full proof from source; an empty source (an administrator setting the password)
// forgets them all.
func (s *Store) ClearFailedLogins(userID, source string) error {
	_, err := s.atomicDB().Exec(clearFailedLoginsSQL, userID, source, source)
	return err
}

const clearFailedLoginsSQL = `DELETE FROM login_failures WHERE user_id = ? AND (? = '' OR source IN (?, ''))`

// System Pairing & Sync Management
func (s *Store) CreatePairedSystem(ps *PairedSystem, audit *AuditEvent) error {
	query := `INSERT INTO paired_systems (id, name, system_type, description, icon_url, callback_url, hmac_secret_encrypted, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	ps.CreatedAt = time.Now().UTC()
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		_, err := tx.Exec(query, ps.ID, ps.Name, ps.SystemType, ps.Description, ps.IconURL, ps.CallbackURL, ps.HMACSecretEncrypted, ps.Status, ps.CreatedAt)
		return err
	})
}

func (s *Store) GetPairedSystemByID(id string) (*PairedSystem, error) {
	query := `SELECT id, name, system_type, description, icon_url, callback_url, hmac_secret_encrypted, status, last_synced_at, created_at, groups_enabled, reconcile_hours, provisioning_hold FROM paired_systems WHERE id = ?`
	ps := &PairedSystem{}
	err := s.db.QueryRow(query, id).Scan(&ps.ID, &ps.Name, &ps.SystemType, &ps.Description, &ps.IconURL, &ps.CallbackURL, &ps.HMACSecretEncrypted, &ps.Status, &ps.LastSyncedAt, &ps.CreatedAt, &ps.GroupsEnabled, &ps.ReconcileHours, &ps.ProvisioningHold)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return ps, err
}

func (s *Store) ListAllPairedSystems() ([]PairedSystem, error) {
	query := `SELECT id, name, system_type, description, icon_url, callback_url, hmac_secret_encrypted, status, last_synced_at, created_at, groups_enabled, reconcile_hours, provisioning_hold FROM paired_systems ORDER BY created_at ASC`
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var systems []PairedSystem
	for rows.Next() {
		var ps PairedSystem
		if err := rows.Scan(&ps.ID, &ps.Name, &ps.SystemType, &ps.Description, &ps.IconURL, &ps.CallbackURL, &ps.HMACSecretEncrypted, &ps.Status, &ps.LastSyncedAt, &ps.CreatedAt, &ps.GroupsEnabled, &ps.ReconcileHours, &ps.ProvisioningHold); err != nil {
			return nil, err
		}
		systems = append(systems, ps)
	}
	return systems, rows.Err()
}

// DeletePairedSystem unpairs a downstream system and records the removal in the same
// transaction, reporting whether a row actually went away.
func (s *Store) DeletePairedSystem(systemID string, audit *AuditEvent) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM paired_systems WHERE id = ?`, systemID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	// Its attempts go with the delete_sync_delivery_system trigger; queued events
	// could never be delivered and would otherwise be revived on every reconcile.
	if _, err := tx.Exec(`DELETE FROM account_sync_events WHERE system_id = ?`, systemID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM system_settings WHERE key = ?`, recoveryResyncSetting+systemID); err != nil {
		return false, err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

const syncEventColumns = `id, user_id, system_id, event_type, payload_json, attempts, status, last_error, next_attempt_at, created_at, updated_at, claim_token, revision, delivery_revision, org_id`

func scanSyncEvents(rows *sql.Rows) ([]AccountSyncEvent, error) {
	defer rows.Close()
	var events []AccountSyncEvent
	for rows.Next() {
		var ev AccountSyncEvent
		var lastErr sql.NullString
		var next sql.NullTime
		if err := rows.Scan(&ev.ID, &ev.UserID, &ev.SystemID, &ev.EventType, &ev.PayloadJSON,
			&ev.Attempts, &ev.Status, &lastErr, &next, &ev.CreatedAt, &ev.UpdatedAt, &ev.ClaimToken, &ev.Revision, &ev.DeliveryRevision, &ev.OrgID); err != nil {
			return nil, err
		}
		if lastErr.Valid {
			ev.LastError = lastErr.String
		}
		if next.Valid {
			t := next.Time
			ev.NextAttempt = &t
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

// GetPendingSyncEvents returns undelivered events regardless of when they are next due.
func (s *Store) GetPendingSyncEvents(limit int) ([]AccountSyncEvent, error) {
	rows, err := s.db.Query(`SELECT `+syncEventColumns+` FROM account_sync_events
		WHERE status IN ('pending', 'failed') AND attempts < 5 ORDER BY created_at ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	return scanSyncEvents(rows)
}

// ClaimDueSyncEvents takes ownership of due events for the duration of lease before any
// network I/O happens. Only unsent claims expire automatically; BeginSyncDelivery holds
// the resource durably once a dispatcher might send a remote write.
func (s *Store) ClaimDueSyncEvents(limit int, lease time.Duration) ([]AccountSyncEvent, error) {
	now := time.Now().UTC()
	slowSince := now.Add(-busySlowFor)
	// Removals and MFA resets can remain pending beyond the normal attempt budget.
	due := `
		WHERE status = 'pending'
          AND ` + firstOfItsPersonSQL("account_sync_events") + `
          AND NOT EXISTS (SELECT 1 FROM paired_systems p WHERE p.id=account_sync_events.system_id
            AND (p.status='disabled' OR p.provisioning_hold
             OR p.system_type NOT IN ` + deliverableTypes + `))
		  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
		  AND (lease_until IS NULL OR lease_until <= ?)
		  AND NOT ` + s.behindRemovalSQL()
	if ready, err := s.pollHasWork(`SELECT EXISTS(`+s.waitingRemovalsSQL()+`SELECT 1 FROM account_sync_events `+due+` AND (NOT `+s.slowedSQL()+` OR `+s.slowTurnSQL()+`)) OR EXISTS(
 SELECT 1 FROM account_sync_events WHERE id IN (`+expiredAttemptsSQL+`) AND `+s.removalSQL()+`) OR EXISTS(
 SELECT 1 FROM sync_delivery_attempts a WHERE `+releasableByVersionSQL()+`)`, now, now, now, now, slowSince, slowSince, now, now, now, now); err != nil || !ready {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := s.releaseFencesForRemovalsTx(tx, now); err != nil {
		return nil, err
	}
	released, audited, err := releaseFencesByVersionTx(tx, now)
	if err != nil {
		return nil, err
	}
	commit := func() error {
		if err := tx.Commit(); err != nil {
			return err
		}
		if released > 0 {
			log.Printf(`{"level":"INFO","component":"sync","event":"unanswered_updates_released","count":%d,"audited":%d}`, released, audited)
		}
		return nil
	}

	rows, err := tx.Query(s.waitingRemovalsSQL()+`SELECT `+syncEventColumns+` FROM account_sync_events `+due+` AND NOT `+s.slowedSQL()+`
		ORDER BY created_at, rowid LIMIT ?`, now, now, now, now, slowSince, limit)
	if err != nil {
		return nil, err
	}
	events, err := scanSyncEvents(rows)
	if err != nil {
		return nil, err
	}
	// A connector that was busy lately gets one create or update per claim, outside the limit, so
	// its backlog takes no place from the others.
	slow, err := scanStrings(tx.Query(`SELECT id FROM paired_systems WHERE busy_until>? AND busy_until<=? AND status<>'disabled' ORDER BY id`, slowSince, now))
	if err != nil {
		return nil, err
	}
	for _, id := range slow {
		rows, err := tx.Query(s.waitingRemovalsSQL()+`SELECT `+syncEventColumns+` FROM account_sync_events `+due+` AND `+s.slowTurnSQL()+` AND system_id=?
		ORDER BY created_at, rowid LIMIT 1`, now, now, now, now, slowSince, now, now, id)
		if err != nil {
			return nil, err
		}
		turn, err := scanSyncEvents(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, turn...)
	}
	if len(events) == 0 {
		return nil, commit()
	}
	dbNow, err := s.databaseClock(tx)
	if err != nil {
		return nil, err
	}
	picked := events
	events = events[:0]
	appliesByVersion := map[string]bool{}
	for _, ev := range picked {
		if ev.EventType == "user.mfa_reset" {
			// The next claim takes the removal it now waits behind.
			if moved, err := letRemovalGoFirstTx(tx, ev, now); err != nil {
				return nil, err
			} else if moved {
				continue
			}
		}
		if err := renewOvertakenTx(tx, &ev); err != nil {
			return nil, err
		}
		// A receiver that applies by version may have applied an event that already has one, and
		// refuses that version with other content. A change of roles queues its own update.
		if ev.DeliveryRevision != 0 {
			byVersion, known := appliesByVersion[ev.SystemID]
			if !known {
				if err := tx.QueryRow(`SELECT `+appliesByVersionSQL("?"), ev.SystemID).Scan(&byVersion); err != nil {
					return nil, err
				}
				appliesByVersion[ev.SystemID] = byVersion
			}
			if byVersion {
				events = append(events, ev)
				continue
			}
		}
		if err := prepareSyncDeliveryTx(tx, &ev, dbNow); err != nil {
			return nil, err
		}
		if err := refreshSyncEventProfileTx(tx, &ev); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}

	until := now.Add(lease)
	stmt, err := tx.Prepare(`UPDATE account_sync_events SET lease_until = ?, updated_at = ?, claim_token = ?
		WHERE id = ? AND (lease_until IS NULL OR lease_until <= ?)`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	claimed := make([]AccountSyncEvent, 0, len(events))
	for _, ev := range events {
		ev.ClaimToken = uuid.New().String()
		res, err := stmt.Exec(until, now, ev.ClaimToken, ev.ID, now)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return nil, err
		} else if n == 1 {
			claimed = append(claimed, ev)
		}
	}
	return claimed, commit()
}

// GetDueSyncEvents returns pending events whose backoff has elapsed, without claiming them.
// Use ClaimDueSyncEvents for anything that then delivers them.
func (s *Store) GetDueSyncEvents(limit int) ([]AccountSyncEvent, error) {
	rows, err := s.db.Query(`SELECT `+syncEventColumns+` FROM account_sync_events
		WHERE status = 'pending' AND attempts < 5
		  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
		ORDER BY created_at ASC LIMIT ?`, time.Now().UTC(), limit)
	if err != nil {
		return nil, err
	}
	return scanSyncEvents(rows)
}

// UpdateSyncEventStatus records the outcome of an attempt and releases the delivery lease.
func (s *Store) UpdateSyncEventStatus(eventID, status, lastError string, attempts int, nextAttempt *time.Time) error {
	query := `UPDATE account_sync_events SET status = ?, last_error = ?, attempts = ?, next_attempt_at = ?, lease_until = NULL, updated_at = ? WHERE id = ?`
	var next any
	if nextAttempt != nil {
		next = *nextAttempt
	}
	_, err := s.db.Exec(query, status, lastError, attempts, next, time.Now().UTC(), eventID)
	return err
}

// ReleaseSyncEventLease drops a claim without recording an attempt, for events this pass
// decided not to deliver.
func (s *Store) ReleaseSyncEventLease(eventID string) error {
	_, err := s.db.Exec(`UPDATE account_sync_events SET lease_until = NULL WHERE id = ?`, eventID)
	return err
}

func (s *Store) DeleteDeliveredSyncEvents(olderThan time.Time) error {
	_, err := s.db.Exec(`DELETE FROM account_sync_events WHERE status = 'delivered' AND updated_at < ?`, olderThan)
	return err
}

// Native Device & MFA Methods
func (s *Store) CreateDevicePairingToken(token *DevicePairingToken, audit *AuditEvent) error {
	query := `INSERT INTO device_pairing_tokens (id, user_id, token_hash, pin_hash, proof_key, sign_on, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		// Codes of one person are in the order they were issued, whichever replica's clock is ahead.
		token.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
		var last time.Time
		err := tx.QueryRow(`SELECT created_at FROM device_pairing_tokens WHERE user_id = ? ORDER BY created_at DESC LIMIT 1`, token.UserID).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && !token.CreatedAt.After(last) {
			token.CreatedAt = last.UTC().Truncate(time.Microsecond).Add(time.Microsecond)
		}
		_, err = tx.Exec(query, token.ID, token.UserID, token.TokenHash, token.PINHash, token.ProofKey, token.SignOn, token.ExpiresAt, token.CreatedAt)
		return err
	})
}

const devicePairingTokenColumns = `id, user_id, token_hash, pin_hash, proof_key, sign_on, expires_at, used_at, created_at`

func scanDevicePairingToken(row interface{ Scan(...any) error }) (*DevicePairingToken, error) {
	t := &DevicePairingToken{}
	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.PINHash, &t.ProofKey, &t.SignOn, &t.ExpiresAt, &t.UsedAt, &t.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return t, err
}

func (s *Store) GetValidDevicePairingToken(tokenHash string) (*DevicePairingToken, error) {
	return scanDevicePairingToken(s.db.QueryRow(
		`SELECT `+devicePairingTokenColumns+` FROM device_pairing_tokens
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		tokenHash, time.Now().UTC()))
}

// ListValidDevicePairingTokens returns a user's live, unredeemed pairing tokens that have a proof key.
func (s *Store) ListValidDevicePairingTokens(userID string) ([]*DevicePairingToken, error) {
	rows, err := s.db.Query(
		`SELECT `+devicePairingTokenColumns+` FROM device_pairing_tokens
		 WHERE user_id = ? AND proof_key != '' AND used_at IS NULL AND expires_at > ?`,
		userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DevicePairingToken
	for rows.Next() {
		t, err := scanDevicePairingToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// PairingPINBudget is how many wrong PINs end the PIN of a pairing token.
const PairingPINBudget = 5

// MatchDevicePairingPIN resolves a PIN within a single user's live pairing tokens. A global
// lookup would let any live PIN in the deployment match. Every miss counts against each of the
// user's live tokens, unused or spent and still repeatable, and the miss that spends a token's
// PairingPINBudget ends its PIN only: the QR code, which nobody can guess, keeps working.
// Lookup and count share one immediate transaction, so concurrent guesses cannot overspend. A
// PIN that already paired exactly this key and identifier (PairedAgain) is no guess: it returns
// nil uncounted. Any other spent PIN is a miss like an unknown one.
func (s *Store) MatchDevicePairingPIN(userID, pinHash, publicKey, deviceIdentifier string) (*DevicePairingToken, error) {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	t, err := scanDevicePairingToken(tx.QueryRow(
		`SELECT `+devicePairingTokenColumns+` FROM device_pairing_tokens
		 WHERE user_id = ? AND pin_hash = ? AND pin_hash != '' AND used_at IS NULL AND expires_at > ?`,
		userID, pinHash, now))
	if err != nil || t != nil {
		return t, err
	}
	var again bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 `+pairedAgainSQL+` AND t.user_id = ? AND t.pin_hash = ? AND t.pin_hash != '')`,
		now, publicKey, deviceIdentifier, userID, pinHash).Scan(&again); err != nil || again {
		return nil, err
	}

	// Each code has the budget for itself: a later code doesn't pay for earlier misses.
	if _, err := tx.Exec(`UPDATE device_pairing_tokens SET pin_failures = pin_failures + 1,
		pin_hash = CASE WHEN pin_failures + 1 >= ? THEN '' ELSE pin_hash END
		WHERE user_id = ? AND (used_at IS NULL OR device_id != '') AND pin_hash != '' AND expires_at > ?`, PairingPINBudget, userID, now); err != nil {
		return nil, err
	}
	return nil, tx.Commit()
}

// pairedAgainSQL selects spent codes (t) that are still within their lifetime, with the device
// (d) each one enrolled, while that device is still in the pairing the code made (with the
// given key and identifier), still approves, and its account and organisation are active.
// Arguments: now, key, identifier.
var pairedAgainSQL = `FROM device_pairing_tokens t
	JOIN native_devices d ON d.id = t.device_id AND d.user_id = t.user_id AND t.device_pairing = ` + devicePairingSQL + `
	JOIN users u ON u.id = t.user_id
	WHERE t.used_at IS NOT NULL AND t.expires_at > ? AND d.public_key = ? AND d.device_identifier = ? AND d.is_mfa_approver
	  AND u.status = 'active' AND (u.ends_at IS NULL OR u.ends_at > unixepoch()) AND ` + orgActiveSQL("u")

// PairedCode is a spent pairing code and the device it enrolled.
type PairedCode struct {
	Code   *DevicePairingToken
	Device *NativeDevice
}

// PairedAgain returns the spent codes that enrolled exactly this key and identifier (see
// pairedAgainSQL), of the user or with the token hash; the caller still has to match the
// request's code against each. The device is read with the check, so it is one that passed it.
// It changes nothing.
func (s *Store) PairedAgain(userID, tokenHash, publicKey, deviceIdentifier string) ([]PairedCode, error) {
	rows, err := s.rdb.Query(`SELECT `+nativeDeviceFieldsSQL+`, t.id, t.user_id, t.token_hash, t.pin_hash, t.proof_key, t.used_at `+pairedAgainSQL+`
		AND (t.user_id = ? OR t.token_hash = ?)`,
		time.Now().UTC(), publicKey, deviceIdentifier, userID, tokenHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PairedCode
	for rows.Next() {
		t := &DevicePairingToken{}
		dev, err := s.scanNativeDevice(rows, &t.ID, &t.UserID, &t.TokenHash, &t.PINHash, &t.ProofKey, &t.UsedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, PairedCode{t, dev})
	}
	return out, rows.Err()
}

// ExpireDevicePairingTokens forces a user's outstanding pairing tokens to expire.
func (s *Store) ExpireDevicePairingTokens(userID string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE device_pairing_tokens SET expires_at = ? WHERE user_id = ?`, at, userID)
	return err
}

// DeleteExpiredDevicePairingTokens keeps a spent code while the user still has an unspent one
// issued before it: with replicas' clocks apart the earlier may expire last, and the spent
// code's row is what refuses it (RegisterNativeDeviceWithPairingToken).
func (s *Store) DeleteExpiredDevicePairingTokens() error {
	const expired = `expires_at < ? AND NOT (used_at IS NOT NULL AND EXISTS (SELECT 1 FROM device_pairing_tokens earlier
		WHERE earlier.user_id = device_pairing_tokens.user_id AND earlier.used_at IS NULL AND earlier.created_at < device_pairing_tokens.created_at))`
	return s.deleteExpiredBatched(
		`DELETE FROM device_pairing_tokens WHERE `+expired,
		`DELETE FROM device_pairing_tokens WHERE ctid IN (SELECT ctid FROM device_pairing_tokens WHERE `+expired+` LIMIT 1000)`,
		time.Now().UTC())
}

// ConsumeDevicePairingToken atomically spends a pairing token, reporting false if another
// registration spent it first.
func (s *Store) ConsumeDevicePairingToken(tokenID string) (bool, error) {
	now := time.Now().UTC()
	res, err := s.db.Exec(
		`UPDATE device_pairing_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
		now, tokenID, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// RegisterNativeDeviceWithPairingToken atomically spends a live pairing token and
// enrols the device as a push MFA approver. audit, when set, builds the audit row from the
// stored device (a re-pair keeps the stored id) and commits it with the enrolment. A code
// issued before the one the phone is paired with now is not spent and reports false: that
// request was overtaken, and the phone no longer has its key.
func (s *Store) RegisterNativeDeviceWithPairingToken(tokenID string, dev *NativeDevice, method *MFAMethod, audit func(*NativeDevice) *AuditEvent) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	res, err := tx.Exec(
		`UPDATE device_pairing_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?
		AND NOT EXISTS (SELECT 1 FROM device_pairing_tokens later
			JOIN native_devices d ON d.id = later.device_id AND d.user_id = later.user_id
			WHERE later.user_id = device_pairing_tokens.user_id AND d.device_identifier = ? AND later.created_at > device_pairing_tokens.created_at)`,
		now, tokenID, now, dev.DeviceIdentifier)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, nil
	}

	wasCompliant, err := compliantEnrollmentTx(tx, dev.UserID)
	if err != nil {
		return false, err
	}
	attestedAt, serials, err := dev.prepareEnrollment(now)
	if err != nil {
		return false, err
	}
	sealedAuth, err := s.sealPushAuth(dev.ID, dev.PushAuth)
	if err != nil {
		return false, err
	}
	var storedID string
	// RETURNING: on re-pairing the conflict keeps the stored row's id and created_at.
	if err := tx.QueryRow(nativeDeviceUpsert+`
		RETURNING id, created_at
	`, dev.ID, dev.UserID, dev.DeviceName, dev.DeviceIdentifier, dev.Platform, dev.PublicKey, dev.PushToken, dev.PushTransport, dev.PushP256dh, sealedAuth, dev.IsMFAApprover, dev.CanSignOn, dev.AttestedLevel, attestedAt, dev.BootState, serials, dev.LastSeenAt, dev.CreatedAt, now.UnixMilli()).Scan(&storedID, &dev.CreatedAt); err != nil {
		return false, err
	}
	if storedID != dev.ID && dev.PushAuth != "" { // re-pair: the row keeps its id, so reseal under it
		resealed, err := s.sealPushAuth(storedID, dev.PushAuth)
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(`UPDATE native_devices SET push_auth = ? WHERE id = ?`, resealed, storedID); err != nil {
			return false, err
		}
	}
	dev.ID = storedID
	// The code remembers the pairing it made, so the same request can be answered again (PairedAgain).
	if _, err := tx.Exec(`UPDATE device_pairing_tokens SET device_id = ?, device_pairing = (SELECT `+devicePairingSQL+` FROM native_devices d WHERE d.id = ?) WHERE id = ?`, storedID, storedID, tokenID); err != nil {
		return false, err
	}

	method.CreatedAt = now
	if _, err := tx.Exec(`
		INSERT INTO mfa_methods (id, user_id, method_type, encrypted_secret, is_primary, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, method_type) DO UPDATE SET
			encrypted_secret = excluded.encrypted_secret,
			is_primary = excluded.is_primary
	`, method.ID, method.UserID, method.MethodType, method.EncryptedSecret, method.IsPrimary, method.CreatedAt); err != nil {
		return false, err
	}

	if err = preserveCompliantEnrollmentTx(tx, dev.UserID, wasCompliant); err != nil {
		return false, err
	}
	if audit != nil {
		if err := recordAuditTx(tx, audit(dev)); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// nativeDeviceUpsert enrols a device, or re-pairs it in place. The grade is the request's own,
// written with the key it graded, so a re-pair never inherits the previous key's grade. The
// time of a pairing always rises, so that devicePairingSQL never names an earlier one, also
// within one millisecond or after the clock was set back.
const nativeDeviceUpsert = `
	INSERT INTO native_devices (id, user_id, device_name, device_identifier, platform, public_key, push_token, push_transport, push_p256dh, push_auth, is_mfa_approver, can_sign_on, attested_level, attested_at, boot_state, attestation_serials, last_seen_at, created_at, paired_at_ms)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(user_id, device_identifier) DO UPDATE SET
		device_name = excluded.device_name,
		platform = excluded.platform,
		public_key = excluded.public_key,
		push_token = excluded.push_token,
		push_transport = excluded.push_transport,
		push_p256dh = excluded.push_p256dh,
		push_auth = excluded.push_auth,
		is_mfa_approver = excluded.is_mfa_approver,
		can_sign_on = excluded.can_sign_on,
		attested_level = excluded.attested_level,
		attested_at = excluded.attested_at,
		boot_state = excluded.boot_state,
		attestation_serials = excluded.attestation_serials,
		last_seen_at = excluded.last_seen_at,
		paired_at_ms = CASE WHEN excluded.paired_at_ms > native_devices.paired_at_ms THEN excluded.paired_at_ms ELSE native_devices.paired_at_ms + 1 END`

// prepareEnrollment stamps an enrolment at now and returns the attestation column values.
// An ungraded device enrols as none/unknown.
func (d *NativeDevice) prepareEnrollment(now time.Time) (any, string, error) {
	d.CreatedAt = now
	d.LastSeenAt = &now
	if d.Platform == "" {
		d.Platform = "android"
	}
	if d.PushTransport == "" {
		d.PushTransport = PushTransportFCM
	}
	if d.AttestedLevel == "" {
		d.AttestedLevel = "none"
	}
	if d.BootState == "" {
		d.BootState = "unknown"
	}
	d.AttestedAt = nil
	attestedAt, serials, err := attestationColumns(d.AttestedLevel, d.BootState, d.AttestationSerials, now)
	if attestedAt != nil {
		d.AttestedAt = &now
	}
	return attestedAt, serials, err
}

// attestationColumns validates a grade and encodes it for native_devices.
func attestationColumns(level, bootState string, serials []string, at time.Time) (any, string, error) {
	switch level {
	case "none", "tee", "strongbox", "appattest":
	default:
		return nil, "", fmt.Errorf("invalid attested level %q", level)
	}
	switch bootState {
	case "locked-verified", "locked-selfsigned", "unlocked", "unknown":
	default:
		return nil, "", fmt.Errorf("invalid boot state %q", bootState)
	}
	if serials == nil {
		serials = []string{}
	}
	raw, err := json.Marshal(serials)
	if err != nil {
		return nil, "", err
	}
	if level == "none" {
		return nil, string(raw), nil
	}
	return at.UTC(), string(raw), nil
}

func (s *Store) UpsertNativeDevice(dev *NativeDevice) error {
	now := time.Now().UTC()
	attestedAt, serials, err := dev.prepareEnrollment(now)
	if err != nil {
		return err
	}
	sealedAuth, err := s.sealPushAuth(dev.ID, dev.PushAuth)
	if err != nil {
		return err
	}
	// A re-pair keeps the stored row's id: reseal under it in the same transaction.
	reseal := func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRow(`SELECT id FROM native_devices WHERE user_id = ? AND device_identifier = ?`, dev.UserID, dev.DeviceIdentifier).Scan(&id); err != nil || id == dev.ID {
			return err
		}
		resealed, err := s.sealPushAuth(id, dev.PushAuth)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE native_devices SET push_auth = ? WHERE id = ?`, nullIfEmpty(resealed), id)
		return err
	}
	return s.changeEnrollmentDeviceTx(dev.UserID, nil, reseal, nativeDeviceUpsert, dev.ID, dev.UserID, dev.DeviceName, dev.DeviceIdentifier, dev.Platform, dev.PublicKey, dev.PushToken, dev.PushTransport, dev.PushP256dh, sealedAuth, dev.IsMFAApprover, dev.CanSignOn, dev.AttestedLevel, attestedAt, dev.BootState, serials, dev.LastSeenAt, dev.CreatedAt, now.UnixMilli())
}

func (s *Store) ListUserNativeDevices(userID string) ([]NativeDevice, error) {
	return s.listNativeDevices(`WHERE user_id = ? ORDER BY created_at DESC`, userID)
}

// ListAttestedDevices returns every device holding an attested level.
func (s *Store) ListAttestedDevices() ([]NativeDevice, error) {
	return s.listNativeDevices(`WHERE attested_level <> 'none' ORDER BY created_at DESC`)
}

func (s *Store) listNativeDevices(clause string, args ...any) ([]NativeDevice, error) {
	rows, err := s.db.Query(`SELECT id, user_id, device_name, device_identifier, platform, public_key, push_token, push_transport, COALESCE(push_p256dh, ''), COALESCE(push_auth, ''), is_mfa_approver, can_sign_on, attested_level, attested_at, boot_state, attestation_serials, last_seen_at, created_at FROM native_devices `+clause, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var devices []NativeDevice
	for rows.Next() {
		var dev NativeDevice
		var pubKey, pushTok sql.NullString
		var attestedAt sql.NullTime
		var serials string
		if err := rows.Scan(&dev.ID, &dev.UserID, &dev.DeviceName, &dev.DeviceIdentifier, &dev.Platform, &pubKey, &pushTok, &dev.PushTransport, &dev.PushP256dh, &dev.PushAuth, &dev.IsMFAApprover, &dev.CanSignOn, &dev.AttestedLevel, &attestedAt, &dev.BootState, &serials, &dev.LastSeenAt, &dev.CreatedAt); err != nil {
			return nil, err
		}
		if err := dev.setAttestation(attestedAt, serials); err != nil {
			return nil, err
		}
		if dev.PushAuth, err = s.openPushAuth(dev.ID, dev.PushAuth); err != nil {
			return nil, err
		}
		if pubKey.Valid {
			dev.PublicKey = pubKey.String
		}
		if pushTok.Valid {
			dev.PushToken = pushTok.String
		}
		devices = append(devices, dev)
	}
	return devices, rows.Err()
}

// SetNativeDeviceAttestation regrades a device, only while it still holds publicKey. It
// reports false when the device was removed or re-paired since it was read.
func (s *Store) SetNativeDeviceAttestation(deviceID, publicKey, level, bootState string, serials []string, at time.Time) (bool, error) {
	attestedAt, raw, err := attestationColumns(level, bootState, serials, at)
	if err != nil {
		return false, err
	}
	res, err := s.db.Exec(`UPDATE native_devices SET attested_level=?, attested_at=?, boot_state=?, attestation_serials=? WHERE id=? AND public_key=?`, level, attestedAt, bootState, raw, deviceID, publicKey)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// GetNativeDevice returns the exact enrolled device named by a device-authenticated request.
func (s *Store) GetNativeDevice(deviceID string) (*NativeDevice, error) {
	dev, err := s.scanNativeDevice(s.db.QueryRow(`SELECT `+nativeDeviceFieldsSQL+` FROM native_devices d WHERE d.id = ?`, deviceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return dev, err
}

const nativeDeviceFieldsSQL = `d.id, d.user_id, d.device_name, d.device_identifier, d.platform, d.public_key, d.push_token,
		d.push_token_updated_at_ms, d.push_transport, COALESCE(d.push_p256dh, ''), COALESCE(d.push_auth, ''), d.is_mfa_approver, d.can_sign_on, d.attested_level, d.attested_at, d.boot_state, d.attestation_serials,
		d.last_seen_at, d.created_at`

// scanNativeDevice reads nativeDeviceFieldsSQL and then the caller's own columns.
func (s *Store) scanNativeDevice(row interface{ Scan(...any) error }, more ...any) (*NativeDevice, error) {
	var dev NativeDevice
	var pubKey, pushTok sql.NullString
	var attestedAt sql.NullTime
	var serials string
	err := row.Scan(append([]any{
		&dev.ID, &dev.UserID, &dev.DeviceName, &dev.DeviceIdentifier, &dev.Platform,
		&pubKey, &pushTok, &dev.PushTokenUpdatedAtMS, &dev.PushTransport, &dev.PushP256dh, &dev.PushAuth, &dev.IsMFAApprover, &dev.CanSignOn, &dev.AttestedLevel, &attestedAt, &dev.BootState, &serials, &dev.LastSeenAt, &dev.CreatedAt}, more...)...)
	if err != nil {
		return nil, err
	}
	if err := dev.setAttestation(attestedAt, serials); err != nil {
		return nil, err
	}
	if dev.PushAuth, err = s.openPushAuth(dev.ID, dev.PushAuth); err != nil {
		return nil, err
	}
	if pubKey.Valid {
		dev.PublicKey = pubKey.String
	}
	if pushTok.Valid {
		dev.PushToken = pushTok.String
	}
	return &dev, nil
}

// UpdateNativeDevicePushToken atomically rejects duplicate or older signed refreshes and
// commits the new push target with its audit record.
func (s *Store) UpdateNativeDevicePushToken(deviceID, transport, pushToken, p256dh, auth string, issuedAtMS int64, seenAt time.Time, audit *AuditEvent) (bool, error) {
	auth, err := s.sealPushAuth(deviceID, auth)
	if err != nil {
		return false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`
		UPDATE native_devices
		SET push_transport = ?, push_token = ?, push_p256dh = ?, push_auth = ?, push_token_updated_at_ms = ?, last_seen_at = ?
		WHERE id = ? AND push_token_updated_at_ms < ?`,
		transport, pushToken, p256dh, auth, issuedAtMS, seenAt, deviceID, issuedAtMS)
	if err != nil {
		return false, err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if changed != 1 {
		return false, nil
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// SetNativeDeviceMFAApprover returns sql.ErrNoRows when the device is not the user's.
func (s *Store) SetNativeDeviceMFAApprover(deviceID, userID string, isApprover bool, audit *AuditEvent) error {
	return s.changeEnrollmentDevice(userID, audit, `UPDATE native_devices SET is_mfa_approver = ? WHERE id = ? AND user_id = ?`, isApprover, deviceID, userID)
}

// ErrDeviceNotApprover means sign-on was requested for a device that is not an MFA approver.
var ErrDeviceNotApprover = errors.New("device is not an MFA approver")

// SetNativeDeviceCanSignOn is not an enrollment change, so it needs none of
// changeEnrollmentDevice's compliance checks. Enabling needs an approver device;
// disabling is always allowed.
func (s *Store) SetNativeDeviceCanSignOn(deviceID, userID string, enabled bool, audit *AuditEvent) error {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE native_devices SET can_sign_on = ? WHERE id = ? AND user_id = ? AND (NOT ? OR is_mfa_approver)`, enabled, deviceID, userID, enabled)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		if err := recordAuditTx(tx, audit); err != nil {
			return err
		}
		return tx.Commit()
	}
	var exists int
	if err := tx.QueryRow(`SELECT 1 FROM native_devices WHERE id = ? AND user_id = ?`, deviceID, userID).Scan(&exists); err != nil {
		return err // sql.ErrNoRows when the device is not the user's
	}
	return ErrDeviceNotApprover
}

// DeleteNativeDevice returns sql.ErrNoRows when the device is not the user's.
func (s *Store) DeleteNativeDevice(deviceID, userID string, audit *AuditEvent) error {
	return s.changeEnrollmentDevice(userID, audit, `DELETE FROM native_devices WHERE id = ? AND user_id = ?`, deviceID, userID)
}

// DeleteNativeDeviceByKey is DeleteNativeDevice for a request the device signed with publicKey
// at signedAtMS: a device that has paired again since, with another key or the same one, stays
// (sql.ErrNoRows).
func (s *Store) DeleteNativeDeviceByKey(deviceID, userID, publicKey string, signedAtMS int64, audit *AuditEvent) error {
	return s.changeEnrollmentDevice(userID, audit, `DELETE FROM native_devices WHERE id = ? AND user_id = ? AND public_key = ? AND paired_at_ms <= ?`, deviceID, userID, publicKey, signedAtMS)
}

// ClearNativeDevicePushToken forgets the push target the provider reported gone, unless a
// refresh already replaced any part of it (endpoint or keys).
func (s *Store) ClearNativeDevicePushToken(stale NativeDevice) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var stored string
	err = tx.QueryRow(`SELECT COALESCE(push_auth, '') FROM native_devices
		WHERE id = ? AND user_id = ? AND push_token = ? AND COALESCE(push_p256dh, '') = ?`,
		stale.ID, stale.UserID, stale.PushToken, stale.PushP256dh).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if plain, err := s.openPushAuth(stale.ID, stored); err != nil || plain != stale.PushAuth {
		return err
	}
	// Endpoint, key and stored blob together are the compare-and-set: a refresh in
	// between changes at least one, even for a keyless target.
	if _, err := tx.Exec(`UPDATE native_devices SET push_token = '', push_p256dh = NULL, push_auth = NULL
		WHERE id = ? AND push_token = ? AND COALESCE(push_p256dh, '') = ? AND COALESCE(push_auth, '') = ?`,
		stale.ID, stale.PushToken, stale.PushP256dh, stored); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetMFAMethod(m *MFAMethod, audit *AuditEvent) error {
	tx, err := s.beginUserWrite(m.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := setMFAMethodTx(tx, m); err != nil {
		return err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// EnrollTOTP stores the authenticator app a signed-in owner set up with the spent step-up grant
// of that hash. Replacing one ends every other sign-in in the same transaction, since whoever
// held the old app may have opened them; so does one set up with a recovery code, since something
// was lost. The owner's apps are told that signing in again is enough.
//
// A first one leaves ordinary sign-ins alone. What the password alone opened before it ends:
// unspent grants, pairing codes and other sessions that may only enrol a factor. A grant without
// a factor sets up nothing once there is one (ErrStepUpNeedsFactor).
func (o *OrgStore) EnrollTOTP(m *MFAMethod, keepSessionID, grantHash string, audit *AuditEvent) error {
	o.s.prepareAuditForWrite(audit)
	tx, err := o.s.beginNarrowWrite(o.org, "user:"+m.UserID)
	if err != nil {
		return err
	}
	return commitAuditedWrite(tx, "", audit, func(tx *sql.Tx) error {
		if err := requireOrgUserTx(tx, o.org, m.UserID); err != nil {
			return err
		}
		var replaced, recovered, proved bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM mfa_methods WHERE user_id=? AND method_type='totp'),
 factor_method='recovery' OR EXISTS(SELECT 1 FROM sessions s WHERE s.id=step_up_tokens.session_id AND s.factor_method='recovery'),
 `+grantHasFactorSQL+`
 FROM step_up_tokens WHERE token_hash=? AND user_id=? AND session_id=?`, m.UserID, grantHash, m.UserID, keepSessionID).Scan(&replaced, &recovered, &proved); err != nil {
			return err
		}
		if !proved {
			return ErrStepUpNeedsFactor
		}
		if err := setMFAMethodTx(tx, m); err != nil {
			return err
		}
		now := time.Now().UTC()
		if replaced || recovered {
			return endOtherSessionsTx(tx, o.s.postgres, now, logoutTOTPReplaced, m.UserID, keepSessionID)
		}
		if _, err := tx.Exec(`UPDATE step_up_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL AND factor_method=''`, now, m.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE device_pairing_tokens SET expires_at=? WHERE user_id=? AND used_at IS NULL`, now, m.UserID); err != nil {
			return err
		}
		_, err := revokeSessionsPipelineTx(tx, o.s.postgres, now, logoutTOTPReplaced, noKeptLinks, `user_id=? AND id<>? AND enrollment_only`, m.UserID, keepSessionID)
		return err
	})
}

func setMFAMethodTx(tx *sql.Tx, m *MFAMethod) error {
	query := `
	INSERT INTO mfa_methods (id, user_id, method_type, encrypted_secret, is_primary, created_at)
	VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(user_id, method_type) DO UPDATE SET
		encrypted_secret = excluded.encrypted_secret,
		is_primary = excluded.is_primary
	`
	m.CreatedAt = time.Now().UTC()
	_, err := tx.Exec(query, m.ID, m.UserID, m.MethodType, m.EncryptedSecret, m.IsPrimary, m.CreatedAt)
	return err
}

// ConsumeTOTPCounter records that a TOTP time-step has been used. It reports false if the
// step was already spent, which is what stops a sniffed code being replayed inside its
// validity window (RFC 6238 section 5.2).
func (s *Store) ConsumeTOTPCounter(userID string, counter int64) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE mfa_methods SET last_totp_counter = ?
		 WHERE user_id = ? AND method_type = 'totp' AND last_totp_counter < ?`,
		counter, userID, counter)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *Store) GetMFAMethod(userID, methodType string) (*MFAMethod, error) {
	query := `SELECT id, user_id, method_type, encrypted_secret, is_primary, created_at FROM mfa_methods WHERE user_id = ? AND method_type = ?`
	m := &MFAMethod{}
	var encSecret sql.NullString
	err := s.rdb.QueryRow(query, userID, methodType).Scan(&m.ID, &m.UserID, &m.MethodType, &encSecret, &m.IsPrimary, &m.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if encSecret.Valid {
		m.EncryptedSecret = encSecret.String
	}
	return m, err
}

func (s *Store) ListUserMFAMethods(userID string) ([]MFAMethod, error) {
	query := `SELECT id, user_id, method_type, encrypted_secret, is_primary, created_at FROM mfa_methods WHERE user_id = ?`
	rows, err := s.rdb.Query(query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var methods []MFAMethod
	for rows.Next() {
		var m MFAMethod
		var encSecret sql.NullString
		if err := rows.Scan(&m.ID, &m.UserID, &m.MethodType, &encSecret, &m.IsPrimary, &m.CreatedAt); err != nil {
			return nil, err
		}
		if encSecret.Valid {
			m.EncryptedSecret = encSecret.String
		}
		methods = append(methods, m)
	}
	return methods, rows.Err()
}

// MFA Challenges
func (s *Store) CreateMFAChallenge(ch *MFAChallenge) error {
	query := `INSERT INTO mfa_challenges (id, user_id, method_type, match_digits, decoy_digits_json, status, purpose, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	ch.CreatedAt = time.Now().UTC()
	_, err := s.atomicDB().Exec(query, ch.ID, ch.UserID, ch.MethodType, ch.MatchDigits, ch.DecoyDigitsJSON, ch.Status, ch.Purpose, ch.ExpiresAt, ch.CreatedAt)
	return err
}

// CreateLoginPushChallenge inserts a login push challenge only while the user has no live
// one, in one statement, so concurrent logins cannot each send a push. False: one is pending.
func (s *Store) CreateLoginPushChallenge(ch *MFAChallenge) (bool, error) {
	tx, err := s.beginSignInWrite(ch.UserID)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ch.CreatedAt = time.Now().UTC()
	res, err := tx.Exec(`INSERT INTO mfa_challenges (id, user_id, method_type, match_digits, decoy_digits_json, status, purpose, expires_at, created_at)
		SELECT ?, ?, ?, ?, ?, ?, 'login', ?, ? WHERE NOT EXISTS (
			SELECT 1 FROM mfa_challenges WHERE user_id = ? AND purpose = 'login' AND status = 'pending' AND expires_at > ?)`,
		ch.ID, ch.UserID, ch.MethodType, ch.MatchDigits, ch.DecoyDigitsJSON, ch.Status, ch.ExpiresAt, ch.CreatedAt, ch.UserID, ch.CreatedAt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return false, err
	}
	return true, tx.Commit()
}

// HasPendingLoginPush reports a live login push challenge for the user.
func (s *Store) HasPendingLoginPush(userID string) (bool, error) {
	var pending bool
	err := s.rdb.QueryRow(`SELECT EXISTS (SELECT 1 FROM mfa_challenges WHERE user_id = ? AND purpose = 'login' AND status = 'pending' AND expires_at > ?)`, userID, time.Now().UTC()).Scan(&pending)
	return pending, err
}

// CountUnansweredLoginPushes counts login pushes created since that were denied or left to
// expire: the shape of someone holding the password and fishing for an approval.
func (s *Store) CountUnansweredLoginPushes(userID string, since time.Time) (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM mfa_challenges WHERE user_id = ? AND purpose = 'login' AND created_at > ?
		AND (status IN ('denied', 'expired') OR (status = 'pending' AND expires_at <= ?))`, userID, since, time.Now().UTC()).Scan(&n)
	return n, err
}

func (s *Store) GetMFAChallenge(challengeID string) (*MFAChallenge, error) {
	query := `SELECT id, user_id, method_type, match_digits, decoy_digits_json, status, purpose, expires_at, created_at, verified_at FROM mfa_challenges WHERE id = ?`
	ch := &MFAChallenge{}
	err := s.rdb.QueryRow(query, challengeID).Scan(&ch.ID, &ch.UserID, &ch.MethodType, &ch.MatchDigits, &ch.DecoyDigitsJSON, &ch.Status, &ch.Purpose, &ch.ExpiresAt, &ch.CreatedAt, &ch.VerifiedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return ch, err
}

// TransitionMFAChallengeStatus atomically moves a challenge from one status to another.
// It reports false when the challenge was not in the expected starting status, so concurrent
// responders cannot both observe a successful transition.
func (s *Store) TransitionMFAChallengeStatus(challengeID, from, to string) (bool, error) {
	var verifiedAt *time.Time
	if to == "approved" {
		now := time.Now().UTC()
		verifiedAt = &now
	}
	res, err := s.atomicDB().Exec(`UPDATE mfa_challenges SET status = ?, verified_at = ? WHERE id = ? AND status = ?`, to, verifiedAt, challengeID, from)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// devicePairingSQL names the current pairing of a device (d): it changes when the device pairs
// again, with another key or the same one. The key is part of it because a replica from before
// version 60 pairs without setting the time.
const devicePairingSQL = `CAST(d.paired_at_ms AS TEXT) || ':' || d.public_key`

// ApproveMFAChallenge records an approval of a pending challenge that deviceID signed with
// publicKey, and the pairing it came from, so that the approval ends with that pairing
// (approvalStandsSQL). It reports false when the challenge is not pending, or the device is no
// longer paired with that key as an approver of the account.
func (s *Store) ApproveMFAChallenge(challengeID, deviceID, publicKey string) (bool, error) {
	res, err := s.atomicDB().Exec(`UPDATE mfa_challenges SET status = 'approved', verified_at = ?, device_id = ?,
		device_pairing = (SELECT `+devicePairingSQL+` FROM native_devices d WHERE d.id = ?)
	WHERE id = ? AND status = 'pending'
	  AND EXISTS (SELECT 1 FROM native_devices d WHERE d.id = ? AND d.user_id = mfa_challenges.user_id AND d.public_key = ? AND d.is_mfa_approver)`,
		time.Now().UTC(), deviceID, deviceID, challengeID, deviceID, publicKey)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// approvalStandsSQL holds for an unused, unexpired approval whose device is still an approver
// of its account, in the pairing that approved. The statement that uses an approval up checks
// it, so a removal or a new pairing that has committed always wins, however late the approval
// was written. An approval without a device, from a replica before version 60, never stands:
// the person approves again. Argument: now.
const approvalStandsSQL = `status = 'approved' AND verified_at IS NOT NULL AND expires_at > ?
	AND EXISTS (SELECT 1 FROM native_devices d WHERE d.id = mfa_challenges.device_id AND d.user_id = mfa_challenges.user_id AND d.is_mfa_approver AND mfa_challenges.device_pairing = ` + devicePairingSQL + `)`

const useApprovalSQL = `UPDATE mfa_challenges SET device_id = '' WHERE id = ? AND user_id = ? AND ` + approvalStandsSQL

// UseMFAApproval uses up an approved push challenge of the user's, once. It reports false
// when the approval doesn't stand (approvalStandsSQL).
func (s *Store) UseMFAApproval(challengeID, userID string) (bool, error) {
	res, err := s.atomicDB().Exec(useApprovalSQL, challengeID, userID, time.Now().UTC())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeleteExpiredMFAChallenges keeps challenges an hour past expiry for CountUnansweredLoginPushes.
func (s *Store) DeleteExpiredMFAChallenges() error {
	return s.deleteExpiredBatched(
		`DELETE FROM mfa_challenges WHERE expires_at < ?`,
		`DELETE FROM mfa_challenges WHERE ctid IN (SELECT ctid FROM mfa_challenges WHERE expires_at < ? LIMIT 1000)`,
		time.Now().UTC().Add(-time.Hour))
}

// MFA Tokens
func (s *Store) CreateMFAToken(t *MFAToken) error {
	query := `INSERT INTO mfa_tokens (id, user_id, token_hash, challenge_id, expires_at, created_at, primary_authenticated_at, interaction_hash, legacy_upgrade, proven_authority) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	t.CreatedAt = time.Now().UTC()
	var challengeID any
	if t.ChallengeID != "" {
		challengeID = t.ChallengeID
	}
	if t.ProvenCredential == "" && t.ProvenAuthority == "" {
		_, err := s.atomicDB().Exec(query, t.ID, t.UserID, t.TokenHash, challengeID, t.ExpiresAt, t.CreatedAt, t.PrimaryAuthenticatedAt, t.InteractionHash, t.LegacyUpgrade, t.ProvenAuthority)
		return err
	}
	// A password change, reset or disable that committed after the password was checked
	// (push dispatch sits between the two) has already spent the pending sign-ins; this
	// one must not be created after it.
	tx, err := s.beginSignInWrite(t.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO mfa_tokens (id, user_id, token_hash, challenge_id, expires_at, created_at, primary_authenticated_at, interaction_hash, legacy_upgrade, proven_authority)
 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id=? AND status='active' AND (?='' OR ('v' || CAST(credential_version AS TEXT))=?) AND `+authorityMatchSQL+`)`,
		t.ID, t.UserID, t.TokenHash, challengeID, t.ExpiresAt, t.CreatedAt, t.PrimaryAuthenticatedAt, t.InteractionHash, t.LegacyUpgrade, t.ProvenAuthority, t.UserID, t.ProvenCredential, t.ProvenCredential, t.ProvenAuthority, t.ProvenAuthority)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		// A role, delegation or holder change spent the pending sign-ins; this one read
		// the account before it and must start again.
		if again, err := signInAgainTx(tx, t.UserID, t.ProvenAuthority); err != nil || again {
			if err == nil {
				err = ErrSignInAgain
			}
			return err
		}
		return ErrNotFound
	}
	return tx.Commit()
}

// GetValidMFAToken returns an unused, unexpired token that still has attempts left.
func (s *Store) GetValidMFAToken(tokenHash string, maxAttempts int) (*MFAToken, error) {
	query := `SELECT id, user_id, token_hash, challenge_id, attempts, expires_at, used_at, created_at, primary_authenticated_at, interaction_hash, legacy_upgrade, proven_authority
	          FROM mfa_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? AND attempts < ?`
	t := &MFAToken{}
	var challengeID sql.NullString
	err := s.rdb.QueryRow(query, tokenHash, time.Now().UTC(), maxAttempts).
		Scan(&t.ID, &t.UserID, &t.TokenHash, &challengeID, &t.Attempts, &t.ExpiresAt, &t.UsedAt, &t.CreatedAt, &t.PrimaryAuthenticatedAt, &t.InteractionHash, &t.LegacyUpgrade, &t.ProvenAuthority)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if challengeID.Valid {
		t.ChallengeID = challengeID.String
	}
	return t, nil
}

// ReserveMFAAttempt spends one of the token's attempts before its proof is checked and
// returns the new total, or 0 when none is left. Reserving in one statement keeps
// concurrent guesses within maxAttempts.
func (s *Store) ReserveMFAAttempt(tokenID string, maxAttempts int) (int, error) {
	var attempts int
	err := s.atomicDB().QueryRow(`UPDATE mfa_tokens SET attempts = attempts + 1
		WHERE id = ? AND used_at IS NULL AND expires_at > ? AND attempts < ? RETURNING attempts`,
		tokenID, time.Now().UTC(), maxAttempts).Scan(&attempts)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return attempts, err
}

// ConsumeMFAToken atomically marks a token used. It reports false if it was already consumed.
func (s *Store) ConsumeMFAToken(tokenID string) (bool, error) {
	res, err := s.atomicDB().Exec(`UPDATE mfa_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL`, time.Now().UTC(), tokenID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// DeleteExpiredMFATokens removes spent and expired tokens.
func (s *Store) DeleteExpiredMFATokens() error {
	return s.deleteExpiredBatched(
		`DELETE FROM mfa_tokens WHERE expires_at < ?`,
		`DELETE FROM mfa_tokens WHERE ctid IN (SELECT ctid FROM mfa_tokens WHERE expires_at < ? LIMIT 1000)`,
		time.Now().UTC())
}

// WebAuthn passkeys

func (s *Store) CreateWebAuthnChallenge(ch *WebAuthnChallenge) error {
	ch.CreatedAt = time.Now().UTC()
	_, err := s.atomicDB().Exec(
		`INSERT INTO webauthn_challenges (id, user_id, challenge, purpose, expires_at, created_at, authority)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.UserID, ch.Challenge, ch.Purpose, ch.ExpiresAt, ch.CreatedAt, ch.Authority)
	return err
}

// RecordDecoyChallenge is the write a passkey ceremony begun for an unknown address makes in
// place of CreateWebAuthnChallenge, so the two take the same work. Nothing reads the row and
// the sweep of login_decoys drops it.
func (s *Store) RecordDecoyChallenge(id string) error {
	_, err := s.atomicDB().Exec(`INSERT INTO login_decoys (decoy_id, source, failures, last_failure_at) VALUES (?, 'passkey', 0, ?)`, id, time.Now().UTC())
	return err
}

// ConsumeSignInChallenge is ConsumeWebAuthnChallenge for a sign-in: it also returns the
// AuthorityStamp the challenge was issued with ("" when spent is false or none was kept).
func (s *Store) ConsumeSignInChallenge(challenge, purpose, userID string) (spent bool, authority string, err error) {
	now := time.Now().UTC()
	err = s.atomicDB().QueryRow(
		`UPDATE webauthn_challenges SET used_at = ?
		 WHERE challenge = ? AND purpose = ? AND user_id = ? AND used_at IS NULL AND expires_at > ? RETURNING authority`,
		now, challenge, purpose, userID, now).Scan(&authority)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	return err == nil, authority, err
}

// ConsumeWebAuthnChallenge redeems a challenge for exactly one ceremony. The purpose and
// the user are part of the predicate, so a challenge minted for enrolment cannot complete
// a login, and one user's challenge cannot complete another's.
func (s *Store) ConsumeWebAuthnChallenge(challenge, purpose, userID string) (bool, error) {
	now := time.Now().UTC()
	res, err := s.atomicDB().Exec(
		`UPDATE webauthn_challenges SET used_at = ?
		 WHERE challenge = ? AND purpose = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?`,
		now, challenge, purpose, userID, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *Store) DeleteExpiredWebAuthnChallenges() error {
	return s.deleteExpiredBatched(
		`DELETE FROM webauthn_challenges WHERE expires_at < ? OR used_at IS NOT NULL`,
		`DELETE FROM webauthn_challenges WHERE ctid IN (SELECT ctid FROM webauthn_challenges WHERE expires_at < ? OR used_at IS NOT NULL LIMIT 1000)`,
		time.Now().UTC())
}

// CreateWebAuthnCredential enrols a passkey and its audit record in one transaction, so an
// account never gains a factor without a durable trail of where it came from.
func (s *Store) CreateWebAuthnCredential(c *WebAuthnCredential, audit *AuditEvent) error {
	c.CreatedAt = time.Now().UTC()
	tx, err := s.beginUserWrite(c.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertWebAuthnCredentialTx(tx, c); err != nil {
		return err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func insertWebAuthnCredentialTx(tx *sql.Tx, c *WebAuthnCredential) error {
	// self_enrolled: not enrolled while the password an administrator set is the one in use.
	res, err := tx.Exec(
		`INSERT INTO webauthn_credentials
		 (id, user_id, credential_id, public_key_spki, sign_count, name, backup_eligible, backup_state, created_at, self_enrolled)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, NOT password_change_required FROM users WHERE id = ?`,
		c.ID, c.UserID, c.CredentialID, c.PublicKeySPKI, c.SignCount, c.Name,
		c.BackupEligible, c.BackupState, c.CreatedAt, c.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func scanWebAuthnCredential(scan func(dest ...any) error) (*WebAuthnCredential, error) {
	c := &WebAuthnCredential{}
	var lastUsed sql.NullTime
	if err := scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKeySPKI, &c.SignCount,
		&c.Name, &c.BackupEligible, &c.BackupState, &lastUsed, &c.CreatedAt); err != nil {
		return nil, err
	}
	if lastUsed.Valid {
		t := lastUsed.Time
		c.LastUsedAt = &t
	}
	return c, nil
}

const webAuthnCredentialColumns = `id, user_id, credential_id, public_key_spki, sign_count, name, backup_eligible, backup_state, last_used_at, created_at`

func (s *Store) ListUserWebAuthnCredentials(userID string) ([]WebAuthnCredential, error) {
	rows, err := s.rdb.Query(
		`SELECT `+webAuthnCredentialColumns+` FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var creds []WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows.Scan)
		if err != nil {
			return nil, err
		}
		creds = append(creds, *c)
	}
	return creds, rows.Err()
}

// GetWebAuthnCredential looks a credential up within one user. The user ID is part of the
// predicate so a credential ID harvested elsewhere cannot select another account's key.
func (s *Store) GetWebAuthnCredential(userID, credentialID string) (*WebAuthnCredential, error) {
	row := s.db.QueryRow(
		`SELECT `+webAuthnCredentialColumns+` FROM webauthn_credentials WHERE user_id = ? AND credential_id = ?`,
		userID, credentialID)
	c, err := scanWebAuthnCredential(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

// RecordWebAuthnUse records an assertion; signIn marks a sign-in (not a step-up), whose
// first time qualifies the passkey for MFA reset approval.
func (s *Store) RecordWebAuthnUse(id string, signCount uint32, backupState, signIn bool, usedAt time.Time) error {
	_, err := s.db.Exec(
		`UPDATE webauthn_credentials SET sign_count = ?, backup_state = ?, last_used_at = ?,
		 signed_in_at = CASE WHEN ? THEN COALESCE(signed_in_at, ?) ELSE signed_in_at END WHERE id = ?`,
		signCount, backupState, usedAt, signIn, usedAt, id)
	return err
}

// DeleteWebAuthnCredential removes one passkey. Ownership is in the predicate, so the
// handler cannot be tricked into deleting a credential the caller does not hold. It spends grant
// in the same transaction, and a refused deletion leaves the grant as it was.
func (s *Store) DeleteWebAuthnCredential(id, userID string, grant StepUpUse, audit *AuditEvent) (bool, error) {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`UPDATE users SET id=id WHERE id=?`, userID); err != nil {
		return false, err
	}
	if ok, err := consumeStepUpTokenTx(tx, grant.TokenHash, userID, grant.SessionID, grant.Operation, ""); err != nil {
		return false, err
	} else if !ok {
		return false, ErrStepUpGrant
	}
	var provedBy string
	if err := tx.QueryRow(`SELECT proved_by FROM step_up_tokens WHERE token_hash=?`, grant.TokenHash).Scan(&provedBy); err != nil {
		return false, err
	}
	wasCompliant, err := compliantEnrollmentTx(tx, userID)
	if err != nil {
		return false, err
	}
	readiness, err := recoveryStateTx(tx, userID)
	if err != nil {
		return false, err
	}

	var openedData bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM keyring_wrappers WHERE user_id=? AND sign_in_credential=?)`, userID, id).Scan(&openedData); err != nil {
		return false, err
	}
	if openedData { // its wrapper goes with it
		setAuditDetails(audit, map[string]any{"credentialRecordId": id, "openedData": true})
	}
	res, err := tx.Exec(`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return false, err
	}
	if err = preserveCompliantEnrollmentTx(tx, userID, wasCompliant); err != nil {
		return false, err
	}
	var lockedOut bool
	if err = tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM users WHERE id=? AND hosted_passkey AND password_hash=''
 AND NOT EXISTS(SELECT 1 FROM webauthn_credentials c WHERE c.user_id=users.id))`, userID).Scan(&lockedOut); err != nil {
		return false, err
	}
	if lockedOut {
		return false, ErrLastCompliantFactor
	}
	if err := checkPasskeyRemovalTx(tx, userID, provedBy, readiness); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// Recovery Codes
// ReplaceRecoveryCodes atomically swaps a user's recovery codes for a new set. Adding to
// the old set instead would leave leaked codes valid forever, which is the opposite of
// what a user pressing "regenerate" is asking for.
func (s *Store) ReplaceRecoveryCodes(userID string, codes []RecoveryCode, audit *AuditEvent) error {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}

	// A new set starts unconfirmed (ConfirmRecoveryCodes).
	if _, err := tx.Exec(`DELETE FROM recovery_code_confirmations WHERE user_id = ?`, userID); err != nil {
		return err
	}
	generation := uuid.NewString()

	stmt, err := tx.Prepare(`INSERT INTO recovery_codes (id, user_id, code_hash, created_at, generation_id) VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	now := time.Now().UTC()
	for _, code := range codes {
		if _, err := stmt.Exec(code.ID, userID, code.CodeHash, now, generation); err != nil {
			return err
		}
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetValidRecoveryCodes(userID string) ([]RecoveryCode, error) {
	query := `SELECT id, user_id, code_hash, used_at, created_at FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`
	rows, err := s.db.Query(query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var codes []RecoveryCode
	for rows.Next() {
		var c RecoveryCode
		if err := rows.Scan(&c.ID, &c.UserID, &c.CodeHash, &c.UsedAt, &c.CreatedAt); err != nil {
			return nil, err
		}
		codes = append(codes, c)
	}
	return codes, rows.Err()
}

// RecoveryCodeHMACPrefix marks a keyed recovery-code hash. Unprefixed rows are legacy
// unsalted SHA-256, accepted only until the user regenerates.
const RecoveryCodeHMACPrefix = "hmac:"

// ConsumeRecoveryCode atomically spends the code matching the keyed hash or, for a legacy
// row, the bare SHA-256 (hex never carries the prefix). A separate lookup and update lets
// concurrent logins redeem the same code. A spent code commits with its audit row.
func (s *Store) ConsumeRecoveryCode(userID, keyedHash, legacyHash string, audit *AuditEvent) (bool, error) {
	now := time.Now().UTC()
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash IN (?, ?) AND used_at IS NULL`, now, userID, keyedHash, legacyHash)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return cmp.Or(err, errNoRecoveryCode)
		}
		return nil
	})
	if errors.Is(err, errNoRecoveryCode) {
		return false, nil
	}
	return err == nil, err
}

var errNoRecoveryCode = errors.New("no unused recovery code matched")

const legacyRecoveryCodesSQL = `EXISTS (SELECT 1 FROM recovery_codes WHERE user_id = ? AND used_at IS NULL AND code_hash NOT LIKE 'hmac:%')`

// HasLegacyRecoveryCodes reports unused recovery codes stored as bare SHA-256, which the
// user should regenerate.
func (s *Store) HasLegacyRecoveryCodes(userID string) (bool, error) {
	var legacy bool
	err := s.rdb.QueryRow(`SELECT `+legacyRecoveryCodesSQL, userID).Scan(&legacy)
	return legacy, err
}

// OAuth Clients
func (s *Store) CreateOAuthClient(c *OAuthClient, audit *AuditEvent) error {
	query := `INSERT INTO oauth_clients (id, client_name, client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json, launch_url, description, icon_name, enabled, created_at, post_logout_redirect_uris_json, backchannel_logout_uri, launcher_name, launcher_audience, id_token_signed_response_alg) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	c.CreatedAt = time.Now().UTC()
	if c.PostLogoutRedirectURIsJSON == "" {
		c.PostLogoutRedirectURIsJSON = "[]"
	}
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		if _, err := tx.Exec(query, c.ID, c.ClientName, c.ClientType, c.ClientSecretHash, c.RedirectURIsJSON, c.AllowedScopesJSON, c.LaunchURL, c.Description, c.IconName, c.Enabled, c.CreatedAt, c.PostLogoutRedirectURIsJSON, c.BackchannelLogoutURI, c.LauncherName, c.LauncherAudience, c.IDTokenSignedResponseAlg); err != nil {
			return err
		}
		if hostedRefreshClients[c.ID] && c.ClientType == "confidential" {
			multi, err := isMultiTenant(tx)
			if err != nil {
				return err
			}
			if multi {
				if _, err := tx.Exec(`UPDATE app_registry SET auth_refresh_idle=?, auth_refresh_lifetime=? WHERE client_id=? AND auth_refresh_idle=0 AND auth_refresh_lifetime=0`,
					HostedMaxRefreshIdle, HostedMaxRefreshLifetime, c.ID); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return err
}

func (s *Store) GetOAuthClientByID(id string) (*OAuthClient, error) {
	return getOAuthClient(s.rdb, id)
}

func getOAuthClient(q interface {
	QueryRow(string, ...any) *sql.Row
}, id string) (*OAuthClient, error) {
	query := `SELECT id, client_name, client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json, launch_url, description, icon_name, enabled, created_at, post_logout_redirect_uris_json, backchannel_logout_uri, launcher_name, launcher_audience, id_token_signed_response_alg FROM oauth_clients WHERE id = ?`
	c := &OAuthClient{}
	var secretHash sql.NullString
	var launchURL sql.NullString
	err := q.QueryRow(query, id).Scan(&c.ID, &c.ClientName, &c.ClientType, &secretHash, &c.RedirectURIsJSON, &c.AllowedScopesJSON, &launchURL, &c.Description, &c.IconName, &c.Enabled, &c.CreatedAt, &c.PostLogoutRedirectURIsJSON, &c.BackchannelLogoutURI, &c.LauncherName, &c.LauncherAudience, &c.IDTokenSignedResponseAlg)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if secretHash.Valid {
		c.ClientSecretHash = secretHash.String
	}
	if launchURL.Valid {
		c.LaunchURL = launchURL.String
	}
	return c, nil
}

func (s *Store) ListOAuthClients() ([]OAuthClient, error) {
	query := `SELECT id, client_name, client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json, launch_url, description, icon_name, enabled, created_at, post_logout_redirect_uris_json, backchannel_logout_uri, launcher_name, launcher_audience, id_token_signed_response_alg FROM oauth_clients ORDER BY client_name ASC`
	rows, err := s.rdb.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var clients []OAuthClient
	for rows.Next() {
		var c OAuthClient
		var secretHash sql.NullString
		var launchURL sql.NullString
		if err := rows.Scan(&c.ID, &c.ClientName, &c.ClientType, &secretHash, &c.RedirectURIsJSON, &c.AllowedScopesJSON, &launchURL, &c.Description, &c.IconName, &c.Enabled, &c.CreatedAt, &c.PostLogoutRedirectURIsJSON, &c.BackchannelLogoutURI, &c.LauncherName, &c.LauncherAudience, &c.IDTokenSignedResponseAlg); err != nil {
			return nil, err
		}
		if secretHash.Valid {
			c.ClientSecretHash = secretHash.String
		}
		if launchURL.Valid {
			c.LaunchURL = launchURL.String
		}
		clients = append(clients, c)
	}
	return clients, rows.Err()
}

func (s *Store) UpdateOAuthClient(c *OAuthClient) error {
	return s.UpdateOAuthClientWithAudit(c, false, nil)
}

// UpdateOAuthClientWithAudit edits a client and, when revokeTokens is set, revokes every
// access token it ever issued, in one transaction with the audit row.
//
// Disabling a client, downgrading it to public, or rotating its secret all revoke the
// authority the old configuration carried. Leaving previously issued bearer tokens valid
// would make each of those a rename rather than a revocation.
//
// This registry only binds tokens this server is asked to validate. A relying party that
// verifies the JWT signature offline and never calls /oauth/userinfo or introspection will
// keep accepting a revoked token until it expires; short access-token TTLs, not this
// table, are what bound that window.
func (s *Store) UpdateOAuthClientWithAudit(c *OAuthClient, revokeTokens bool, audit *AuditEvent) error {
	return s.EditOAuthClient(nil, c, revokeTokens, audit)
}

// ErrClientChanged: the client changed after the caller read it, so writing the caller's
// copy back would undo that change.
var ErrClientChanged = errors.New("store: client changed since it was read")

// EditOAuthClient writes next over the whole client row. When read is the copy next was
// made from, the row must still equal it under the write lock, or nothing is written and
// the error is ErrClientChanged: an edit made from an old copy must not restore a removed
// scope, an old secret or a disabled client.
func (s *Store) EditOAuthClient(read, c *OAuthClient, revokeTokens bool, audit *AuditEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if read != nil {
		now, err := getOAuthClient(tx, c.ID)
		if err != nil {
			return err
		}
		if now == nil {
			return ErrNotFound
		}
		if !sameClientRow(read, now) {
			return ErrClientChanged
		}
	}
	if c.PostLogoutRedirectURIsJSON == "" {
		c.PostLogoutRedirectURIsJSON = "[]"
	}
	// Compared with the row read under the write lock, not the caller's copy, so a
	// concurrent edit cannot hide a removed scope.
	var prevScopes string
	if err := tx.QueryRow(`SELECT allowed_scopes_json FROM oauth_clients WHERE id = ?`, c.ID).Scan(&prevScopes); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	scopesReduced := ScopesReduced(prevScopes, c.AllowedScopesJSON)
	// Switching a client on needs no access repair here. Whoever lost access while it was off
	// had the logout queued by that change (onlyClientOffSQL), and it goes out from this commit
	// on. The logins that are left belong to people who may use the app again.
	if _, err := tx.Exec(`UPDATE oauth_clients SET client_name = ?, client_type = ?, client_secret_hash = ?, redirect_uris_json = ?, allowed_scopes_json = ?, launch_url = ?, description = ?, icon_name = ?, enabled = ?, post_logout_redirect_uris_json = ?, backchannel_logout_uri = ?, launcher_name = ?, launcher_audience = ?, id_token_signed_response_alg = ? WHERE id = ?`,
		c.ClientName, c.ClientType, c.ClientSecretHash, c.RedirectURIsJSON, c.AllowedScopesJSON, c.LaunchURL, c.Description, c.IconName, c.Enabled, c.PostLogoutRedirectURIsJSON, c.BackchannelLogoutURI, c.LauncherName, c.LauncherAudience, c.IDTokenSignedResponseAlg, c.ID); err != nil {
		return err
	}
	if revokeTokens || !c.Enabled || scopesReduced {
		if err := revokeClientTokensTx(tx, c.ID, time.Now().UTC()); err != nil {
			return err
		}
	}
	if scopesReduced {
		if _, err := tx.Exec(`DELETE FROM authorization_codes WHERE client_id = ? AND used_at IS NULL`, c.ID); err != nil {
			return err
		}
	}
	if err := reconcileProvisioningTx(tx, time.Now().UTC()); err != nil {
		return err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

// sameClientRow compares every column EditOAuthClient writes.
func sameClientRow(a, b *OAuthClient) bool {
	return a.ClientName == b.ClientName && a.ClientType == b.ClientType && a.ClientSecretHash == b.ClientSecretHash &&
		a.RedirectURIsJSON == b.RedirectURIsJSON && a.AllowedScopesJSON == b.AllowedScopesJSON && a.LaunchURL == b.LaunchURL &&
		a.Description == b.Description && a.IconName == b.IconName && a.Enabled == b.Enabled &&
		a.PostLogoutRedirectURIsJSON == b.PostLogoutRedirectURIsJSON && a.BackchannelLogoutURI == b.BackchannelLogoutURI &&
		a.LauncherName == b.LauncherName && a.LauncherAudience == b.LauncherAudience && a.IDTokenSignedResponseAlg == b.IDTokenSignedResponseAlg
}

// UpdateOAuthClientLauncher sets only the launcher columns it is given (nil keeps the
// stored value), with its audit row. It reports whether the client exists. It never
// writes a column that carries authority, so an edit here cannot undo one made there.
func (s *Store) UpdateOAuthClientLauncher(id string, description, iconName, launcherName, launcherAudience *string, audit *AuditEvent) (bool, error) {
	found := false
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE oauth_clients SET description=COALESCE(?,description), icon_name=COALESCE(?,icon_name), launcher_name=COALESCE(?,launcher_name), launcher_audience=COALESCE(?,launcher_audience) WHERE id=?`,
			description, iconName, launcherName, launcherAudience, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if found = n == 1; !found {
			return ErrNotFound
		}
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return found, err
}

// ScopesReduced reports whether next, a client's new allowed_scopes_json, leaves out a
// scope prev allowed. Order and repeats do not count, and neither does adding a scope.
// An unreadable list allows nothing, as GrantedScope treats it.
func ScopesReduced(prev, next string) bool {
	allowed := allowedScopeSet(next)
	for s := range allowedScopeSet(prev) {
		if !allowed[s] {
			return true
		}
	}
	return false
}

func allowedScopeSet(allowedJSON string) map[string]bool {
	var list []string
	if err := json.Unmarshal([]byte(allowedJSON), &list); err != nil {
		return nil
	}
	set := make(map[string]bool, len(list))
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			set[s] = true
		}
	}
	return set
}

// scopeAllowed reports whether every scope in the space-separated scope is on the
// client's allowed_scopes_json.
func scopeAllowed(allowedJSON, scope string) bool {
	allowed := allowedScopeSet(allowedJSON)
	for _, s := range strings.Fields(scope) {
		if !allowed[s] {
			return false
		}
	}
	return true
}

// DeleteOAuthClient removes a client, revokes every token it issued, and records the
// deletion, in one transaction. It reports whether a client was actually removed, so a
// caller cannot report "deleted" for a client that is still registered and serving.
func (s *Store) DeleteOAuthClient(id string, audit *AuditEvent) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM oauth_clients WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	// After the client and the sign-ins that go with it: a new client with this id must not
	// be told of the old one's logins.
	if _, err := tx.Exec(`DELETE FROM app_session_links WHERE client_id = ?`, id); err != nil {
		return false, err
	}
	if err := revokeClientTokensTx(tx, id, time.Now().UTC()); err != nil {
		return false, err
	}
	if err := reconcileProvisioningTx(tx, time.Now().UTC()); err != nil {
		return false, err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func revokeClientTokensTx(tx *sql.Tx, clientID string, now time.Time) error {
	if _, err := tx.Exec(
		`UPDATE issued_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL`,
		now, clientID); err != nil {
		return err
	}
	// A device approval not yet redeemed would otherwise mint fresh tokens afterwards.
	_, err := tx.Exec(`UPDATE device_codes SET status='denied' WHERE client_id=? AND status='approved' AND redeemed_at IS NULL`, clientID)
	return err
}

var (
	// ErrOAuthClientDisabled reports that an OAuth client is missing or disabled when checked
	// inside an authorization-code or token write transaction. It wraps ErrAppAccessDenied.
	ErrOAuthClientDisabled = fmt.Errorf("%w: invalid or disabled client", ErrAppAccessDenied)
	// ErrInvalidRedirectURI reports that the requested redirect URI is not registered on the
	// live OAuth client row inside the code/token write transaction. It wraps ErrAppAccessDenied.
	ErrInvalidRedirectURI = fmt.Errorf("%w: redirect URI not registered", ErrAppAccessDenied)
	// ErrScopeNotAllowed reports that a token would carry a scope the live OAuth client row
	// no longer allows. It wraps ErrAppAccessDenied.
	ErrScopeNotAllowed = fmt.Errorf("%w: scope not allowed for client", ErrAppAccessDenied)
)

func oauthRedirectRegistered(registeredJSON, uri string) bool {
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

// Authorization Codes
func (s *Store) CreateAuthorizationCode(code *AuthorizationCode) error {
	tx, err := s.beginSignInWrite(code.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enabled bool
	var redirectURIsJSON string
	if err := tx.QueryRow(`SELECT enabled, redirect_uris_json FROM oauth_clients WHERE id=?`, code.ClientID).Scan(&enabled, &redirectURIsJSON); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOAuthClientDisabled
		}
		return err
	}
	if !enabled {
		return ErrOAuthClientDisabled
	}
	if !oauthRedirectRegistered(redirectURIsJSON, code.RedirectURI) {
		return ErrInvalidRedirectURI
	}
	if err = checkCodeAppAuthenticationTx(tx, code); err != nil {
		return err
	}
	if code.InteractionHash != "" {
		result, err := tx.Exec(`DELETE FROM authorization_interactions WHERE hash=? AND session_id=? AND expires_at>?`, code.InteractionHash, code.SessionID, time.Now().UTC())
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrAuthorizationInteraction
		}
	}
	if err := s.settleKeyringClaimTx(tx, code); err != nil {
		return err
	}
	var handoffGate string
	if code.ClientID == "kycalendar" && code.Keyring.Handoff {
		handoffGate = ` AND (NOT ` + orgEnrollmentEnabled + ` OR EXISTS (` + calendarBrowserSQL + ` AND s.id=sess.id))`
	} else if code.Keyring.Delivered {
		handoffGate = ` AND (NOT ` + orgEnrollmentEnabled + ` OR EXISTS(SELECT 1 FROM users u WHERE u.id=sess.user_id AND u.role='user'))`
	}
	query := `INSERT INTO authorization_codes (id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, expires_at, created_at, session_id, primary_authenticated_at, factor_authenticated_at, factor_method, authentication_expires_at, auth_app_id, auth_policy_revision, role_revision, keyring_handoff, keyring_version, keyring_key_version, keyring_delivered) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS
 (SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id JOIN oauth_clients c ON c.id=a.client_id
 JOIN sessions sess ON sess.user_id=e.user_id WHERE c.id=? AND c.enabled AND e.user_id=? AND sess.id=? AND sess.expires_at>? AND EXISTS(SELECT 1 FROM mfa_session_access_v2 m WHERE m.id=sess.id AND m.allowed)
 AND NOT EXISTS(SELECT 1 FROM users pw WHERE pw.id=sess.user_id AND pw.password_change_required) AND ` + sessionOrgSQL("sess") + ` AND (NOT ? OR ` + exportOnlyNowSQL("sess") + `)` + handoffGate + `)`
	code.CreatedAt = time.Now().UTC()
	result, err := tx.Exec(query, code.ID, code.CodeHash, code.ClientID, code.UserID, code.RedirectURI, code.Scope, code.CodeChallenge, code.CodeChallengeMethod, code.Nonce, code.ExpiresAt, code.CreatedAt, code.SessionID, code.PrimaryAuthenticatedAt, code.FactorAuthenticatedAt, code.FactorMethod, code.AuthenticationExpiresAt, code.AuthenticationAppID, code.AuthenticationPolicyRevision, code.RoleRevision, code.Keyring.Handoff, code.Keyring.Version, code.Keyring.KeyVersion, code.Keyring.Delivered, code.ClientID, code.UserID, code.SessionID, code.CreatedAt, code.ExportOnly)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrAppAccessDenied
	}
	return tx.Commit()
}

func (s *Store) GetValidAuthorizationCode(codeHash string) (*AuthorizationCode, error) {
	query := `SELECT id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, expires_at, used_at, created_at, session_id, primary_authenticated_at, factor_authenticated_at, factor_method, authentication_expires_at, auth_app_id, auth_policy_revision, role_revision, keyring_handoff, keyring_version, keyring_key_version, keyring_delivered FROM authorization_codes WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`
	code := &AuthorizationCode{}
	err := s.rdb.QueryRow(query, codeHash, time.Now().UTC()).Scan(&code.ID, &code.CodeHash, &code.ClientID, &code.UserID, &code.RedirectURI, &code.Scope, &code.CodeChallenge, &code.CodeChallengeMethod, &code.Nonce, &code.ExpiresAt, &code.UsedAt, &code.CreatedAt, &code.SessionID, &code.PrimaryAuthenticatedAt, &code.FactorAuthenticatedAt, &code.FactorMethod, &code.AuthenticationExpiresAt, &code.AuthenticationAppID, &code.AuthenticationPolicyRevision, &code.RoleRevision, &code.Keyring.Handoff, &code.Keyring.Version, &code.Keyring.KeyVersion, &code.Keyring.Delivered)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return code, err
}

// ConsumeAuthorizationCode atomically spends a code. It reports false if another request
// spent it first, which is what makes the code single-use under concurrency.
func (s *Store) ConsumeAuthorizationCode(codeID string) (bool, error) {
	res, err := s.atomicDB().Exec(
		`UPDATE authorization_codes SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
		time.Now().UTC(), codeID, time.Now().UTC())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *Store) DeleteExpiredAuthorizationCodes() error {
	return s.deleteExpiredBatched(
		`DELETE FROM authorization_codes WHERE expires_at < ?`,
		`DELETE FROM authorization_codes WHERE ctid IN (SELECT ctid FROM authorization_codes WHERE expires_at < ? LIMIT 1000)`,
		time.Now().UTC())
}

// Issued Tokens (revocation registry)
func (s *Store) RecordIssuedToken(t *IssuedToken) error {
	tx, err := s.beginSignInWrite(t.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := recordIssuedTokenTx(tx, t); err != nil {
		return err
	}
	return tx.Commit()
}

func recordIssuedTokenTx(tx *sql.Tx, t *IssuedToken) error {
	if t.ClientAuth.Checked || t.ClientAuth.Scope != "" {
		var enabled bool
		var clientType string
		var secretHash sql.NullString
		var redirectURIsJSON, allowedScopesJSON string
		if err := tx.QueryRow(`SELECT enabled, client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json FROM oauth_clients WHERE id=?`, t.ClientID).Scan(&enabled, &clientType, &secretHash, &redirectURIsJSON, &allowedScopesJSON); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrOAuthClientDisabled
			}
			return err
		}
		if !enabled {
			return ErrOAuthClientDisabled
		}
		if t.ClientAuth.Checked {
			if clientType != t.ClientAuth.ClientType {
				return ErrAppAccessDenied
			}
			if clientType == "confidential" {
				if !secretHash.Valid || secretHash.String == "" || subtle.ConstantTimeCompare([]byte(secretHash.String), []byte(t.ClientAuth.ClientSecretHash)) != 1 {
					return ErrAppAccessDenied
				}
			}
			if t.ClientAuth.RedirectURI != "" && !oauthRedirectRegistered(redirectURIsJSON, t.ClientAuth.RedirectURI) {
				return ErrInvalidRedirectURI
			}
		}
		// An edit that removed a scope committed after the grant was read but before this
		// write: the token must not carry it.
		if t.ClientAuth.Scope != "" && !scopeAllowed(allowedScopesJSON, t.ClientAuth.Scope) {
			return ErrScopeNotAllowed
		}
	}
	var handoffGate string
	if t.ClientID == "kycalendar" && t.AuthorizationCodeID != "" {
		handoffGate = ` AND (NOT ac.keyring_handoff OR NOT ` + orgEnrollmentEnabled + ` OR EXISTS (` + calendarBrowserSQL + ` AND s.id=ac.session_id))`
	} else if t.AuthorizationCodeID != "" {
		handoffGate = ` AND (NOT ac.keyring_delivered OR NOT ` + orgEnrollmentEnabled + ` OR EXISTS(SELECT 1 FROM users u WHERE u.id=ac.user_id AND u.role='user'))`
	}
	query := `INSERT INTO issued_tokens (jti, user_id, client_id, expires_at, created_at, session_id, family_jti)
 SELECT ?, ?, ?, ?, ?, ?, NULLIF(?, '') WHERE EXISTS
 (SELECT 1 FROM sessions JOIN users ON users.id = sessions.user_id
 WHERE sessions.id = ? AND sessions.user_id = ? AND sessions.expires_at > ? AND users.status = 'active' AND NOT users.password_change_required AND (users.ends_at IS NULL OR users.ends_at>unixepoch()) AND EXISTS(SELECT 1 FROM mfa_session_access_v2 m WHERE m.id=sessions.id AND m.allowed) AND ` + sessionOrgSQL("sessions") + `) AND EXISTS (SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id JOIN oauth_clients c ON c.id=a.client_id WHERE e.user_id=? AND c.id=? AND c.enabled) AND (?='' OR EXISTS(SELECT 1 FROM authorization_codes ac JOIN app_registry policy ON policy.client_id=ac.client_id AND policy.id=ac.auth_app_id AND policy.auth_revision=ac.auth_policy_revision AND policy.role_revision=ac.role_revision WHERE ac.id=? AND ac.session_id=? AND ac.client_id=? AND ac.user_id=? AND ac.used_at IS NOT NULL AND ac.expires_at>? AND (ac.authentication_expires_at IS NULL OR ac.authentication_expires_at>=?)` + handoffGate + `)) AND (?='' OR EXISTS(SELECT 1 FROM app_registry policy WHERE policy.id=? AND policy.client_id=? AND policy.auth_revision=? AND policy.role_revision=?)) AND (?='' OR EXISTS(SELECT 1 FROM native_devices d WHERE d.id=? AND d.user_id=? AND d.public_key=? AND d.can_sign_on AND d.is_mfa_approver AND d.attested_level=?))`
	t.CreatedAt = time.Now().UTC()
	b, d := t.Policy, t.Device
	res, err := tx.Exec(query, t.JTI, t.UserID, t.ClientID, t.ExpiresAt, t.CreatedAt, t.SessionID, t.FamilyJTI, t.SessionID, t.UserID, t.CreatedAt, t.UserID, t.ClientID, t.AuthorizationCodeID, t.AuthorizationCodeID, t.SessionID, t.ClientID, t.UserID, t.CreatedAt, t.CreatedAt, b.AppID, b.AppID, t.ClientID, b.AuthRevision, b.RoleRevision, d.ID, d.ID, d.UserID, d.PublicKey, d.AttestedLevel)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrAppAccessDenied
	}
	return nil
}

// IsTokenRevoked reports whether a token has been revoked. A jti that is not on the
// registry at all is treated as revoked: it was either already cleaned up after expiry
// or never issued by this server. Tokens of an account that must choose a new password
// read as revoked until it has. A token counts under its session's authority version, or 0
// without a session, and reads as revoked once the account's has moved. A token of an
// export-only session ends with that session.
func (s *Store) IsTokenRevoked(jti string) (bool, error) {
	var revokedAt sql.NullTime
	now := time.Now().UTC()
	err := s.rdb.QueryRow(
		`SELECT revoked_at FROM issued_tokens WHERE jti = ? AND expires_at > ?
 AND (session_id IS NULL OR EXISTS (SELECT 1 FROM mfa_session_access_v2 WHERE id = issued_tokens.session_id AND allowed))
 AND EXISTS(SELECT 1 FROM users ou JOIN orgs oo ON oo.id=ou.org_id WHERE ou.id=issued_tokens.user_id AND ou.org_id=oo.id
  AND (oo.status='active' OR EXISTS(SELECT 1 FROM sessions xs WHERE xs.id=issued_tokens.session_id AND xs.export_only AND xs.expires_at>? AND xs.created_at>? AND `+exportOnlySQL("ou", "oo")+`)))
 AND NOT EXISTS (SELECT 1 FROM users WHERE id = issued_tokens.user_id AND password_change_required)
 AND COALESCE((SELECT sa.version FROM session_authority sa WHERE sa.session_id=issued_tokens.session_id),0)=COALESCE((SELECT ua.version FROM user_authority ua WHERE ua.user_id=issued_tokens.user_id),0)`,
		jti, now, now, now.Add(-ExportOnlySessionTTL)).Scan(&revokedAt)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return revokedAt.Valid, nil
}

func (s *Store) RevokeToken(jti string) error {
	_, err := s.db.Exec(
		`UPDATE issued_tokens SET revoked_at = ? WHERE jti = ? AND revoked_at IS NULL`,
		time.Now().UTC(), jti)
	return err
}

// RevokeUserTokens revokes every outstanding token for a user. This is what makes
// "revoke sessions", "disable user", and "delete user" actually deprovision.
func (s *Store) RevokeUserTokens(userID string) error {
	_, err := s.db.Exec(
		`UPDATE issued_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		time.Now().UTC(), userID)
	return err
}

func (s *Store) DeleteExpiredIssuedTokens() error {
	return s.deleteExpiredBatched(
		`DELETE FROM issued_tokens WHERE expires_at < ?`,
		`DELETE FROM issued_tokens WHERE ctid IN (SELECT ctid FROM issued_tokens WHERE expires_at < ? LIMIT 1000)`,
		time.Now().UTC())
}

// Applications (Launcher)
func (s *Store) CreateApplication(app *Application, audit *AuditEvent) error {
	query := `INSERT INTO applications (id, name, url, icon_name, description, sort_order, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	app.CreatedAt = time.Now().UTC()
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		_, err := tx.Exec(query, app.ID, app.Name, app.URL, app.IconName, app.Description, app.SortOrder, app.Enabled, app.CreatedAt)
		return err
	})
}

func (s *Store) GetApplicationByID(id string) (*Application, error) {
	query := `SELECT id, name, url, icon_name, description, sort_order, enabled, created_at FROM applications WHERE id = ?`
	app := &Application{}
	var desc sql.NullString
	err := s.db.QueryRow(query, id).Scan(&app.ID, &app.Name, &app.URL, &app.IconName, &desc, &app.SortOrder, &app.Enabled, &app.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if desc.Valid {
		app.Description = desc.String
	}
	return app, err
}

func (s *Store) ListApplications() ([]Application, error) {
	query := `SELECT id, name, url, icon_name, description, sort_order, enabled, created_at FROM applications ORDER BY sort_order ASC, name ASC`
	rows, err := s.rdb.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var apps []Application
	for rows.Next() {
		var app Application
		var desc sql.NullString
		if err := rows.Scan(&app.ID, &app.Name, &app.URL, &app.IconName, &desc, &app.SortOrder, &app.Enabled, &app.CreatedAt); err != nil {
			return nil, err
		}
		if desc.Valid {
			app.Description = desc.String
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

func (s *Store) UpdateApplication(app *Application, audit *AuditEvent) error {
	query := `UPDATE applications SET name = ?, url = ?, icon_name = ?, description = ?, sort_order = ?, enabled = ? WHERE id = ?`
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		_, err := tx.Exec(query, app.Name, app.URL, app.IconName, app.Description, app.SortOrder, app.Enabled, app.ID)
		return err
	})
}

func (s *Store) CreateLauncherIcon(icon *LauncherIcon, audit *AuditEvent) error {
	icon.CreatedAt = time.Now().UTC()
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO launcher_icons (id, content_type, data, created_at) VALUES (?, ?, ?, ?)`,
			icon.ID, icon.ContentType, icon.Data, icon.CreatedAt)
		return err
	})
}

func (s *Store) GetLauncherIcon(id string) (*LauncherIcon, error) {
	icon := &LauncherIcon{}
	err := s.db.QueryRow(`SELECT id, content_type, data, created_at FROM launcher_icons WHERE id = ?`, id).
		Scan(&icon.ID, &icon.ContentType, &icon.Data, &icon.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return icon, err
}

// DeleteLauncherIconIfUnused drops an uploaded icon once no card, custom or client, still
// names it. Icons are uploaded per card, so this runs whenever a card changes or goes away.
func (s *Store) DeleteLauncherIconIfUnused(iconName string) error {
	var refs int
	err := s.db.QueryRow(`SELECT (SELECT count(*) FROM applications WHERE icon_name = ?) + (SELECT count(*) FROM oauth_clients WHERE icon_name = ?)`,
		iconName, iconName).Scan(&refs)
	if err != nil || refs > 0 {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM launcher_icons WHERE id = ?`, strings.TrimPrefix(iconName, "icon:"))
	return err
}

// DeleteOrphanedLauncherIcons reaps uploads no card names: a picker dialog closed without
// saving leaves one behind, and so does any delete path that forgets to. The grace window
// spares an upload whose card is still being filled in.
func (s *Store) DeleteOrphanedLauncherIcons(olderThan time.Duration) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM launcher_icons WHERE created_at < ?
		AND ('icon:' || id) NOT IN (SELECT icon_name FROM applications)
		AND ('icon:' || id) NOT IN (SELECT icon_name FROM oauth_clients)`,
		time.Now().UTC().Add(-olderThan))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteApplication removes a launcher entry and records the removal in the same
// transaction, reporting whether a row actually went away.
func (s *Store) DeleteApplication(id string, audit *AuditEvent) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM applications WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// Audit Events
func (s *Store) RecordAuditEvent(e *AuditEvent) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	s.prepareAuditForWrite(e)
	_, err := insertAuditEvent(s.atomicDB(), e)
	return err
}

// execer is satisfied by both *sql.DB and *sql.Tx, so a security mutation can commit its
// audit row in the same transaction as the change it describes.
type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// An explicit org comes from the store bound to the mutation. Without one, infer
// the org from the target user or group, then the actor. NULL denotes a platform row.
const insertAuditEventSQL = `INSERT INTO audit_events (org_id, id, actor_id, actor_username, action, target_id, target_type, ip_address, user_agent, outcome, details_json, created_at) VALUES (
 (SELECT COALESCE(NULLIF(?, ''), CASE WHEN ?='user' THEN (SELECT org_id FROM users WHERE id=?) END, CASE WHEN ?='group' THEN (SELECT org_id FROM directory_groups WHERE id=?) END, (SELECT org_id FROM users WHERE id=?))),
 ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

func insertAuditEvent(q execer, e *AuditEvent) (sql.Result, error) {
	return insertAuditEventInOrg(q, "", e)
}

func insertAuditEventInOrg(q execer, org string, e *AuditEvent) (sql.Result, error) {
	return q.Exec(insertAuditEventSQL, auditEventArgs(org, e)...)
}

func auditEventArgs(org string, e *AuditEvent) []any {
	return []any{org, e.TargetType, e.TargetID, e.TargetType, e.TargetID, e.ActorID,
		e.ID, e.ActorID, "", e.Action, e.TargetID, e.TargetType, storedAuditIP(e.Outcome, e.IPAddress), "", e.Outcome, e.DetailsJSON, e.CreatedAt}
}

// recordAuditTx writes the audit row for a mutation inside that mutation's transaction.
// A nil event means the caller has no audit obligation for this path.
func recordAuditTx(tx *sql.Tx, e *AuditEvent) error {
	return recordAuditInOrgTx(tx, "", e)
}

func recordAuditInOrgTx(tx *sql.Tx, org string, e *AuditEvent) error {
	if e == nil {
		return nil
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := insertAuditEventInOrg(tx, org, e)
	return err
}

// DeleteAuditEventsOlderThan trims the audit trail. It is the fastest growing table here
// and nothing else bounds it. It refuses until migratePasswordChangeRequired, which reads
// this table once, has left its mark. Facts are copied first: a replica on an earlier release
// writes them into the trail alone, and a row must not end before its fact is kept. An event
// the alert rules have not read yet stays until EvaluateAlerts takes it off alert_queue.
func (s *Store) DeleteAuditEventsOlderThan(cutoff time.Time) error {
	if _, err := s.GetSetting(PasswordChangeMigrationSetting); err != nil {
		return fmt.Errorf("audit events stay until first passwords were checked (%s): %w", PasswordChangeMigrationSetting, err)
	}
	if err := s.copyAuditFacts(time.Now().UTC()); err != nil {
		return fmt.Errorf("copy facts from the audit trail: %w", err)
	}
	return s.deleteExpiredBatched(
		`DELETE FROM audit_events WHERE created_at < ? AND id NOT IN (SELECT event_id FROM alert_queue)`,
		`DELETE FROM audit_events WHERE ctid IN (SELECT ctid FROM audit_events a WHERE created_at < ? AND NOT EXISTS (SELECT 1 FROM alert_queue q WHERE q.event_id=a.id) LIMIT 1000)`,
		cutoff)
}

// GetSetting retrieves a configuration value from system_settings.
// ErrNotFound is returned when a setting has never been written. Callers that need to tell
// "unset" from "empty" branch on it; a setting deliberately set to "" is not ErrNotFound.
var ErrNotFound = errors.New("store: not found")

// InputError is a refusal of the caller's input. Its text is fixed by the code that refuses,
// so it is safe to show the caller; any other error is internal and never leaves the server.
type InputError string

func (e InputError) Error() string { return string(e) }

func (s *Store) GetSetting(key string) (string, error) { return getSetting(s.db, key) }

// GetSettings reads keys in one statement, so rows written together are read together: a
// concurrent unpair and re-pair on another replica can never hand back one pairing's URL
// with another's token. Absent keys are absent from the map.
func (s *Store) GetSettings(keys ...string) (map[string]string, error) {
	if len(keys) == 0 {
		return map[string]string{}, nil
	}
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	rows, err := s.db.Query(`SELECT key, value FROM system_settings WHERE key IN (?`+strings.Repeat(",?", len(keys)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetSetting upserts a key-value pair in system_settings.
func (s *Store) SetSetting(key, value string) error { return setSetting(s.db, key, value) }

// DeleteSetting removes a key; a key that was never written is not an error.
func (s *Store) DeleteSetting(key string) error { return deleteSetting(s.db, key) }

// Settings is system_settings, read and written directly or inside EditSettings.
type Settings interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
	DeleteSetting(key string) error
}

// EditSettings runs fn over system_settings in one transaction with its audit row, so a
// multi-key change and the record of who made it commit together or not at all.
func (s *Store) EditSettings(audit *AuditEvent, fn func(Settings) error) error {
	return s.auditedTx(audit, func(tx *sql.Tx) error { return fn(settingsTx{tx}) })
}

type settingsTx struct{ tx *sql.Tx }

func (t settingsTx) GetSetting(key string) (string, error) { return getSetting(t.tx, key) }
func (t settingsTx) SetSetting(key, value string) error    { return setSetting(t.tx, key, value) }
func (t settingsTx) DeleteSetting(key string) error        { return deleteSetting(t.tx, key) }

type settingsQuerier interface {
	execer
	QueryRow(query string, args ...any) *sql.Row
}

func getSetting(q settingsQuerier, key string) (string, error) {
	var val string
	err := q.QueryRow(`SELECT value FROM system_settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func setSetting(q settingsQuerier, key, value string) error {
	_, err := q.Exec(`
		INSERT INTO system_settings (key, value, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET
			value = excluded.value,
			updated_at = CURRENT_TIMESTAMP
	`, key, value)
	return err
}

func deleteSetting(q settingsQuerier, key string) error {
	_, err := q.Exec(`DELETE FROM system_settings WHERE key = ?`, key)
	return err
}

// SnapshotTo writes a transactionally consistent copy of the database to destPath through
// the live connection; on Postgres the copy is a SQLite file too (exportToSQLite). Copying the main database file is not a backup procedure in WAL mode:
// recently committed transactions can live only in the -wal file, so a file copy silently
// restores an older directory. destPath must not already exist.
func (s *Store) SnapshotTo(destPath string) error {
	if _, err := os.Stat(destPath); err == nil {
		return fmt.Errorf("snapshot destination %s already exists", destPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.postgres {
		return s.exportToSQLite(destPath)
	}
	// VACUUM INTO takes its own read transaction, so the copy is a single point in time and
	// includes everything committed to the WAL.
	if _, err := s.db.Exec(`VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("database snapshot failed: %w", err)
	}
	return nil
}

// ResetUserMFA removes every authentication factor and revokes everything that factor was
// backing, in one transaction. A partial reset that reports success is the worst outcome
// here: the admin believes the account is locked down while the attacker is still holding a
// live session.
// ResetUserMFA strips one of the org's users of every factor; another org's is ErrNotFound.
func (o *OrgStore) ResetUserMFA(userID string, audit *AuditEvent) error {
	return o.resetUserMFA(userID, audit, nil)
}

// resetUserMFA is ResetUserMFA with check run first in its transaction; an error from it
// changes nothing.
func (o *OrgStore) resetUserMFA(userID string, audit *AuditEvent, check func(tx *sql.Tx, now time.Time) error) error {
	tx, err := o.s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC() // after the wait for the lock: no sign-in this ends is later (withEventTime)
	if err := requireOrgUserTx(tx, o.org, userID); err != nil {
		return err
	}
	if err := requireUndeletedTx(tx, o.org, userID); err != nil {
		return err
	}
	if check != nil {
		if err := check(tx, now); err != nil {
			return err
		}
	}
	if err := refuseOnlyPasskeyTx(tx, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM mfa_reset_requests WHERE user_id=?`, userID); err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE enrollment_deadlines SET due_at=0 WHERE user_id=?`, userID); err != nil {
		return err
	}

	if _, err := tx.Exec(`DELETE FROM mfa_methods WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM webauthn_credentials WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE native_devices SET is_mfa_approver = FALSE, can_sign_on = FALSE WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if err := revokeUserAccessTx(tx, userID, logoutMFAReset, now); err != nil {
		return err
	}
	if u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, o.org, userID)); err != nil {
		return err
	} else if u != nil {
		if err := queueUserNotificationTx(tx, u, "user.mfa_reset", now); err != nil {
			return err
		}
	}
	if err := recordAuditInOrgTx(tx, o.org, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeUserAccess deletes browser sessions, revokes issued access tokens and pending
// codes/interactions, expires unused device pairing tokens, and burns unused step-up
// tokens, in one transaction with its audit row.
// RevokeUserAccess ends every grant of one of the org's users; another org's is ErrNotFound.
func (o *OrgStore) RevokeUserAccess(userID string, audit *AuditEvent) error {
	return o.auditedTx(audit, func(tx *sql.Tx) error {
		if err := requireOrgUserTx(tx, o.org, userID); err != nil {
			return err
		}
		now := time.Now().UTC()
		return revokeUserAccessTx(tx, userID, logoutAdminRevoke, now)
	})
}

func revokeUserAccessTx(tx *sql.Tx, userID string, event logoutEvent, now time.Time) error {
	return revokeUsersAccessTx(tx, []string{userID}, event, now)
}

// revokeUsersAccessTx is the same for each of users, in as many statements as for one.
func revokeUsersAccessTx(tx *sql.Tx, users []string, event logoutEvent, now time.Time) error {
	if len(users) == 0 {
		return nil
	}
	theirs, ids := inListSQL(`user_id`, users)
	if event.reason() != LogoutOrgNotActive {
		if err := settleLogoutReasonTx(tx, now, event, theirs, ids); err != nil {
			return err
		}
	}
	if _, err := revokeSessionsTx(tx, now, event, keptLinksOf(users...), theirs, ids); err != nil {
		return err
	}
	// Revoked access also ends every reset link, code and ticket.
	if err := endRecoveryTx(tx, users); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE device_pairing_tokens SET expires_at = ? WHERE `+theirs+` AND used_at IS NULL`,
		now, ids); err != nil {
		return err
	}
	if err := revokeSessionGrantsTx(tx, theirs, now, ids); err != nil {
		return err
	}
	if err := spendMFATokensTx(tx, now, users); err != nil {
		return err
	}
	if err := denyApprovedDeviceCodesTx(tx, users, ""); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE webauthn_challenges SET used_at=? WHERE `+theirs+` AND used_at IS NULL`, now, ids); err != nil {
		return err
	}
	// An outstanding activation or reset link is a credential too.
	return expireAccountTokensTx(tx, now, theirs, ids)
}

// spendMFATokensTx ends sign-ins that proved the password but not yet the second factor,
// so a password proof taken before a revocation or password change cannot finish after it.
func spendMFATokensTx(tx *sql.Tx, now time.Time, users []string) error {
	theirs, ids := inListSQL(`user_id`, users)
	_, err := tx.Exec(`UPDATE mfa_tokens SET used_at=? WHERE `+theirs+` AND used_at IS NULL`, now, ids)
	return err
}

// PingContext proves the database is reachable and readable within the caller's deadline.
// It reads the table every login touches, so a volume that has gone read-only or vanished
// fails here rather than at the next sign-in. On Postgres it also fails while the server
// cannot take writes (a standby, or a primary set read-only), so readiness follows failover,
// on a connection of its own that no request or writer lock queue holds.
func (s *Store) PingContext(ctx context.Context) error {
	db := s.db
	if s.probe != nil {
		db = s.probe
	}
	if s.postgres {
		if err := db.PingContext(ctx); err != nil {
			s.probeDown.Store(s.probe != nil)
			return err
		}
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE status = 'active' LIMIT 1`).Scan(&n); err != nil {
		s.probeDown.Store(s.probe != nil)
		return err
	}
	if s.probeDown.Swap(false) {
		for pool, idle := range s.idle {
			pool.SetMaxIdleConns(0) // closes the idle connections now
			pool.SetMaxIdleConns(idle)
		}
	}
	return nil
}

// ConsumeDeviceSignOnJTI records a device assertion id once. A second call for the
// same jti returns false. Rows past their expiry are swept on every call; the
// assertion they guard is refused by exp anyway.
func (s *Store) ConsumeDeviceSignOnJTI(jti string, expiresAt time.Time) (bool, error) {
	now := time.Now().UTC()
	if _, err := s.db.Exec(`DELETE FROM device_signon_jtis WHERE expires_at < ?`, now); err != nil {
		return false, err
	}
	res, err := s.db.Exec(`INSERT OR IGNORE INTO device_signon_jtis (jti, expires_at) VALUES (?, ?)`, jti, expiresAt.UTC())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// TouchNativeDeviceLastSeen records that a device just authenticated.
func (s *Store) TouchNativeDeviceLastSeen(deviceID string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE native_devices SET last_seen_at = ? WHERE id = ?`, at.UTC(), deviceID)
	return err
}
