package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// OPAQUE storage (docs/superpowers/specs/2026-12-01-opaque-design.md §2.4, §4.6). A record
// holds only what RFC 9807 lets the server keep: no password and nothing that allows an
// offline guess without the server's OPRF seed.
const opaqueSchema = `
CREATE TABLE IF NOT EXISTS opaque_records (
 org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL, version INTEGER NOT NULL, record TEXT NOT NULL, created_at BIGINT NOT NULL,
 PRIMARY KEY (org_id, user_id),
 FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS opaque_logins (handle_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, account TEXT NOT NULL, purpose TEXT NOT NULL, state TEXT NOT NULL, expires_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_opaque_logins_expiry ON opaque_logins(expires_at);
`

func opaqueSchemaWithTriggers(triggerSQL func(tenancyTrigger, string) string) string {
	refusals := tenancyRefusals("unixepoch()")
	return opaqueSchema +
		triggerSQL(tenancyTrigger{"opaque_records_org_exists", "BEFORE INSERT", "opaque_records", "org_missing", msgOrgMissing}, refusals["org_missing"]) +
		triggerSQL(tenancyTrigger{"opaque_records_org_immutable", "BEFORE UPDATE OF org_id", "opaque_records", "org_changed", msgOrgChanged}, refusals["org_changed"])
}

func migrateOpaque(tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('users') WHERE name='credential_version')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN credential_version BIGINT NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(opaqueSchemaWithTriggers(sqliteTriggerSQL))
	return err
}

func migrateOpaquePostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS credential_version BIGINT NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	replace := strings.NewReplacer("CREATE FUNCTION ", "CREATE OR REPLACE FUNCTION ", "CREATE TRIGGER ", "CREATE OR REPLACE TRIGGER ")
	_, err := tx.Exec(opaqueSchemaWithTriggers(func(trigger tenancyTrigger, refusal string) string {
		return replace.Replace(pgTriggerSQL(trigger, refusal))
	}))
	return err
}

// OpaqueRecord is userID's stored registration record and its configuration version, or
// nil when the account has none.
func (s *Store) OpaqueRecord(userID string) ([]byte, int, error) {
	var record string
	var version int
	err := s.rdb.QueryRow(`SELECT record, version FROM opaque_records WHERE user_id=?`, userID).Scan(&record, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(record)
	return raw, version, err
}

// PutOpaqueLogin keeps a login's sealed server state until finish, single use. userID is
// "" for an unknown or refused account: finish fails it the same way as a wrong password.
// account is the name the client gave, for the failure's audit and spray signal.
func (s *Store) PutOpaqueLogin(handleHash, userID, account, purpose, sealedState string, expires time.Time) error {
	_, err := s.atomicDB().Exec(`INSERT INTO opaque_logins(handle_hash, user_id, account, purpose, state, expires_at) VALUES(?,?,?,?,?,?)`,
		handleHash, userID, account, purpose, sealedState, expires.Unix())
	return err
}

// TakeOpaqueLogin spends a live login state. ErrNotFound when it is unknown, used or expired.
func (s *Store) TakeOpaqueLogin(handleHash, purpose string, now time.Time) (userID, account, sealedState string, err error) {
	err = s.atomicDB().QueryRow(`DELETE FROM opaque_logins WHERE handle_hash=? AND purpose=? AND expires_at>? RETURNING user_id, account, state`,
		handleHash, purpose, now.Unix()).Scan(&userID, &account, &sealedState)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", ErrNotFound
	}
	return userID, account, sealedState, err
}

// DeleteExpiredOpaqueLogins drops states whose finish never came.
func (s *Store) DeleteExpiredOpaqueLogins(now time.Time) error {
	_, err := s.atomicDB().Exec(`DELETE FROM opaque_logins WHERE expires_at<=?`, now.Unix())
	return err
}

// putOpaqueRecordTx stores userID's new record, replacing any earlier one, drops the
// legacy hash and moves the credential version on, so every token proven against the old
// credential stops working.
func putOpaqueRecordTx(tx *sql.Tx, org, userID string, version int, record []byte, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM opaque_records WHERE org_id=? AND user_id=?`, org, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO opaque_records(org_id, user_id, version, record, created_at) VALUES(?,?,?,?,?)`,
		org, userID, version, base64.RawURLEncoding.EncodeToString(record), now.Unix()); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE users SET password_hash='', credential_version=credential_version+1, updated_at=? WHERE org_id=? AND id=?`, now, org, userID)
	return keyringAffected(res, err, ErrNotFound)
}

// SetOpaqueRecord stores userID's OPAQUE record outside a link or session flow: the legacy
// upgrade (spec §4.3) and test fixtures. It does not end sessions.
func (s *Store) SetOpaqueRecord(userID string, version int, record []byte) error {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var org string
	if err := tx.QueryRow(`SELECT org_id FROM users WHERE id=?`, userID).Scan(&org); err != nil {
		return err
	}
	if err := putOpaqueRecordTx(tx, org, userID, version, record, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// CredentialStamp names the credential a sign-in proved, for ProvenCredential: it changes
// with every registration, reset and upgrade.
func CredentialStamp(u *User) string { return "v" + strconv.FormatInt(u.CredentialVersion, 10) }
