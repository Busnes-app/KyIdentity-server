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
 org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL, version BIGINT NOT NULL, credential_version BIGINT NOT NULL, record TEXT NOT NULL, created_at BIGINT NOT NULL,
 PRIMARY KEY (org_id, user_id),
 FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS opaque_logins (handle_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, account TEXT NOT NULL, purpose TEXT NOT NULL, credential_version BIGINT NOT NULL, state TEXT NOT NULL, expires_at BIGINT NOT NULL);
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

// ErrCredentialChanged: the account's credential moved on between a registration's start and
// its finish (another reset or change won). The client starts again.
var ErrCredentialChanged = errors.New("credential changed; start again")

// OpaqueCredentialID is the OPAQUE credential identifier of userID's credential version v,
// and so picks the OPRF key. A registration always uses the next version's, a key no stored
// record uses: a registration answer is never an oracle for the current password.
func OpaqueCredentialID(userID string, version int64) []byte {
	return []byte(userID + ":" + strconv.FormatInt(version, 10))
}

// OpaqueRecord is userID's stored registration record and the credential version it was
// registered under (its credential identifier), or a nil record when the account has none.
func (s *Store) OpaqueRecord(userID string) ([]byte, int64, error) {
	var record string
	var credential int64
	err := s.rdb.QueryRow(`SELECT record, credential_version FROM opaque_records WHERE user_id=?`, userID).Scan(&record, &credential)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(record)
	return raw, credential, err
}

// CredentialVersion is userID's current credential version; a registration targets the next.
func (s *Store) CredentialVersion(userID string) (int64, error) {
	var v int64
	err := s.rdb.QueryRow(`SELECT credential_version FROM users WHERE id=?`, userID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return v, err
}

// PutOpaqueLogin keeps sealed server state until finish. An unknown or refused account has
// an empty userID, but its handle and pressure metadata are handled like a known account's.
// deferred is an audit row (EncodeDeferredAudit) that SweepOpaqueLogins records once the
// handle is spent or expired; "" for none. Whatever deletes the handle, an older replica
// included, keeps the row (trigger opaque_logins_deferred_audit). authority is the account's
// AuthorityStamp as the start read it ("" for no account), for finish to compare.
func (s *Store) PutOpaqueLogin(handleHash, userID, account, purpose string, credential int64, sealedState string, expires time.Time, p OpaquePressure, deferred, authority string) error {
	_, err := s.atomicDB().Exec(`INSERT INTO opaque_logins(handle_hash, user_id, account, purpose, credential_version, state, expires_at, pow_name, pow_domain, pow_source, deferred_audit, authority) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		handleHash, userID, account, purpose, credential, sealedState, expires.Unix(), p.NameHash, p.Domain, p.Source, deferred, authority)
	return err
}

// OpaqueLogin is a spent login state. Authority is the AuthorityStamp its start read.
type OpaqueLogin struct {
	UserID, Account, SealedState, Authority string
	Credential                              int64
	Pressure                                OpaquePressure
}

// TakeOpaqueLogin spends a live login state, after rates (on Postgres in the same
// statement; the state is spent only if they allowed). ErrNotFound when it is unknown, used
// or expired; ErrRateLimited when rates refused. Spending expires the row (expires_at 0)
// rather than deleting it, whatever it carries, so every finish runs the same statement and
// SweepOpaqueLogins removes it (and records its deferred audit row) within one tick. A
// spent row is older than any pressure cut-off, so it never counts as abandoned.
func (s *Store) TakeOpaqueLogin(rates Rates, handleHash, purpose string, now time.Time) (OpaqueLogin, error) {
	var l OpaqueLogin
	const take = `UPDATE opaque_logins SET expires_at=0 WHERE handle_hash=? AND purpose=? AND expires_at>?`
	const returning = ` RETURNING user_id, account, credential_version, state, pow_name, pow_domain, pow_source, authority`
	args := []any{handleHash, purpose, now.Unix()}
	if !s.postgres || len(rates.Spend) == 0 {
		if err := s.spend(rates); err != nil {
			return l, err
		}
		err := s.atomicDB().QueryRow(take+returning, args...).Scan(&l.UserID, &l.Account, &l.Credential, &l.SealedState, &l.Pressure.NameHash, &l.Pressure.Domain, &l.Pressure.Source, &l.Authority)
		if errors.Is(err, sql.ErrNoRows) {
			return l, ErrNotFound
		}
		return l, err
	}
	steps, rateArgs, last := rates.ctes()
	var ok bool
	var user, account, state, name, domain, source, authority sql.NullString
	var credential sql.NullInt64
	err := s.atomicDB().QueryRow(`WITH `+strings.Join(steps, ",\n")+`,
		taken AS (`+take+` AND EXISTS(SELECT 1 FROM `+last+`)`+returning+`)
		SELECT EXISTS(SELECT 1 FROM `+last+`), taken.* FROM (SELECT 1) one LEFT JOIN taken ON TRUE`, append(rateArgs, args...)...).
		Scan(&ok, &user, &account, &credential, &state, &name, &domain, &source, &authority)
	switch {
	case err != nil:
		return l, err
	case !ok:
		return l, ErrRateLimited
	case !user.Valid:
		return l, ErrNotFound
	}
	l.UserID, l.Account, l.Credential, l.SealedState, l.Authority = user.String, account.String, credential.Int64, state.String, authority.String
	l.Pressure = OpaquePressure{NameHash: name.String, Domain: domain.String, Source: source.String}
	return l, nil
}

// putOpaqueRecordTx stores userID's record, registered under credential version next,
// replacing any earlier one, drops the legacy hash and moves the version on, so every token
// proven against the old credential stops working. The version moves only from next-1: a
// registration started before another one finished gets ErrCredentialChanged. next 0 is for
// fixtures only.
func putOpaqueRecordTx(tx *sql.Tx, org, userID string, version int, next int64, record []byte, now time.Time) error {
	if next <= 0 { // fixtures hold no registration context: the next version, whatever it is
		if err := tx.QueryRow(`SELECT credential_version+1 FROM users WHERE org_id=? AND id=?`, org, userID).Scan(&next); err != nil {
			return errors.Join(ErrNotFound, err)
		}
	}
	// Any OPAQUE credential retires the legacy verifier in the same statement (registration,
	// reset, change, guided onboarding, legacy upgrade); the salt stays for uniform answers.
	res, err := tx.Exec(`UPDATE users SET password_hash='', legacy_verifier='', credential_version=?, updated_at=? WHERE org_id=? AND id=? AND credential_version=?`, next, now, org, userID, next-1)
	if err := keyringAffected(res, err, ErrCredentialChanged); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM opaque_records WHERE org_id=? AND user_id=?`, org, userID); err != nil {
		return err
	}
	// A new password ends every outstanding reset link, code and ticket.
	if err := endRecoveryTx(tx, []string{userID}); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO opaque_records(org_id, user_id, version, credential_version, record, created_at) VALUES(?,?,?,?,?,?)`,
		org, userID, version, next, base64.RawURLEncoding.EncodeToString(record), now.Unix())
	return err
}

// SetOpaqueRecord stores userID's OPAQUE record, registered under credential version next,
// outside a link or session flow: the legacy upgrade (spec §4.3) and test fixtures. It does
// not end sessions.
func (s *Store) SetOpaqueRecord(userID string, version int, next int64, record []byte) error {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var org string
	if err := tx.QueryRow(`SELECT org_id FROM users WHERE id=?`, userID).Scan(&org); err != nil {
		return err
	}
	if err := putOpaqueRecordTx(tx, org, userID, version, next, record, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// CredentialStamp names a credential version, for ProvenCredential.
func CredentialStamp(version int64) string { return "v" + strconv.FormatInt(version, 10) }
