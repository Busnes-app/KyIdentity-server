package store

import (
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// Recovery readiness says whether a customer account could still get back in after losing one
// sign-in method. A passkey deletion never takes a ready account out of that state.
const (
	RecoveryReady = "ready"
	// RecoveryCodes: fewer than two unused codes, or the set was never confirmed as saved.
	RecoveryCodes = "codes"
	// RecoveryPasskeys: no password, and fewer than two passkeys.
	RecoveryPasskeys = "passkeys"
	// RecoveryPasskeyLimit: only passkeys are permitted and there is no room for a replacement.
	RecoveryPasskeyLimit = "passkey_limit"
	// RecoveryPolicy: the organisation's policy permits no replacement the person can add.
	RecoveryPolicy = "policy"
)

// MaxPasskeysPerUser bounds how many passkeys an account can enrol.
const MaxPasskeysPerUser = 10

var (
	// ErrRecoveryNotReady refuses a removal that would leave a ready account without a way back in.
	ErrRecoveryNotReady = errors.New("store: the removal would leave the account without a way back in")
	// ErrOtherPasskeyRequired refuses to delete a passkey of an account without a password unless
	// another passkey, still enrolled, gave the step-up proof.
	ErrOtherPasskeyRequired = errors.New("store: another passkey must prove the deletion")
	// ErrStepUpGrant refuses a change whose step-up grant is missing, spent, expired or for something else.
	ErrStepUpGrant = errors.New("store: no valid step-up grant for this change")
)

// migrateRecoveryReadiness: an empty generation_id (every set from before, or from a server of the
// previous version) counts as never confirmed; an empty proved_by proves no passkey.
func migrateRecoveryReadiness(tx *sql.Tx) error {
	for _, c := range [][2]string{{"recovery_codes", "generation_id"}, {"step_up_tokens", "proved_by"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('`+c[0]+`') WHERE name=?`, c[1]).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS recovery_code_confirmations (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 generation_id TEXT NOT NULL, confirmed_at DATETIME NOT NULL)`)
	return err
}

func migrateRecoveryReadinessPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `';
 ALTER TABLE recovery_codes ADD COLUMN IF NOT EXISTS generation_id TEXT NOT NULL DEFAULT '';
 ALTER TABLE step_up_tokens ADD COLUMN IF NOT EXISTS proved_by TEXT NOT NULL DEFAULT '';
 CREATE TABLE IF NOT EXISTS recovery_code_confirmations (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 generation_id TEXT NOT NULL, confirmed_at TIMESTAMPTZ NOT NULL);`)
	return err
}

// passwordlessSQL holds for a users row u that signs in with its passkeys alone.
const passwordlessSQL = `(u.hosted_passkey AND u.password_hash='' AND NOT EXISTS(SELECT 1 FROM opaque_records o WHERE o.org_id=u.org_id AND o.user_id=u.id))`

// recoveryStateSQL reads one user's readiness: empty outside a customer org. A phone approval
// never counts as a replacement, because the phone is what may be lost.
var recoveryStateSQL = `SELECT CASE WHEN g.kind<>'` + customerKind + `' THEN ''
 WHEN ` + passwordlessSQL + ` THEN CASE
  WHEN (r.allowed_mask&4)=0 THEN '` + RecoveryPolicy + `'
  WHEN (SELECT COUNT(*) FROM webauthn_credentials c WHERE c.user_id=u.id)>=2 THEN '` + RecoveryReady + `'
  ELSE '` + RecoveryPasskeys + `' END
 WHEN (SELECT COUNT(*) FROM recovery_codes rc JOIN recovery_code_confirmations k ON k.user_id=rc.user_id AND k.generation_id=rc.generation_id
  WHERE rc.user_id=u.id AND rc.generation_id<>'' AND rc.used_at IS NULL)<2 THEN '` + RecoveryCodes + `'
 WHEN (r.allowed_mask&1)<>0 THEN '` + RecoveryReady + `'
 WHEN (r.allowed_mask&4)=0 THEN '` + RecoveryPolicy + `'
 WHEN (SELECT COUNT(*) FROM webauthn_credentials c WHERE c.user_id=u.id)<` + strconv.Itoa(MaxPasskeysPerUser) + ` THEN '` + RecoveryReady + `'
 ELSE '` + RecoveryPasskeyLimit + `' END
 FROM users u JOIN orgs g ON g.id=u.org_id JOIN enrollment_requirements r ON r.user_id=u.id WHERE u.id=?`

func recoveryStateTx(tx *sql.Tx, userID string) (state string, err error) {
	err = tx.QueryRow(recoveryStateSQL, userID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return state, err
}

// checkPasskeyRemovalTx runs after the deletion, in its transaction, with the user's row locked.
// provedBy must be a passkey the account still has, so it is never the deleted one, nor one that a
// deletion running at the same time took away.
func checkPasskeyRemovalTx(tx *sql.Tx, userID, provedBy, before string) error {
	var refused bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u WHERE u.id=? AND `+passwordlessSQL+`
 AND NOT EXISTS(SELECT 1 FROM webauthn_credentials c WHERE c.user_id=u.id AND c.id=?))`, userID, provedBy).Scan(&refused); err != nil {
		return err
	}
	if refused {
		return ErrOtherPasskeyRequired
	}
	if before != RecoveryReady {
		return nil
	}
	after, err := recoveryStateTx(tx, userID)
	if err == nil && after != RecoveryReady {
		err = ErrRecoveryNotReady
	}
	return err
}

// ConfirmRecoveryCodes records that the person has the current set: codeHash is one of its unused
// codes, which stays unused. False when no code of a set that can be confirmed matches.
func (s *Store) ConfirmRecoveryCodes(userID, codeHash string, audit *AuditEvent) (bool, error) {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO recovery_code_confirmations(user_id,generation_id,confirmed_at)
 SELECT user_id,generation_id,? FROM recovery_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL AND generation_id<>''
 ON CONFLICT(user_id) DO UPDATE SET generation_id=excluded.generation_id, confirmed_at=excluded.confirmed_at`, time.Now().UTC(), userID, codeHash)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
