package store

import (
	"database/sql"
	"errors"
	"time"
)

type StepUpChallenge struct {
	TokenHash, UserID, SessionID, Operation, Method, Proof string
	PrimaryAuthenticatedAt                                 time.Time
	ExpiresAt                                              time.Time
	Attempts                                               int
}

// StepUpUse names the grant a change spends in its own transaction.
type StepUpUse struct{ TokenHash, SessionID, Operation string }

func (s *Store) migrateStepUpChallenges() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, name := range []string{"operation", "factor_method"} {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('step_up_tokens') WHERE name = ?`, name).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			if _, err := tx.Exec("ALTER TABLE step_up_tokens ADD COLUMN " + name + " TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`DELETE FROM step_up_tokens WHERE operation = '';
 CREATE TABLE IF NOT EXISTS step_up_challenges (
 token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
 operation TEXT NOT NULL, method TEXT NOT NULL, proof TEXT NOT NULL,
 primary_authenticated_at DATETIME NOT NULL, expires_at DATETIME NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, used_at DATETIME
 );`); err != nil {
		return err
	}
	return tx.Commit()
}

func createStepUpTokenTx(tx *sql.Tx, t *StepUpToken, audit *AuditEvent) error {
	t.CreatedAt = time.Now().UTC()
	res, err := tx.Exec(`INSERT INTO step_up_tokens (id,user_id,session_id,token_hash,expires_at,created_at,operation,factor_method,proved_by)
 SELECT ?,?,?,?,?,?,?,?,? WHERE ? <> '' AND EXISTS
 (SELECT 1 FROM sessions JOIN users ON users.id = sessions.user_id
 WHERE sessions.id = ? AND sessions.user_id = ? AND sessions.expires_at > ? AND users.status = 'active' AND `+sessionOrgSQL("sessions")+`)`,
		t.ID, t.UserID, t.SessionID, t.TokenHash, t.ExpiresAt, t.CreatedAt, t.Operation, t.FactorMethod, t.ProvedBy, t.Operation, t.SessionID, t.UserID, t.CreatedAt)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("step-up session or operation is no longer valid")
	}
	return recordAuditTx(tx, audit)
}

func (s *Store) CreateStepUpToken(t *StepUpToken, audit *AuditEvent) error {
	tx, err := s.beginSignInWrite(t.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := createStepUpTokenTx(tx, t, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateStepUpChallenge(c *StepUpChallenge, audit *AuditEvent) error {
	tx, err := s.beginSignInWrite(c.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO step_up_challenges
 (token_hash,user_id,session_id,operation,method,proof,primary_authenticated_at,expires_at)
 VALUES (?,?,?,?,?,?,?,?)`, c.TokenHash, c.UserID, c.SessionID, c.Operation, c.Method, c.Proof, c.PrimaryAuthenticatedAt, c.ExpiresAt)
	if err != nil {
		return err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetStepUpChallenge(hash, userID, sessionID string) (*StepUpChallenge, error) {
	c := &StepUpChallenge{}
	err := s.rdb.QueryRow(`SELECT token_hash,user_id,session_id,operation,method,proof,primary_authenticated_at,expires_at,attempts
 FROM step_up_challenges WHERE token_hash = ? AND user_id = ? AND session_id = ? AND used_at IS NULL AND expires_at > ? AND attempts < 5`, hash, userID, sessionID, time.Now().UTC()).Scan(
		&c.TokenHash, &c.UserID, &c.SessionID, &c.Operation, &c.Method, &c.Proof, &c.PrimaryAuthenticatedAt, &c.ExpiresAt, &c.Attempts)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

func (s *Store) FailStepUpChallenge(hash string) error {
	_, err := s.atomicDB().Exec(`UPDATE step_up_challenges SET attempts = attempts + 1 WHERE token_hash = ? AND used_at IS NULL`, hash)
	return err
}

// Completion, grant and its audit record are one transaction; cancellation or a
// competing completion cannot mint a second grant. The opaque token changes purpose
// only after this commit, and is accepted by neither ordinary login nor OAuth.
func (s *Store) CompleteStepUpChallenge(c *StepUpChallenge, t *StepUpToken, audit *AuditEvent) (bool, error) {
	tx, err := s.beginSignInWrite(t.UserID)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE step_up_challenges SET used_at = ? WHERE token_hash = ? AND user_id = ? AND session_id = ? AND operation = ? AND used_at IS NULL AND expires_at > ? AND attempts < 5`, time.Now().UTC(), c.TokenHash, t.UserID, t.SessionID, t.Operation, time.Now().UTC())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return false, err
	}
	if c.Method == "push" {
		res, err := tx.Exec(useApprovalSQL, c.Proof, t.UserID, time.Now().UTC())
		if err != nil {
			return false, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return false, err
		}
	}
	if err := createStepUpTokenTx(tx, t, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// Cancel also burns a grant whose completion response raced the browser's cancel.
func (s *Store) CancelStepUp(hash, userID, sessionID string) error {
	tx, err := s.beginSignInWrite(userID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"step_up_challenges", "step_up_tokens"} {
		if _, err := tx.Exec("UPDATE "+table+" SET used_at = ? WHERE token_hash = ? AND user_id = ? AND session_id = ?", time.Now().UTC(), hash, userID, sessionID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ConsumeStepUpToken(hash, userID, sessionID, operation string) (bool, error) {
	return s.consumeStepUpToken(hash, userID, sessionID, operation, "")
}

// ConsumeFactorStepUpToken is ConsumeStepUpToken for a grant that, in a hosted (customer)
// org, must have proved a real second factor, as Erase's and the keyring's do: never the
// password alone or a recovery code. Elsewhere any grant for the operation is spent.
func (s *Store) ConsumeFactorStepUpToken(hash, userID, sessionID, operation string) (bool, error) {
	return s.consumeStepUpToken(hash, userID, sessionID, operation, factorGrantSQL)
}

// HasValidFactorStepUpToken checks, without spending it, a live grant that would satisfy
// ConsumeFactorStepUpToken. For a read that pages (the org export): one step-up covers
// the pages for the grant's few minutes, in this session only.
func (s *Store) HasValidFactorStepUpToken(hash, userID, sessionID, operation string) (bool, error) {
	now := time.Now().UTC()
	var ok bool
	err := s.rdb.QueryRow(`SELECT EXISTS (SELECT 1 FROM step_up_tokens WHERE token_hash = ? AND user_id = ? AND session_id = ? AND operation = ? AND used_at IS NULL AND expires_at > ?
 AND EXISTS (SELECT 1 FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.id = step_up_tokens.session_id AND sessions.expires_at > ? AND users.status = 'active' AND `+sessionOrgSQL("sessions")+`) AND `+grantHasFactorSQL+factorGrantSQL+`)`,
		hash, userID, sessionID, operation, now, now).Scan(&ok)
	return ok, err
}

// ErrStepUpNeedsFactor refuses a grant given for the password alone to somebody who has a second
// factor by now.
var ErrStepUpNeedsFactor = errors.New("step-up grant proves no second factor")

// grantHasFactorSQL holds for a step_up_tokens row that proved a factor, or whose owner has none
// (what stepUpMethods in internal/api asks before it gives a grant for the password alone).
const grantHasFactorSQL = `(factor_method <> '' OR NOT EXISTS (SELECT 1 FROM mfa_methods fm WHERE fm.user_id = step_up_tokens.user_id AND fm.method_type IN ('totp','push'))
 AND NOT EXISTS (SELECT 1 FROM webauthn_credentials fw WHERE fw.user_id = step_up_tokens.user_id))`

// factorGrantSQL narrows step_up_tokens to grants that proved a real factor in a customer org.
const factorGrantSQL = `
 AND (factor_method IN ('totp','push','webauthn') OR NOT EXISTS (SELECT 1 FROM users fu JOIN orgs fo ON fo.id = fu.org_id WHERE fu.id = step_up_tokens.user_id AND fo.kind = '` + customerKind + `'))`

func (s *Store) consumeStepUpToken(hash, userID, sessionID, operation, factor string) (bool, error) {
	tx, err := s.beginSignInWrite(userID)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if ok, err := consumeStepUpTokenTx(tx, hash, userID, sessionID, operation, factor); err != nil || !ok {
		return false, err
	}
	return true, tx.Commit()
}

func consumeStepUpTokenTx(tx *sql.Tx, hash, userID, sessionID, operation, factor string) (bool, error) {
	now := time.Now().UTC()
	res, err := tx.Exec(`UPDATE step_up_tokens SET used_at = ? WHERE token_hash = ? AND user_id = ? AND session_id = ? AND operation = ? AND used_at IS NULL AND expires_at > ?
 AND EXISTS (SELECT 1 FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.id = step_up_tokens.session_id AND sessions.expires_at > ? AND users.status = 'active' AND `+sessionOrgSQL("sessions")+`) AND `+grantHasFactorSQL+factor, now, hash, userID, sessionID, operation, now, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) HasValidStepUpToken(hash, userID, sessionID, operation string) (bool, error) {
	var count int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM step_up_tokens WHERE token_hash = ? AND user_id = ? AND session_id = ? AND operation = ? AND used_at IS NULL AND expires_at > ?
 AND EXISTS (SELECT 1 FROM sessions WHERE sessions.id = step_up_tokens.session_id AND `+sessionAuthoritySQL("sessions")+`) AND `+grantHasFactorSQL, hash, userID, sessionID, operation, time.Now().UTC()).Scan(&count)
	return count > 0, err
}

func (s *Store) DeleteExpiredStepUpTokens() error {
	now := time.Now().UTC()
	if err := s.deleteExpiredBatched(
		`DELETE FROM step_up_tokens WHERE expires_at < ?`,
		`DELETE FROM step_up_tokens WHERE ctid IN (SELECT ctid FROM step_up_tokens WHERE expires_at < ? LIMIT 1000)`,
		now); err != nil {
		return err
	}
	return s.deleteExpiredBatched(
		`DELETE FROM step_up_challenges WHERE expires_at < ?`,
		`DELETE FROM step_up_challenges WHERE ctid IN (SELECT ctid FROM step_up_challenges WHERE expires_at < ? LIMIT 1000)`,
		now)
}
