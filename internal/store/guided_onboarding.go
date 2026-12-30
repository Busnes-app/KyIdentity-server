package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

const (
	guidedGrantPurpose   = "guided_onboarding_grant"
	guidedSessionPurpose = "guided_onboarding_session"
	// guidedConfirmPurpose is a credential that only proves the factor already set up: no
	// setup step reads it.
	guidedConfirmPurpose = "guided_onboarding_confirm"
	guidedCompleted      = "org.onboarding_completed"
	// GuidedSessionTTL outlasts a mailed recovery code (15 minutes): the page calls
	// nothing while the holder waits for one.
	GuidedSessionTTL = 20 * time.Minute
	// GuidedSessionCap is the longest one setup credential chain lives, from its creation.
	GuidedSessionCap = 60 * time.Minute
)

// guidedExpiry slides the setup credential's expiry from now, never past the cap from
// created (guided_credential_at) or the onboarding deadline.
func guidedExpiry(now time.Time, created, deadline int64) time.Time {
	e := now.Add(GuidedSessionTTL)
	for _, limit := range []time.Time{time.Unix(created, 0).UTC().Add(GuidedSessionCap), time.Unix(deadline, 0).UTC()} {
		if limit.Before(e) {
			e = limit
		}
	}
	return e
}

var guidedColumns = []struct{ table, column, kind string }{
	{"orgs", "onboarding_deadline", "BIGINT CHECK (onboarding_deadline>0)"},
	{"orgs", "onboarding_completed_at", "BIGINT CHECK (onboarding_completed_at IS NULL OR (onboarding_completed_at>0 AND onboarding_deadline IS NOT NULL AND onboarding_completed_at<onboarding_deadline))"},
	{"users", "hosted_guided", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"users", "guided_credential_at", "BIGINT"},
	{"users", "guided_recovery_verified_at", "BIGINT"},
	{"users", "guided_factor_id", "TEXT"},
	{"users", "guided_factor_bit", "BIGINT"},
}

var guidedTriggers = []tenancyTrigger{
	{"orgs_guided_write_once", "BEFORE UPDATE", "orgs", `(OLD.onboarding_completed_at IS NOT NULL AND NEW.onboarding_completed_at IS DISTINCT FROM OLD.onboarding_completed_at) OR (OLD.onboarding_deadline IS NOT NULL AND NEW.onboarding_deadline IS DISTINCT FROM OLD.onboarding_deadline)`, "guided onboarding history is immutable"},
	// The guided lane never holds a server-verifiable password (OPAQUE only).
	{"users_guided_no_password", "BEFORE UPDATE", "users", `NEW.hosted_guided AND NEW.password_hash<>''`, "guided accounts hold no password hash"},
	{"users_guided_pending", "BEFORE UPDATE", "users", `OLD.hosted_guided AND (NOT NEW.hosted_guided OR ((NOT NEW.pending OR NEW.status='active') AND NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.onboarding_completed_at IS NOT NULL)))`, "guided onboarding is incomplete"},
}

func migrateGuidedOnboarding(tx *sql.Tx) error {
	for _, c := range guidedColumns {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)`, c.table, c.column).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.kind); err != nil {
				return err
			}
		}
	}
	for _, trigger := range guidedTriggers {
		if _, err := tx.Exec(sqliteTriggerSQL(trigger, trigger.refusal)); err != nil {
			return err
		}
	}
	return nil
}

func migrateGuidedOnboardingPostgres(tx *sql.Tx) error {
	for _, c := range guidedColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN IF NOT EXISTS ` + c.column + ` ` + c.kind); err != nil {
			return err
		}
	}
	replace := strings.NewReplacer("CREATE FUNCTION ", "CREATE OR REPLACE FUNCTION ", "CREATE TRIGGER ", "CREATE OR REPLACE TRIGGER ")
	for _, trigger := range guidedTriggers {
		if _, err := tx.Exec(replace.Replace(pgTriggerSQL(trigger, trigger.refusal))); err != nil {
			return err
		}
	}
	return nil
}

func stageGuidedOnboarding(tx *sql.Tx, org, userID, grantHash string, deadline int64, now time.Time) error {
	if _, err := tx.Exec(`UPDATE orgs SET onboarding_deadline=? WHERE id=?`, deadline, org); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE users SET hosted_guided=TRUE WHERE org_id=? AND id=?`, org, userID); err != nil {
		return err
	}
	if err := putGuidedCredential(tx, userID, grantHash, guidedGrantPurpose, now, time.Unix(deadline, 0).UTC()); err != nil {
		if isUniqueViolation(err) {
			return ErrInvalidOrg
		}
		return err
	}
	return nil
}

const guidedEligible = `hosted_guided AND pending AND status='disabled' AND role='user' AND NOT locally_disabled AND source_connector_id IS NULL AND ends_at IS NULL
 AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=users.org_id AND o.kind='customer' AND o.status='active' AND o.status_reason=''
 AND o.account_holder_user_id=users.id AND o.onboarding_completed_at IS NULL AND o.onboarding_deadline>?
 AND NOT EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=o.id))`

const guidedCredentialUser = `id=(SELECT c.user_id FROM webauthn_challenges c WHERE c.challenge=? AND c.purpose=? AND c.used_at IS NULL AND c.expires_at>?)`

func putGuidedCredential(tx *sql.Tx, userID, hash, purpose string, now, expiry time.Time) error {
	_, err := tx.Exec(`INSERT INTO webauthn_challenges(id,user_id,challenge,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)`, uuid.NewString(), userID, hash, purpose, expiry, now)
	return err
}

// GuidedGrantUser names the pending holder a live onboarding grant authorizes, or "".
func (s *Store) GuidedGrantUser(ctx context.Context, raw string) (string, error) {
	if !validPasskeyGrant(raw) {
		return "", nil
	}
	now := rowTime()
	var userID string
	err := s.rdb.QueryRowContext(ctx, `SELECT id FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND guided_credential_at IS NULL`,
		crypto.HashSHA256(raw), guidedGrantPurpose, now, now.Unix()).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return userID, err
}

// CompleteGuidedCredential is the guided credential step, run in the caller's write
// transaction. OPAQUE register/finish calls it under authority kind onboarding_grant, in
// the transaction that stores the holder's record. It checks grantHash is this guided
// holder's unspent grant before onboarding_deadline, spends it and marks the step done.
// It returns the raw setup credential for the remaining steps; the caller sets it as the
// guided cookie after commit. ErrNotFound covers every refusal.
func (s *Store) CompleteGuidedCredential(ctx context.Context, tx *sql.Tx, userID, grantHash string) (string, error) {
	if !validPasskeyGrant(grantHash) {
		return "", ErrNotFound
	}
	setup, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	now := rowTime()
	var org string
	var deadline int64
	err = tx.QueryRowContext(ctx, `UPDATE users SET guided_credential_at=?,updated_at=? WHERE id=? AND guided_credential_at IS NULL AND `+guidedCredentialUser+` AND `+guidedEligible+` RETURNING org_id,(SELECT onboarding_deadline FROM orgs WHERE id=users.org_id)`,
		now.Unix(), now, userID, grantHash, guidedGrantPurpose, now, now.Unix()).Scan(&org, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE challenge=? AND purpose=? AND user_id=?`, grantHash, guidedGrantPurpose, userID); err != nil {
		return "", err
	}
	if err := putGuidedCredential(tx, userID, crypto.HashSHA256(setup), guidedSessionPurpose, now, guidedExpiry(now, now.Unix(), deadline)); err != nil {
		return "", err
	}
	audit := &AuditEvent{ActorID: userID, TargetID: userID, TargetType: "user", Action: "onboarding.credential_set", Outcome: "success"}
	return setup, orgAuditTx(tx, org, audit, nil, now)
}

// RegisterGuidedCredential is OPAQUE register/finish under authority onboarding_grant: it
// stores the holder's record, registered under credential version next, and completes the
// credential step with the raw grant, in one transaction. It returns the setup credential.
func (s *Store) RegisterGuidedCredential(ctx context.Context, userID, grant string, version int, next int64, record []byte) (string, error) {
	var setup string
	err := s.UserWrite(userID, func(tx *sql.Tx) error {
		var err error
		if setup, err = s.CompleteGuidedCredential(ctx, tx, userID, crypto.HashSHA256(grant)); err != nil {
			return err
		}
		var org string
		if err := tx.QueryRow(`SELECT org_id FROM users WHERE id=?`, userID).Scan(&org); err != nil {
			return err
		}
		return putOpaqueRecordTx(tx, org, userID, version, next, record, time.Now().UTC())
	})
	return setup, err
}

// UserWrite runs fn in a write transaction locked on userID's org.
func (s *Store) UserWrite(userID string, fn func(*sql.Tx) error) error {
	tx, err := s.beginUserWrite(userID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func clearGuidedSession(tx *sql.Tx, userID string) error {
	_, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE user_id=? AND purpose IN (?,?)`, userID, guidedSessionPurpose, guidedConfirmPurpose)
	return err
}

func (s *Store) GuidedSetupLive(ctx context.Context, raw string) (bool, error) {
	if !validPasskeyGrant(raw) {
		return false, nil
	}
	now := rowTime()
	var live bool
	err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND guided_credential_at>0)`,
		crypto.HashSHA256(raw), guidedSessionPurpose, now, now.Unix()).Scan(&live)
	return live, err
}

// ApplyGuidedSetupStep runs trusted proof handling for the live setup credential's holder.
// The handler must check same origin and session-bound CSRF before calling this method.
// apply's ErrProofRejected commits (a spent attempt) and is returned. A step that does not
// complete onboarding rotates the setup credential and returns the new one.
func (s *Store) ApplyGuidedSetupStep(ctx context.Context, raw string, apply func(*sql.Tx, time.Time, OrgID, string) error) (completed bool, setup string, err error) {
	if !validPasskeyGrant(raw) {
		return false, "", ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer tx.Rollback()
	now := rowTime()
	hash := crypto.HashSHA256(raw)
	var userID, org string
	var created, deadline int64
	err = tx.QueryRow(`SELECT id,org_id,guided_credential_at,(SELECT onboarding_deadline FROM orgs WHERE id=users.org_id) FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND guided_credential_at>0`,
		hash, guidedSessionPurpose, now, now.Unix()).Scan(&userID, &org, &created, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", ErrNotFound
	}
	if err != nil {
		return false, "", err
	}
	if err := apply(tx, now, OrgID{id: org}, userID); errors.Is(err, ErrProofRejected) {
		return false, "", errors.Join(tx.Commit(), err)
	} else if err != nil {
		return false, "", err
	}
	completed, err = tryCompleteGuidedTx(tx, now, org, userID, hash)
	if err != nil {
		return false, "", err
	}
	if !completed {
		if setup, err = rotateGuidedSessionTx(tx, now, userID, created, deadline); err != nil {
			return false, "", err
		}
	}
	return completed, setup, tx.Commit()
}

// rotateGuidedSessionTx replaces the setup credential after each step (#347 section 1),
// with a fresh sliding lifetime that never outlives the cap or the onboarding deadline.
func rotateGuidedSessionTx(tx *sql.Tx, now time.Time, userID string, created, deadline int64) (string, error) {
	expiry := guidedExpiry(now, created, deadline)
	if !expiry.After(now) {
		return "", ErrNotFound
	}
	setup, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	if err := clearGuidedSession(tx, userID); err != nil {
		return "", err
	}
	return setup, putGuidedCredential(tx, userID, crypto.HashSHA256(setup), guidedSessionPurpose, now, expiry)
}

// ExtendGuidedSession slides the live setup credential's expiry (challenge creation, such
// as showing the pairing code). It never revives an expired credential and never passes the cap.
func (s *Store) ExtendGuidedSession(ctx context.Context, raw string) error {
	if !validPasskeyGrant(raw) {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	hash := crypto.HashSHA256(raw)
	var created, deadline int64
	err = tx.QueryRowContext(ctx, `SELECT guided_credential_at,(SELECT onboarding_deadline FROM orgs WHERE id=users.org_id) FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND guided_credential_at>0`,
		hash, guidedSessionPurpose, now, now.Unix()).Scan(&created, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE webauthn_challenges SET expires_at=? WHERE challenge=? AND purpose=? AND used_at IS NULL AND expires_at>? AND expires_at<?`,
		guidedExpiry(now, created, deadline), hash, guidedSessionPurpose, now, guidedExpiry(now, created, deadline)); err != nil {
		return err
	}
	return tx.Commit()
}

// guidedResumable is a holder who finished the credential step. Before a second factor is
// proved the password resumes setup; afterwards it buys only the right to prove that factor.
const guidedResumable = `guided_credential_at>0`

// GuidedFactorProved reports whether userID proved a second factor in guided setup: the
// password then only leads to proving it again. It never goes back to false.
func (s *Store) GuidedFactorProved(ctx context.Context, userID string) (bool, error) {
	var proved bool
	err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND hosted_guided AND guided_factor_id IS NOT NULL)`, userID).Scan(&proved)
	return proved, err
}

// GuidedResumable reports whether userID is a pending guided holder who finished the
// credential step and is still inside the onboarding deadline.
func (s *Store) GuidedResumable(ctx context.Context, userID string) (bool, error) {
	now := rowTime()
	var ok bool
	err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND `+guidedEligible+` AND `+guidedResumable+`)`, userID, now.Unix()).Scan(&ok)
	return ok, err
}

// ResumeGuided is the sign-in of a pending guided holder whose password the caller has
// just proved with OPAQUE. Without a proved factor it replaces the setup credential with a
// fresh one (a new cap from now). With one it returns a credential that only
// ConfirmGuidedFactor accepts, and leaves a running setup alone. It never makes a session
// and never moves the onboarding deadline. ErrNotFound covers every refusal.
func (s *Store) ResumeGuided(ctx context.Context, userID string) (string, error) {
	setup, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	err = s.UserWrite(userID, func(tx *sql.Tx) error {
		now := rowTime()
		var org string
		var factor bool
		var deadline int64
		err := tx.QueryRowContext(ctx, `SELECT org_id,guided_factor_id IS NOT NULL,(SELECT onboarding_deadline FROM orgs WHERE id=users.org_id) FROM users WHERE id=? AND `+guidedResumable+` AND `+guidedEligible,
			userID, now.Unix()).Scan(&org, &factor, &deadline)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if factor {
			if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE user_id=? AND purpose=?`, userID, guidedConfirmPurpose); err != nil {
				return err
			}
			return putGuidedCredential(tx, userID, crypto.HashSHA256(setup), guidedConfirmPurpose, now, guidedExpiry(now, now.Unix(), deadline))
		}
		return restartGuidedSessionTx(tx, now, OrgID{id: org}, userID, crypto.HashSHA256(setup), deadline)
	})
	return setup, err
}

// restartGuidedSessionTx replaces the holder's setup credentials with one of hash, whose
// cap counts from now.
func restartGuidedSessionTx(tx *sql.Tx, now time.Time, org OrgID, userID, hash string, deadline int64) error {
	if _, err := tx.Exec(`UPDATE users SET guided_credential_at=?,updated_at=? WHERE org_id=? AND id=?`, now.Unix(), now, org.id, userID); err != nil {
		return err
	}
	if err := clearGuidedSession(tx, userID); err != nil {
		return err
	}
	if err := putGuidedCredential(tx, userID, hash, guidedSessionPurpose, now, guidedExpiry(now, now.Unix(), deadline)); err != nil {
		return err
	}
	return guidedStepAudit(tx, now, org, userID, "onboarding.resumed", nil)
}

// ConfirmGuidedFactor trades the credential ResumeGuided gave a holder with a proved factor
// for a setup credential, once prove has recorded a fresh proof of that same factor in this
// transaction. ErrNotFound covers a credential that is unknown, spent or late.
func (s *Store) ConfirmGuidedFactor(ctx context.Context, raw string, prove func(*sql.Tx, time.Time, OrgID, string) error) (string, error) {
	if !validPasskeyGrant(raw) {
		return "", ErrNotFound
	}
	setup, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	now := rowTime()
	var userID, org string
	var deadline int64
	err = tx.QueryRow(`SELECT id,org_id,(SELECT onboarding_deadline FROM orgs WHERE id=users.org_id) FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND `+guidedResumable+` AND guided_factor_id IS NOT NULL`,
		crypto.HashSHA256(raw), guidedConfirmPurpose, now, now.Unix()).Scan(&userID, &org, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if err := prove(tx, now, OrgID{id: org}, userID); err != nil {
		return "", err
	}
	if err := restartGuidedSessionTx(tx, now, OrgID{id: org}, userID, crypto.HashSHA256(setup), deadline); err != nil {
		return "", err
	}
	return setup, tx.Commit()
}

// GuidedState is what the setup page needs to resume: which steps are done.
type GuidedState struct {
	UserID   string `json:"user_id"`
	Org      string `json:"org_id"`
	Address  string `json:"address"`
	Recovery bool   `json:"recovery"`
	Factor   bool   `json:"factor"`
	Deadline int64  `json:"deadline"`
	// Confirm is the factor ("passkey" or "kyauth") the holder must prove again before any
	// step. Set only by GuidedConfirmState.
	Confirm string `json:"-"`
	// FactorKind and FactorID are the proved factor ("passkey" or "kyauth") and its passkey or
	// device row, or "".
	FactorKind string `json:"-"`
	FactorID   string `json:"-"`
}

// GuidedSetupState reads the live setup credential's holder, or nil.
func (s *Store) GuidedSetupState(ctx context.Context, raw string) (*GuidedState, error) {
	return s.guidedState(ctx, raw, guidedSessionPurpose)
}

// GuidedConfirmState reads the holder of a live credential from ResumeGuided who must first
// prove the factor already set up, or nil.
func (s *Store) GuidedConfirmState(ctx context.Context, raw string) (*GuidedState, error) {
	st, err := s.guidedState(ctx, raw, guidedConfirmPurpose)
	if st == nil || err != nil || st.FactorKind == "" {
		return nil, err
	}
	st.Confirm = st.FactorKind
	return st, nil
}

func (s *Store) guidedState(ctx context.Context, raw, purpose string) (*GuidedState, error) {
	if !validPasskeyGrant(raw) {
		return nil, nil
	}
	now := rowTime()
	var st GuidedState
	var bit int
	err := s.rdb.QueryRowContext(ctx, `SELECT id,org_id,username,COALESCE(guided_recovery_verified_at,0)>0,guided_factor_id IS NOT NULL,COALESCE(guided_factor_id,''),COALESCE(guided_factor_bit,0),(SELECT onboarding_deadline FROM orgs WHERE id=users.org_id)
 FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND guided_credential_at>0`,
		crypto.HashSHA256(raw), purpose, now, now.Unix()).Scan(&st.UserID, &st.Org, &st.Address, &st.Recovery, &st.Factor, &st.FactorID, &bit, &st.Deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	st.FactorKind = guidedFactorKinds[bit]
	return &st, err
}

// guidedFactorKinds names a factor by its enrolled_factors bit.
var guidedFactorKinds = map[int]string{2: "kyauth", 4: "passkey"}

// guidedOpenTx is ErrGuidedOrder when the step's proof (a users column) is already set.
func guidedOpenTx(tx *sql.Tx, org OrgID, user, column string) error {
	var done bool
	if err := tx.QueryRow(`SELECT `+column+` IS NOT NULL FROM users WHERE org_id=? AND id=?`, org.id, user).Scan(&done); err != nil {
		return err
	}
	if done {
		return ErrGuidedOrder
	}
	return nil
}

func guidedStepAudit(tx *sql.Tx, now time.Time, org OrgID, user, action string, details map[string]any) error {
	return orgAuditTx(tx, org.id, &AuditEvent{ActorID: user, TargetID: user, TargetType: "user", Action: action, Outcome: "success"}, details, now)
}

// GuidedPasskeyRegisteredTx stores a passkey from a verified, user-verified registration.
// It is not the factor until GuidedPasskeyProvedTx records a fresh assertion with it.
// Credentials are scoped through user_id; webauthn_credentials has no org_id column.
func GuidedPasskeyRegisteredTx(tx *sql.Tx, now time.Time, org OrgID, user string, c *WebAuthnCredential) error {
	if err := guidedOpenTx(tx, org, user, "guided_factor_id"); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO webauthn_credentials
 (id,user_id,credential_id,public_key_spki,sign_count,name,backup_eligible,backup_state,created_at,self_enrolled)
 VALUES (?,?,?,?,?,?,?,?,?,TRUE)`, c.ID, user, c.CredentialID, c.PublicKeySPKI, c.SignCount, c.Name, c.BackupEligible, c.BackupState, now); err != nil {
		return err
	}
	return guidedStepAudit(tx, now, org, user, "mfa.passkey_enrol", map[string]any{"source": "guided_onboarding"})
}

// GuidedPasskeyProvedTx records a fresh, user-verified assertion with the holder's passkey
// id and makes it the onboarding factor.
func GuidedPasskeyProvedTx(tx *sql.Tx, now time.Time, org OrgID, user, id string, signCount uint32, backupState bool) error {
	res, err := tx.Exec(`UPDATE webauthn_credentials SET sign_count=?,backup_state=?,last_used_at=?,signed_in_at=COALESCE(signed_in_at,?) WHERE id=? AND user_id=?`,
		signCount, backupState, now, now, id, user)
	if err := keyringAffected(res, err, ErrNotFound); err != nil {
		return err
	}
	return setGuidedFactorTx(tx, now, org, user, id, 4)
}

// GuidedKyAuthProvedTx uses up a push challenge of purpose that the holder's paired KyAuth
// approved with number matching in the last five minutes, and makes the phone that approved
// the factor. Setup asks as "step_up"; a sign-in that resumes setup asks as "login".
func GuidedKyAuthProvedTx(tx *sql.Tx, now time.Time, org OrgID, user, challengeID, purpose string) error {
	var device string
	err := tx.QueryRow(`SELECT device_id FROM mfa_challenges WHERE id=? AND user_id=? AND purpose=? AND method_type='push' AND verified_at>? AND `+approvalStandsSQL,
		challengeID, user, purpose, now.Add(-5*time.Minute), now).Scan(&device)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrProofRejected
	}
	if err != nil {
		return err
	}
	res, err := tx.Exec(useApprovalSQL, challengeID, user, now)
	if err := keyringAffected(res, err, ErrProofRejected); err != nil {
		return err
	}
	return setGuidedFactorTx(tx, now, org, user, device, 2)
}

func setGuidedFactorTx(tx *sql.Tx, now time.Time, org OrgID, user, id string, bit int) error {
	res, err := tx.Exec(`UPDATE users SET guided_factor_id=?,guided_factor_bit=?,updated_at=? WHERE org_id=? AND id=? AND (guided_factor_id IS NULL OR guided_factor_id=?)`, id, bit, now, org.id, user, id)
	if err := keyringAffected(res, err, ErrGuidedFactor); err != nil {
		return err
	}
	return guidedStepAudit(tx, now, org, user, "onboarding.factor_proved", map[string]any{"factor": guidedFactorKinds[bit]})
}

// ErrGuidedOrder is a keyring step before the contact and factor steps.
var ErrGuidedOrder = errors.New("guided step out of order")

// ErrGuidedFactor is a proof of another passkey or phone than the factor already proved.
var ErrGuidedFactor = errors.New("not the guided factor")

// GuidedKeyringTx is the one keyring initialization the setup credential may make, after
// the contact and factor are proved. A retry finds the keyring and fails: no regeneration.
// passkey, when not nil, is the wrapper that the passkey just proved opens: all or none.
func GuidedKeyringTx(tx *sql.Tx, now time.Time, org OrgID, user, version string, device, recovery KeyringWrapper, passkey *KeyringWrapper, browserHash string) error {
	var ready bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND guided_recovery_verified_at>0 AND guided_factor_id IS NOT NULL)`, org.id, user).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return ErrGuidedOrder
	}
	o := &OrgStore{org: org.id}
	res, err := tx.Exec(`INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,?) ON CONFLICT DO NOTHING`, org.id, user, version)
	if err := keyringAffected(res, err, ErrKeyringConflict); err != nil {
		return err
	}
	if err := o.insertKeyringWrapper(tx, user, device); err != nil {
		return err
	}
	if err := o.insertKeyringWrapper(tx, user, recovery); err != nil {
		return err
	}
	if passkey != nil {
		// Only the passkey this setup proved, which GuidedPasskeyProvedTx took with user
		// verification; the page never says which one.
		w := *passkey
		if err := tx.QueryRow(`SELECT guided_factor_id FROM users WHERE org_id=? AND id=? AND guided_factor_bit=4`, org.id, user).Scan(&w.SignInCredential); errors.Is(err, sql.ErrNoRows) {
			return ErrGuidedFactor
		} else if err != nil {
			return err
		}
		if err := linkKeyringWrapperTx(tx, org.id, user, w); err != nil {
			return err
		}
		if _, err := recordPasskeyBrowserTx(tx, org.id, user, browserHash, now); err != nil {
			return err
		}
	}
	return guidedStepAudit(tx, now, org, user, "keyring.initialized", map[string]any{"source": "guided_onboarding"})
}

const guidedCompletionFacts = `guided_credential_at>0 AND guided_recovery_verified_at>0 AND EXISTS(
 SELECT 1 FROM enrollment_requirements r WHERE r.user_id=users.id AND (r.allowed_mask & users.guided_factor_bit)<>0
 AND ((users.guided_factor_bit=4 AND EXISTS(SELECT 1 FROM webauthn_credentials c WHERE c.user_id=users.id AND c.id=users.guided_factor_id AND c.signed_in_at IS NOT NULL))
 OR (users.guided_factor_bit=2 AND EXISTS(SELECT 1 FROM native_devices d WHERE d.user_id=users.id AND d.id=users.guided_factor_id AND d.is_mfa_approver AND COALESCE(d.public_key,'')<>''))))
 AND EXISTS(SELECT 1 FROM keyrings k WHERE k.org_id=users.org_id AND k.user_id=users.id
 AND EXISTS(SELECT 1 FROM keyring_wrappers w WHERE w.org_id=k.org_id AND w.user_id=k.user_id AND w.kind='device')
 AND EXISTS(SELECT 1 FROM keyring_wrappers w WHERE w.org_id=k.org_id AND w.user_id=k.user_id AND w.kind='recovery'))`

// tryCompleteGuidedTx is called from a setup step's write, never from a browser assertion of completion.
// The caller must already hold the writer lock and have verified the step and its setup credential.
func tryCompleteGuidedTx(tx *sql.Tx, now time.Time, org, userID, sessionHash string) (bool, error) {
	res, err := tx.Exec(`UPDATE orgs SET onboarding_completed_at=?,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=? AND account_holder_user_id=?
 AND EXISTS(SELECT 1 FROM users WHERE org_id=orgs.id AND id=orgs.account_holder_user_id AND `+guidedCredentialUser+` AND `+guidedEligible+` AND `+guidedCompletionFacts+`)`,
		now.Unix(), now, org, userID, sessionHash, guidedSessionPurpose, now, now.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	res, err = tx.Exec(`UPDATE users SET pending=FALSE,status='active',updated_at=? WHERE org_id=? AND id=? AND hosted_guided AND pending`, now, org, userID)
	if err := keyringAffected(res, err, ErrNotFound); err != nil {
		return false, err
	}
	if err := clearGuidedSession(tx, userID); err != nil {
		return false, err
	}
	dropped, err := dropUnprovedFactorsTx(tx, now, org, userID)
	if err != nil {
		return false, err
	}
	if err := reconcileOrgProvisioningTx(tx, now, org); err != nil {
		return false, err
	}
	if err := queuePlatformEventTx(tx, org, guidedCompleted, userID, "", now); err != nil {
		return false, err
	}
	audit := &AuditEvent{ActorID: userID, TargetID: org, TargetType: "org", Action: guidedCompleted, Outcome: "success"}
	return true, orgAuditTx(tx, org, audit, dropped, now)
}

// dropUnprovedFactorsTx leaves a holder who just completed onboarding with the one factor
// they proved. Every other passkey, phone and pairing code goes: whoever held the unfinished
// sign-up for a moment may have added it. It returns the numbers for the audit row, if any.
func dropUnprovedFactorsTx(tx *sql.Tx, now time.Time, org, userID string) (map[string]any, error) {
	var dropped map[string]any
	for _, d := range []struct{ name, query string }{
		{"removed_passkeys", `DELETE FROM webauthn_credentials WHERE user_id=? AND id<>(SELECT guided_factor_id FROM users WHERE org_id=? AND id=?)`},
		{"removed_phones", `DELETE FROM native_devices WHERE user_id=? AND id<>(SELECT guided_factor_id FROM users WHERE org_id=? AND id=?)`},
	} {
		res, err := tx.Exec(d.query, userID, org, userID)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return nil, err
		} else if n > 0 {
			if dropped == nil {
				dropped = map[string]any{}
			}
			dropped[d.name] = n
		}
	}
	if _, err := tx.Exec(`UPDATE device_pairing_tokens SET expires_at=? WHERE user_id=? AND used_at IS NULL AND expires_at>?`, now, userID, now); err != nil {
		return nil, err
	}
	return dropped, syncPushMethodTx(tx, userID)
}

func checkGuidedExpiry(now time.Time, o *PlatformOrg, activatedAt, completedAt *int64, deleteAfter int64) error {
	if activatedAt != nil || ((o.OnboardingCompletedAt == nil) != (completedAt == nil)) {
		return ErrOrgState
	}
	if completedAt == nil {
		if now.Unix() < *o.onboardingDeadline {
			return ErrOrgState
		}
		return nil
	}
	if *completedAt != *o.OnboardingCompletedAt {
		return ErrOrgState
	}
	if deleteAfter <= *completedAt {
		return InputError("delete_after must follow onboarding completion")
	}
	if deleteAfter < now.Add(hostedExpiryMinGrace).Unix() {
		return InputError("delete_after must be at least 7 days ahead")
	}
	return nil
}
