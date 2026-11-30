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
	guidedCompleted      = "org.onboarding_completed"
	GuidedSessionTTL     = 10 * time.Minute
)

var guidedColumns = []struct{ table, column, kind string }{
	{"orgs", "onboarding_deadline", "BIGINT CHECK (onboarding_deadline>0)"},
	{"orgs", "onboarding_completed_at", "BIGINT CHECK (onboarding_completed_at IS NULL OR (onboarding_completed_at>0 AND onboarding_deadline IS NOT NULL AND onboarding_completed_at<onboarding_deadline))"},
	{"users", "hosted_guided", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"users", "guided_recovery_verified_at", "BIGINT"},
	{"users", "guided_factor_id", "TEXT"},
	{"users", "guided_factor_bit", "BIGINT"},
}

var guidedTriggers = []tenancyTrigger{
	{"orgs_guided_write_once", "BEFORE UPDATE", "orgs", `(OLD.onboarding_completed_at IS NOT NULL AND NEW.onboarding_completed_at IS DISTINCT FROM OLD.onboarding_completed_at) OR (OLD.onboarding_deadline IS NOT NULL AND NEW.onboarding_deadline IS DISTINCT FROM OLD.onboarding_deadline)`, "guided onboarding history is immutable"},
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

func (s *Store) GuidedGrantLive(ctx context.Context, raw string) (bool, error) {
	if !validPasskeyGrant(raw) {
		return false, nil
	}
	now := rowTime()
	var live bool
	err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND password_hash='')`,
		crypto.HashSHA256(raw), guidedGrantPurpose, now, now.Unix()).Scan(&live)
	return live, err
}

// SetGuidedPassword spends only a guided grant. The user remains pending and no normal session is issued.
func (s *Store) SetGuidedPassword(ctx context.Context, raw, passwordHash, sessionHash string, audit *AuditEvent) error {
	if !validPasskeyGrant(raw) || passwordHash == "" || !validPasskeyGrant(sessionHash) || audit == nil {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	var userID, org string
	hash := crypto.HashSHA256(raw)
	err = tx.QueryRow(`UPDATE users SET password_hash=?,updated_at=? WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND password_hash='' RETURNING id,org_id`,
		passwordHash, now, hash, guidedGrantPurpose, now, now.Unix()).Scan(&userID, &org)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE challenge=? AND purpose=? AND user_id=?`, hash, guidedGrantPurpose, userID); err != nil {
		return err
	}
	if err := putGuidedCredential(tx, userID, sessionHash, guidedSessionPurpose, now, now.Add(GuidedSessionTTL)); err != nil {
		return err
	}
	audit.ActorID, audit.TargetID = userID, userID
	if err := orgAuditTx(tx, org, audit, nil, now); err != nil {
		return err
	}
	return tx.Commit()
}

const guidedNoFactor = `NOT EXISTS(SELECT 1 FROM enrolled_factors f WHERE f.user_id=users.id)`

// GuidedPasswordCandidate is for pre-factor setup resume. Once any factor exists,
// the password alone cannot resume setup.
func (s *Store) GuidedPasswordCandidate(ctx context.Context, address string) (*User, error) {
	return scanUser(s.rdb.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE username=? AND `+guidedEligible+` AND password_hash<>'' AND `+guidedNoFactor,
		address, rowTime().Unix()))
}

func (o *OrgStore) ResumeGuidedSetup(ctx context.Context, user *User, sessionHash string, audit *AuditEvent) error {
	if user.Org() != o.org || user.PasswordHash == "" || !validPasskeyGrant(sessionHash) || audit == nil {
		return ErrNotFound
	}
	tx, err := o.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	var eligible bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND password_hash=? AND `+guidedEligible+` AND `+guidedNoFactor+`)`, o.org, user.ID, user.PasswordHash, now.Unix()).Scan(&eligible); err != nil {
		return err
	}
	if !eligible {
		return ErrNotFound
	}
	if err := clearGuidedSession(tx, user.ID); err != nil {
		return err
	}
	if err := putGuidedCredential(tx, user.ID, sessionHash, guidedSessionPurpose, now, now.Add(GuidedSessionTTL)); err != nil {
		return err
	}
	audit.ActorID, audit.TargetID = user.ID, user.ID
	if err := orgAuditTx(tx, o.org.id, audit, nil, now); err != nil {
		return err
	}
	return tx.Commit()
}

func clearGuidedSession(tx *sql.Tx, userID string) error {
	_, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE user_id=? AND purpose=?`, userID, guidedSessionPurpose)
	return err
}

func (s *Store) GuidedSetupLive(ctx context.Context, raw string) (bool, error) {
	if !validPasskeyGrant(raw) {
		return false, nil
	}
	now := rowTime()
	var live bool
	err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND password_hash<>'')`,
		crypto.HashSHA256(raw), guidedSessionPurpose, now, now.Unix()).Scan(&live)
	return live, err
}

// ApplyGuidedSetupStep runs trusted proof handling for the live setup credential's holder.
// The handler must check same origin and session-bound CSRF before calling this method.
func (s *Store) ApplyGuidedSetupStep(ctx context.Context, raw string, apply func(*sql.Tx, time.Time, OrgID, string) error) (bool, error) {
	if !validPasskeyGrant(raw) {
		return false, ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	now := rowTime()
	hash := crypto.HashSHA256(raw)
	var userID, org string
	err = tx.QueryRow(`SELECT id,org_id FROM users WHERE `+guidedCredentialUser+` AND `+guidedEligible+` AND password_hash<>''`,
		hash, guidedSessionPurpose, now, now.Unix()).Scan(&userID, &org)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if err := apply(tx, now, OrgID{id: org}, userID); err != nil {
		return false, err
	}
	completed, err := tryCompleteGuidedTx(tx, now, org, userID, hash)
	if err != nil {
		return false, err
	}
	return completed, tx.Commit()
}

const guidedCompletionFacts = `password_hash<>'' AND guided_recovery_verified_at>0 AND EXISTS(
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
	if err := reconcileProvisioningTx(tx, now); err != nil {
		return false, err
	}
	if err := queuePlatformEventTx(tx, org, guidedCompleted, userID, "", now); err != nil {
		return false, err
	}
	audit := &AuditEvent{ActorID: userID, TargetID: org, TargetType: "org", Action: guidedCompleted, Outcome: "success"}
	return true, orgAuditTx(tx, org, audit, nil, now)
}

func checkGuidedExpiry(now time.Time, o *PlatformOrg, activatedAt, completedAt *int64, deleteAfter int64) error {
	if activatedAt != nil || o.StatusReason != "" || ((o.OnboardingCompletedAt == nil) != (completedAt == nil)) {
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
	return nil
}
