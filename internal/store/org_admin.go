package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

var (
	ErrLastOrgAdmin  = fmt.Errorf("%s: %w", msgOrgAdminInvariant, ErrLastActiveAdmin)
	ErrOrgAdminState = errors.New("Org Admin state changed or operation refused")
	ErrOrgAdminProof = errors.New("Org Admin operation requires fresh bound second-factor proof")
)

const maxOrgAdminHistory = 4096

// SetOrgAdminAdmission is startup configuration. Hosted builds refuse true until I2 and B1 land.
func (s *Store) SetOrgAdminAdmission(enabled bool) error {
	value := "false"
	if enabled {
		value = "true"
	}
	if _, err := s.db.Exec(`INSERT INTO system_settings(key,value) VALUES('org_admin_admission_enabled',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, value); err != nil {
		return err
	}
	s.orgAdminAdmission.Store(enabled)
	return nil
}

func sharedPlan(plan string) bool { return plan == "couple" || plan == "family" || plan == "business" }

func reserveLegacyOrgAdminTx(tx *sql.Tx, org, user string, now time.Time) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM org_member_roles WHERE org_id=? AND user_id=?`, org, user).Scan(&n); err != nil || n != 0 {
		return err
	}
	res, err := tx.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at,bootstrap)
 SELECT ?,?,'org_admin',?,?,'pending',1,admin_revision,?,TRUE FROM orgs WHERE id=? AND kind='customer' AND plan IN `+sharedPlansSQL,
		org, user, uuid.NewString(), user, now.Add(24*time.Hour).Unix(), org)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrOrgAdminState
	}
	return orgAdminAuditTx(tx, org, user, user, "org_admin.reserved", now, nil)
}

func orgAdminAuditTx(tx *sql.Tx, org, actor, target, action string, now time.Time, details map[string]any) error {
	return orgAuditTx(tx, org, &AuditEvent{ID: uuid.NewString(), ActorID: actor, TargetID: target, TargetType: "user", Action: action, Outcome: "success", CreatedAt: now}, details, now)
}

// OrgAdminActor is an authenticated browser subject. The store rechecks every
// field; neither platform credentials nor an actor supplied by a customer suffice.
type OrgAdminActor struct{ UserID, SessionID, ProofHash string }

func orgAdminOperation(action, id string, revision int64) string {
	return fmt.Sprintf("org-admin:%s:%s:%d", action, id, revision)
}

func consumeOrgAdminProofTx(tx *sql.Tx, org string, a OrgAdminActor, operation string, now time.Time) error {
	var live bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 `+keyringPrincipalSQL+` AND s.id=? AND s.workstation_client_id IS NULL)`, org, a.UserID, now, a.SessionID).Scan(&live); err != nil {
		return err
	}
	if !live {
		return ErrOrgAdminProof
	}
	res, err := tx.Exec(`UPDATE step_up_tokens SET used_at=? WHERE token_hash=? AND user_id=? AND session_id=? AND operation=?
 AND used_at IS NULL AND expires_at>? AND created_at>? AND factor_method IN ('totp','push','webauthn')
 AND EXISTS(SELECT 1 FROM enrolled_factors f JOIN enrollment_requirements r ON r.user_id=f.user_id
 WHERE f.user_id=step_up_tokens.user_id AND f.bit=CASE step_up_tokens.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 ELSE 4 END AND (f.bit&r.allowed_mask)<>0)`, now, a.ProofHash, a.UserID, a.SessionID, operation, now, now.Add(-5*time.Minute))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrOrgAdminProof
	}
	return nil
}

func orgAdminRevisionTx(tx *sql.Tx, org string, expected int64) error {
	var current int64
	if err := tx.QueryRow(`SELECT admin_revision FROM orgs WHERE id=?`, org).Scan(&current); err != nil {
		return err
	}
	if current != expected {
		return ErrOrgAdminState
	}
	return nil
}

func hasOrgAdminAppointmentTx(tx *sql.Tx, org, user string) (bool, error) {
	var live bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_admin_appointments WHERE org_id=? AND user_id=?)`, org, user).Scan(&live)
	return live, err
}

// OrgAdminGrant is internal lifecycle state. It is deliberately absent from User,
// token issuance, UserInfo, app roles and existing administration permissions.
type OrgAdminGrant struct {
	ID, UserID, GrantorID, State             string
	Revision, IssuedAdminRevision, ExpiresAt int64
	AcceptedAdminRevision, AcceptedAt        *int64
	Bootstrap                                bool
}

func orgAdminGrantTx(tx *sql.Tx, org, id string) (*OrgAdminGrant, error) {
	var g OrgAdminGrant
	err := tx.QueryRow(`SELECT grant_id,user_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at,accepted_admin_revision,accepted_at,bootstrap
 FROM org_member_roles WHERE org_id=? AND grant_id=?`, org, id).Scan(&g.ID, &g.UserID, &g.GrantorID, &g.State, &g.Revision, &g.IssuedAdminRevision, &g.ExpiresAt, &g.AcceptedAdminRevision, &g.AcceptedAt, &g.Bootstrap)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOrgAdminState
	}
	return &g, err
}

// IssueOrgAdminGrant reserves an appointment after an appointed actor's step-up.
// An ordinary member, staff account, SCIM connector or app-role assignment cannot
// reach this operation through an existing transport.
func (o *OrgStore) IssueOrgAdminGrant(ctx context.Context, a OrgAdminActor, target string, expected int64, deadline time.Time) (*OrgAdminGrant, error) {
	if !o.s.orgAdminAdmission.Load() {
		return nil, ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := rowTime()
	if err := orgAdminRevisionTx(tx, o.org, expected); err != nil {
		return nil, err
	}
	live, err := hasOrgAdminAppointmentTx(tx, o.org, a.UserID)
	if err != nil {
		return nil, err
	}
	if !live {
		return nil, ErrOrgAdminState
	}
	if deadline.Unix() <= now.Unix() || deadline.After(now.Add(24*time.Hour)) {
		return nil, ErrOrgAdminState
	}
	if err := consumeOrgAdminProofTx(tx, o.org, a, orgAdminOperation("grant", target, expected), now); err != nil {
		return nil, err
	}
	var eligible bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND role='user' AND status='active' AND NOT pending AND (ends_at IS NULL OR ends_at>?))`, o.org, target, now.Unix()).Scan(&eligible); err != nil {
		return nil, err
	}
	if !eligible {
		return nil, ErrOrgAdminState
	}
	var history int
	if err := tx.QueryRow(`SELECT count(*) FROM org_admin_grant_history WHERE org_id=?`, o.org).Scan(&history); err != nil {
		return nil, err
	}
	if history >= maxOrgAdminHistory {
		return nil, ErrOrgAdminState
	}
	if _, err := tx.Exec(`DELETE FROM org_member_roles WHERE org_id=? AND user_id=? AND state IN ('cancelled','expired','revoked')`, o.org, target); err != nil {
		return nil, err
	}
	id := uuid.NewString()
	if _, err := tx.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at)
 SELECT ?,?,'org_admin',?,?,'pending',1,admin_revision,? FROM orgs WHERE id=?`, o.org, target, id, a.UserID, deadline.Unix(), o.org); err != nil {
		return nil, err
	}
	if err := orgAdminChangedTx(tx, o.org, orgAdminChange{Actor: a, Target: target, Action: "org_admin.granted", GrantID: id, GrantRevision: 1, BeforeRevision: expected}, now); err != nil {
		return nil, err
	}
	g, err := orgAdminGrantTx(tx, o.org, id)
	if err != nil {
		return nil, err
	}
	return g, tx.Commit()
}

type orgAdminChange struct {
	Actor                                   OrgAdminActor
	Target, Action, GrantID, TransitionID   string
	GrantRevision, BeforeRevision, FactorAt int64
	FactorMethod                            string
}

func orgAdminChangedTx(tx *sql.Tx, org string, c orgAdminChange, now time.Time) error {
	if c.Actor.ProofHash != "" {
		var created time.Time
		if err := tx.QueryRow(`SELECT factor_method,created_at FROM step_up_tokens WHERE token_hash=? AND user_id=? AND session_id=?`, c.Actor.ProofHash, c.Actor.UserID, c.Actor.SessionID).Scan(&c.FactorMethod, &created); err != nil {
			return err
		}
		c.FactorAt = created.Unix()
	}
	var after int64
	if err := tx.QueryRow(`SELECT admin_revision FROM orgs WHERE id=?`, org).Scan(&after); err != nil {
		return err
	}
	if err := queuePlatformEventTx(tx, org, "org.admin_changed", c.Target, "", now); err != nil {
		return err
	}
	return orgAdminAuditTx(tx, org, c.Actor.UserID, c.Target, c.Action, now, map[string]any{
		"beforeAdminRevision": c.BeforeRevision, "afterAdminRevision": after, "grantId": c.GrantID, "grantRevision": c.GrantRevision,
		"transitionId": c.TransitionID, "factorMethod": c.FactorMethod, "factorAt": c.FactorAt,
	})
}

func (o *OrgStore) AcceptOrgAdminGrant(ctx context.Context, a OrgAdminActor, id string, grantRevision, adminRevision int64) error {
	if !o.s.orgAdminAdmission.Load() {
		return ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	if err := orgAdminRevisionTx(tx, o.org, adminRevision); err != nil {
		return err
	}
	g, err := orgAdminGrantTx(tx, o.org, id)
	if err != nil {
		return err
	}
	if g.State != "pending" || g.Bootstrap || g.UserID != a.UserID || g.Revision != grantRevision || g.ExpiresAt <= now.Unix() {
		return ErrOrgAdminState
	}
	live, err := hasOrgAdminAppointmentTx(tx, o.org, g.GrantorID)
	if err != nil {
		return err
	}
	if !live {
		return ErrOrgAdminState
	}
	if err := consumeOrgAdminProofTx(tx, o.org, a, orgAdminOperation("accept", id, adminRevision)+fmt.Sprintf(":%d", grantRevision), now); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE org_member_roles SET state='accepted',grant_revision=grant_revision+1,accepted_at=?,accepted_admin_revision=? WHERE org_id=? AND grant_id=?`, now.Unix(), adminRevision+1, o.org, id); err != nil {
		return orgAdminError(err)
	}
	if err := orgAdminChangedTx(tx, o.org, orgAdminChange{Actor: a, Target: g.UserID, Action: "org_admin.accepted", GrantID: g.ID, GrantRevision: g.Revision + 1, BeforeRevision: adminRevision}, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (o *OrgStore) EndOrgAdminGrant(ctx context.Context, a OrgAdminActor, id string, grantRevision, adminRevision int64) (err error) {
	if !o.s.orgAdminAdmission.Load() {
		return ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return err
	}
	var factorMethod string
	var factorAt time.Time
	defer func() {
		_ = tx.Rollback()
		if errors.Is(err, ErrLastOrgAdmin) {
			e := &AuditEvent{ID: uuid.NewString(), ActorID: a.UserID, TargetID: id, TargetType: "org_admin_grant", Action: "org_admin.end_refused", Outcome: "denied", DetailsJSON: `{"reason":"last_permanent_admin"}`, CreatedAt: rowTime()}
			setAuditDetails(e, map[string]any{"reason": "last_permanent_admin", "grantId": id, "grantRevision": grantRevision, "beforeAdminRevision": adminRevision, "factorMethod": factorMethod, "factorAt": factorAt.Unix()})
			_, auditErr := insertAuditEventInOrg(o.s.atomicDB(), o.org, e)
			err = errors.Join(err, auditErr)
		}
	}()
	now := rowTime()
	if err := orgAdminRevisionTx(tx, o.org, adminRevision); err != nil {
		return err
	}
	live, err := hasOrgAdminAppointmentTx(tx, o.org, a.UserID)
	if err != nil {
		return err
	}
	if !live {
		return ErrOrgAdminState
	}
	g, err := orgAdminGrantTx(tx, o.org, id)
	if err != nil {
		return err
	}
	if g.Revision != grantRevision || (g.State != "pending" && g.State != "accepted") {
		return ErrOrgAdminState
	}
	if err := consumeOrgAdminProofTx(tx, o.org, a, orgAdminOperation("end", id, adminRevision)+fmt.Sprintf(":%d", grantRevision), now); err != nil {
		return err
	}
	if err := tx.QueryRow(`SELECT factor_method,created_at FROM step_up_tokens WHERE token_hash=? AND user_id=? AND session_id=?`, a.ProofHash, a.UserID, a.SessionID).Scan(&factorMethod, &factorAt); err != nil {
		return err
	}
	state := "cancelled"
	if g.State == "accepted" {
		state = "revoked"
	}
	if _, err := tx.Exec(`UPDATE org_member_roles SET state=?,grant_revision=grant_revision+1 WHERE org_id=? AND grant_id=?`, state, o.org, id); err != nil {
		return orgAdminError(err)
	}
	if err := orgAdminChangedTx(tx, o.org, orgAdminChange{Actor: a, Target: g.UserID, Action: "org_admin." + state, GrantID: g.ID, GrantRevision: g.Revision + 1, BeforeRevision: adminRevision}, now); err != nil {
		return err
	}
	return tx.Commit()
}
