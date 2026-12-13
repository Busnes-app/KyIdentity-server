package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

// OrgPlanTransition contains Identity's part of the pre-admission saga. Provider
// dispatch, reconciliation and compensation belong to B1; this is never a charge.
type OrgPlanTransition struct {
	ID, OrgID, PurchaserID, SourcePlan, RequestedPlan, GrantID, State, ProviderResult string
	PlanRevision, AdminRevision, ProviderRevision, Deadline                           int64
	ResultPlanRevision, ResultAdminRevision                                           *int64
	appsJSON                                                                          string
}

func orgPlanTransitionTx(tx *sql.Tx, org, id string) (*OrgPlanTransition, error) {
	var t OrgPlanTransition
	err := tx.QueryRow(`SELECT id,org_id,purchaser_id,source_plan,requested_plan,grant_id,state,provider_result,expected_plan_revision,expected_admin_revision,provider_revision,deadline,result_plan_revision,result_admin_revision,requested_apps_json
 FROM org_plan_transitions WHERE org_id=? AND id=?`, org, id).Scan(&t.ID, &t.OrgID, &t.PurchaserID, &t.SourcePlan, &t.RequestedPlan, &t.GrantID, &t.State, &t.ProviderResult, &t.PlanRevision, &t.AdminRevision, &t.ProviderRevision, &t.Deadline, &t.ResultPlanRevision, &t.ResultAdminRevision, &t.appsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOrgAdminState
	}
	return &t, err
}

func prepareOrgPlanTx(tx *sql.Tx, org, user, plan, key string, deadline time.Time, now time.Time, apps map[string]OrgApp) (*OrgPlanTransition, error) {
	if !sharedPlan(plan) || key == "" || len(key) > 128 {
		return nil, ErrOrgAdminState
	}
	var existing string
	err := tx.QueryRow(`SELECT id FROM org_plan_transitions WHERE org_id=? AND request_key=?`, org, key).Scan(&existing)
	if err == nil {
		t, err := orgPlanTransitionTx(tx, org, existing)
		if err != nil {
			return nil, err
		}
		if t.PurchaserID != user || t.RequestedPlan != plan {
			return nil, ErrOrgAdminState
		}
		return t, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// A retained request keeps its outcome after its original deadline. Only a
	// new preparation needs a deadline in the future.
	if !deadline.After(now) || deadline.After(now.Add(24*time.Hour)) {
		return nil, ErrOrgAdminState
	}
	var source, admission string
	var pr, ar int64
	var eligible bool
	err = tx.QueryRow(`SELECT o.plan,o.org_admin_admission,o.plan_revision,o.admin_revision,
 EXISTS(SELECT 1 FROM users u WHERE u.org_id=o.id AND u.id=? AND u.id=o.account_holder_user_id AND u.role='user' AND NOT u.locally_disabled AND u.ends_at IS NULL AND (u.pending OR u.status='active'))
 FROM orgs o WHERE o.id=? AND o.kind='customer' AND o.status IN ('active','provisioning')`, user, org).Scan(&source, &admission, &pr, &ar, &eligible)
	if err != nil {
		return nil, err
	}
	if !eligible || admission == "admitted" || !(source == "" || source == "personal" || source == plan && admission == "legacy_pending") {
		return nil, ErrOrgAdminState
	}
	appsJSON, err := orgPlanAppsJSON(tx, apps)
	if err != nil {
		return nil, err
	}
	id, grant := uuid.NewString(), uuid.NewString()
	// A legacy reservation is contingent too. Its original ID can be reused only
	// while still pending, never after cancellation, expiry or demotion.
	var reserved string
	var expires int64
	err = tx.QueryRow(`SELECT grant_id,expires_at FROM org_member_roles WHERE org_id=? AND user_id=? AND state='pending' AND bootstrap`, org, user).Scan(&reserved, &expires)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if expires > now.Unix() {
			grant = reserved
		} else if err := expireOrgAdminGrantTx(tx, org, reserved, now); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO org_plan_transitions(org_id,id,request_key,purchaser_id,source_plan,requested_plan,expected_plan_revision,expected_admin_revision,grant_id,deadline,state,created_at,requested_apps_json)
 VALUES(?,?,?,?,?,?,?,?,?,?,'prepared',?,?)`, org, id, key, user, source, plan, pr, ar, grant, deadline.Unix(), now, appsJSON); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrOrgAdminState
		}
		return nil, err
	}
	var pending bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_member_roles WHERE org_id=? AND grant_id=?)`, org, grant).Scan(&pending); err != nil {
		return nil, err
	}
	if !pending {
		if _, err := tx.Exec(`DELETE FROM org_member_roles WHERE org_id=? AND user_id=? AND state IN ('cancelled','expired','revoked')`, org, user); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at,bootstrap)
 VALUES(?,?,'org_admin',?,?,'pending',1,?,?,TRUE)`, org, user, grant, user, ar, deadline.Unix()); err != nil {
			return nil, err
		}
	}
	if err := orgAdminAuditTx(tx, org, user, user, "org_admin.plan_prepared", now, map[string]any{"transitionId": id}); err != nil {
		return nil, err
	}
	return orgPlanTransitionTx(tx, org, id)
}

func (o *OrgStore) PrepareOrgPlan(ctx context.Context, user, plan, key string, deadline time.Time) (*OrgPlanTransition, error) {
	if !o.s.orgAdminAdmission.Load() {
		return nil, ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t, err := prepareOrgPlanTx(tx, o.org, user, plan, key, deadline, rowTime(), nil)
	if err != nil {
		return nil, err
	}
	return t, tx.Commit()
}

// RecordOrgPlanReady is a service-side seam for B1. Only an authoritative provider
// reconciliation may call it. Webhooks and customer input must never call it directly.
func (o *OrgStore) RecordOrgPlanReady(ctx context.Context, id, result string, revision int64) error {
	if !o.s.orgAdminAdmission.Load() || result == "" || len(result) > 128 || revision < 1 {
		return ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	t, err := orgPlanTransitionTx(tx, o.org, id)
	if err != nil {
		return err
	}
	if (t.State == "provider_ready" || t.State == "admitted") && t.ProviderResult == result && t.ProviderRevision == revision {
		return nil
	}
	if t.State != "prepared" || t.Deadline <= now.Unix() {
		return ErrOrgAdminState
	}
	if _, err := tx.Exec(`UPDATE org_plan_transitions SET state='provider_ready',provider_result=?,provider_revision=? WHERE org_id=? AND id=?`, result, revision, o.org, id); err != nil {
		return err
	}
	if err := orgAdminAuditTx(tx, o.org, "billing", t.PurchaserID, "org_admin.provider_ready", now, map[string]any{"transitionId": id, "providerRevision": revision}); err != nil {
		return err
	}
	return tx.Commit()
}

// StageOrgPlanAcceptance consumes a real, target-bound MFA proof. New guided
// accounts instead present their opaque onboarding session, after a recently
// verified enrolled factor. The returned secret authorizes only this transition
// and its exact grant/admin revisions, for at most five minutes, once.
func (o *OrgStore) StageOrgPlanAcceptance(ctx context.Context, id string, a OrgAdminActor, guidedSession string) (string, error) {
	if !o.s.orgAdminAdmission.Load() {
		return "", ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	now := rowTime()
	t, err := orgPlanTransitionTx(tx, o.org, id)
	if err != nil {
		return "", err
	}
	if t.PurchaserID != a.UserID || t.State != "provider_ready" || t.Deadline <= now.Unix() {
		return "", ErrOrgAdminState
	}
	if err := orgAdminRevisionTx(tx, o.org, t.AdminRevision); err != nil {
		return "", err
	}
	g, err := orgAdminGrantTx(tx, o.org, t.GrantID)
	if err != nil {
		return "", err
	}
	if g.State != "pending" || g.ExpiresAt <= now.Unix() {
		return "", ErrOrgAdminState
	}
	binding := a.SessionID
	var evidenceDeadline int64
	factorMethod := ""
	factorAt := now.Unix()
	if guidedSession != "" {
		binding = crypto.HashSHA256(guidedSession)
		var live bool
		err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND hosted_guided AND pending AND NOT locally_disabled
 AND guided_factor_proved_at>? AND `+guidedCompletionFacts+` AND `+guidedCredentialUser+`)`, o.org, a.UserID, now.Add(-5*time.Minute).Unix(), binding, guidedSessionPurpose, now).Scan(&live)
		if err != nil {
			return "", err
		}
		if !live {
			return "", ErrOrgAdminProof
		}
		var sessionExpiry time.Time
		if err := tx.QueryRow(`SELECT u.guided_factor_proved_at,c.expires_at,CASE u.guided_factor_bit WHEN 2 THEN 'push' ELSE 'webauthn' END FROM users u JOIN webauthn_challenges c ON c.user_id=u.id
 WHERE u.org_id=? AND u.id=? AND c.challenge=? AND c.purpose=? AND c.used_at IS NULL`, o.org, a.UserID, binding, guidedSessionPurpose).Scan(&factorAt, &sessionExpiry, &factorMethod); err != nil {
			return "", err
		}
		evidenceDeadline = min(factorAt+300, sessionExpiry.Unix())
	} else if err := consumeOrgAdminProofTx(tx, o.org, a, orgAdminOperation("admit", id, t.AdminRevision)+":"+g.ID, now); err != nil {
		return "", err
	} else {
		var created, expires time.Time
		if err := tx.QueryRow(`SELECT created_at,expires_at,factor_method FROM step_up_tokens WHERE token_hash=? AND user_id=? AND session_id=?`, a.ProofHash, a.UserID, a.SessionID).Scan(&created, &expires, &factorMethod); err != nil {
			return "", err
		}
		evidenceDeadline = min(created.Add(5*time.Minute).Unix(), expires.Unix())
		factorAt = created.Unix()
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(`DELETE FROM org_admin_acceptances WHERE org_id=? AND transition_id=? AND used_at IS NULL AND expires_at<=?`, o.org, id, now.Unix()); err != nil {
		return "", err
	}
	var outstanding int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM org_admin_acceptances WHERE org_id=? AND transition_id=?`, o.org, id).Scan(&outstanding); err != nil {
		return "", err
	}
	if outstanding >= 4 {
		return "", ErrOrgAdminState
	}
	expiry := min(now.Add(5*time.Minute).Unix(), t.Deadline, g.ExpiresAt, evidenceDeadline)
	if _, err := tx.Exec(`INSERT INTO org_admin_acceptances(org_id,proof_hash,transition_id,user_id,session_binding,grant_id,grant_revision,admin_revision,expires_at,guided,factor_method,factor_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, o.org, crypto.HashSHA256(raw), id, a.UserID, binding, g.ID, g.Revision, t.AdminRevision, expiry, guidedSession != "", factorMethod, factorAt); err != nil {
		return "", err
	}
	if err := orgAdminAuditTx(tx, o.org, a.UserID, a.UserID, "org_admin.acceptance_staged", now, map[string]any{"transitionId": id}); err != nil {
		return "", err
	}
	return raw, tx.Commit()
}

func (o *OrgStore) AdmitOrgPlan(ctx context.Context, id, user, session, proof string) (*OrgPlanTransition, error) {
	if !o.s.orgAdminAdmission.Load() {
		return nil, ErrOrgAdminState
	}
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := rowTime()
	t, err := orgPlanTransitionTx(tx, o.org, id)
	if err != nil {
		return nil, err
	}
	if t.PurchaserID != user {
		return nil, ErrOrgAdminState
	}
	// The same proof is the acknowledgment key after a lost response. It is
	// retained only as a hash, never accepted for a second transition.
	var binding, factorMethod string
	var factorAt int64
	var guided bool
	var expires int64
	var used sql.NullInt64
	var gr, ar int64
	err = tx.QueryRow(`SELECT session_binding,guided,expires_at,used_at,grant_revision,admin_revision,factor_method,factor_at FROM org_admin_acceptances
 WHERE org_id=? AND transition_id=? AND user_id=? AND proof_hash=?`, o.org, id, user, crypto.HashSHA256(proof)).Scan(&binding, &guided, &expires, &used, &gr, &ar, &factorMethod, &factorAt)
	if err != nil {
		return nil, ErrOrgAdminProof
	}
	actual := session
	if guided {
		actual = crypto.HashSHA256(session)
	}
	if actual != binding {
		return nil, ErrOrgAdminProof
	}
	if t.State == "admitted" && used.Valid {
		return t, nil
	}
	if t.State != "provider_ready" || used.Valid || expires <= now.Unix() || t.Deadline <= now.Unix() || ar != t.AdminRevision {
		return nil, ErrOrgAdminState
	}
	if err := orgAdminRevisionTx(tx, o.org, ar); err != nil {
		return nil, err
	}
	var plan string
	var pr int64
	var holder string
	if err := tx.QueryRow(`SELECT plan,plan_revision,COALESCE(account_holder_user_id,'') FROM orgs WHERE id=? AND status IN ('active','provisioning') AND kind='customer'`, o.org).Scan(&plan, &pr, &holder); err != nil {
		return nil, err
	}
	if pr != t.PlanRevision || plan != t.SourcePlan || holder != user || !sharedPlan(t.RequestedPlan) {
		return nil, ErrOrgAdminState
	}
	g, err := orgAdminGrantTx(tx, o.org, t.GrantID)
	if err != nil {
		return nil, err
	}
	if g.State != "pending" || !g.Bootstrap || g.UserID != user || g.Revision != gr || g.ExpiresAt <= now.Unix() {
		return nil, ErrOrgAdminState
	}
	if _, err := tx.Exec(`UPDATE org_admin_acceptances SET used_at=? WHERE org_id=? AND proof_hash=?`, now.Unix(), o.org, crypto.HashSHA256(proof)); err != nil {
		return nil, err
	}
	if guided {
		var ready bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND pending AND guided_factor_proved_at>? AND `+guidedCompletionFacts+` AND `+guidedCredentialUser+`)`, o.org, user, now.Add(-5*time.Minute).Unix(), binding, guidedSessionPurpose, now).Scan(&ready); err != nil {
			return nil, err
		}
		if !ready {
			return nil, ErrOrgAdminProof
		}
		if _, err := tx.Exec(`UPDATE orgs SET onboarding_completed_at=? WHERE id=? AND onboarding_deadline>?`, now.Unix(), o.org, now.Unix()); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE users SET pending=FALSE,status='active',ends_at=NULL,updated_at=? WHERE org_id=? AND id=?`, now, o.org, user); err != nil {
			return nil, err
		}
	} else {
		var ready bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 `+keyringPrincipalSQL+` AND s.id=? AND s.workstation_client_id IS NULL)`, o.org, user, now, binding).Scan(&ready); err != nil {
			return nil, err
		}
		if !ready {
			return nil, ErrOrgAdminProof
		}
		// These durable facts are written only by verified activation/recovery
		// flows. A fresh factor alone does not establish holder verification.
		res, err := tx.Exec(`UPDATE users SET ends_at=NULL WHERE org_id=? AND id=? AND NOT locally_disabled AND (
 email_verified_at IS NOT NULL OR (hosted_passkey AND hosted_passkey_activated_at>0)
 OR (hosted_guided AND guided_recovery_verified_at>0 AND EXISTS(SELECT 1 FROM orgs o
 WHERE o.id=users.org_id AND o.account_holder_user_id=users.id AND o.onboarding_completed_at IS NOT NULL)))`, o.org, user)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return nil, ErrOrgAdminProof
		}
	}
	if _, err := tx.Exec(`UPDATE org_member_roles SET state='accepted',grant_revision=grant_revision+1,accepted_at=?,accepted_admin_revision=? WHERE org_id=? AND grant_id=?`, now.Unix(), ar+1, o.org, t.GrantID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE orgs SET plan=?,status='active',org_admin_admission='admitted',admin_revision=admin_revision+1,revision=`+nextOrgRevisionSQL+` WHERE id=?`, t.RequestedPlan, o.org); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE org_plan_transitions SET state='admitted',result_plan_revision=(SELECT plan_revision FROM orgs WHERE id=org_plan_transitions.org_id),result_admin_revision=(SELECT admin_revision FROM orgs WHERE id=org_plan_transitions.org_id) WHERE org_id=? AND id=?`, o.org, id); err != nil {
		return nil, err
	}
	if guided {
		if err := clearGuidedSession(tx, user); err != nil {
			return nil, err
		}
	}
	if err := orgAdminChangedTx(tx, o.org, orgAdminChange{Actor: OrgAdminActor{UserID: user}, Target: user, Action: "org_admin.admitted", GrantID: g.ID, GrantRevision: g.Revision + 1, TransitionID: id, BeforeRevision: ar, FactorMethod: factorMethod, FactorAt: factorAt}, now); err != nil {
		return nil, err
	}
	var apps map[string]OrgApp
	if err := json.Unmarshal([]byte(t.appsJSON), &apps); err != nil {
		return nil, err
	}
	if _, err := setOrgAppsTx(tx, o.org, apps); err != nil {
		return nil, err
	}
	if err := reconcileOrgProvisioningTx(tx, now, o.org); err != nil {
		return nil, err
	}
	t, err = orgPlanTransitionTx(tx, o.org, id)
	if err != nil {
		return nil, err
	}
	return t, tx.Commit()
}

// CancelOrgPlan starts compensation by CAS against admission, and cancels every
// contingent proof. B1 retains the transition slot until compensation is confirmed.
func (o *OrgStore) CancelOrgPlan(ctx context.Context, id string) error {
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	t, err := orgPlanTransitionTx(tx, o.org, id)
	if err != nil {
		return err
	}
	if t.State == "compensating" || t.State == "cancelled" {
		return nil
	}
	if t.State == "admitted" {
		return ErrOrgAdminState
	}
	if _, err := tx.Exec(`UPDATE org_plan_transitions SET state='compensating' WHERE org_id=? AND id=?`, o.org, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE org_member_roles SET state='cancelled',grant_revision=grant_revision+1 WHERE org_id=? AND grant_id=? AND state='pending'`, o.org, t.GrantID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM org_admin_acceptances WHERE org_id=? AND transition_id=?`, o.org, id); err != nil {
		return err
	}
	if err := orgAdminAuditTx(tx, o.org, t.PurchaserID, t.PurchaserID, "org_admin.plan_compensating", now, map[string]any{"transitionId": id}); err != nil {
		return err
	}
	return tx.Commit()
}

func (o *OrgStore) ConfirmOrgPlanCancelled(ctx context.Context, id string) error {
	tx, err := o.s.beginOrgWrite(ctx, o.org)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := rowTime()
	t, err := orgPlanTransitionTx(tx, o.org, id)
	if err != nil {
		return err
	}
	if t.State == "cancelled" {
		return nil
	}
	if t.State != "compensating" {
		return ErrOrgAdminState
	}
	if _, err := tx.Exec(`UPDATE org_plan_transitions SET state='cancelled' WHERE org_id=? AND id=?`, o.org, id); err != nil {
		return err
	}
	if err := orgAdminAuditTx(tx, o.org, t.PurchaserID, t.PurchaserID, "org_admin.plan_cancelled", now, map[string]any{"transitionId": id}); err != nil {
		return err
	}
	return tx.Commit()
}

// OrgSigningRetirement is an opaque, revision-bound acknowledgment. I2 owns its
// verified construction; there is deliberately no constructor accepting customer
// JSON, a boolean, or a receipt string in I1.
type OrgSigningRetirement struct {
	id, org, user               string
	planRevision, adminRevision int64
}

// DowngradeOrgToPersonal requires an explicit retained member and a correlated
// signing-retirement acknowledgment from the future I2/B1 coordinator. It never
// picks a holder, transfers content, or performs provider or Calendar I/O.
func (o *OrgStore) DowngradeOrgToPersonal(ctx context.Context, a OrgAdminActor, retained string, retirement OrgSigningRetirement, planRevision, adminRevision int64) error {
	if !o.s.orgAdminAdmission.Load() || a.UserID != retained || retirement.id == "" || len(retirement.id) > 128 || retirement.org != o.org || retirement.user != retained || retirement.adminRevision != adminRevision || retirement.planRevision != planRevision {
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
	live, err := hasOrgAdminAppointmentTx(tx, o.org, a.UserID)
	if err != nil {
		return err
	}
	if !live {
		return ErrOrgAdminState
	}
	if err := consumeOrgAdminProofTx(tx, o.org, a, orgAdminOperation("personal", retained, adminRevision)+fmt.Sprintf(":%d:%s", planRevision, retirement.id), now); err != nil {
		return err
	}
	var plan string
	var current int64
	if err := tx.QueryRow(`SELECT plan,plan_revision FROM orgs WHERE id=? AND kind='customer' AND status='active' AND org_admin_admission='admitted'`, o.org).Scan(&plan, &current); err != nil {
		return err
	}
	if current != planRevision || !sharedPlan(plan) {
		return ErrOrgAdminState
	}
	id := uuid.NewString()
	if _, err := tx.Exec(`INSERT INTO org_plan_transitions(org_id,id,request_key,purchaser_id,source_plan,requested_plan,expected_plan_revision,expected_admin_revision,grant_id,deadline,state,created_at,provider_result)
 VALUES(?,?,?,?,?,'personal',?,?,?,?,'provider_ready',?,?)`, o.org, id, "personal:"+retirement.id, retained, plan, planRevision, adminRevision, uuid.NewString(), now.Add(5*time.Minute).Unix(), now, retirement.id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE orgs SET plan='personal',org_admin_admission='inactive',account_holder_user_id=?,admin_revision=admin_revision+1,revision=`+nextOrgRevisionSQL+` WHERE id=?`, retained, o.org); err != nil {
		return orgAdminError(err)
	}
	if _, err := tx.Exec(`UPDATE org_member_roles SET state='revoked',grant_revision=grant_revision+1 WHERE org_id=? AND state='accepted'`, o.org); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE org_plan_transitions SET state='admitted',result_plan_revision=(SELECT plan_revision FROM orgs WHERE id=org_plan_transitions.org_id),result_admin_revision=(SELECT admin_revision FROM orgs WHERE id=org_plan_transitions.org_id) WHERE org_id=? AND id=?`, o.org, id); err != nil {
		return err
	}
	if err := orgAdminChangedTx(tx, o.org, orgAdminChange{Actor: a, Target: retained, Action: "org_admin.personal_transition", TransitionID: id, BeforeRevision: adminRevision}, now); err != nil {
		return err
	}
	return tx.Commit()
}

// expireOrgAdminPending runs under the existing expiry worker's global writer
// scope. A compensation slot is retained across deadlines and process restarts.
func (p *PlatformStore) expireOrgAdminPending(now time.Time) error {
	due, err := p.s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM org_member_roles WHERE state='pending' AND expires_at<=?)
 OR EXISTS(SELECT 1 FROM org_plan_transitions WHERE state IN ('prepared','provider_ready') AND deadline<=?)`, now.Unix(), now.Unix())
	if err != nil || !due {
		return err
	}
	return p.s.inTx(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT t.org_id,t.id,t.purchaser_id,t.grant_id FROM org_plan_transitions t WHERE t.state IN ('prepared','provider_ready')
 AND (t.deadline<=? OR EXISTS(SELECT 1 FROM org_member_roles r WHERE r.org_id=t.org_id AND r.grant_id=t.grant_id AND r.state='pending' AND r.expires_at<=?)) ORDER BY t.deadline,t.id LIMIT 64`, now.Unix(), now.Unix())
		if err != nil {
			return err
		}
		type expired struct{ org, id, user, grant string }
		var transitions []expired
		for rows.Next() {
			var e expired
			if err := rows.Scan(&e.org, &e.id, &e.user, &e.grant); err != nil {
				rows.Close()
				return err
			}
			transitions = append(transitions, e)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, e := range transitions {
			if _, err := tx.Exec(`UPDATE org_plan_transitions SET state='compensating' WHERE org_id=? AND id=?`, e.org, e.id); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM org_admin_acceptances WHERE org_id=? AND transition_id=?`, e.org, e.id); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE org_member_roles SET state='expired',grant_revision=grant_revision+1 WHERE org_id=? AND grant_id=? AND state='pending'`, e.org, e.grant); err != nil {
				return err
			}
			if err := orgAdminAuditTx(tx, e.org, "expiry", e.user, "org_admin.plan_compensating", now, map[string]any{"transitionId": e.id}); err != nil {
				return err
			}
		}
		pairs, err := scanIDPairs(tx.Query(`SELECT org_id,grant_id FROM org_member_roles WHERE state='pending' AND expires_at<=? ORDER BY expires_at,grant_id LIMIT 64`, now.Unix()))
		if err != nil {
			return err
		}
		for _, g := range pairs {
			if err := expireOrgAdminGrantTx(tx, g.a, g.b, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// Preparation and housekeeping retire due reservations through the same guarded
// lifecycle update, history tombstone and audits, in their owning transaction.
func expireOrgAdminGrantTx(tx *sql.Tx, org, grant string, now time.Time) error {
	res, err := tx.Exec(`UPDATE org_member_roles SET state='expired',grant_revision=grant_revision+1 WHERE org_id=? AND grant_id=? AND state='pending' AND expires_at<=?`, org, grant, now.Unix())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	return orgAuditTx(tx, org, &AuditEvent{ActorID: "expiry", TargetID: grant, TargetType: "org_admin_grant", Action: "org_admin.expired", Outcome: "success"}, nil, now)
}

func orgPlanAppsJSON(tx *sql.Tx, apps map[string]OrgApp) (string, error) {
	if len(apps) > 128 {
		return "", ErrInvalidApps
	}
	canonicalApps := make(map[string]OrgApp, len(apps))
	for client, a := range apps {
		if a.Enabled == nil {
			return "", ErrInvalidApps
		}
		var registered bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_registry WHERE client_id=?)`, client).Scan(&registered); err != nil {
			return "", err
		}
		if !registered {
			return "", ErrInvalidApps
		}
		if a.Quotas != nil {
			canonical, err := canonicalQuotas(a.Quotas)
			if err != nil {
				return "", err
			}
			a.Quotas = json.RawMessage(canonical)
			canonicalApps[client] = a
		}
		canonicalApps[client] = a
	}
	if apps == nil {
		return "{}", nil
	}
	b, err := json.Marshal(canonicalApps)
	return string(b), err
}
