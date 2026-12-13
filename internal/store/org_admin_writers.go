package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/google/uuid"
)

func migrateOrgAdminWriters(tx *sql.Tx) error         { return migrateOrgAdminWritersBackend(tx, false) }
func migrateOrgAdminWritersPostgres(tx *sql.Tx) error { return migrateOrgAdminWritersBackend(tx, true) }

func migrateOrgAdminWritersBackend(tx *sql.Tx, pg bool) error {
	gate := `EXISTS(SELECT 1 FROM system_settings WHERE key='org_admin_admission_enabled' AND value='true')`
	// Only admission changes Personal to shared. The accepted grant and consumed
	// acceptance must belong to its still-ready transition in this transaction.
	admitted := `NEW.org_admin_admission='admitted' AND EXISTS(SELECT 1 FROM org_plan_transitions t
 JOIN org_admin_acceptances p ON p.org_id=t.org_id AND p.transition_id=t.id
 JOIN org_member_roles r ON r.org_id=t.org_id AND r.grant_id=t.grant_id
 WHERE t.org_id=NEW.id AND t.state='provider_ready' AND t.source_plan=OLD.plan AND t.requested_plan=NEW.plan
 AND t.expected_plan_revision=OLD.plan_revision AND t.expected_admin_revision=OLD.admin_revision
 AND t.deadline>unixepoch() AND p.used_at IS NOT NULL AND p.expires_at>unixepoch()
 AND p.user_id=t.purchaser_id AND p.grant_id=t.grant_id AND r.state='accepted')`
	pending := `EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.kind='customer' AND o.org_admin_admission<>'admitted')`
	triggers := []tenancyTrigger{
		{"org_admin_plan_writer", "BEFORE UPDATE OF plan", "orgs", gate + ` AND OLD.plan='personal' AND NEW.plan IN ` + sharedPlansSQL + ` AND NOT (` + admitted + `)`, msgOrgAdminPlan},
		{"org_admin_app_insert", "BEFORE INSERT", "org_apps", gate + ` AND NEW.enabled AND ` + pending, msgOrgAdminPlan},
		{"org_admin_app_update", "BEFORE UPDATE OF enabled", "org_apps", gate + ` AND NEW.enabled AND NOT OLD.enabled AND ` + pending, msgOrgAdminPlan},
	}
	for _, tr := range triggers {
		ddl := sqliteTriggerSQL(tr, tr.refusal)
		if pg {
			ddl = pgTriggerSQL(tr, strings.ReplaceAll(tr.refusal, "unixepoch()", pgEpoch))
		}
		if _, err := tx.Exec(ddl); err != nil {
			return err
		}
	}
	return installOrgAdminLifecycleAudits(tx, pg)
}

type orgAdminLifecycleChange struct {
	Org, User, Grant, Cause string
	BeforeRevision          int64
	GrantRevision           int64
}

type orgAdminLifecycleDenial struct{ Change orgAdminLifecycleChange }

func (e *orgAdminLifecycleDenial) Error() string { return ErrLastOrgAdmin.Error() }
func (e *orgAdminLifecycleDenial) Unwrap() error { return ErrLastOrgAdmin }

// Capture before the transaction's first mutation, not at a bulk writer's last
// member. Earlier revision advances in a refused batch are rolled back as well.
func orgAdminRefusalRevisionTx(tx *sql.Tx, org string) (func(error) error, error) {
	var before int64
	if err := tx.QueryRow(`SELECT admin_revision FROM orgs WHERE id=?`, org).Scan(&before); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Leave missing-org and authorization handling to the operation.
			return func(err error) error { return err }, nil
		}
		return nil, err
	}
	return func(err error) error {
		var denied *orgAdminLifecycleDenial
		if errors.As(err, &denied) && denied.Change.Org == org {
			denied.Change.BeforeRevision = before
		}
		return err
	}, nil
}

func orgAdminAccountCause(u *User, schedulingEnd bool) string {
	switch {
	case schedulingEnd:
		return "account_end_scheduled"
	case u.SourceConnectorID != "" && !u.SourceActive:
		return "source_deactivated"
	case u.Status != "active":
		return "account_disabled"
	case u.Pending:
		return "account_pending"
	case u.Role != "user":
		return "account_role_changed"
	default:
		return "account_updated"
	}
}

// Capture grant identity before a cascade can remove it. Every lifecycle writer
// uses this helper around its physical account mutation. Database hooks audit
// success; a denial carries only opaque facts to the transaction owner.
func orgAdminLifecycleWriteTx(tx *sql.Tx, org, user, cause string, write func() error) error {
	var c orgAdminLifecycleChange
	c.Org, c.User, c.Cause = org, user, cause
	err := tx.QueryRow(`SELECT r.grant_id,r.grant_revision,o.admin_revision
 FROM org_member_roles r JOIN orgs o ON o.id=r.org_id
 WHERE r.org_id=? AND r.user_id=? AND r.state IN ('pending','accepted')`, org, user).Scan(&c.Grant, &c.GrantRevision, &c.BeforeRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return write()
	}
	if err != nil {
		return err
	}
	if cause == "source_deactivated" {
		var hr bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u JOIN hr_connections h ON h.connector_id=u.source_connector_id WHERE u.id=? AND u.org_id=?)`, user, org).Scan(&hr); err != nil {
			return err
		}
		if hr {
			c.Cause = "hr_deactivated"
		} else {
			c.Cause = "scim_deactivated"
		}
	}
	if err := write(); err != nil {
		if strings.Contains(err.Error(), msgOrgAdminInvariant) {
			return &orgAdminLifecycleDenial{Change: c}
		}
		return err
	}
	return nil
}

func (c orgAdminLifecycleChange) details(after int64) map[string]any {
	return map[string]any{"grantId": c.Grant, "targetUserId": c.User, "cause": c.Cause, "grantRevision": c.GrantRevision, "beforeAdminRevision": c.BeforeRevision, "afterAdminRevision": after}
}

// Call only after rollback has released the failed transaction and writer lock.
func (s *Store) auditOrgAdminDenial(err error, actor *AuditEvent) error {
	var denied *orgAdminLifecycleDenial
	if !errors.As(err, &denied) {
		return err
	}
	c := denied.Change
	e := &AuditEvent{ID: uuid.NewString(), ActorID: "system", TargetID: c.User, TargetType: "user", Action: "org_admin.lifecycle_refused", Outcome: "denied", CreatedAt: rowTime()}
	if actor != nil && actor.ActorID != "" {
		e.ActorID = actor.ActorID
	}
	// Another writer may commit after rollback and before this audit takes the
	// lock. Retain the refusal's starting revision and record this observation
	// separately; the denial itself never advanced the revision.
	auditTx, auditErr := s.beginOrgWrite(context.Background(), c.Org)
	if auditErr != nil {
		return errors.Join(err, auditErr)
	}
	defer auditTx.Rollback()
	var observed int64
	if auditErr := auditTx.QueryRow(`SELECT admin_revision FROM orgs WHERE id=?`, c.Org).Scan(&observed); auditErr != nil {
		return errors.Join(err, auditErr)
	}
	details := c.details(c.BeforeRevision)
	details["observedAdminRevision"] = observed
	details["reason"] = "last_permanent_admin"
	setAuditDetails(e, details)
	if _, auditErr := insertAuditEventInOrg(auditTx, c.Org, e); auditErr != nil {
		return errors.Join(err, auditErr)
	}
	return errors.Join(err, auditTx.Commit())
}

// Put the removal audit and revision update in one trigger body so their ordering
// is identical on both engines, including foreign-key cascades and raw writers.
func installOrgAdminLifecycleAudits(tx *sql.Tx, pg bool) error {
	jsonObject := "json_object"
	if pg {
		jsonObject = "json_build_object"
	}

	drop := func(name, table string) error {
		ddl := `DROP TRIGGER ` + name
		if pg {
			ddl += ` ON ` + table + `; DROP FUNCTION ` + name + `();`
		}
		_, err := tx.Exec(ddl)
		return err
	}
	for _, event := range []string{"UPDATE", "DELETE"} {
		name := "org_admin_revision_" + strings.ToLower(event)
		if err := drop(name, "org_member_roles"); err != nil {
			return err
		}
		before := `(SELECT admin_revision FROM orgs WHERE id=OLD.org_id)`
		advance := `CASE WHEN EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.org_admin_admission='admitted' AND o.status<>'deleted') THEN 1 ELSE 0 END`
		cause := `CASE WHEN EXISTS(SELECT 1 FROM erased_subjects e WHERE e.org_id=OLD.org_id AND e.subject=OLD.user_id) THEN 'account_erased'
 WHEN EXISTS(SELECT 1 FROM users u JOIN hr_connections h ON h.connector_id=u.source_connector_id WHERE u.org_id=OLD.org_id AND u.id=OLD.user_id AND NOT u.source_active) THEN 'hr_deactivated'
 WHEN EXISTS(SELECT 1 FROM users u WHERE u.org_id=OLD.org_id AND u.id=OLD.user_id AND u.source_connector_id IS NOT NULL AND NOT u.source_active) THEN 'scim_deactivated'
 WHEN EXISTS(SELECT 1 FROM users u WHERE u.org_id=OLD.org_id AND u.id=OLD.user_id AND u.ends_at IS NOT NULL AND u.status<>'active') THEN 'account_expired'
 WHEN EXISTS(SELECT 1 FROM users u WHERE u.org_id=OLD.org_id AND u.id=OLD.user_id AND (u.status<>'active' OR u.pending OR u.role<>'user')) THEN 'account_ineligible'
 ELSE 'grant_ended' END`
		condition := `OLD.state IN ('pending','accepted')`
		if event == "UPDATE" {
			condition += ` AND NEW.state IN ('cancelled','expired','revoked')`
			cause = `CASE WHEN NEW.state='expired' THEN 'grant_expired' ELSE ` + cause + ` END`
		} else {
			cause = `CASE WHEN EXISTS(SELECT 1 FROM erased_subjects e WHERE e.org_id=OLD.org_id AND e.subject=OLD.user_id) THEN 'account_erased' ELSE 'account_deleted' END`
		}
		body := `UPDATE orgs SET admin_revision=admin_revision+1 WHERE id=OLD.org_id AND org_admin_admission='admitted' AND status<>'deleted';`
		// Nonterminal updates still advance the revision as before.
		body = `INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 SELECT OLD.org_id,lower(hex(randomblob(16))),'system','','org_admin.lifecycle_removed',OLD.user_id,'user','','','success',` + jsonObject + `(
 'grantId',OLD.grant_id,'targetUserId',OLD.user_id,'cause',` + cause + `,'grantRevision',OLD.grant_revision,
 'beforeAdminRevision',` + before + `,'afterAdminRevision',(` + before + `+` + advance + `)),CURRENT_TIMESTAMP WHERE ` + condition + `;` + body
		if _, err := tx.Exec(orgAdminBodyTrigger(pg, name, "AFTER "+event, "org_member_roles", "TRUE", body)); err != nil {
			return err
		}
	}
	if err := drop("org_admin_eligibility", "users"); err != nil {
		return err
	}
	eligibilityChanged := `(NEW.status<>OLD.status OR NEW.pending<>OLD.pending OR NEW.role<>OLD.role OR NEW.ends_at IS DISTINCT FROM OLD.ends_at)
 AND EXISTS(SELECT 1 FROM org_member_roles r JOIN orgs o ON o.id=r.org_id WHERE r.org_id=NEW.org_id AND r.user_id=NEW.id AND o.org_admin_admission='admitted')`
	before := `(SELECT admin_revision FROM orgs WHERE id=NEW.org_id)`
	// A scheduled end retains the accepted row until the due worker runs. Record
	// the loss of permanence now, as well as the eventual grant retirement.
	scheduled := `INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 SELECT NEW.org_id,lower(hex(randomblob(16))),'system','','org_admin.lifecycle_removed',NEW.id,'user','','','success',` + jsonObject + `(
 'grantId',r.grant_id,'targetUserId',NEW.id,'cause','account_end_scheduled','grantRevision',r.grant_revision,
 'beforeAdminRevision',` + before + `,'afterAdminRevision',(` + before + `+1)),CURRENT_TIMESTAMP
 FROM org_member_roles r WHERE r.org_id=NEW.org_id AND r.user_id=NEW.id AND r.state='accepted'
 AND NEW.ends_at IS NOT NULL AND NEW.ends_at IS DISTINCT FROM OLD.ends_at;`
	body := scheduled + `UPDATE orgs SET admin_revision=admin_revision+1 WHERE id=NEW.org_id;
 UPDATE org_member_roles SET state='revoked',grant_revision=grant_revision+1 WHERE org_id=NEW.org_id AND user_id=NEW.id AND state='accepted'
 AND (NEW.status<>'active' OR NEW.pending OR NEW.role<>'user');`
	_, err := tx.Exec(orgAdminBodyTrigger(pg, "org_admin_eligibility", "AFTER UPDATE", "users", eligibilityChanged, body))
	return err
}
