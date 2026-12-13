package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const sharedPlansSQL = `('couple','family','business')`

// This predicate describes an appointment, not permission to use an API. I2 owns
// customer authorization; no claim or existing administrator gate reads this view.
const orgAdminAppointmentsSQL = `SELECT r.org_id,r.user_id,r.grant_id,r.grant_revision,u.ends_at
 FROM org_member_roles r JOIN users u ON u.org_id=r.org_id AND u.id=r.user_id
 JOIN orgs o ON o.id=r.org_id WHERE r.role='org_admin' AND r.state='accepted'
 AND o.kind='customer' AND o.org_admin_admission='admitted' AND o.status<>'deleted'
 AND o.plan IN ` + sharedPlansSQL + ` AND u.role='user' AND u.status='active' AND NOT u.pending
 AND (u.ends_at IS NULL OR u.ends_at>unixepoch())`

const msgOrgAdminInvariant = "an admitted shared plan requires a permanent Org Admin"
const msgOrgAdminGrant = "invalid Org Admin grant transition"
const msgOrgAdminPlan = "Org Admin plan transition requires admission"

const personalTransitionSQL = `NEW.plan='personal' AND NEW.org_admin_admission='inactive' AND NEW.account_holder_user_id IS NOT NULL
 AND EXISTS(SELECT 1 FROM org_plan_transitions t WHERE t.org_id=NEW.id AND t.purchaser_id=NEW.account_holder_user_id
 AND t.requested_plan='personal' AND t.state='provider_ready' AND t.expected_plan_revision=OLD.plan_revision
 AND t.expected_admin_revision=OLD.admin_revision AND t.deadline>unixepoch())
 AND (SELECT COUNT(*) FROM users u WHERE u.org_id=NEW.id)=1
 AND EXISTS(SELECT 1 FROM users u WHERE u.org_id=NEW.id AND u.id=NEW.account_holder_user_id AND u.role='user' AND u.status='active' AND NOT u.pending AND u.ends_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM org_member_roles r WHERE r.org_id=NEW.id AND r.state='pending')
 AND NOT EXISTS(SELECT 1 FROM org_domains d WHERE d.org_id=NEW.id AND d.state<>'removed')`

func orgAdminSchema(ts string) string {
	return `ALTER TABLE orgs ADD COLUMN admin_revision BIGINT NOT NULL DEFAULT 0 CHECK(admin_revision>=0);
ALTER TABLE orgs ADD COLUMN plan_revision BIGINT NOT NULL DEFAULT 0 CHECK(plan_revision>=0);
ALTER TABLE orgs ADD COLUMN org_admin_admission TEXT NOT NULL DEFAULT 'legacy_pending'
 CHECK(org_admin_admission IN ('legacy_pending','provisioning','admitted','inactive'));
CREATE TABLE org_member_roles (
 org_id TEXT NOT NULL REFERENCES orgs(id),user_id TEXT NOT NULL,role TEXT NOT NULL CHECK(role='org_admin'),
 grant_id TEXT NOT NULL UNIQUE,grantor_id TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','accepted','cancelled','expired','revoked')),
 grant_revision BIGINT NOT NULL CHECK(grant_revision>0),issued_admin_revision BIGINT NOT NULL CHECK(issued_admin_revision>=0),
 accepted_admin_revision BIGINT,expires_at BIGINT NOT NULL,accepted_at BIGINT,bootstrap BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(org_id,user_id,role),FOREIGN KEY(org_id,user_id) REFERENCES users(org_id,id) ON DELETE CASCADE,
 CHECK((state IN ('accepted','revoked') AND accepted_at IS NOT NULL AND accepted_admin_revision IS NOT NULL)
 OR (state IN ('pending','cancelled','expired') AND accepted_at IS NULL AND accepted_admin_revision IS NULL)));
CREATE TABLE org_admin_grant_history (
 org_id TEXT NOT NULL REFERENCES orgs(id),grant_id TEXT PRIMARY KEY,user_id TEXT NOT NULL,
 grant_revision BIGINT NOT NULL,state TEXT NOT NULL CHECK(state IN ('cancelled','expired','revoked')));
CREATE INDEX org_admin_history_org ON org_admin_grant_history(org_id);
CREATE TABLE org_plan_transitions (
 org_id TEXT NOT NULL REFERENCES orgs(id),id TEXT NOT NULL PRIMARY KEY,request_key TEXT NOT NULL,
 purchaser_id TEXT NOT NULL,source_plan TEXT NOT NULL,requested_plan TEXT NOT NULL,
 expected_plan_revision BIGINT NOT NULL,expected_admin_revision BIGINT NOT NULL,
 provider_revision BIGINT NOT NULL DEFAULT 0,provider_result TEXT NOT NULL DEFAULT '',requested_apps_json TEXT NOT NULL DEFAULT '{}',
 result_plan_revision BIGINT,result_admin_revision BIGINT,
 grant_id TEXT NOT NULL UNIQUE,deadline BIGINT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('prepared','provider_ready','admitted','compensating','cancelled')),
 created_at ` + ts + ` NOT NULL,UNIQUE(org_id,request_key));
CREATE UNIQUE INDEX org_plan_one_pending ON org_plan_transitions(org_id) WHERE state IN ('prepared','provider_ready','compensating');
CREATE INDEX org_plan_transition_due ON org_plan_transitions(state,deadline);
CREATE INDEX org_admin_grant_due ON org_member_roles(state,expires_at);
CREATE TABLE org_admin_acceptances (
 org_id TEXT NOT NULL REFERENCES orgs(id),proof_hash TEXT PRIMARY KEY,transition_id TEXT NOT NULL REFERENCES org_plan_transitions(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL,session_binding TEXT NOT NULL,grant_id TEXT NOT NULL,grant_revision BIGINT NOT NULL,admin_revision BIGINT NOT NULL,
 expires_at BIGINT NOT NULL,used_at BIGINT,guided BOOLEAN NOT NULL,
 factor_method TEXT NOT NULL CHECK(factor_method IN ('totp','push','webauthn')),factor_at BIGINT NOT NULL,
 FOREIGN KEY(org_id,user_id) REFERENCES users(org_id,id) ON DELETE CASCADE);
CREATE INDEX org_admin_acceptance_transition ON org_admin_acceptances(org_id,transition_id);
ALTER TABLE users ADD COLUMN guided_factor_proved_at BIGINT;
CREATE VIEW org_admin_appointments AS ` + orgAdminAppointmentsSQL + `;
`
}

// Immediate guards cover every lifecycle writer, including direct SQL and cascades.
// Admission first accepts the contingent grant, then changes admission state in the
// same org transaction. No intermediate statement exposes an admitted organization.
func orgAdminTriggers() []tenancyTrigger {
	permanentOther := `EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=OLD.org_id AND a.user_id<>OLD.user_id AND a.ends_at IS NULL)`
	obligation := `EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.org_admin_admission='admitted' AND o.plan IN ` + sharedPlansSQL + ` AND o.status<>'deleted')`
	roleEligible := `EXISTS(SELECT 1 FROM orgs o JOIN users u ON u.org_id=o.id WHERE o.id=NEW.org_id AND u.id=NEW.user_id AND o.kind='customer' AND u.role='user'
 AND ((o.plan IN ` + sharedPlansSQL + ` AND o.org_admin_admission IN ('legacy_pending','admitted'))
 OR EXISTS(SELECT 1 FROM org_plan_transitions t WHERE t.org_id=o.id AND t.grant_id=NEW.grant_id AND t.purchaser_id=u.id
 AND t.requested_plan IN ` + sharedPlansSQL + ` AND t.state IN ('prepared','provider_ready'))))`
	return []tenancyTrigger{
		{"users_org_admin_provisioning_insert", "BEFORE INSERT", "users", `NEW.status='active' AND NOT NEW.pending AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.status='provisioning')`, msgOrgAdminPlan},
		{"users_org_admin_provisioning", "BEFORE UPDATE", "users", `NEW.status='active' AND NOT NEW.pending AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.status='provisioning')
 AND NOT EXISTS(SELECT 1 FROM org_plan_transitions t JOIN org_admin_acceptances p ON p.org_id=t.org_id AND p.transition_id=t.id
 WHERE t.org_id=NEW.org_id AND t.purchaser_id=NEW.id AND t.state='provider_ready' AND p.user_id=NEW.id AND p.used_at IS NOT NULL AND p.expires_at>unixepoch())`, msgOrgAdminPlan},
		{"orgs_org_admin_provisioning", "BEFORE UPDATE", "orgs", `OLD.status='provisioning' AND NEW.status='active' AND (NEW.org_admin_admission<>'admitted' OR NEW.plan NOT IN ` + sharedPlansSQL + `)`, msgOrgAdminPlan},
		{"org_admin_history_update", "BEFORE UPDATE", "org_admin_grant_history", `TRUE`, msgOrgAdminGrant},
		{"org_admin_history_delete", "BEFORE DELETE", "org_admin_grant_history", `EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.status<>'deleted')`, msgOrgAdminGrant},
		{"org_admin_history_bound", "BEFORE INSERT", "org_admin_grant_history", `(SELECT COUNT(*) FROM org_admin_grant_history h WHERE h.org_id=NEW.org_id)>=4096`, msgOrgAdminGrant},
		{"org_member_roles_eligible_insert", "BEFORE INSERT", "org_member_roles", `NOT (` + roleEligible + `) OR EXISTS(SELECT 1 FROM org_admin_grant_history h WHERE h.grant_id=NEW.grant_id)
 OR NEW.state<>'pending' OR NEW.grant_revision<>1`, msgOrgAdminGrant},
		{"org_member_roles_eligible_update", "BEFORE UPDATE", "org_member_roles", `NEW.grant_id<>OLD.grant_id OR NEW.user_id<>OLD.user_id OR NEW.role<>OLD.role OR NEW.grantor_id<>OLD.grantor_id
 OR NEW.bootstrap<>OLD.bootstrap OR NEW.issued_admin_revision<>OLD.issued_admin_revision OR NEW.expires_at<>OLD.expires_at
 OR NEW.grant_revision<>OLD.grant_revision+1 OR NOT ((OLD.state='pending' AND NEW.state IN ('accepted','cancelled','expired')) OR (OLD.state='accepted' AND NEW.state='revoked'))
 OR (OLD.state='accepted' AND (NEW.accepted_at IS DISTINCT FROM OLD.accepted_at OR NEW.accepted_admin_revision IS DISTINCT FROM OLD.accepted_admin_revision))
 OR (NEW.state='accepted' AND (NOT (` + roleEligible + `) OR NEW.accepted_at>=NEW.expires_at
 OR NEW.accepted_admin_revision<>(SELECT o.admin_revision+1 FROM orgs o WHERE o.id=NEW.org_id)
 OR (NEW.bootstrap AND NOT EXISTS(SELECT 1 FROM org_plan_transitions t WHERE t.org_id=NEW.org_id AND t.grant_id=NEW.grant_id AND t.purchaser_id=NEW.user_id AND t.state='provider_ready'))
 OR (NOT NEW.bootstrap AND NOT EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=NEW.org_id AND a.user_id=NEW.grantor_id))
 OR NOT EXISTS(SELECT 1 FROM users u WHERE u.org_id=NEW.org_id AND u.id=NEW.user_id AND u.role='user' AND u.status='active' AND NOT u.pending AND (u.ends_at IS NULL OR u.ends_at>NEW.accepted_at))))`, msgOrgAdminGrant},
		{"org_member_roles_permanent_update", "BEFORE UPDATE", "org_member_roles", `OLD.state='accepted' AND NEW.state<>'accepted' AND ` + obligation + ` AND NOT (` + permanentOther + `)`, msgOrgAdminInvariant},
		{"org_member_roles_permanent_delete", "BEFORE DELETE", "org_member_roles", `OLD.state='accepted' AND ` + obligation + ` AND NOT (` + permanentOther + `)`, msgOrgAdminInvariant},
		{"users_org_admin_permanent_update", "BEFORE UPDATE", "users", `EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=OLD.org_id AND a.user_id=OLD.id AND a.ends_at IS NULL)
 AND (NEW.status<>'active' OR NEW.pending OR NEW.role<>'user' OR NEW.ends_at IS NOT NULL OR NEW.org_id<>OLD.org_id)
 AND NOT EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=OLD.org_id AND a.user_id<>OLD.id AND a.ends_at IS NULL)`, msgOrgAdminInvariant},
		{"users_org_admin_permanent_delete", "BEFORE DELETE", "users", `EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=OLD.org_id AND a.user_id=OLD.id AND a.ends_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=OLD.org_id AND a.user_id<>OLD.id AND a.ends_at IS NULL)`, msgOrgAdminInvariant},
		{"orgs_org_admin_admission", "BEFORE UPDATE", "orgs", `NEW.admin_revision<OLD.admin_revision OR NEW.plan_revision<OLD.plan_revision
 OR (OLD.org_admin_admission='admitted' AND NEW.status<>'deleted' AND (NEW.org_admin_admission<>'admitted' OR NEW.plan NOT IN ` + sharedPlansSQL + `) AND NOT (` + personalTransitionSQL + `))
 OR (NEW.org_admin_admission='admitted' AND NEW.status<>'deleted' AND (NEW.kind<>'customer' OR NEW.plan NOT IN ` + sharedPlansSQL + ` OR NOT EXISTS(
 SELECT 1 FROM org_member_roles r JOIN users u ON u.org_id=r.org_id AND u.id=r.user_id WHERE r.org_id=NEW.id AND r.state='accepted'
 AND u.role='user' AND u.status='active' AND NOT u.pending AND u.ends_at IS NULL)))`, msgOrgAdminInvariant},
		{"orgs_org_admin_no_bypass", "BEFORE UPDATE", "orgs", `NEW.org_admin_admission='admitted' AND OLD.org_admin_admission<>'admitted' AND NOT EXISTS(
 SELECT 1 FROM org_plan_transitions t WHERE t.org_id=NEW.id AND t.state='provider_ready' AND t.requested_plan=NEW.plan
 AND t.expected_plan_revision=OLD.plan_revision AND t.expected_admin_revision=OLD.admin_revision AND t.deadline>unixepoch())`, msgOrgAdminPlan},
		{"org_plan_transitions_immutable", "BEFORE UPDATE", "org_plan_transitions", `NEW.id<>OLD.id OR NEW.request_key<>OLD.request_key OR NEW.purchaser_id<>OLD.purchaser_id OR NEW.source_plan<>OLD.source_plan
 OR NEW.requested_plan<>OLD.requested_plan OR NEW.requested_apps_json<>OLD.requested_apps_json OR NEW.expected_plan_revision<>OLD.expected_plan_revision OR NEW.expected_admin_revision<>OLD.expected_admin_revision
 OR NEW.grant_id<>OLD.grant_id OR NEW.deadline<>OLD.deadline OR NEW.created_at<>OLD.created_at
 OR NOT ((OLD.state='prepared' AND NEW.state IN ('provider_ready','compensating')) OR (OLD.state='provider_ready' AND NEW.state IN ('admitted','compensating')) OR (OLD.state='compensating' AND NEW.state='cancelled'))`, msgOrgAdminPlan},
		{"org_plan_admitted_result", "BEFORE UPDATE", "org_plan_transitions", `NEW.state='admitted' AND NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.plan=NEW.requested_plan
 AND o.plan_revision=NEW.result_plan_revision AND o.admin_revision=NEW.result_admin_revision
 AND ((NEW.requested_plan IN ` + sharedPlansSQL + ` AND o.org_admin_admission='admitted' AND EXISTS(SELECT 1 FROM org_admin_appointments a WHERE a.org_id=o.id AND a.grant_id=NEW.grant_id AND a.user_id=NEW.purchaser_id AND a.ends_at IS NULL))
 OR (NEW.requested_plan='personal' AND o.org_admin_admission='inactive' AND o.account_holder_user_id=NEW.purchaser_id AND NOT EXISTS(SELECT 1 FROM org_member_roles r WHERE r.org_id=o.id AND r.state IN ('pending','accepted')))))`, msgOrgAdminPlan},
	}
}

func migrateOrgAdmin(tx *sql.Tx) error         { return migrateOrgAdminBackend(tx, false) }
func migrateOrgAdminPostgres(tx *sql.Tx) error { return migrateOrgAdminBackend(tx, true) }

func migrateOrgAdminBackend(tx *sql.Tx, pg bool) error {
	var installed bool
	query := `SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='org_admin_admission')`
	if pg {
		query = `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='orgs' AND column_name='org_admin_admission')`
	}
	if err := tx.QueryRow(query).Scan(&installed); err != nil {
		return err
	}
	if installed {
		return nil
	}
	const oldStatus = `CHECK (status IN ('active','suspended','deletion_scheduled','deleted'))`
	const newStatus = `CHECK (status IN ('active','suspended','deletion_scheduled','deleted','provisioning'))`
	if pg {
		if _, err := tx.Exec(`ALTER TABLE orgs DROP CONSTRAINT orgs_status_check; ALTER TABLE orgs ADD CONSTRAINT orgs_status_check ` + newStatus); err != nil {
			return err
		}
	} else {
		var def string
		if err := tx.QueryRow(`SELECT sql FROM sqlite_schema WHERE type='table' AND name='orgs'`).Scan(&def); err != nil {
			return err
		}
		if strings.Count(def, oldStatus) != 1 {
			return fmt.Errorf("org_admin: missing org status constraint")
		}
		if err := editSchema(tx, `UPDATE sqlite_schema SET sql=? WHERE type='table' AND name='orgs'`, strings.Replace(def, oldStatus, newStatus, 1)); err != nil {
			return err
		}
	}
	ts := "DATETIME"
	trigger := sqliteTriggerSQL
	if pg {
		ts = "TIMESTAMPTZ"
		trigger = func(t tenancyTrigger, condition string) string {
			return pgTriggerSQL(t, strings.ReplaceAll(condition, "unixepoch()", pgEpoch))
		}
	}
	if _, err := tx.Exec(orgAdminSchema(ts)); err != nil {
		return err
	}
	for _, table := range []string{"org_member_roles", "org_admin_grant_history", "org_plan_transitions", "org_admin_acceptances"} {
		for _, t := range []tenancyTrigger{
			{table + "_org_exists", "BEFORE INSERT", table, tenancyRefusals("")["org_missing"], msgOrgMissing},
			{table + "_org_immutable", "BEFORE UPDATE OF org_id", table, tenancyRefusals("")["org_changed"], msgOrgChanged},
		} {
			if _, err := tx.Exec(trigger(t, t.refusal)); err != nil {
				return err
			}
		}
	}
	for _, t := range orgAdminTriggers() {
		if _, err := tx.Exec(trigger(t, t.refusal)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(orgAdminHistoryTriggerSQL(pg) + orgAdminRevisionTriggersSQL(pg)); err != nil {
		return err
	}
	if err := orgAdminHolderGuards(tx, pg); err != nil {
		return err
	}
	// Backfill is only a reservation. Activation, MFA and acceptance are never invented.
	// The holder pointer's verified purchaser provenance is rechecked at admission.
	rows, err := tx.Query(`SELECT o.id,u.id FROM orgs o JOIN users u ON u.org_id=o.id AND u.id=o.account_holder_user_id
 WHERE o.kind='customer' AND o.status<>'deleted' AND o.plan IN ` + sharedPlansSQL + ` AND u.role='user' AND (u.pending OR u.status='active') AND u.ends_at IS NULL`)
	if err != nil {
		return err
	}
	type holder struct{ org, user string }
	var holders []holder
	for rows.Next() {
		var h holder
		if err := rows.Scan(&h.org, &h.user); err != nil {
			rows.Close()
			return err
		}
		holders = append(holders, h)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, h := range holders {
		if err := reserveLegacyOrgAdminTx(tx, h.org, h.user, rowTime()); err != nil {
			return fmt.Errorf("Org Admin reservation: %w", err)
		}
	}
	return nil
}

func orgAdminHolderGuards(tx *sql.Tx, pg bool) error {
	trigger := sqliteTriggerSQL
	if pg {
		trigger = pgTriggerSQL
	}
	legacy := `NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.org_admin_admission='admitted')`
	for _, t := range []tenancyTrigger{
		{"users_account_holder_delete", "BEFORE DELETE", "users", tenancyRefusals("")["holder_deleted"] + ` AND ` + legacy, msgHolder},
		{"users_account_holder_update", "BEFORE UPDATE", "users", tenancyRefusals("")["holder_not_live"] + ` AND ` + legacy, msgHolder},
		{"orgs_account_holder_update", "BEFORE UPDATE OF account_holder_user_id", "orgs", `NEW.account_holder_user_id IS DISTINCT FROM OLD.account_holder_user_id AND CASE WHEN NEW.account_holder_user_id IS NULL
 THEN NOT (OLD.org_admin_admission='admitted' OR NEW.status='deleted' AND (OLD.status='deletion_scheduled' OR ` + holderErasedSQL + ` AND (OLD.status='active' OR OLD.status='suspended' AND EXISTS(
 SELECT 1 FROM termination_grants g WHERE g.org_id=OLD.id AND g.holder_id=OLD.account_holder_user_id AND g.revision=OLD.revision AND g.consumed))))
 ELSE NOT EXISTS(SELECT 1 FROM users u WHERE u.id=NEW.account_holder_user_id AND u.org_id=NEW.id AND ` + liveHolder("u") + `) END`, msgHolderNotLive},
	} {
		drop := `DROP TRIGGER ` + t.name
		if pg {
			drop += ` ON ` + t.table + `; DROP FUNCTION ` + t.name + `();`
		}
		if _, err := tx.Exec(drop); err != nil {
			return err
		}
		if _, err := tx.Exec(trigger(t, t.refusal)); err != nil {
			return err
		}
	}
	// The old pointer cannot be used to invoke whole-org erasure after admission.
	t := tenancyTrigger{"org_admin_holder_erasure", "BEFORE INSERT", "org_erasures", `EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.org_admin_admission='admitted')`, msgOrgAdminPlan}
	_, err := tx.Exec(trigger(t, t.refusal))
	return err
}

// SQLite and PostgreSQL share all predicates. Only the trigger envelope differs.
func orgAdminHistoryTriggerSQL(pg bool) string {
	body := `INSERT INTO org_admin_grant_history(org_id,grant_id,user_id,grant_revision,state)
 SELECT OLD.org_id,OLD.grant_id,OLD.user_id,OLD.grant_revision,CASE OLD.state WHEN 'pending' THEN 'cancelled' WHEN 'accepted' THEN 'revoked' ELSE OLD.state END WHERE TRUE
 AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.status<>'deleted');`
	if pg {
		return `CREATE FUNCTION org_admin_archive() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` RETURN OLD; END $$;
CREATE TRIGGER org_admin_archive AFTER DELETE ON org_member_roles FOR EACH ROW EXECUTE FUNCTION org_admin_archive();`
	}
	return `CREATE TRIGGER org_admin_archive AFTER DELETE ON org_member_roles FOR EACH ROW BEGIN ` + body + ` END;`
}

func orgAdminError(err error) error {
	var denial *orgAdminLifecycleDenial
	if errors.As(err, &denial) {
		return err
	}
	if err != nil && strings.Contains(err.Error(), msgOrgAdminInvariant) {
		return ErrLastOrgAdmin
	}
	return err
}

func orgAdminBodyTrigger(pg bool, name, timing, table, condition, body string) string {
	if pg {
		condition = strings.ReplaceAll(condition, "unixepoch()", pgEpoch)
		body = strings.ReplaceAll(body, "lower(hex(randomblob(16)))", `replace(gen_random_uuid()::text,'-','')`)
		ret := "NEW"
		if strings.Contains(timing, "DELETE") {
			ret = "OLD"
		}
		return fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF %s THEN %s END IF; RETURN %s; END $$;
CREATE TRIGGER %s %s ON %s FOR EACH ROW EXECUTE FUNCTION %s();`, name, condition, body, ret, name, timing, table, name)
	}
	return fmt.Sprintf(`CREATE TRIGGER %s %s ON %s FOR EACH ROW WHEN %s BEGIN %s END;`, name, timing, table, condition, body)
}

// Every eligibility writer shares these hooks. The writer scopes serialize the
// org-wide invariant; DB triggers also protect raw-store writes and cascades.
func orgAdminRevisionTriggersSQL(pg bool) string {
	var b strings.Builder
	b.WriteString(orgAdminBodyTrigger(pg, "org_admin_contact_cleanup", "BEFORE DELETE", "users", `EXISTS(SELECT 1 FROM orgs o WHERE o.id=OLD.org_id AND o.org_admin_admission='admitted' AND o.account_holder_user_id=OLD.id)`,
		`UPDATE orgs SET account_holder_user_id=NULL WHERE id=OLD.org_id;`))
	for _, event := range []string{"INSERT", "UPDATE", "DELETE"} {
		row := "NEW"
		if event == "DELETE" {
			row = "OLD"
		}
		cond := `EXISTS(SELECT 1 FROM orgs o WHERE o.id=` + row + `.org_id AND o.org_admin_admission='admitted' AND o.status<>'deleted')`
		b.WriteString(orgAdminBodyTrigger(pg, "org_admin_revision_"+strings.ToLower(event), "AFTER "+event, "org_member_roles", cond,
			`UPDATE orgs SET admin_revision=admin_revision+1 WHERE id=`+row+`.org_id;`))
	}
	eligibilityChanged := `(NEW.status<>OLD.status OR NEW.pending<>OLD.pending OR NEW.role<>OLD.role OR NEW.ends_at IS DISTINCT FROM OLD.ends_at)
 AND EXISTS(SELECT 1 FROM org_member_roles r JOIN orgs o ON o.id=r.org_id WHERE r.org_id=NEW.org_id AND r.user_id=NEW.id AND o.org_admin_admission='admitted')`
	if !pg {
		eligibilityChanged = strings.ReplaceAll(eligibilityChanged, "IS DISTINCT FROM", "IS NOT")
	}
	b.WriteString(orgAdminBodyTrigger(pg, "org_admin_eligibility", "AFTER UPDATE", "users", eligibilityChanged,
		`UPDATE orgs SET admin_revision=admin_revision+1 WHERE id=NEW.org_id;
 UPDATE org_member_roles SET state='revoked',grant_revision=grant_revision+1 WHERE org_id=NEW.org_id AND user_id=NEW.id AND state='accepted'
 AND (NEW.status<>'active' OR NEW.pending OR NEW.role<>'user');`))
	b.WriteString(orgAdminBodyTrigger(pg, "org_admin_plan_revision", "AFTER UPDATE OF plan", "orgs", `NEW.plan<>OLD.plan`,
		`UPDATE orgs SET plan_revision=plan_revision+1 WHERE id=NEW.id;`))
	invalidation := `INSERT INTO logout_deliveries(org_id,id,client_id,user_id,sid,status,attempts,next_attempt_at,created_at,updated_at)
 SELECT u.org_id,lower(hex(randomblob(16))),cs.client_id,cs.user_id,cs.sid,'queued',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP
 FROM oidc_client_sessions cs JOIN users u ON u.id=cs.user_id JOIN oauth_clients c ON c.id=cs.client_id
 WHERE u.org_id=NEW.id AND c.enabled AND c.backchannel_logout_uri<>'';
 UPDATE issued_tokens SET revoked_at=CURRENT_TIMESTAMP WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 DELETE FROM authorization_codes WHERE user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 DELETE FROM authorization_interactions WHERE user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 UPDATE step_up_tokens SET used_at=CURRENT_TIMESTAMP WHERE used_at IS NULL AND user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 UPDATE step_up_challenges SET used_at=CURRENT_TIMESTAMP WHERE used_at IS NULL AND user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 DELETE FROM forward_codes WHERE user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 DELETE FROM forward_sessions WHERE user_id IN (SELECT id FROM users WHERE org_id=NEW.id);
 UPDATE device_codes SET status='denied' WHERE user_id IN (SELECT id FROM users WHERE org_id=NEW.id) AND status='approved';
 INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 VALUES(NEW.id,lower(hex(randomblob(16))),'system','','org_admin.revision_changed',NEW.id,'org','','','success','{}',CURRENT_TIMESTAMP);`
	b.WriteString(orgAdminBodyTrigger(pg, "org_admin_invalidation", "AFTER UPDATE OF admin_revision", "orgs", `NEW.admin_revision<>OLD.admin_revision`, invalidation))
	return b.String()
}
