package store

import (
	"database/sql"
	"errors"
	"log"
	"strings"
)

// Hosted two-step sign-in (owner, 10 Dec 2026): every hosted org requires a second factor
// with no grace, whatever its plan; a member without one gets only the enrollment session.
// This replaced the 5 Dec rule that only prompted Personal, Couple and Family members.
// Self-hosted installs have no customer orgs and keep the operator's own policy.

// promptedPlansSQL is the 5 Dec rule's consumer plans. Only schema version 40 reads it.
const promptedPlansSQL = `('personal','couple','family')`

// requireTwoStepTx makes org's enrollment policy required with no grace, drops the
// member deadlines it had (a missing deadline is due now) and ends their OAuth grants as a
// policy edit does. changed is false when the policy already required it.
func requireTwoStepTx(tx *sql.Tx, org string) (changed bool, err error) {
	scope := "org:" + org
	res, err := tx.Exec(`UPDATE enrollment_policies SET required=TRUE,grace_seconds=0,revision=revision+1 WHERE scope=? AND NOT (required AND grace_seconds=0)`, scope)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	var compatible bool
	if err := tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM enrollment_requirements r JOIN users u ON u.id=r.user_id WHERE u.org_id=? AND r.required AND r.allowed_mask=0)`, org).Scan(&compatible); err != nil {
		return false, err
	}
	if !compatible {
		return false, ErrEnrollmentPolicy
	}
	if _, err := tx.Exec(`DELETE FROM enrollment_deadlines WHERE scope=?`, scope); err != nil {
		return false, err
	}
	ids, err := scanStrings(tx.Query(`SELECT id FROM users WHERE org_id=?`, org))
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		if err := invalidateUserEnrollmentTx(tx, id); err != nil {
			return false, err
		}
	}
	return true, nil
}

// twoStepPolicyAllowed refuses an org policy that would let a member of a hosted org sign
// in without a second factor.
func twoStepPolicyAllowed(tx *sql.Tx, p EnrollmentPolicy) error {
	if !strings.HasPrefix(p.Scope, "org:") || p.Required && p.GraceSeconds == 0 {
		return nil
	}
	var forced bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='`+customerKind+`')`, strings.TrimPrefix(p.Scope, "org:")).Scan(&forced); err != nil {
		return err
	}
	if forced {
		return ErrEnrollmentPolicy
	}
	return nil
}

// migrateHostedTwoStep (schema version 40) moves existing hosted orgs to the plan default.
// Business and unknown plans become required with no grace. A consumer org still on the
// platform default (required at revision 2, as CreateOrg left it) stops being required;
// one whose administrator changed it keeps that choice. Single-tenant databases: no change.
func migrateHostedTwoStep(tx *sql.Tx) error {
	var multi bool
	if err := tx.QueryRow(`SELECT ` + orgEnrollmentEnabled).Scan(&multi); err != nil || !multi {
		return err
	}
	if err := requireTwoStepOrgsTx(tx, `plan NOT IN `+promptedPlansSQL); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE enrollment_policies SET required=FALSE,revision=revision+1 WHERE required AND revision=2
 AND scope IN (SELECT 'org:'||id FROM orgs WHERE kind='` + customerKind + `' AND plan IN ` + promptedPlansSQL + `)`)
	return err
}

// migrateRequireTwoStep (schema version 43) makes every live hosted org required with no
// grace, as CreateOrg now does: the Personal, Couple and Family orgs version 40 left
// prompted, and any whose administrator relaxed it. Members' OAuth grants end, as a policy
// edit does. Running it again changes nothing. Single-tenant databases: no change.
func migrateRequireTwoStep(tx *sql.Tx) error {
	var multi bool
	if err := tx.QueryRow(`SELECT ` + orgEnrollmentEnabled).Scan(&multi); err != nil || !multi {
		return err
	}
	return requireTwoStepOrgsTx(tx, `TRUE`)
}

// requireTwoStepOrgsTx runs requireTwoStepTx for each live customer org matching where.
func requireTwoStepOrgsTx(tx *sql.Tx, where string) error {
	orgs, err := scanStrings(tx.Query(`SELECT id FROM orgs WHERE kind='` + customerKind + `' AND status<>'deleted' AND ` + where + ` ORDER BY id`))
	if err != nil {
		return err
	}
	for _, org := range orgs {
		// An org whose policies would leave a member no permitted factor is left as it was
		// and logged: one org must not stop every tenant's server from starting.
		if _, err := tx.Exec(`SAVEPOINT hosted_two_step`); err != nil {
			return err
		}
		_, err := requireTwoStepTx(tx, org)
		if errors.Is(err, ErrEnrollmentPolicy) {
			log.Printf("migration hosted_two_step: org %s left unchanged: its enrollment policies share no factor", org)
			if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT hosted_two_step`); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(`RELEASE SAVEPOINT hosted_two_step`); err != nil {
			return err
		}
	}
	return nil
}
