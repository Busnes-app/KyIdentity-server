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
//
// Policies that would leave a member no permitted factor are handled by widen. When widen
// is false, as in schema version 40, the call refuses with ErrEnrollmentPolicy. When widen
// is true, the org policy and every required group policy a member falls under are widened
// to all factors, and the org is required whatever remains. A member still left without a
// permitted factor gets only the enrollment session: the org fails closed, never open.
func requireTwoStepTx(tx *sql.Tx, org string, widen bool) (changed bool, err error) {
	scope := "org:" + org
	res, err := tx.Exec(`UPDATE enrollment_policies SET required=TRUE,grace_seconds=0,revision=revision+1 WHERE scope=? AND NOT (required AND grace_seconds=0)`, scope)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	compatible, err := twoStepCompatible(tx, org)
	if err != nil {
		return false, err
	}
	if !compatible && widen {
		if _, err := tx.Exec(`UPDATE enrollment_policies SET allowed_mask=`+allFactorsMask+`,revision=revision+1 WHERE allowed_mask<>`+allFactorsMask+`
 AND (scope=? OR required AND group_id IN (SELECT m.group_id FROM group_memberships m JOIN users u ON u.id=m.user_id WHERE u.org_id=?))`, scope, org); err != nil {
			return false, err
		}
		if compatible, err = twoStepCompatible(tx, org); err != nil {
			return false, err
		}
		if compatible {
			log.Printf("migration require_two_step: org %s: widened its conflicting enrollment policies to every factor", org)
		} else {
			log.Printf("migration require_two_step: org %s: enrollment policies still share no factor; members without one keep only the enrollment session", org)
		}
	} else if !compatible {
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
// allFactorsMask permits TOTP, push and WebAuthn.
const allFactorsMask = "7"

// twoStepCompatible reports whether every required member of org has a permitted factor.
func twoStepCompatible(tx *sql.Tx, org string) (bool, error) {
	var ok bool
	err := tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM enrollment_requirements r JOIN users u ON u.id=r.user_id WHERE u.org_id=? AND r.required AND r.allowed_mask=0)`, org).Scan(&ok)
	return ok, err
}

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
	if err := requireTwoStepOrgsTx(tx, `plan NOT IN `+promptedPlansSQL, false); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE enrollment_policies SET required=FALSE,revision=revision+1 WHERE required AND revision=2
 AND scope IN (SELECT 'org:'||id FROM orgs WHERE kind='` + customerKind + `' AND plan IN ` + promptedPlansSQL + `)`)
	return err
}

// migrateRequireTwoStep (schema version 43) makes every live hosted org required with no
// grace, as CreateOrg now does: the Personal, Couple and Family orgs version 40 left
// prompted, any whose administrator relaxed it, and any version 40 skipped because its
// policies shared no factor (those are widened to every factor; see requireTwoStepTx).
// Members' OAuth grants end, as a policy edit does. Running it again changes nothing.
// Single-tenant databases: no change.
func migrateRequireTwoStep(tx *sql.Tx) error {
	var multi bool
	if err := tx.QueryRow(`SELECT ` + orgEnrollmentEnabled).Scan(&multi); err != nil || !multi {
		return err
	}
	return requireTwoStepOrgsTx(tx, `TRUE`, true)
}

// requireTwoStepOrgsTx runs requireTwoStepTx for each live customer org matching where.
func requireTwoStepOrgsTx(tx *sql.Tx, where string, widen bool) error {
	orgs, err := scanStrings(tx.Query(`SELECT id FROM orgs WHERE kind='` + customerKind + `' AND status<>'deleted' AND ` + where + ` ORDER BY id`))
	if err != nil {
		return err
	}
	for _, org := range orgs {
		// Without widen (version 40 only), an org whose policies would leave a member no
		// permitted factor is left as it was and logged: one org must not stop every
		// tenant's server from starting. Version 43 widens instead and never skips.
		if _, err := tx.Exec(`SAVEPOINT hosted_two_step`); err != nil {
			return err
		}
		_, err := requireTwoStepTx(tx, org, widen)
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
