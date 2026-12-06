package store

import (
	"database/sql"
	"errors"
	"log"
	"strings"
)

// Hosted two-step sign-in by plan (owner, 5 Dec 2026). Business orgs require a second
// factor at sign-in, with no grace: a member without one gets only the enrollment session.
// Personal, Couple and Family orgs are prompted (Me's twoStepPrompt) but not forced. A plan
// this list does not know fails closed: required. Self-hosted installs have no customer orgs.
const promptedPlansSQL = `('personal','couple','family')`

// TwoStepRequired reports whether a hosted org on plan must hold a second factor.
func TwoStepRequired(plan string) bool {
	switch plan {
	case "personal", "couple", "family":
		return false
	}
	return true
}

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

// twoStepPolicyAllowed refuses an org policy that would let a member of a Business (or
// unknown-plan) hosted org sign in without a second factor.
func twoStepPolicyAllowed(tx *sql.Tx, p EnrollmentPolicy) error {
	if !strings.HasPrefix(p.Scope, "org:") || p.Required && p.GraceSeconds == 0 {
		return nil
	}
	var forced bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='`+customerKind+`' AND plan NOT IN `+promptedPlansSQL+`)`, strings.TrimPrefix(p.Scope, "org:")).Scan(&forced); err != nil {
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
	orgs, err := scanStrings(tx.Query(`SELECT id FROM orgs WHERE kind='` + customerKind + `' AND status<>'deleted' AND plan NOT IN ` + promptedPlansSQL + ` ORDER BY id`))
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
	_, err = tx.Exec(`UPDATE enrollment_policies SET required=FALSE,revision=revision+1 WHERE required AND revision=2
 AND scope IN (SELECT 'org:'||id FROM orgs WHERE kind='` + customerKind + `' AND plan IN ` + promptedPlansSQL + `)`)
	return err
}

// TwoStepPrompt reports whether Me should prompt this member to add a second factor: a
// hosted consumer-plan member with no factor enrolled. Never true on a self-hosted install.
func (o *OrgStore) TwoStepPrompt(userID string) (bool, error) {
	var yes bool
	err := o.s.rdb.QueryRow(`SELECT `+twoStepPromptSQL, o.org, userID).Scan(&yes)
	return yes, err
}

// twoStepPromptSQL is TwoStepPrompt's answer; its arguments are the org, then the user.
const twoStepPromptSQL = `EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='` + customerKind + `' AND plan IN ` + promptedPlansSQL + ` AND ` + orgEnrollmentEnabled + `)
 AND NOT EXISTS(SELECT 1 FROM enrolled_factors WHERE user_id=?)`
