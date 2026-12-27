package store

import (
	"database/sql"
	"errors"
	"time"
)

// ExportOnlySessionTTL is the absolute lifetime ceiling for export-only sessions.
const ExportOnlySessionTTL = time.Hour

// The org gate and the export-only session (tenancy design, Views and the Delete
// everything amendment). A session is created only for a user whose org is active, or, in
// an org open for exports, for the one export-only exception; every code, token and token
// check re-reads it. A single-tenant install's default org is always active, so none of
// this changes what it does.

// ErrOrgSuspended: every credential passed, but the user's org is not active and this is
// not an export-only exception.
var ErrOrgSuspended = errors.New("store: the organisation is not active")

// orgActiveSQL is org_active (tenancy design, Views): the users row u is in an active org.
// The account flows outside sign-in add it to their own user rule; a password reset also
// passes for a user who may sign in to export (orgSignInSQL). Step-up reads sessionOrgSQL
// instead, so an export-only session can still step up for the password change and
// enrollment it is allowed.
func orgActiveSQL(u string) string {
	return `EXISTS(SELECT 1 FROM orgs o WHERE o.id=` + u + `.org_id AND o.status='active')`
}

// orgExportSQL: org o is open for exports: suspended for payment, or waiting for its
// deletion until that date. The reasons are listed, not excluded, so an org blocked for
// abuse and any reason added later stay closed. While a restore holds it (restore_holds.go) it is
// closed too, whatever the backup says.
func orgExportSQL(o string) string {
	return `(` + o + `.restore_hold='' AND (` + o + `.status='suspended' AND ` + o + `.status_reason='payment'
 OR ` + o + `.status='deletion_scheduled' AND ` + o + `.status_reason IN ('','payment') AND COALESCE(` + o + `.delete_after,0)>unixepoch()))`
}

// exportOnlySQL: user u of org o may hold an export-only session: every activated member
// of an org open for exports, except the holder whose own Delete everything it waits for.
func exportOnlySQL(u, o string) string {
	return `(` + orgExportSQL(o) + ` AND NOT ` + u + `.pending
 AND NOT EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=` + o + `.id AND e.holder_user_id=` + u + `.id))`
}

// orgSignInSQL: the users row u may sign in as far as its org goes, if only to export.
func orgSignInSQL(u string) string {
	return `EXISTS(SELECT 1 FROM orgs o WHERE o.id=` + u + `.org_id AND (o.status='active' OR ` + exportOnlySQL(u, "o") + `))`
}

// sessionOrgSQL: session s may still be granted access through its org. Its user's org is
// active, or the session is export-only and still allowed one; and the user's rights are
// those the session was opened under (sessionAuthoritySQL).
func sessionOrgSQL(s string) string {
	return `EXISTS(SELECT 1 FROM users ou JOIN orgs oo ON oo.id=ou.org_id WHERE ou.id=` + s + `.user_id AND ou.org_id=oo.id
 AND (oo.status='active' OR ` + s + `.export_only AND ` + exportOnlySQL("ou", "oo") + `)) AND ` + sessionAuthoritySQL(s)
}

// exportOnlyNowSQL: session s is export-only now. The stored flag holds only while its
// user's org is still not active, so a resumed org's sessions are whole again.
func exportOnlyNowSQL(s string) string {
	return `(` + s + `.export_only AND EXISTS(SELECT 1 FROM users eu JOIN orgs eo ON eo.id=eu.org_id WHERE eu.id=` + s + `.user_id AND eo.status<>'active'))`
}

// endExportCodesTx deletes the codes of an org's export-only sessions when it is active
// again. Their scope was cut for the export, and their session is now an ordinary one.
func endExportCodesTx(tx *sql.Tx, org string) error {
	_, err := tx.Exec(`DELETE FROM authorization_codes WHERE session_id IN (SELECT s.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.org_id=? AND s.export_only)`, org)
	return err
}

// exportUntilSQL is when the exports of session s's org end (Unix seconds), 0 without a date:
// a pause for payment has none.
func exportUntilSQL(s string) string {
	return `COALESCE((SELECT dorg.delete_after FROM users du JOIN orgs dorg ON dorg.id=du.org_id WHERE du.id=` + s + `.user_id AND dorg.status='deletion_scheduled'),0)`
}

// Why an org waits for its deletion, as far as the server knows it (EnrollmentStatus.EndReason).
const (
	EndReasonHolder  = "holder"  // the account holder chose Delete everything
	EndReasonTrial   = "trial"   // the trial ended without a plan (ExpireHostedOrg)
	EndReasonPayment = "payment" // the plan ended while suspended for an open payment
	EndReasonPlan    = "plan"    // a plan that was paid for has ended
)

// endReasonSQL is why the org of session s waits for its deletion; ” when it doesn't, or
// when nothing recorded says why. An expired setup that was never finished had no trial.
func endReasonSQL(s string) string {
	return `COALESCE((SELECT ` + orgEndReasonSQL("ro") + ` FROM users ru JOIN orgs ro ON ro.id=ru.org_id WHERE ru.id=` + s + `.user_id AND ro.status='deletion_scheduled'),'')`
}

// orgEndReasonSQL is endReasonSQL for org o, which waits for its deletion.
func orgEndReasonSQL(o string) string {
	return `CASE WHEN EXISTS(SELECT 1 FROM org_erasures re WHERE re.org_id=` + o + `.id) THEN '` + EndReasonHolder + `'
 WHEN ` + o + `.hosted_expiry_at IS NOT NULL THEN CASE WHEN ` + o + `.onboarding_deadline IS NULL OR ` + o + `.onboarding_completed_at IS NOT NULL THEN '` + EndReasonTrial + `' ELSE '' END
 WHEN ` + o + `.status_reason='payment' THEN '` + EndReasonPayment + `'
 WHEN ` + o + `.first_payment_completed_at IS NOT NULL THEN '` + EndReasonPlan + `' ELSE '' END`
}

// orgHolderSQL: session s is its org's account holder's, who can settle an open payment.
func orgHolderSQL(s string) string {
	return `EXISTS(SELECT 1 FROM users hu JOIN orgs ho ON ho.id=hu.org_id WHERE hu.id=` + s + `.user_id AND ho.account_holder_user_id=hu.id)`
}

// paymentPausedSQL: the org of session s is suspended, not waiting for its deletion.
func paymentPausedSQL(s string) string {
	return `EXISTS(SELECT 1 FROM users pu JOIN orgs po ON po.id=pu.org_id WHERE pu.id=` + s + `.user_id AND po.status='suspended')`
}

// exportOnlyAgeSQL enforces the 1-hour absolute cap on active export-only sessions.
func exportOnlyAgeSQL(s string) string {
	return `(NOT ` + exportOnlyNowSQL(s) + ` OR ` + s + `.created_at > ?)`
}

func migrateExportOnly(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('sessions') WHERE name='export_only'`).Scan(&n); err != nil || n == 1 {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE sessions ADD COLUMN export_only BOOLEAN NOT NULL DEFAULT FALSE`)
	return err
}

func migrateExportOnlyPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE sessions ADD COLUMN export_only BOOLEAN NOT NULL DEFAULT FALSE`)
	return err
}

// orgRefusedTx tells a session refused for its org from one refused for its user. A user
// the export-only exception admits was refused for another reason (a changed password).
func orgRefusedTx(tx *sql.Tx, userID string) (bool, error) {
	var refused bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.id=? AND u.status='active' AND o.status<>'active'
 AND NOT `+exportOnlySQL("u", "o")+`)`, userID).Scan(&refused)
	return refused, err
}

// ExportOnlySessionEnd is when an export-only session ends at the latest: with itself, an
// hour after it began, or with its org's deletion date.
func (s *Store) ExportOnlySessionEnd(sessionID string) (time.Time, error) {
	var end, created time.Time
	var until int64
	if err := s.rdb.QueryRow(`SELECT expires_at,created_at,`+exportUntilSQL("sessions")+` FROM sessions WHERE id=?`, sessionID).Scan(&end, &created, &until); err != nil {
		return time.Time{}, err
	}
	if at := created.Add(ExportOnlySessionTTL); at.Before(end) {
		end = at
	}
	if at := time.Unix(until, 0).UTC(); until > 0 && at.Before(end) {
		end = at
	}
	return end, nil
}

// SessionExportOnly reports whether the session is export-only now.
func (s *Store) SessionExportOnly(sessionID string) (bool, error) {
	var on bool
	err := s.rdb.QueryRow(`SELECT `+exportOnlyNowSQL("sessions")+` FROM sessions WHERE id=?`, sessionID).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return on, err
}
