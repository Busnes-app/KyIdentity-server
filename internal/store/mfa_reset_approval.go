package store

import (
	"database/sql"
	"errors"
	"time"
)

// ErrApproverNotEligible is an approval by an administrator without a passkey of their own
// that is old enough (owner rule, 29 Nov 2026; see ApproveMFAReset).
var ErrApproverNotEligible = errors.New("store: the approver has no eligible passkey")

var ErrRequesterNotEligible = errors.New("store: the requester has no eligible passkey")

// ApproverMinAge is how long an approver must have been an administrator and held the
// passkey that qualifies them.
const ApproverMinAge = 72 * time.Hour

const resetParticipantEligibleSQL = `SELECT EXISTS(SELECT 1 FROM users u JOIN webauthn_credentials c ON c.user_id=u.id
 JOIN orgs o ON o.id=u.org_id
 WHERE u.id=? AND o.kind='staff' AND o.status='active' AND u.role='admin' AND u.status='active'
 AND (u.ends_at IS NULL OR u.ends_at>?) AND u.admin_since<=?
 AND c.self_enrolled AND c.signed_in_at IS NOT NULL AND c.created_at<=?)`

func checkResetParticipant(tx *sql.Tx, id string, now time.Time, refusal error) error {
	cutoff := now.Add(-ApproverMinAge)
	var ok bool
	if err := tx.QueryRow(resetParticipantEligibleSQL, id, now.Unix(), cutoff, cutoff).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return refusal
	}
	return nil
}

// MFAResetApprovalTTL is how long a staff request to reset a customer's MFA waits for a
// second staff administrator (D14: two-person approval).
const MFAResetApprovalTTL = 24 * time.Hour

// ErrSecondApprover is an MFA reset of a customer that no other staff administrator has
// requested yet.
var ErrSecondApprover = errors.New("store: a second staff administrator must approve")

// migrateMFAResetRequests is schema version 23: pending requests, when each account became
// an administrator (existing ones count from now), and which passkeys qualify an approver.
func migrateMFAResetRequests(tx *sql.Tx) error {
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS mfa_reset_requests (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 requested_by TEXT NOT NULL, created_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	// Each column on its own, so a file that already has some still gets the rest.
	for _, c := range [][3]string{
		{"users", "admin_since", "DATETIME"},
		{"webauthn_credentials", "self_enrolled", "BOOLEAN NOT NULL DEFAULT FALSE"},
		{"webauthn_credentials", "signed_in_at", "TIMESTAMP"},
	} {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n == 1 {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
		if c[1] == "admin_since" {
			if _, err := tx.Exec(`UPDATE users SET admin_since=? WHERE role='admin'`, time.Now().UTC()); err != nil {
				return err
			}
		}
	}
	return nil
}

func migrateMFAResetRequestsPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS mfa_reset_requests (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 requested_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL);
ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_since TIMESTAMPTZ;
ALTER TABLE webauthn_credentials ADD COLUMN IF NOT EXISTS self_enrolled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE webauthn_credentials ADD COLUMN IF NOT EXISTS signed_in_at TIMESTAMPTZ;`)
	if err == nil {
		_, err = tx.Exec(`UPDATE users SET admin_since=? WHERE role='admin' AND admin_since IS NULL`, time.Now().UTC())
	}
	return err
}

// adminSince is the admin_since a new account with role starts with.
func adminSince(role string, now time.Time) any {
	if role == "admin" {
		return now
	}
	return nil
}

// ErrOnlyPasskey refuses to reset the factors of a hosted account without a password: its
// passkey is all it signs in with.
var ErrOnlyPasskey = errors.New("store: the account signs in only with its passkey")

func refuseOnlyPasskeyTx(tx *sql.Tx, userID string) error {
	var only bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u WHERE u.id=? AND u.hosted_passkey AND u.password_hash=''
 AND NOT EXISTS(SELECT 1 FROM opaque_records o WHERE o.org_id=u.org_id AND o.user_id=u.id)
 AND EXISTS(SELECT 1 FROM webauthn_credentials c WHERE c.user_id=u.id))`, userID).Scan(&only)
	if err == nil && only {
		err = ErrOnlyPasskey
	}
	return err
}

// RequestMFAReset records staffID's request to reset userID's MFA, replacing one that has
// expired; a live request stands. It reports who holds the live request.
func (o *OrgStore) RequestMFAReset(userID, staffID string, audit *AuditEvent) (string, error) {
	var holder string
	err := o.auditedTx(audit, func(tx *sql.Tx) error {
		if err := requireOrgUserTx(tx, o.org, userID); err != nil {
			return err
		}
		if err := requireUndeletedTx(tx, o.org, userID); err != nil {
			return err
		}
		if err := refuseOnlyPasskeyTx(tx, userID); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := checkResetParticipant(tx, staffID, now, ErrRequesterNotEligible); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO mfa_reset_requests(user_id, requested_by, created_at) VALUES(?,?,?)
 ON CONFLICT(user_id) DO UPDATE SET requested_by=excluded.requested_by, created_at=excluded.created_at
 WHERE mfa_reset_requests.created_at<=?`, userID, staffID, now, now.Add(-MFAResetApprovalTTL)); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT requested_by FROM mfa_reset_requests WHERE user_id=?`, userID).Scan(&holder)
	})
	return holder, err
}

// PendingMFAReset is the staff administrator whose request to reset userID's MFA is live,
// or "".
func (o *OrgStore) PendingMFAReset(userID string) (string, error) {
	var holder string
	err := o.s.db.QueryRow(`SELECT r.requested_by FROM mfa_reset_requests r JOIN users u ON u.id=r.user_id
 WHERE r.user_id=? AND u.org_id=? AND r.created_at>?`, userID, o.org, time.Now().UTC().Add(-MFAResetApprovalTTL)).Scan(&holder)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return holder, err
}

// ApproveMFAReset resets userID's MFA as ResetUserMFA does, in the transaction that
// spends requester's live request; approverID must be someone else. Without that request
// it is ErrSecondApprover and changes nothing. Both participants must have been staff
// administrators for ApproverMinAge and hold a passkey as old that they enrolled themselves
// and have signed in with. Every approval is mailed to all staff administrators.
func (o *OrgStore) ApproveMFAReset(userID, requester, approverID string, audit *AuditEvent) error {
	if requester == "" || requester == approverID {
		return ErrSecondApprover
	}
	return o.resetUserMFA(userID, audit, func(tx *sql.Tx, now time.Time) error {
		res, err := tx.Exec(`DELETE FROM mfa_reset_requests WHERE user_id=? AND requested_by=? AND created_at>?`,
			userID, requester, now.Add(-MFAResetApprovalTTL))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrSecondApprover
		}
		if err := checkResetParticipant(tx, requester, now, ErrRequesterNotEligible); err != nil {
			return err
		}
		return checkResetParticipant(tx, approverID, now, ErrApproverNotEligible)
	})
}
