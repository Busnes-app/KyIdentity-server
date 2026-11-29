package store

import (
	"database/sql"
	"errors"
	"time"
)

// ErrApproverNotIndependent is an approval by an account that shares a controller with the
// requester through account management (one controls the other, or a third both).
var ErrApproverNotIndependent = errors.New("store: the approver is not independent of the requester")

// controlActions are the audited changes that hand their actor control of the target
// account: creating it, changing it (role, password, email), recovering it, delegating.
const controlActions = `'admin.user_created','admin.user_updated','admin.user_mfa_reset','admin.account_link_issued','admin.delegations_updated','admin.user_mailbox_address_changed'`

// sharedControlSQL reports whether accounts ? and ? have a controller in common: each
// account with every account that holds it through a chain of controlActions rows. One
// controls the other, or a third controls both: either way one person may hold both.
const sharedControlSQL = `WITH RECURSIVE
 a(id) AS (SELECT ? UNION SELECT e.actor_id FROM audit_events e JOIN a ON e.target_id=a.id
  WHERE e.action IN (` + controlActions + `) AND e.outcome='success' AND e.actor_id<>''),
 b(id) AS (SELECT ? UNION SELECT e.actor_id FROM audit_events e JOIN b ON e.target_id=b.id
  WHERE e.action IN (` + controlActions + `) AND e.outcome='success' AND e.actor_id<>'')
 SELECT EXISTS(SELECT 1 FROM a JOIN b ON a.id=b.id)`

// MFAResetApprovalTTL is how long a staff request to reset a customer's MFA waits for a
// second staff administrator (D14: two-person approval).
const MFAResetApprovalTTL = 24 * time.Hour

// ErrSecondApprover is an MFA reset of a customer that no other staff administrator has
// requested yet.
var ErrSecondApprover = errors.New("store: a second staff administrator must approve")

func migrateMFAResetRequests(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS mfa_reset_requests (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 requested_by TEXT NOT NULL, created_at DATETIME NOT NULL)`)
	return err
}

func migrateMFAResetRequestsPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE mfa_reset_requests (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 requested_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL)`)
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
		now := time.Now().UTC()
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
// it is ErrSecondApprover and changes nothing.
func (o *OrgStore) ApproveMFAReset(userID, requester, approverID string, audit *AuditEvent) error {
	if requester == "" || requester == approverID {
		return ErrSecondApprover
	}
	return o.resetUserMFA(userID, audit, func(tx *sql.Tx, now time.Time) error {
		// Two accounts are not two people when one administrator may hold both: neither may
		// control the other, nor any account control both, through a chain of created,
		// changed, recovered or delegated accounts (audit trail, every org).
		var shared bool
		if err := tx.QueryRow(sharedControlSQL, requester, approverID).Scan(&shared); err != nil {
			return err
		}
		if shared {
			return ErrApproverNotIndependent
		}
		res, err := tx.Exec(`DELETE FROM mfa_reset_requests WHERE user_id=? AND requested_by=? AND created_at>?`,
			userID, requester, now.Add(-MFAResetApprovalTTL))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrSecondApprover
		}
		return nil
	})
}
