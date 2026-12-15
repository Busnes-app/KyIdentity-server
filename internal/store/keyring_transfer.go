package store

import (
	"database/sql"
	"errors"
	"time"
)

// KYT3 transfer states (docs/KEYRING.md). Each move is one conditional UPDATE on the
// current state, so the first writer wins and every later write, including one on a
// claimed (deleted) transfer, is a conflict. Reads of a missing transfer are sql.ErrNoRows.
const (
	keyringTransferLive  = `state IN ('pending','nonce_set','revealed','approved')`
	keyringTransferWiped = `recipient_key='',request_commit='',approver_nonce='',requester_nonce='',sealed=''`
	// The approver device is the caller's device wrapper, found by its capability hash.
	keyringCallerDevice = `(SELECT w.id FROM keyring_wrappers w WHERE w.org_id=keyring_transfers.org_id
 AND w.user_id=keyring_transfers.user_id AND w.kind='device' AND w.device_hash=?)`
)

// KeyringPendingTransfer is a pending request as a trusted device lists it. The only
// context is the requesting session's sign-in time; sessions store no agent or address.
type KeyringPendingTransfer struct {
	ID           string `json:"id"`
	RecipientKey string `json:"recipient_key"`
	Commit       string `json:"commit"`
	SignedIn     int64  `json:"signed_in_at"`
	ExpiresAt    int64  `json:"expires_at"`
}

// KeyringTransferStatus is what the requesting session reads: the state and, once
// set, the approver's nonce. Ended transfers carry only their state.
type KeyringTransferStatus struct {
	State         string `json:"state"`
	ApproverNonce string `json:"n_a,omitempty"`
}

// expireKeyringTransfersTx ends this account's live transfers past their expiry,
// wiping any packet, before an operation reads or moves one.
func (o *OrgStore) expireKeyringTransfersTx(tx *sql.Tx, user string, now time.Time) error {
	_, err := tx.Exec(`UPDATE keyring_transfers SET state='expired',`+keyringTransferWiped+`
 WHERE org_id=? AND user_id=? AND `+keyringTransferLive+` AND expires_at<=?`, o.org, user, now.Unix())
	return err
}

func (o *OrgStore) keyringTransferTx(p KeyringSession, grant *KeyringGrant, audit *AuditEvent, run func(*sql.Tx, time.Time) error) error {
	return o.keyringTx(p, grant, audit, func(tx *sql.Tx, now time.Time) error {
		if err := o.expireKeyringTransfersTx(tx, p.UserID, now); err != nil {
			return err
		}
		return run(tx, now)
	})
}

// keyringDeviceTx refuses a caller without a live device capability for this account.
func (o *OrgStore) keyringDeviceTx(tx *sql.Tx, user, deviceHash string) error {
	var trusted bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM keyring_wrappers WHERE org_id=? AND user_id=? AND kind='device' AND device_hash=? AND device_hash<>'')`,
		o.org, user, deviceHash).Scan(&trusted); err != nil {
		return err
	}
	if !trusted {
		return ErrKeyringDenied
	}
	return nil
}

func (o *OrgStore) RequestKeyringTransfer(p KeyringSession, ring, id string, request KeyringTransferRequest, audit *AuditEvent) (int64, error) {
	var expiry int64
	err := o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, now time.Time) error {
		if err := o.keyringVersionTx(tx, p.UserID, ring); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM keyring_transfer_ledger WHERE org_id=? AND user_id=? AND created_at<=?`,
			o.org, p.UserID, now.Add(-time.Hour).Unix()); err != nil {
			return err
		}
		var created, live int
		if err := tx.QueryRow(`SELECT (SELECT count(*) FROM keyring_transfer_ledger WHERE org_id=? AND user_id=?),
 (SELECT count(*) FROM keyring_transfers WHERE org_id=? AND user_id=? AND `+keyringTransferLive+`)`,
			o.org, p.UserID, o.org, p.UserID).Scan(&created, &live); err != nil {
			return err
		}
		if created >= maxKeyringTransfersPerHour {
			return ErrKeyringLimited
		}
		if live >= maxKeyringTransfers {
			return ErrKeyringConflict
		}
		expiry = now.Add(keyringTransferTTL).Unix()
		// The live-session index refuses a second live request from this session.
		res, err := tx.Exec(`INSERT INTO keyring_transfers(org_id,user_id,id,request_session,expires_at,state,recipient_key,request_commit)
 VALUES(?,?,?,?,?,'pending',?,?) ON CONFLICT DO NOTHING`, o.org, p.UserID, id, p.SessionID, expiry, request.RecipientKey, request.Commit)
		if err := keyringAffected(res, err, ErrKeyringConflict); err != nil {
			return err
		}
		res, err = tx.Exec(`INSERT INTO keyring_transfer_ledger(org_id,user_id,id,created_at) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`,
			o.org, p.UserID, id, now.Unix())
		return keyringAffected(res, err, ErrKeyringConflict)
	})
	return expiry, err
}

// KeyringTransfers lists pending requests from the account's other sessions. Only a
// trusted device may list.
func (o *OrgStore) KeyringTransfers(p KeyringSession, deviceHash string) ([]KeyringPendingTransfer, error) {
	out := []KeyringPendingTransfer{}
	err := o.keyringTransferTx(p, nil, nil, func(tx *sql.Tx, now time.Time) error {
		if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT t.id,t.recipient_key,t.request_commit,t.expires_at,s.created_at
 FROM keyring_transfers t JOIN sessions s ON s.id=t.request_session AND s.user_id=t.user_id
 WHERE t.org_id=? AND t.user_id=? AND t.state='pending' AND t.request_session<>? AND t.expires_at>?
 ORDER BY t.expires_at,t.id`, o.org, p.UserID, p.SessionID, now.Unix())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t KeyringPendingTransfer
			var signedIn time.Time
			if err := rows.Scan(&t.ID, &t.RecipientKey, &t.Commit, &t.ExpiresAt, &signedIn); err != nil {
				return err
			}
			t.SignedIn = signedIn.Unix()
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// KeyringTransferStatus is the requesting session's view of its own transfer.
func (o *OrgStore) KeyringTransferStatus(p KeyringSession, id string) (KeyringTransferStatus, error) {
	var out KeyringTransferStatus
	err := o.keyringTransferTx(p, nil, nil, func(tx *sql.Tx, _ time.Time) error {
		return tx.QueryRow(`SELECT state,approver_nonce FROM keyring_transfers WHERE org_id=? AND user_id=? AND id=? AND request_session=?`,
			o.org, p.UserID, id, p.SessionID).Scan(&out.State, &out.ApproverNonce)
	})
	return out, err
}

// SetKeyringTransferNonce stores the approver's nonce once, from another session's
// trusted device, and binds the transfer to that session and device.
func (o *OrgStore) SetKeyringTransferNonce(p KeyringSession, id, deviceHash, nonce string, audit *AuditEvent) error {
	return o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, _ time.Time) error {
		if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE keyring_transfers SET state='nonce_set',approver_session=?,approver_device=`+keyringCallerDevice+`,approver_nonce=?
 WHERE org_id=? AND user_id=? AND id=? AND state='pending' AND request_session<>?`,
			p.SessionID, deviceHash, nonce, o.org, p.UserID, id, p.SessionID)
		return keyringAffected(res, err, ErrKeyringConflict)
	})
}

// RevealKeyringTransfer stores the requester's nonce once, after the approver's.
func (o *OrgStore) RevealKeyringTransfer(p KeyringSession, id, nonce string, audit *AuditEvent) error {
	return o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, _ time.Time) error {
		res, err := tx.Exec(`UPDATE keyring_transfers SET state='revealed',requester_nonce=?
 WHERE org_id=? AND user_id=? AND id=? AND state='nonce_set' AND request_session=?`, nonce, o.org, p.UserID, id, p.SessionID)
		return keyringAffected(res, err, ErrKeyringConflict)
	})
}

const keyringBoundApprover = ` AND approver_session=? AND approver_device=` + keyringCallerDevice

// KeyringTransferReveal gives the bound approver the requester's nonce. Before the
// reveal it is a conflict (keep waiting); an ended or unbound transfer is missing.
func (o *OrgStore) KeyringTransferReveal(p KeyringSession, id, deviceHash string) (string, error) {
	var state, nonce string
	err := o.keyringTransferTx(p, nil, nil, func(tx *sql.Tx, _ time.Time) error {
		if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT state,requester_nonce FROM keyring_transfers WHERE org_id=? AND user_id=? AND id=?`+keyringBoundApprover,
			o.org, p.UserID, id, p.SessionID, deviceHash).Scan(&state, &nonce)
	})
	switch {
	case err != nil:
		return "", err
	case state == "nonce_set":
		return "", ErrKeyringConflict
	case state != "revealed":
		return "", sql.ErrNoRows
	}
	return nonce, nil
}

// ApproveKeyringTransfer stores the sealed packet from the bound approver, after the
// reveal, with a step-up grant.
func (o *OrgStore) ApproveKeyringTransfer(p KeyringSession, id, deviceHash, sealed string, grant KeyringGrant, audit *AuditEvent) error {
	return o.keyringTransferTx(p, &grant, audit, func(tx *sql.Tx, _ time.Time) error {
		if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE keyring_transfers SET state='approved',sealed=?
 WHERE org_id=? AND user_id=? AND id=? AND state='revealed'`+keyringBoundApprover,
			sealed, o.org, p.UserID, id, p.SessionID, deviceHash)
		return keyringAffected(res, err, ErrKeyringConflict)
	})
}

// ClaimKeyringTransfer returns the approved packet to the requesting session exactly
// once and deletes the transfer.
func (o *OrgStore) ClaimKeyringTransfer(p KeyringSession, id string, audit *AuditEvent) (string, error) {
	var sealed string
	err := o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, now time.Time) error {
		err := tx.QueryRow(`DELETE FROM keyring_transfers WHERE org_id=? AND user_id=? AND id=?
 AND request_session=? AND state='approved' AND expires_at>? RETURNING sealed`,
			o.org, p.UserID, id, p.SessionID, now.Unix()).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrKeyringConflict
		}
		return err
	})
	return sealed, err
}

// EndKeyringTransfer is DELETE: the requesting session cancels; any other session
// denies with a trusted device, before a nonce from any trusted device and after it
// only from the bound approver. Neither ends an approved transfer.
func (o *OrgStore) EndKeyringTransfer(p KeyringSession, id, deviceHash string, audit *AuditEvent) (string, error) {
	var ended string
	err := o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, _ time.Time) error {
		var requester string
		err := tx.QueryRow(`SELECT request_session FROM keyring_transfers WHERE org_id=? AND user_id=? AND id=?`,
			o.org, p.UserID, id).Scan(&requester)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrKeyringConflict
		} else if err != nil {
			return err
		}
		var res sql.Result
		if requester == p.SessionID {
			ended = "cancelled"
			res, err = tx.Exec(`UPDATE keyring_transfers SET state='cancelled',`+keyringTransferWiped+`
 WHERE org_id=? AND user_id=? AND id=? AND request_session=? AND state IN ('pending','nonce_set','revealed')`,
				o.org, p.UserID, id, p.SessionID)
		} else {
			if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
				return err
			}
			ended = "denied"
			res, err = tx.Exec(`UPDATE keyring_transfers SET state='denied',`+keyringTransferWiped+`
 WHERE org_id=? AND user_id=? AND id=? AND request_session<>? AND (state='pending'
 OR (state IN ('nonce_set','revealed')`+keyringBoundApprover+`))`,
				o.org, p.UserID, id, p.SessionID, p.SessionID, deviceHash)
		}
		if err := keyringAffected(res, err, ErrKeyringConflict); err != nil {
			return err
		}
		if audit != nil {
			audit.Action = "keyring.transfer_" + ended
		}
		return nil
	})
	return ended, err
}

// DeleteExpiredKeyringTransfers removes transfers and tombstones at their expiry and
// creation-ledger rows older than an hour.
func (s *Store) DeleteExpiredKeyringTransfers() error {
	now := time.Now()
	if _, err := s.db.Exec(`DELETE FROM keyring_transfers WHERE expires_at<=?`, now.Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM keyring_transfer_ledger WHERE created_at<=?`, now.Add(-time.Hour).Unix())
	return err
}
