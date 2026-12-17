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
	keyringTransferWiped = `recipient_key='',request_commit='',approver_nonce='',approver_key='',requester_nonce='',sealed='',packet_signature=''`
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
// set, the approver's nonce and packet-signing key. Ended transfers carry only their state.
type KeyringTransferStatus struct {
	State         string `json:"state"`
	ApproverNonce string `json:"n_a,omitempty"`
	ApproverKey   string `json:"vk_a,omitempty"`
}

// KeyringTransferPacket is the approved root key, sealed to the requester, and the
// approver's signature over it under the key the requester pinned with n_A.
type KeyringTransferPacket struct {
	Sealed    string
	Signature string
}

// expireKeyringTransfersTx ends this account's live transfers past their expiry, one
// conditional move each, wiping any packet and auditing it as the system.
func expireKeyringTransfersTx(tx *sql.Tx, org, user string, now time.Time) error {
	rows, err := tx.Query(`SELECT id,state FROM keyring_transfers WHERE org_id=? AND user_id=? AND `+keyringTransferLive+` AND expires_at<=?`,
		org, user, now.Unix())
	due, err := scanIDPairs(rows, err)
	if err != nil {
		return err
	}
	for _, t := range due {
		res, err := tx.Exec(`UPDATE keyring_transfers SET state='expired',`+keyringTransferWiped+`
 WHERE org_id=? AND user_id=? AND id=? AND state=?`, org, user, t.a, t.b)
		if err := keyringAffected(res, err, ErrKeyringConflict); err != nil {
			return err
		}
		if err := orgAuditTx(tx, org, &AuditEvent{ActorID: "expiry", Action: "keyring.transfer_expired", TargetID: t.a, TargetType: "keyring"},
			map[string]any{"user_id": user, "state": t.b}, now); err != nil {
			return err
		}
	}
	return nil
}

// expireKeyringTransfers commits an account's due expiries on their own, so an
// operation that then fails cannot roll them back.
func (s *Store) expireKeyringTransfers(org, user string, now time.Time) error {
	var due bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM keyring_transfers WHERE org_id=? AND user_id=? AND `+keyringTransferLive+` AND expires_at<=?)`,
		org, user, now.Unix()).Scan(&due); err != nil || !due {
		return err
	}
	return s.auditedTxInOrg("", org, nil, func(tx *sql.Tx) error {
		return expireKeyringTransfersTx(tx, org, user, now)
	})
}

// keyringTransferTx runs a transfer operation after its account's due expiries. The
// operation expires again inside its own transaction, for a transfer due in between.
func (o *OrgStore) keyringTransferTx(p KeyringSession, grant *KeyringGrant, audit *AuditEvent, run func(*sql.Tx, time.Time) error) error {
	if err := o.s.expireKeyringTransfers(o.org, p.UserID, time.Now().UTC()); err != nil {
		return err
	}
	return o.keyringTx(p, grant, audit, func(tx *sql.Tx, now time.Time) error {
		if err := expireKeyringTransfersTx(tx, o.org, p.UserID, now); err != nil {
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
		return tx.QueryRow(`SELECT state,approver_nonce,approver_key FROM keyring_transfers WHERE org_id=? AND user_id=? AND id=? AND request_session=?`,
			o.org, p.UserID, id, p.SessionID).Scan(&out.State, &out.ApproverNonce, &out.ApproverKey)
	})
	return out, err
}

// SetKeyringTransferNonce stores the approver's nonce and packet-signing key once,
// from another session's trusted device, and binds the transfer to that session and device.
func (o *OrgStore) SetKeyringTransferNonce(p KeyringSession, id, deviceHash, nonce, key string, audit *AuditEvent) error {
	return o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, _ time.Time) error {
		if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE keyring_transfers SET state='nonce_set',approver_session=?,approver_device=`+keyringCallerDevice+`,approver_nonce=?,approver_key=?
 WHERE org_id=? AND user_id=? AND id=? AND state='pending' AND request_session<>?`,
			p.SessionID, deviceHash, nonce, key, o.org, p.UserID, id, p.SessionID)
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

// ApproveKeyringTransfer stores the sealed packet and its signature from the bound
// approver, after the reveal, with a step-up grant.
func (o *OrgStore) ApproveKeyringTransfer(p KeyringSession, id, deviceHash string, packet KeyringTransferPacket, grant KeyringGrant, audit *AuditEvent) error {
	return o.keyringTransferTx(p, &grant, audit, func(tx *sql.Tx, _ time.Time) error {
		if err := o.keyringDeviceTx(tx, p.UserID, deviceHash); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE keyring_transfers SET state='approved',sealed=?,packet_signature=?
 WHERE org_id=? AND user_id=? AND id=? AND state='revealed'`+keyringBoundApprover,
			packet.Sealed, packet.Signature, o.org, p.UserID, id, p.SessionID, deviceHash)
		return keyringAffected(res, err, ErrKeyringConflict)
	})
}

// ClaimKeyringTransfer returns the approved packet to the requesting session exactly
// once and deletes the transfer.
func (o *OrgStore) ClaimKeyringTransfer(p KeyringSession, id string, audit *AuditEvent) (KeyringTransferPacket, error) {
	var packet KeyringTransferPacket
	err := o.keyringTransferTx(p, nil, audit, func(tx *sql.Tx, now time.Time) error {
		err := tx.QueryRow(`DELETE FROM keyring_transfers WHERE org_id=? AND user_id=? AND id=?
 AND request_session=? AND state='approved' AND expires_at>? RETURNING sealed,packet_signature`,
			o.org, p.UserID, id, p.SessionID, now.Unix()).Scan(&packet.Sealed, &packet.Signature)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrKeyringConflict
		}
		return err
	})
	return packet, err
}

// EndKeyringTransfer is DELETE: the requesting session cancels, including once
// approved, so a new browser that fails before claiming can start again at once; any
// other session denies with a trusted device, before a nonce from any trusted device
// and after it only from the bound approver, never once approved.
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
 WHERE org_id=? AND user_id=? AND id=? AND request_session=? AND `+keyringTransferLive,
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

// DeleteExpiredKeyringTransfers expires every live transfer past its expiry, each
// account in its own audited transaction, then sweeps tombstones past their original
// expiry and creation-ledger rows older than an hour. It never deletes a live transfer.
func (s *Store) DeleteExpiredKeyringTransfers() error {
	now := time.Now().UTC()
	rows, err := s.rdb.Query(`SELECT DISTINCT org_id,user_id FROM keyring_transfers WHERE `+keyringTransferLive+` AND expires_at<=?`, now.Unix())
	pairs, err := scanIDPairs(rows, err)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range pairs {
		errs = append(errs, s.expireKeyringTransfers(p.a, p.b, now))
	}
	if err := s.deleteExpiredBatched(
		`DELETE FROM keyring_transfers WHERE state IN ('denied','cancelled','expired') AND expires_at<=?`,
		`DELETE FROM keyring_transfers WHERE ctid IN (SELECT ctid FROM keyring_transfers WHERE state IN ('denied','cancelled','expired') AND expires_at<=? LIMIT 1000)`,
		now.Unix()); err != nil {
		errs = append(errs, err)
	}
	err = s.deleteExpiredBatched(
		`DELETE FROM keyring_transfer_ledger WHERE created_at<=?`,
		`DELETE FROM keyring_transfer_ledger WHERE ctid IN (SELECT ctid FROM keyring_transfer_ledger WHERE created_at<=? LIMIT 1000)`,
		now.Add(-time.Hour).Unix())
	return errors.Join(append(errs, err)...)
}
