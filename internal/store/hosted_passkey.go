package store

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

const hostedPasskeyGrant = "hosted_passkey_grant"

func migrateHostedPasskey(tx *sql.Tx) error {
	if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN hosted_passkey BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN hosted_passkey_activated_at BIGINT`); err != nil {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN hosted_expiry_at BIGINT`)
	return err
}

func validPasskeyGrant(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}

func stageHostedPasskey(tx *sql.Tx, userID, grantHash string, now time.Time) error {
	if _, err := tx.Exec(`UPDATE users SET hosted_passkey=TRUE WHERE id=?`, userID); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO webauthn_challenges (id,user_id,challenge,purpose,expires_at,created_at)
 VALUES (?,?,?,?,?,?)`, uuid.NewString(), userID, grantHash, hostedPasskeyGrant, now.Add(30*time.Minute), now)
	return err
}

const hostedPendingHolder = `hosted_passkey AND pending AND role='user' AND NOT locally_disabled AND source_connector_id IS NULL
 AND EXISTS (SELECT 1 FROM orgs o WHERE o.id=users.org_id AND o.status='active' AND o.account_holder_user_id=users.id)`

// HostedPasskeyHolder resolves the single-purpose grant minted for the signup browser.
func (s *Store) HostedPasskeyHolder(grant string) (*User, error) {
	if !validPasskeyGrant(grant) {
		return nil, nil
	}
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE `+hostedPendingHolder+`
 AND id=(SELECT user_id FROM webauthn_challenges WHERE challenge=? AND purpose=? AND used_at IS NULL AND expires_at>?)`,
		crypto.HashSHA256(grant), hostedPasskeyGrant, time.Now().UTC()))
}

// ActivateHostedPasskey spends the signup grant and activates the same account as the
// credential in one write. The caller must have verified and consumed the ceremony challenge.
func (s *Store) ActivateHostedPasskey(grant string, c *WebAuthnCredential, audit *AuditEvent) error {
	if !validPasskeyGrant(grant) {
		return ErrNotFound
	}
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		res, err := tx.Exec(`UPDATE webauthn_challenges SET used_at=? WHERE challenge=? AND purpose=? AND user_id=? AND used_at IS NULL AND expires_at>?`,
			now, crypto.HashSHA256(grant), hostedPasskeyGrant, c.UserID, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		res, err = tx.Exec(`UPDATE users SET pending=FALSE,status='active',updated_at=?,hosted_passkey_activated_at=? WHERE id=? AND `+hostedPendingHolder, now, now.Unix(), c.UserID)
		if errors.Is(staffOrgError(err), ErrSeatLimit) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		if _, err := tx.Exec(`INSERT INTO webauthn_credentials
 (id,user_id,credential_id,public_key_spki,sign_count,name,backup_eligible,backup_state,created_at,self_enrolled)
 VALUES (?,?,?,?,?,?,?,?,?,TRUE)`, c.ID, c.UserID, c.CredentialID, c.PublicKeySPKI, c.SignCount, c.Name, c.BackupEligible, c.BackupState, now); err != nil {
			return err
		}
		if err := reconcileProvisioningTx(tx, now); err != nil {
			return err
		}
		u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id=?`, c.UserID))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE orgs SET revision=`+nextOrgRevisionSQL+` WHERE id=?`, u.orgID); err != nil {
			return err
		}
		return queuePlatformEventTx(tx, u.orgID, "org.holder_activated", u.ID, "", now)
	})
}

const hostedPasskeyLoginUser = `hosted_passkey AND status='active' AND NOT pending AND NOT password_change_required AND password_hash='' AND role='user'`

// HostedPasskeyUser is the pre-session lookup for passwordless sign-in.
func (s *Store) HostedPasskeyUser(address string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE username=? AND `+hostedPasskeyLoginUser, address))
}

// ExpireHostedOrg schedules a hosted account for deletion at the caller's absolute
// deadline. An activation between the caller's read and this write invalidates the
// request, so the cleanup of abandoned signups cannot erase a newly activated account.
func (p *PlatformStore) ExpireHostedOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, revision int64, activatedAt *int64, deleteAfter int64) (*PlatformOrg, error) {
	if deleteAfter <= 0 || deleteAfter > now.Add(90*24*time.Hour).Unix() {
		return nil, InputError("invalid delete_after")
	}
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	if o.Status != "active" || o.AccountHolderUserID == "" {
		return nil, ErrOrgState
	}
	var hosted bool
	if err := tx.QueryRow(`SELECT hosted_passkey FROM users WHERE id=?`, o.AccountHolderUserID).Scan(&hosted); err != nil {
		return nil, err
	}
	switch {
	case !hosted:
		return nil, ErrOrgState
	case activatedAt == nil && o.HostedHolderActivatedAt == nil:
		var grantLive bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM webauthn_challenges WHERE user_id=? AND purpose=? AND used_at IS NULL AND expires_at>?)`,
			o.AccountHolderUserID, hostedPasskeyGrant, now).Scan(&grantLive); err != nil {
			return nil, err
		}
		if grantLive {
			return nil, ErrOrgState
		}
	case activatedAt == nil || o.HostedHolderActivatedAt == nil || *activatedAt != *o.HostedHolderActivatedAt:
		return nil, ErrOrgState
	case deleteAfter <= *activatedAt:
		return nil, InputError("delete_after must follow activation")
	}
	o, err = p.setOrgStatusTx(tx, now, c, o, "deletion_scheduled", "", &deleteAfter, "org.hosted_expired", revision)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(`UPDATE orgs SET hosted_expiry_at=? WHERE id=?`, deleteAfter, id)
	return o, err
}

// ResumeHostedOrg can finish a conversion already accepted by the provisioning caller
// across the deletion deadline. The exact previous deadline binds it to that expiry.
func (p *PlatformStore) ResumeHostedOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, revision, deadline int64) (*PlatformOrg, error) {
	var expiry sql.NullInt64
	var generation string
	if err := tx.QueryRow(`SELECT hosted_expiry_at,
 COALESCE((SELECT value FROM system_settings WHERE key=?),'') FROM orgs WHERE id=?`, RestoreGenerationSetting, id).Scan(&expiry, &generation); err != nil {
		return nil, err
	}
	if generation != "" {
		return nil, ErrRestoreReconciliation
	}
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	if o.Status == "active" {
		return o, nil
	}
	if !expiry.Valid || expiry.Int64 != deadline || o.Status != "deletion_scheduled" || o.StatusReason != "" || o.HostedHolderActivatedAt == nil ||
		o.DeleteAfter == nil || *o.DeleteAfter != deadline {
		return nil, ErrOrgState
	}
	return p.setOrgStatusTx(tx, now, c, o, "active", "", nil, "org.resumed", revision)
}
