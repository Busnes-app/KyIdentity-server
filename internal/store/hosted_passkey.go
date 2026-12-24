package store

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

const (
	hostedPasskeyGrant   = "hosted_passkey_grant"
	hostedExpiryMinGrace = 7 * 24 * time.Hour
	hostedExpiryMaxGrace = 90 * 24 * time.Hour
)

var hostedPasskeyColumns = []struct{ table, column, kind string }{
	{"users", "hosted_passkey", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"users", "hosted_passkey_activated_at", "BIGINT"},
	{"orgs", "hosted_expiry_at", "BIGINT"},
}

func migrateHostedPasskey(tx *sql.Tx) error {
	for _, c := range hostedPasskeyColumns {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name=?)`, c.table, c.column).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.kind); err != nil {
				return err
			}
		}
	}
	return nil
}

func migrateHostedPasskeyPostgres(tx *sql.Tx) error {
	for _, c := range hostedPasskeyColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN IF NOT EXISTS ` + c.column + ` ` + c.kind); err != nil {
			return err
		}
	}
	return nil
}

func validPasskeyGrant(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}

func stageHostedPasskey(tx *sql.Tx, orgID, userID, grantHash string, now time.Time) error {
	if _, err := tx.Exec(`UPDATE users SET hosted_passkey=TRUE WHERE org_id=? AND id=?`, orgID, userID); err != nil {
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
func (o *OrgStore) ActivateHostedPasskey(grant string, c *WebAuthnCredential, audit *AuditEvent) error {
	if !validPasskeyGrant(grant) {
		return ErrNotFound
	}
	return o.s.auditedTx(audit, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		res, err := tx.Exec(`UPDATE webauthn_challenges SET used_at=? WHERE challenge=? AND purpose=? AND user_id=? AND used_at IS NULL AND expires_at>?`,
			now, crypto.HashSHA256(grant), hostedPasskeyGrant, c.UserID, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		res, err = tx.Exec(`UPDATE users SET pending=FALSE,status='active',updated_at=?,hosted_passkey_activated_at=? WHERE org_id=? AND id=? AND `+hostedPendingHolder, now, now.Unix(), o.org, c.UserID)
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
		if _, err := tx.Exec(`UPDATE orgs SET revision=`+nextOrgRevisionSQL+` WHERE id=?`, o.org); err != nil {
			return err
		}
		return queuePlatformEventTx(tx, o.org, "org.holder_activated", c.UserID, "", now)
	})
}

const hostedPasskeyLoginUser = `hosted_passkey AND status='active' AND NOT pending AND NOT password_change_required AND password_hash='' AND role='user'`

// HostedPasskeyUser is the pre-session lookup for passwordless sign-in.
func (s *Store) HostedPasskeyUser(address string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE username=? AND `+hostedPasskeyLoginUser, address))
}

// HostedPasskeyInUse says whether any account on this server signs in with a passkey alone.
func (s *Store) HostedPasskeyInUse() (used bool, err error) {
	err = s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE ` + hostedPasskeyLoginUser + `)`).Scan(&used)
	return used, err
}

func (o *OrgStore) IsHostedPasskeyOnly(userID string) (bool, error) {
	var enabled bool
	err := o.s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND `+hostedPasskeyLoginUser+`)`, o.org, userID).Scan(&enabled)
	return enabled, err
}

// ExpireHostedOrg schedules a hosted account for deletion at the caller's absolute
// deadline. An activation between the caller's read and this write invalidates the
// request, so the cleanup of abandoned signups cannot erase a newly activated account.
func (p *PlatformStore) ExpireHostedOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, revision int64, activatedAt, completedAt *int64, deleteAfter int64) (*PlatformOrg, error) {
	if deleteAfter <= 0 || deleteAfter > now.Add(hostedExpiryMaxGrace).Unix() {
		return nil, InputError("invalid delete_after")
	}
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	if o.Status != "active" || o.AccountHolderUserID == "" {
		return nil, ErrOrgState
	}
	if o.onboardingDeadline != nil {
		if err := checkGuidedExpiry(now, o, activatedAt, completedAt, deleteAfter); err != nil {
			return nil, err
		}
	} else if completedAt != nil {
		return nil, ErrOrgState
	} else if err := checkPasskeyExpiry(tx, now, o, activatedAt, deleteAfter); err != nil {
		return nil, err
	}
	o, err = p.setOrgStatusTx(tx, now, c, o, "deletion_scheduled", "", &deleteAfter, "org.hosted_expired", revision)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(`UPDATE orgs SET hosted_expiry_at=? WHERE id=?`, deleteAfter, id)
	return o, err
}

func checkPasskeyExpiry(tx *sql.Tx, now time.Time, o *PlatformOrg, activatedAt *int64, deleteAfter int64) error {
	var hosted bool
	if err := tx.QueryRow(`SELECT hosted_passkey FROM users WHERE org_id=? AND id=?`, o.ID, o.AccountHolderUserID).Scan(&hosted); err != nil {
		return err
	}
	switch {
	case !hosted:
		return ErrOrgState
	case activatedAt == nil && o.HostedHolderActivatedAt == nil:
		var grantLive bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM webauthn_challenges WHERE user_id=? AND purpose=? AND used_at IS NULL AND expires_at>?)`,
			o.AccountHolderUserID, hostedPasskeyGrant, now).Scan(&grantLive); err != nil {
			return err
		}
		if grantLive {
			return ErrOrgState
		}
	case activatedAt == nil || o.HostedHolderActivatedAt == nil || *activatedAt != *o.HostedHolderActivatedAt:
		return ErrOrgState
	case deleteAfter <= *activatedAt:
		return InputError("delete_after must follow activation")
	case deleteAfter < now.Add(hostedExpiryMinGrace).Unix():
		return InputError("delete_after must be at least 7 days ahead")
	}
	return nil
}

// ResumeHostedOrg can finish a conversion already accepted by the provisioning caller
// across the deletion deadline. The exact previous deadline binds it to that expiry. After a
// restore the caller names the present generation, as in ResumeOrg.
func (p *PlatformStore) ResumeHostedOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, revision, deadline int64, generation ...string) (*PlatformOrg, error) {
	var expiry sql.NullInt64
	var current string
	if err := tx.QueryRow(`SELECT hosted_expiry_at,
 COALESCE((SELECT value FROM system_settings WHERE key=?),'') FROM orgs WHERE id=?`, RestoreGenerationSetting, id).Scan(&expiry, &current); err != nil {
		return nil, err
	}
	if current != "" && (len(generation) != 1 || generation[0] != current) {
		return nil, ErrRestoreReconciliation
	}
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	completed := o.HostedHolderActivatedAt != nil
	if o.onboardingDeadline != nil {
		completed = o.OnboardingCompletedAt != nil
		if !completed || deadline <= *o.OnboardingCompletedAt {
			return nil, ErrOrgState
		}
	}
	if o.Status == "active" {
		return o, nil
	}
	if !expiry.Valid || expiry.Int64 != deadline || o.Status != "deletion_scheduled" || o.StatusReason != "" || !completed ||
		o.DeleteAfter == nil || *o.DeleteAfter != deadline {
		return nil, ErrOrgState
	}
	return p.setOrgStatusTx(tx, now, c, o, "active", "", nil, "org.resumed", revision)
}
