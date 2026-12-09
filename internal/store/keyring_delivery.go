package store

import (
	"database/sql"
	"strings"
	"time"
)

// KeyringClaim is what an authorization code remembers about its keyring handoff, for
// the ID token's keyring_handoff claim. Delivered is derived by the server from
// evidence it checked (KeyringDeliveryEvidence); a browser can never set it.
type KeyringClaim struct {
	Handoff    bool
	Version    string
	KeyVersion int
	Delivered  bool
}

// keyringClaimWindow is how long a claimed KYT2 transfer counts as delivery evidence.
const keyringClaimWindow = 60 * time.Second

var keyringDeliveryColumns = [][3]string{
	{"authorization_codes", "keyring_handoff", "BOOLEAN NOT NULL DEFAULT 0"},
	{"authorization_codes", "keyring_version", "TEXT NOT NULL DEFAULT ''"},
	{"authorization_codes", "keyring_key_version", "INTEGER NOT NULL DEFAULT 0"},
	{"authorization_codes", "keyring_delivered", "BOOLEAN NOT NULL DEFAULT 0"},
	{"sessions", "keyring_claimed_at", "INTEGER NOT NULL DEFAULT 0"},
}

func migrateKeyringDelivery(tx *sql.Tx) error {
	for _, c := range keyringDeliveryColumns {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)`, c[0], c[1]).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
				return err
			}
		}
	}
	return nil
}

func migrateKeyringDeliveryPostgres(tx *sql.Tx) error {
	pg := strings.NewReplacer("INTEGER", "BIGINT", "DEFAULT 0", "DEFAULT FALSE")
	for _, c := range keyringDeliveryColumns {
		kind := c[2]
		if strings.HasPrefix(kind, "BOOLEAN") {
			kind = pg.Replace(kind)
		} else {
			kind = strings.NewReplacer("INTEGER", "BIGINT").Replace(kind)
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` ` + kind); err != nil {
			return err
		}
	}
	return nil
}

// KeyringDeliveryEvidence reports whether this session has shown the user holds the
// keyring: an active device wrapper whose capability hash matches, a KYT2 transfer this
// session claimed within the last minute, or a single-use step-up grant for this
// operation. A step-up grant is spent only when the other two fail.
func (o *OrgStore) KeyringDeliveryEvidence(p KeyringSession, deviceHash string, grant *KeyringGrant) (bool, error) {
	ok := false
	err := o.keyringTx(p, nil, nil, func(tx *sql.Tx, now time.Time) error {
		return tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM keyring_wrappers WHERE org_id=? AND user_id=? AND kind='device' AND ?<>'' AND device_hash=?)
 OR EXISTS(SELECT 1 FROM sessions WHERE id=? AND user_id=? AND keyring_claimed_at>?)`,
			o.org, p.UserID, deviceHash, deviceHash, p.SessionID, p.UserID, now.Add(-keyringClaimWindow).Unix()).Scan(&ok)
	})
	if err != nil || ok || grant == nil {
		return ok, err
	}
	err = o.keyringTx(p, grant, nil, func(*sql.Tx, time.Time) error { return nil })
	return err == nil, ignoreStepUp(err)
}

func ignoreStepUp(err error) error {
	if err == ErrKeyringStepUp {
		return nil
	}
	return err
}

// KeyringHandoffClaim reads the versions a handoff delivers: the keyring's and the
// app's (0 with no app key).
func (o *OrgStore) KeyringHandoffClaim(p KeyringSession, client string, delivered bool) (KeyringClaim, error) {
	c := KeyringClaim{Handoff: true, Delivered: delivered}
	err := o.keyringTx(p, nil, nil, func(tx *sql.Tx, _ time.Time) error {
		err := tx.QueryRow(`SELECT version FROM keyrings WHERE org_id=? AND user_id=?`, o.org, p.UserID).Scan(&c.Version)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		k, err := keyringAppKeyTx(tx, o.org, p.UserID, client)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		c.KeyVersion = k.Version
		return nil
	})
	return c, err
}

// ProvisionKeyringAppKey inserts an app's first key. It never overwrites, rotates or
// un-revokes: an existing row, even a revoked one, is ErrKeyringConflict.
func (o *OrgStore) ProvisionKeyringAppKey(p KeyringSession, ring, client, sealed string, audit *AuditEvent) error {
	return o.keyringTx(p, nil, audit, func(tx *sql.Tx, _ time.Time) error {
		if err := o.keyringVersionTx(tx, p.UserID, ring); err != nil {
			return err
		}
		if err := keyringCheckApp(tx, p.UserID, client); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(`SELECT count(*) FROM keyring_app_keys WHERE org_id=? AND user_id=?`, o.org, p.UserID).Scan(&count); err != nil {
			return err
		}
		if count >= maxKeyringAppKeys {
			return ErrKeyringConflict
		}
		res, err := tx.Exec(`INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES(?,?,?,1,?) ON CONFLICT DO NOTHING`,
			o.org, p.UserID, client, sealed)
		return keyringAffected(res, err, ErrKeyringConflict)
	})
}
