package store

import (
	"database/sql"
	"strings"
	"time"
)

// Hosted Calendar requires an eligible member or dedicated admin browser, or a member's
// export-only session, which gets an existing key only. Recheck eligibility at the browser
// boundary and in the code and token transactions.
var calendarBrowserSQL = `SELECT 1` + browserKeyringFrom + readingKeyringSession + ` AND s.workstation_client_id IS NULL`

// sessionKeyringEligibleSQL is a browser that may also manage the keyring (Settings), so
// never an export-only one.
var sessionKeyringEligibleSQL = `EXISTS(` + calendarBrowserSQL + activeKeyringSession + ` AND s.id=? AND s.expires_at>?)`

// CalendarKeyringAllowed reports whether the session may use hosted Calendar's handoff.
func (s *Store) CalendarKeyringAllowed(sessionID string) (bool, error) {
	var allowed bool
	err := s.rdb.QueryRow(`SELECT EXISTS(`+calendarBrowserSQL+` AND s.id=? AND s.expires_at>?)`, sessionID, time.Now().UTC()).Scan(&allowed)
	return allowed, err
}

func (s *Store) KeyringEligible(sessionID string) (bool, error) {
	var allowed bool
	err := s.rdb.QueryRow(`SELECT `+sessionKeyringEligibleSQL, sessionID, time.Now().UTC()).Scan(&allowed)
	return allowed, err
}

// KeyringClaim is what an authorization code remembers about its keyring handoff, for
// the ID token's keyring_handoff claim. Delivered is derived by the server from
// evidence it checked (KeyringDeliveryEvidence); a browser can never set it.
type KeyringClaim struct {
	Handoff    bool
	Version    string
	KeyVersion int
	Delivered  bool
	// Evidence and Proof are checked again where the code is written, and not stored.
	Evidence KeyringEvidence
	Proof    KeyringProof
}

var keyringDeliveryColumns = [][3]string{
	{"authorization_codes", "keyring_handoff", "BOOLEAN NOT NULL DEFAULT 0"},
	{"authorization_codes", "keyring_version", "TEXT NOT NULL DEFAULT ''"},
	{"authorization_codes", "keyring_key_version", "INTEGER NOT NULL DEFAULT 0"},
	{"authorization_codes", "keyring_delivered", "BOOLEAN NOT NULL DEFAULT 0"},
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

// KeyringDeliveryEvidence reports how this session has shown the user holds the keyring:
// by a wrapper's capability, or a single-use step-up grant for this operation (spent only
// when the capability fails). A transfer claim is not evidence: it is not bound to the
// handoff. CreateAuthorizationCode checks a capability again in its own transaction.
func (o *OrgStore) KeyringDeliveryEvidence(p KeyringSession, ev KeyringEvidence, grant *KeyringGrant) (KeyringProof, error) {
	proof := KeyringNoProof
	err := o.keyringReadTx(p, func(tx *sql.Tx, _ time.Time) (err error) {
		proof, err = keyringProof(tx, o.org, p.UserID, p.SessionID, ev)
		return err
	})
	if err != nil || proof != KeyringNoProof || grant == nil {
		return proof, err
	}
	if err := o.keyringTx(p, grant, nil, func(*sql.Tx, time.Time) error { return nil }); err != nil {
		return KeyringNoProof, ignoreStepUp(err)
	}
	return KeyringStepUpProof, nil
}

func ignoreStepUp(err error) error {
	if err == ErrKeyringStepUp {
		return nil
	}
	return err
}

// KeyringHandoffClaim reads the versions a handoff delivers: the keyring's and the
// app's (0 with no app key). Delivered holds only with a live app key: never with no
// key or a revoked slot.
func (o *OrgStore) KeyringHandoffClaim(p KeyringSession, client string, delivered bool) (KeyringClaim, error) {
	c := KeyringClaim{Handoff: true, Delivered: delivered}
	err := o.keyringTxAs(browserKeyringReader+keyringAppScope(client), p, nil, nil, func(tx *sql.Tx, _ time.Time) error {
		err := tx.QueryRow(`SELECT version FROM keyrings WHERE org_id=? AND user_id=?`, o.org, p.UserID).Scan(&c.Version)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		k, err := keyringAppKeyTx(tx, o.org, p.UserID, client)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		c.KeyVersion = k.Version
		c.Delivered = delivered && k.Version > 0 && k.Sealed != ""
		return nil
	})
	return c, err
}

// ProvisionKeyringAppKey inserts an app's first key. It never overwrites, rotates or
// un-revokes: an existing row, even a revoked one, is ErrKeyringConflict. Without a grant
// ev must hold in the insert's own transaction. A step-up grant is spent in it, so a
// conflict leaves it unspent.
func (o *OrgStore) ProvisionKeyringAppKey(p KeyringSession, ring, client, sealed string, ev KeyringEvidence, grant *KeyringGrant, audit *AuditEvent) error {
	return o.keyringTxAs(browserKeyringWriter+keyringAppScope(client), p, grant, audit, func(tx *sql.Tx, _ time.Time) error {
		if grant == nil {
			if err := o.s.lockSessionTx(tx, p.SessionID); err != nil {
				return err
			}
			if proof, err := keyringProof(tx, o.org, p.UserID, p.SessionID, ev); err != nil {
				return err
			} else if proof == KeyringNoProof {
				return ErrKeyringStepUp
			}
		}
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
