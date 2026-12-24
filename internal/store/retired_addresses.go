package store

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// Retired mailbox addresses (multi-tenant only). KyPost gives an address it has served to
// nobody else, so an address an account leaves behind stays unavailable here too: every
// check answers it as it answers a living account's. The table holds a keyed hash and a
// date, never the address. Entries never expire. An account that was never activated
// leaves nothing: no app was told its address. Staff names an account left are kept in the
// same table for staffNameKept (moveStaffNameTx).
const retiredAddressLabel = "kyidentity:retired-mailbox-address:v1"

// retiredAddressKeySetting proves the key. Under another key every entry would stop
// matching without a sign, so a mismatch refuses instead.
const retiredAddressKeySetting = "retired_mailbox_address_key"

var errRetiredAddressKey = errors.New("retired mailbox addresses: the encryption key is missing or is not the one they were recorded under")

// user_id is set only while the account that left the address still exists: it alone may
// take the address back. It is cleared with the account.
func migrateRetiredAddresses(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS retired_mailbox_addresses (hash TEXT PRIMARY KEY, retired_at BIGINT NOT NULL, user_id TEXT);
CREATE INDEX IF NOT EXISTS idx_retired_mailbox_addresses_user ON retired_mailbox_addresses(user_id) WHERE user_id IS NOT NULL;`)
	return err
}

// SetSealKey sets the master key for a command that does not run SealPushAuth.
func (s *Store) SetSealKey(key []byte) { s.sealKey = key }

// retiredAddressHash is the entry address has or would have, "" when no mailbox can have it.
func (s *Store) retiredAddressHash(tx *sql.Tx, address string, record bool) (string, error) {
	address = deliveryMailbox(address)
	if address == "" {
		return "", nil
	}
	return s.retiredHash(tx, address, record)
}

// retiredHash is value's entry under the proven key. A mailbox address has an "@" and a
// staff name (staffNameEntry) starts with a space, so the two never share an entry.
func (s *Store) retiredHash(tx *sql.Tx, value string, record bool) (string, error) {
	if len(s.sealKey) != 32 {
		return "", errRetiredAddressKey
	}
	key := crypto.DeriveKey(s.sealKey, retiredAddressLabel)
	want := hex.EncodeToString(crypto.DeriveKey(key, "key"))
	var have string
	var entries bool
	if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),''),EXISTS(SELECT 1 FROM retired_mailbox_addresses)`,
		retiredAddressKeySetting).Scan(&have, &entries); err != nil {
		return "", err
	}
	switch {
	case have == "" && !entries && record:
		// Two first retirements can both find no proof. The first one's stands; the other
		// waits for it here, then compares.
		if _, err := tx.Exec(`INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(key) DO NOTHING`, retiredAddressKeySetting, want); err != nil {
			return "", err
		}
		have, err := getSetting(tx, retiredAddressKeySetting)
		if err != nil {
			return "", err
		}
		if have != want {
			return "", errRetiredAddressKey
		}
	case have == "" && !entries:
	case have != want:
		return "", errRetiredAddressKey
	}
	return hex.EncodeToString(crypto.DeriveKey(key, value)), nil
}

// lockAddressTx orders a retirement and a claim of the same address: writers of two orgs
// run side by side on Postgres, and the address changes tables between them. A claim that
// waits here reads the retirement that made it wait.
func (s *Store) lockAddressTx(tx *sql.Tx, hash string) error {
	if !s.postgres {
		return nil
	}
	hi, lo := pgdialect.RequestLockKey(s.writerKey, "", "mailbox_address:"+hash)
	_, err := tx.Exec(`SELECT pg_advisory_xact_lock(?, ?)`, hi, lo)
	return err
}

// retireAddressTx records address as left by userID, "" when that account goes too.
func (s *Store) retireAddressTx(tx *sql.Tx, address, userID string, now time.Time) error {
	hash, err := s.retiredAddressHash(tx, address, true)
	if err != nil || hash == "" {
		return err
	}
	return s.retireHashTx(tx, hash, userID, now)
}

func (s *Store) retireHashTx(tx *sql.Tx, hash, userID string, now time.Time) error {
	if err := s.lockAddressTx(tx, hash); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO retired_mailbox_addresses(hash,retired_at,user_id) VALUES(?,?,NULLIF(?,''))
 ON CONFLICT (hash) DO UPDATE SET retired_at=excluded.retired_at,user_id=excluded.user_id`, hash, now.Unix(), userID)
	return err
}

// retireAccountAddressesTx runs before a deletion of userID, or of every account of org
// when userID is "". It keeps the accounts' staff names too.
func (s *Store) retireAccountAddressesTx(tx *sql.Tx, org, userID string, now time.Time) error {
	const accounts = ` FROM users WHERE org_id=? AND (?='' OR id=?)`
	addresses, err := scanStrings(tx.Query(`SELECT mailbox_address`+accounts+` AND mailbox_address IS NOT NULL AND NOT pending ORDER BY mailbox_address`, org, userID, userID))
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if err := s.retireAddressTx(tx, address, "", now); err != nil {
			return err
		}
	}
	if err := s.retireStaffNamesTx(tx, org, userID, now); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE retired_mailbox_addresses SET user_id=NULL WHERE user_id IN (SELECT id`+accounts+`)`, org, userID, userID)
	return err
}

// addressRetiredTx reports whether address is retired for userID.
func (s *Store) addressRetiredTx(tx *sql.Tx, address, userID string, claim bool) (bool, error) {
	hash, err := s.retiredAddressHash(tx, address, false)
	if err != nil || hash == "" {
		return false, err
	}
	if claim {
		if err := s.lockAddressTx(tx, hash); err != nil {
			return false, err
		}
	}
	var retired bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM retired_mailbox_addresses WHERE hash=? AND (user_id IS NULL OR user_id<>?))`, hash, userID).Scan(&retired)
	return retired, err
}

// moveAddressTx records what userID's change from old to next leaves behind, and drops the
// entry of an address the account takes back.
func (s *Store) moveAddressTx(tx *sql.Tx, u *User, old, next string, now time.Time) error {
	if old != "" && old != next && !u.Pending {
		if err := s.retireAddressTx(tx, old, u.ID, now); err != nil {
			return err
		}
	}
	hash, err := s.retiredAddressHash(tx, next, false)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM retired_mailbox_addresses WHERE hash=? AND user_id=?`, hash, u.ID)
	return err
}
