package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// SealPushAuthPurpose seals native_devices.push_auth (the RFC 8291 Web Push auth secret),
// bound to the device ID.
const SealPushAuthPurpose = "push_auth"

type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// SealPushAuth sets the key push_auth is sealed under and seals every row still holding
// the plaintext form. Per row and compare-and-set, so a rerun, or a crash halfway, only
// finishes the rest. Run it at startup before devices are read.
func (s *Store) SealPushAuth(key []byte) error {
	if len(key) != 32 {
		return errors.New("push_auth: the encryption key must be 32 bytes")
	}
	s.sealKey = key
	rows, err := s.db.Query(`SELECT id, push_auth FROM native_devices WHERE COALESCE(push_auth, '') != ''`)
	if err != nil {
		return err
	}
	legacy := map[string]string{}
	for rows.Next() {
		var id, v string
		if err := rows.Scan(&id, &v); err != nil {
			_ = rows.Close()
			return err
		}
		if !crypto.IsSealed(v) {
			legacy[id] = v
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for id, v := range legacy {
		sealed, err := s.sealPushAuth(id, v)
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(`UPDATE native_devices SET push_auth = ? WHERE id = ? AND push_auth = ?`, sealed, id, v); err != nil {
			return err
		}
	}
	return nil
}

// sealPushAuth seals one value for a device; empty stays empty.
func (s *Store) sealPushAuth(deviceID, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if s.sealKey == nil {
		return "", errors.New("push_auth: no encryption key set, refusing to store it in the clear")
	}
	return crypto.Seal(s.sealKey, SealPushAuthPurpose, deviceID, []byte(plain))
}

// sealPushAuthTx seals dev's secret for the row an upsert will write: a re-pair keeps the
// stored row's ID, not dev.ID.
func (s *Store) sealPushAuthTx(q rowQuerier, dev *NativeDevice) (string, error) {
	id := dev.ID
	err := q.QueryRow(`SELECT id FROM native_devices WHERE user_id = ? AND device_identifier = ?`, dev.UserID, dev.DeviceIdentifier).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return s.sealPushAuth(id, dev.PushAuth)
}

// openPushAuth reads a stored value. Once a key is set plaintext is refused, not read
// as-is; without one (read-only inspection) only plaintext is readable.
func (s *Store) openPushAuth(deviceID, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if s.sealKey == nil {
		if crypto.IsSealed(stored) {
			return "", errors.New("push_auth is sealed and no encryption key is set")
		}
		return stored, nil
	}
	plain, err := crypto.Open(s.sealKey, SealPushAuthPurpose, deviceID, stored)
	if err != nil {
		return "", fmt.Errorf("device %s: push_auth does not open: %w", deviceID, err)
	}
	return string(plain), nil
}
