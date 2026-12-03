package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

// The self-hosted legacy upgrade (docs/superpowers/specs/2026-12-01-opaque-design.md §4.3).
// A password hash from before OPAQUE is keyed at the first start: password_hash becomes ''
// and only HMAC(K, H) stays, with the salt and parameters the browser needs to compute H
// again. A database copy taken after that allows neither offline guessing nor
// pass-the-hash, and H alone never upgrades an account (a second live proof does).

// LegacyKeyLabel derives K from the encryption key.
const LegacyKeyLabel = "kyidentity:legacy-verifier:v1"

// adRetiredTag replaces a directory delivery tag that was derived from a password hash.
const adRetiredTag = "retired"

// LegacySinceSetting is the Unix second the first legacy-aware start keyed the hashes; the
// window's deadline is measured from it.
const LegacySinceSetting = "legacy_passwords_since"

var legacyColumns = []struct{ column, kind string }{
	{"legacy_salt", "TEXT NOT NULL DEFAULT ''"},
	{"legacy_params", "TEXT NOT NULL DEFAULT ''"},
	{"legacy_verifier", "TEXT NOT NULL DEFAULT ''"},
}

func migrateLegacyPasswords(tx *sql.Tx) error {
	add := func(table, column, kind string) error {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)`, table, column).Scan(&exists); err != nil || exists {
			return err
		}
		_, err := tx.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + kind)
		return err
	}
	for _, c := range legacyColumns {
		if err := add("users", c.column, c.kind); err != nil {
			return err
		}
	}
	return add("mfa_tokens", "legacy_upgrade", "TEXT NOT NULL DEFAULT ''")
}

func migrateLegacyPasswordsPostgres(tx *sql.Tx) error {
	for _, c := range legacyColumns {
		if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS ` + c.column + ` ` + c.kind); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`ALTER TABLE mfa_tokens ADD COLUMN IF NOT EXISTS legacy_upgrade TEXT NOT NULL DEFAULT ''`)
	return err
}

// LegacyVerifier is HMAC-SHA256(K, h), base64url.
func LegacyVerifier(key, h []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(h)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// parseLegacyHash splits an Argon2id PHC string into the salt (base64url), the parameters
// ("m=…,t=…,p=…") and H.
func parseLegacyHash(phc string) (salt, params string, h []byte, err error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return "", "", nil, errors.New("not an argon2id v=19 hash")
	}
	var m, t, p uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || p > 255 {
		return "", "", nil, errors.New("bad argon2id parameters")
	}
	rawSalt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(rawSalt) == 0 {
		return "", "", nil, errors.New("bad salt")
	}
	if h, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(h) != 32 {
		return "", "", nil, errors.New("bad hash")
	}
	return base64.RawURLEncoding.EncodeToString(rawSalt), fmt.Sprintf("m=%d,t=%d,p=%d", m, t, p), h, nil
}

// KeyLegacyPasswords turns every remaining password hash into a keyed verifier, in one
// transaction, and records when it first did (LegacySinceSetting, set once). It returns how
// many it keyed. A hash it cannot read is dropped: that account needs a reset. Replicas may
// run it together: each row moves only from the hash it read.
func (s *Store) KeyLegacyPasswords(key []byte, now time.Time) (int, error) {
	n := 0
	err := s.inTx(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, password_hash FROM users WHERE password_hash<>''`)
		if err != nil {
			return err
		}
		type row struct{ id, phc string }
		var all []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.phc); err != nil {
				rows.Close()
				return err
			}
			all = append(all, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range all {
			salt, params, h, perr := parseLegacyHash(r.phc)
			verifier := ""
			if perr != nil {
				log.Printf("legacy passwords: account %s has an unreadable hash (%v); it needs a reset link", r.id, perr)
			} else {
				verifier = LegacyVerifier(key, h)
			}
			res, err := tx.Exec(`UPDATE users SET password_hash='', legacy_salt=?, legacy_params=?, legacy_verifier=? WHERE id=? AND password_hash=?`, salt, params, verifier, r.id, r.phc)
			if err != nil {
				return err
			}
			if c, _ := res.RowsAffected(); c == 1 && verifier != "" {
				n++
			}
		}
		// Directory delivery tags were SHA-256 of the password hash: unkeyed, so with the salt
		// they still allow offline guessing. Retire every one derived from a hash (the random
		// lock tag stays); ADPasswordBehind then reports "behind", the conservative answer.
		if _, err := tx.Exec(`UPDATE ad_passwords SET password_tag=? WHERE password_tag NOT IN (?, ?)`, adRetiredTag, adLockTag, adRetiredTag); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, CURRENT_TIMESTAMP) ON CONFLICT(key) DO NOTHING`, LegacySinceSetting, strconv.FormatInt(now.Unix(), 10))
		return err
	})
	return n, err
}

// LegacySince is when this install first keyed its hashes (KeyLegacyPasswords).
func (s *Store) LegacySince() (time.Time, error) {
	v, err := s.GetSetting(LegacySinceSetting)
	if err != nil || v == "" {
		return time.Time{}, errors.Join(err, errors.New("legacy passwords were never keyed"))
	}
	sec, err := strconv.ParseInt(v, 10, 64)
	return time.Unix(sec, 0).UTC(), err
}

// WipeLegacyVerifiers ends the window: every remaining verifier goes, and those accounts
// need a reset link. Salts stay, so a closed window answers as before. It returns how many
// went.
func (s *Store) WipeLegacyVerifiers() (int, error) {
	res, err := s.db.Exec(`UPDATE users SET legacy_verifier='' WHERE legacy_verifier<>''`)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// CountLegacyVerifiers is how many accounts have not upgraded yet.
func (s *Store) CountLegacyVerifiers() (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM users WHERE legacy_verifier<>''`).Scan(&n)
	return n, err
}

// HasOpaqueRecord reports whether userID holds an OPAQUE credential.
func (s *Store) HasOpaqueRecord(userID string) (bool, error) {
	var ok bool
	err := s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM opaque_records WHERE user_id=?)`, userID).Scan(&ok)
	return ok, err
}

// LegacyCredential is userID's legacy salt and parameters (kept after an upgrade, so the
// answer never changes) and its verifier ("" once upgraded or wiped).
func (s *Store) LegacyCredential(userID string) (salt, params, verifier string, err error) {
	err = s.rdb.QueryRow(`SELECT legacy_salt, legacy_params, legacy_verifier FROM users WHERE id=?`, userID).Scan(&salt, &params, &verifier)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return salt, params, verifier, err
}

// LegacyUpgrade is a legacy account's new OPAQUE record waiting for its second proof. It is
// stored only together with the session that proof creates.
type LegacyUpgrade struct {
	Verifier string // the verifier the upgrade proved; the upgrade fails if it changed
	// Email, for an upgrade proved by a mailed code, is the verified address the code went
	// to; the upgrade fails once the address changed or lost its verification.
	Email   string
	Version int   // opaque.Version
	Next    int64 // the credential version the record was registered under
	Record  []byte
}

// upgradeLegacyTx stores u's record for userID and drops the verifier it proved, in the
// caller's transaction. ErrCredentialChanged when the verifier or the version moved on, so
// a pending upgrade completes once.
func upgradeLegacyTx(tx *sql.Tx, userID string, u *LegacyUpgrade, now time.Time) error {
	var org string
	// Only an account that still has the proven verifier and no OPAQUE credential: a reset or
	// any other registration since the ticket wins.
	q, args := `SELECT org_id FROM users WHERE id=? AND legacy_verifier<>'' AND legacy_verifier=?
 AND NOT EXISTS(SELECT 1 FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id)`, []any{userID, u.Verifier}
	if u.Email != "" {
		q, args = q+` AND email=? AND email_verified_at IS NOT NULL`, append(args, u.Email)
	}
	err := tx.QueryRow(q, args...).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCredentialChanged
	}
	if err != nil {
		return err
	}
	return putOpaqueRecordTx(tx, org, userID, u.Version, u.Next, u.Record, now)
}
