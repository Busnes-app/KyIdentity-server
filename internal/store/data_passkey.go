package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// A data passkey signs its holder in and opens their keyring (docs/KEYRING.md): its PRF
// wrapper names the sign-in credential, and goes with it whatever deletes the credential.

// The sessions columns say which passkey this sign-in verified, with user verification.
// They count only while passkey_token_hash is the session's present token hash: a server
// that does not know them renews a session with a new hash and so ends the record.
var dataPasskeyColumns = [][3]string{
	{"sessions", "passkey_credential", "TEXT"},
	{"sessions", "passkey_token_hash", "TEXT"},
	{"webauthn_credentials", "sign_in_alone", "BOOLEAN NOT NULL DEFAULT FALSE"},
	{"keyring_wrappers", "sign_in_credential", "TEXT REFERENCES webauthn_credentials(id) ON DELETE CASCADE"},
	{"keyring_wrappers", "capability_hash", `TEXT CHECK ((capability_hash IS NULL)=(sign_in_credential IS NULL)
 AND (capability_hash IS NULL OR (kind='prf' AND length(capability_hash)=64)))`},
}

// passkey_browsers holds the browsers in which a data passkey signed an account in, each as
// a hash only that account's rows can match. No address, place or browser name.
const dataPasskeySchema = `
CREATE TABLE IF NOT EXISTS passkey_browsers (
 org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL,
 browser_hash TEXT NOT NULL CHECK (length(browser_hash)=64),
 first_used_at BIGINT NOT NULL, last_used_at BIGINT NOT NULL,
 PRIMARY KEY (org_id, user_id, browser_hash),
 FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS passkey_browsers_last_used ON passkey_browsers(last_used_at);
`

const dataPasskeyIndex = `CREATE UNIQUE INDEX IF NOT EXISTS keyring_sign_in_credential ON keyring_wrappers(sign_in_credential) WHERE sign_in_credential IS NOT NULL`

func dataPasskeySchemaWithTriggers(triggerSQL func(tenancyTrigger, string) string) string {
	const table = "passkey_browsers"
	refusals := tenancyRefusals("unixepoch()")
	return dataPasskeySchema +
		triggerSQL(tenancyTrigger{table + "_org_exists", "BEFORE INSERT", table, "org_missing", msgOrgMissing}, refusals["org_missing"]) +
		triggerSQL(tenancyTrigger{table + "_org_immutable", "BEFORE UPDATE OF org_id", table, "org_changed", msgOrgChanged}, refusals["org_changed"])
}

func migrateDataPasskey(tx *sql.Tx) error {
	for _, c := range dataPasskeyColumns {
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
	_, err := tx.Exec(dataPasskeySchemaWithTriggers(sqliteTriggerSQL) + dataPasskeyIndex)
	return err
}

// migrateDataPasskeyPostgres bounds its lock waits as migrateAuthorityVersionPostgres does, and
// takes the tables in the order a sign-in does: people, sessions, then their passkeys. In
// another order the two wait for each other, and under load every try fails.
func migrateDataPasskeyPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	replace := strings.NewReplacer("CREATE FUNCTION ", "CREATE OR REPLACE FUNCTION ", "CREATE TRIGGER ", "CREATE OR REPLACE TRIGGER ")
	if _, err := tx.Exec(dataPasskeySchemaWithTriggers(func(trigger tenancyTrigger, refusal string) string {
		return replace.Replace(pgTriggerSQL(trigger, refusal))
	})); err != nil {
		return err
	}
	for _, c := range dataPasskeyColumns {
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` ` + c[2]); err != nil {
			return err
		}
	}
	_, err := tx.Exec(dataPasskeyIndex)
	return err
}

// ErrPasskeyProof is a passkey confirmation without a fresh, user-verified assertion of
// that very passkey.
var ErrPasskeyProof = errors.New("the passkey must be confirmed again")

// KeyringEvidence is what a browser showed for holding the keyring, each as a hash and ""
// if it showed none: the capability of a trusted browser's wrapper, or that of a data
// passkey's wrapper, which counts only in a session signed in with that passkey.
type KeyringEvidence struct{ Device, Passkey string }

// KeyringProof is which evidence held.
type KeyringProof string

const (
	KeyringNoProof      KeyringProof = ""
	KeyringPasskeyProof KeyringProof = "passkey"
	KeyringDeviceProof  KeyringProof = "device"
	KeyringStepUpProof  KeyringProof = "step_up"
)

// keyringProof checks ev against the stored wrappers and the session's own record. The
// passkey goes first, so that a keyring it opened is recorded as such.
func keyringProof(q rowQuerier, org, user, session string, ev KeyringEvidence) (KeyringProof, error) {
	if ev == (KeyringEvidence{}) {
		return KeyringNoProof, nil
	}
	var passkey, device bool
	err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM keyring_wrappers w JOIN sessions s ON s.user_id=w.user_id
 AND s.passkey_credential=w.sign_in_credential AND s.passkey_token_hash=s.session_token_hash
 WHERE w.org_id=? AND w.user_id=? AND s.id=? AND w.kind='prf' AND w.capability_hash=?),
 EXISTS(SELECT 1 FROM keyring_wrappers WHERE org_id=? AND user_id=? AND kind='device' AND ?<>'' AND device_hash=?)`,
		org, user, session, ev.Passkey, org, user, ev.Device, ev.Device).Scan(&passkey, &device)
	switch {
	case err != nil:
		return KeyringNoProof, err
	case passkey:
		return KeyringPasskeyProof, nil
	case device:
		return KeyringDeviceProof, nil
	}
	return KeyringNoProof, nil
}

func passkeyLinksTx(tx *sql.Tx) (n int, err error) {
	err = tx.QueryRow(`SELECT COUNT(*) FROM keyring_wrappers WHERE sign_in_credential IS NOT NULL`).Scan(&n)
	return n, err
}

// DropPasskeyLinks takes from every data passkey what opens its holder's keyring, with its audit
// row, and says from how many. They still sign in; trusted browsers and Emergency Kits stay. It is
// for after a restore, when nobody knows which passkeys were removed since the backup. A dry
// run only counts.
func (s *Store) DropPasskeyLinks(audit *AuditEvent, dryRun bool) (n int, err error) {
	err = s.auditedTx(audit, func(tx *sql.Tx) (err error) {
		if n, err = passkeyLinksTx(tx); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		if _, err = tx.Exec(`DELETE FROM keyring_wrappers WHERE sign_in_credential IS NOT NULL`); err != nil {
			return err
		}
		details := map[string]any{}
		if err = json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return err
		}
		details["passkeysForData"] = n
		setAuditDetails(audit, details)
		return nil
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return n, err
}

// lockSessionTx keeps a renewal of the session, also by an older server, out until tx ends.
// SQLite has one writer already.
func (s *Store) lockSessionTx(tx *sql.Tx, session string) error {
	if !s.postgres {
		return nil
	}
	var id string
	err := tx.QueryRow(`SELECT id FROM sessions WHERE id=? FOR UPDATE`, session).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // the caller's own check refuses a session that is gone
	}
	return err
}

// settleKeyringClaimTx checks a claim again where its code is written. What changed since
// it was read can only take delivery away.
func (s *Store) settleKeyringClaimTx(tx *sql.Tx, code *AuthorizationCode) error {
	c := &code.Keyring
	if !c.Delivered && c.Proof == KeyringNoProof {
		return nil
	}
	if err := s.lockSessionTx(tx, code.SessionID); err != nil {
		return err
	}
	var org string
	var ring, live bool
	err := tx.QueryRow(`SELECT u.org_id, EXISTS(SELECT 1 FROM keyrings k WHERE k.org_id=u.org_id AND k.user_id=u.id AND k.version=?),
 EXISTS(SELECT 1 FROM keyring_app_keys a WHERE a.org_id=u.org_id AND a.user_id=u.id AND a.client_id=? AND a.key_version=? AND a.sealed<>'')
 FROM users u WHERE u.id=?`, c.Version, code.ClientID, c.KeyVersion, code.UserID).Scan(&org, &ring, &live)
	if err != nil {
		return err
	}
	if ring && c.Proof != KeyringStepUpProof { // a grant was spent for this handoff
		proof, err := keyringProof(tx, org, code.UserID, code.SessionID, c.Evidence)
		if err != nil {
			return err
		}
		c.Proof = proof
	}
	if !ring {
		c.Proof = KeyringNoProof
	}
	c.Delivered = c.Delivered && live && c.Proof != KeyringNoProof
	return nil
}

// linkKeyringWrapperTx stores a wrapper that opens with a sign-in passkey, which must be
// this account's and the very credential the wrapper names.
func linkKeyringWrapperTx(tx *sql.Tx, org, user string, w KeyringWrapper) error {
	res, err := tx.Exec(`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id,sign_in_credential,capability_hash)
 SELECT u.org_id,u.id,?,'prf',?,'',c.credential_id,c.id,? FROM webauthn_credentials c JOIN users u ON u.id=c.user_id
 WHERE u.org_id=? AND u.id=? AND c.id=? AND c.credential_id=? ON CONFLICT DO NOTHING`,
		w.ID, w.Sealed, w.CapabilityHash, org, user, w.SignInCredential, w.CredentialID)
	return keyringAffected(res, err, ErrKeyringConflict)
}

// CreateDataPasskey enrols a passkey together with the wrapper it opens, or neither, under
// one grant. The caller verified the registration with user verification.
func (o *OrgStore) CreateDataPasskey(p KeyringSession, c *WebAuthnCredential, version string, w KeyringWrapper, browserHash string, grant KeyringGrant, audit *AuditEvent) error {
	w.SignInCredential = c.ID
	return o.keyringTx(p, &grant, audit, func(tx *sql.Tx, now time.Time) error {
		c.CreatedAt = now
		if err := o.wrapperRoomTx(tx, p.UserID, version); err != nil {
			return err
		}
		if err := insertWebAuthnCredentialTx(tx, c); err != nil {
			return err
		}
		return o.openWithPasskeyTx(tx, p.UserID, w, browserHash, now)
	})
}

// PasskeyAssertion is a verified assertion of a stored passkey, with user verification,
// against a challenge that has yet to be spent.
type PasskeyAssertion struct {
	Challenge       string // issued for DataPasskeyChallenge
	StoredSignCount uint32 // what the verification compared with
	SignCount       uint32
	BackupState     bool
}

// DataPasskeyChallenge is the purpose of the challenge ConfirmDataPasskey spends.
const DataPasskeyChallenge = "data_passkey"

// ConfirmDataPasskey lets a passkey the account already has open its keyring. The passkey
// proves itself by assertion, or by being the one the grant rests on: the step-up for this
// operation demands user verification of it (verifyStepUpAssertion).
func (o *OrgStore) ConfirmDataPasskey(p KeyringSession, version string, w KeyringWrapper, assertion *PasskeyAssertion, browserHash string, grant KeyringGrant, audit *AuditEvent) error {
	return o.keyringTx(p, &grant, audit, func(tx *sql.Tx, now time.Time) error {
		if assertion == nil {
			var proved bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM step_up_tokens WHERE token_hash=? AND factor_method='webauthn' AND proved_by=?)`,
				grant.Hash, w.SignInCredential).Scan(&proved); err != nil {
				return err
			}
			if !proved {
				return ErrPasskeyProof
			}
		} else {
			res, err := tx.Exec(`UPDATE webauthn_challenges SET used_at=? WHERE challenge=? AND purpose=? AND user_id=? AND used_at IS NULL AND expires_at>?`,
				now, assertion.Challenge, DataPasskeyChallenge, p.UserID, now)
			if err := keyringAffected(res, err, ErrPasskeyProof); err != nil {
				return err
			}
			res, err = tx.Exec(`UPDATE webauthn_credentials SET sign_count=?,backup_state=?,last_used_at=? WHERE id=? AND user_id=? AND sign_count=?`,
				assertion.SignCount, assertion.BackupState, now, w.SignInCredential, p.UserID, assertion.StoredSignCount)
			if err := keyringAffected(res, err, ErrPasskeyProof); err != nil {
				return err
			}
		}
		if err := o.wrapperRoomTx(tx, p.UserID, version); err != nil {
			return err
		}
		return o.openWithPasskeyTx(tx, p.UserID, w, browserHash, now)
	})
}

// openWithPasskeyTx links the wrapper and lets its passkey sign in alone. The browser is
// the holder's own, so it is known from here on.
func (o *OrgStore) openWithPasskeyTx(tx *sql.Tx, user string, w KeyringWrapper, browserHash string, now time.Time) error {
	if err := linkKeyringWrapperTx(tx, o.org, user, w); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE webauthn_credentials SET sign_in_alone=TRUE WHERE id=? AND user_id=?`, w.SignInCredential, user)
	if err := keyringAffected(res, err, ErrKeyringConflict); err != nil {
		return err
	}
	_, err = recordPasskeyBrowserTx(tx, o.org, user, browserHash, now)
	return err
}

// recordPasskeyBrowserTx notes that a data passkey was used in this browser, and reports
// whether the account had not used one there before.
func recordPasskeyBrowserTx(tx *sql.Tx, org, user, browserHash string, now time.Time) (bool, error) {
	if browserHash == "" {
		return false, nil
	}
	res, err := tx.Exec(`INSERT INTO passkey_browsers(org_id,user_id,browser_hash,first_used_at,last_used_at) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING`,
		org, user, browserHash, now.Unix(), now.Unix())
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return n == 1, err
	}
	_, err = tx.Exec(`UPDATE passkey_browsers SET last_used_at=? WHERE org_id=? AND user_id=? AND browser_hash=?`, now.Unix(), org, user, browserHash)
	return false, err
}

// recordPasskeySignInTx writes the browser of a sign-in in which a data passkey was
// verified, with or without user verification, and marks the session so that its answer
// carries the browser's cookie.
func recordPasskeySignInTx(tx *sql.Tx, sess *Session, now time.Time) error {
	sess.PasskeyBrowserRecorded = false
	if sess.PasskeyID == "" || sess.PasskeyBrowser == "" {
		return nil
	}
	var org string
	err := tx.QueryRow(`SELECT org_id FROM keyring_wrappers WHERE user_id=? AND sign_in_credential=?`, sess.UserID, sess.PasskeyID).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := recordPasskeyBrowserTx(tx, org, sess.UserID, sess.PasskeyBrowser, now); err != nil {
		return err
	}
	sess.PasskeyBrowserRecorded = true
	return nil
}

// PasskeyBrowserLife is how long a browser is remembered after its last use.
const PasskeyBrowserLife = 400 * 24 * time.Hour

// DeleteOldPasskeyBrowsers forgets browsers no data passkey was used in for PasskeyBrowserLife.
func (s *Store) DeleteOldPasskeyBrowsers() error {
	return s.deleteExpiredBatched(
		`DELETE FROM passkey_browsers WHERE last_used_at < ?`,
		`DELETE FROM passkey_browsers WHERE ctid IN (SELECT ctid FROM passkey_browsers WHERE last_used_at < ? LIMIT 1000)`,
		time.Now().Add(-PasskeyBrowserLife).Unix())
}

// RemoveRestoredPasskey deletes one passkey by its record ID, with its audit row: for after a
// restore, when its holder had removed it and it is back. What it opened goes with it. Like an MFA
// reset it is no way to lock somebody out: ErrOnlyPasskey if the account has no other way to
// sign in. A dry run changes nothing.
func (s *Store) RemoveRestoredPasskey(id string, audit *AuditEvent, dryRun bool) error {
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		var org, userID string
		err := tx.QueryRow(`SELECT u.org_id,u.id FROM webauthn_credentials c JOIN users u ON u.id=c.user_id WHERE c.id=?`, id).Scan(&org, &userID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM webauthn_credentials WHERE id=?`, id); err != nil {
			return err
		}
		var stuck bool
		if err := tx.QueryRow(`SELECT `+passwordlessSQL+` AND NOT EXISTS(SELECT 1 FROM webauthn_credentials c WHERE c.user_id=u.id)
 FROM users u WHERE u.org_id=? AND u.id=?`, org, userID).Scan(&stuck); err != nil {
			return err
		}
		if stuck {
			return ErrOnlyPasskey
		}
		if _, err := tx.Exec(`UPDATE enrollment_deadlines SET due_at=0 WHERE user_id=?`, userID); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		audit.TargetID = userID
		return nil
	})
	if errors.Is(err, errDryRun) {
		return nil
	}
	return err
}
