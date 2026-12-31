package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// user_agreements holds what somebody in a customer organisation agreed to: when, and which
// version of each document. One row per account, gone with it. refund_version is only there for
// an account holder who agreed when signing up with billing. Add no network or browser, and
// don't copy it to the audit log, which outlives the account.
const userAgreementsTableSQL = `CREATE TABLE IF NOT EXISTS user_agreements (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, agreed_at BIGINT NOT NULL,
 eula_version TEXT NOT NULL, privacy_version TEXT NOT NULL, refund_version TEXT NOT NULL DEFAULT '');`

func migrateUserAgreements(tx *sql.Tx) error {
	_, err := tx.Exec(userAgreementsTableSQL)
	return err
}

func migrateUserAgreementsPostgres(tx *sql.Tx) error {
	// Wait briefly for the lock on users: sign-ins queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	return migrateUserAgreements(tx)
}

// Agreement names the versions of the documents an invited person agrees to at first setup.
type Agreement struct {
	EULA    string `json:"eula_version"`
	Privacy string `json:"privacy_version"`
}

// HolderAgreement is what the account holder agreed to when signing up with billing. The versions
// are billing's: they are kept as sent and not compared with this server's.
type HolderAgreement struct {
	AgreedAt int64  `json:"agreed_at"`
	EULA     string `json:"eula_version"`
	Privacy  string `json:"privacy_version"`
	Refund   string `json:"refund_version"`
}

func (a HolderAgreement) valid(now time.Time) bool {
	return a.AgreedAt > 0 && a.AgreedAt <= now.Add(billingClockSkew).Unix() &&
		config.ValidDocumentVersion(a.EULA) && config.ValidDocumentVersion(a.Privacy) && config.ValidDocumentVersion(a.Refund)
}

// ErrAgreementRequired is a first setup without the agreement, or with other versions than the
// current ones. Nothing is spent.
var ErrAgreementRequired = errors.New("agreement to the current documents required")

// SetAgreement sets the versions people agree to at first setup; the zero value asks nobody.
// Call it before the store is used.
func (s *Store) SetAgreement(current Agreement) { s.agreement = current }

// AgreementNeeded is what userID still has to agree to at first setup, or nil.
func (s *Store) AgreementNeeded(userID string) (*Agreement, error) {
	return s.agreementNeeded(s.rdb, userID)
}

func (s *Store) agreementNeeded(q rowQuerier, userID string) (*Agreement, error) {
	if s.agreement == (Agreement{}) {
		return nil, nil
	}
	var needed bool
	err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.id=? AND o.kind='`+customerKind+`'
 AND NOT EXISTS(SELECT 1 FROM user_agreements a WHERE a.user_id=u.id))`, userID).Scan(&needed)
	if err != nil || !needed {
		return nil, err
	}
	current := s.agreement
	return &current, nil
}

// CheckAgreement is ErrAgreementRequired unless agreed is what userID has to agree to. Only the
// transaction that sets the account up records it.
func (s *Store) CheckAgreement(userID string, agreed *Agreement) error {
	return s.checkAgreement(s.rdb, userID, agreed)
}

func (s *Store) checkAgreement(q rowQuerier, userID string, agreed *Agreement) error {
	needed, err := s.agreementNeeded(q, userID)
	if err == nil && needed != nil && (agreed == nil || *agreed != *needed) {
		return ErrAgreementRequired
	}
	return err
}

// agreeTx records userID's agreement in the transaction that sets the account up, or refuses.
// Somebody who isn't asked gets no record, whatever was sent.
func (s *Store) agreeTx(tx *sql.Tx, userID string, agreed *Agreement, now time.Time) error {
	needed, err := s.agreementNeeded(tx, userID)
	if err != nil || needed == nil {
		return err
	}
	if agreed == nil || *agreed != *needed {
		return ErrAgreementRequired
	}
	return putAgreementTx(tx, userID, HolderAgreement{AgreedAt: now.Unix(), EULA: agreed.EULA, Privacy: agreed.Privacy})
}

func putAgreementTx(tx *sql.Tx, userID string, a HolderAgreement) error {
	_, err := tx.Exec(`INSERT INTO user_agreements(user_id,agreed_at,eula_version,privacy_version,refund_version) VALUES(?,?,?,?,?)`,
		userID, a.AgreedAt, a.EULA, a.Privacy, a.Refund)
	return err
}

// copyAgreement brings userID's record from the database old, if it has one.
func copyAgreement(old rowQuerier, tx *sql.Tx, userID string) error {
	var a HolderAgreement
	err := old.QueryRow(`SELECT agreed_at,eula_version,privacy_version,refund_version FROM user_agreements WHERE user_id=?`, userID).
		Scan(&a.AgreedAt, &a.EULA, &a.Privacy, &a.Refund)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return putAgreementTx(tx, userID, a)
}
