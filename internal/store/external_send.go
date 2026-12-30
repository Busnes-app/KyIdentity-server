package store

import (
	"database/sql"
	"time"
)

const (
	externalSendRamp = 7 * 24 * time.Hour
	// maxExternalSendGrant is how far ahead billing may set the end of a grant.
	maxExternalSendGrant = 400 * 24 * time.Hour
	// A member's outside mail under a grant, whatever the plan.
	grantedSendPerHour, grantedRecipientsPerDay = 10, 30
)

func migrateExternalSendPayment(tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='first_payment_completed_at')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN first_payment_completed_at BIGINT CHECK (first_payment_completed_at IS NULL OR first_payment_completed_at > 0)`); err != nil {
			return err
		}
	}
	return migrateKyPostSendEntitlements(tx)
}

func migrateExternalSendPaymentPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN IF NOT EXISTS first_payment_completed_at BIGINT CHECK (first_payment_completed_at IS NULL OR first_payment_completed_at > 0)`); err != nil {
		return err
	}
	return migrateKyPostSendEntitlements(tx)
}

func validFirstPayment(at *int64, now time.Time) error {
	if at != nil && (*at <= 0 || *at > now.Add(billingClockSkew).Unix()) {
		return InputError("first_payment_completed_at must be a completed payment time, not in the future")
	}
	return nil
}

// firstPayment is the time to keep of a payment billing reported: never later than this server's
// own clock, however far billing's runs ahead.
func firstPayment(at int64, now time.Time) int64 { return min(at, now.Unix()) }

// Billing owns this fact. Repeated payments must never restart or shorten the ramp.
func recordFirstPaymentTx(tx *sql.Tx, org string, at *int64, now time.Time) error {
	if at == nil {
		return nil
	}
	if err := validFirstPayment(at, now); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE orgs SET first_payment_completed_at=?,revision=`+nextOrgRevisionSQL+`,updated_at=?
 WHERE id=? AND kind='customer' AND first_payment_completed_at IS NULL`, firstPayment(*at, now), now, org)
	return err
}

func externalSendState(at sql.NullInt64, now time.Time) (string, *int64) {
	if !at.Valid || at.Int64 <= 0 || at.Int64 > now.Add(billingClockSkew).Unix() {
		return "none", nil
	}
	if now.Sub(time.Unix(at.Int64, 0)) < externalSendRamp {
		return "ramp", &at.Int64
	}
	return "plan", &at.Int64
}

const externalSendUntilColumn = `external_send_until BIGINT NOT NULL DEFAULT 0 CHECK (external_send_until >= 0)`

// Schema version 86: orgs.external_send_until is when outside mail without a payment ends; 0 is
// no grant.
func migrateExternalSendUntil(tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='external_send_until')`).Scan(&exists); err != nil || exists {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN ` + externalSendUntilColumn)
	return err
}

func migrateExternalSendUntilPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN IF NOT EXISTS ` + externalSendUntilColumn)
	return err
}

// recordExternalSendUntilTx keeps the end of a grant that billing sent and reports whether it
// changed. A time already past is no grant and no error: billing repeats what it stored. It is
// never a payment.
func recordExternalSendUntilTx(tx *sql.Tx, org string, until *int64, now time.Time) (bool, error) {
	if until == nil {
		return false, nil
	}
	if *until < 0 || *until > now.Add(maxExternalSendGrant).Unix() {
		return false, InputError("external_send_until must be 0 or a time at most 400 days ahead")
	}
	res, err := tx.Exec(`UPDATE orgs SET external_send_until=?,revision=`+nextOrgRevisionSQL+`,updated_at=?
 WHERE id=? AND kind='customer' AND external_send_until<>?`, *until, now, org, *until)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
