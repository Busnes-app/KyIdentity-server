package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// Mail (KyPost) makes a person's mailbox at the address it is first told, and cannot move it
// to another one yet: after a change the person gets no mail and cannot open Mail until the
// first address is back. So the address stays while Mail has the person. That address is the
// mailbox address of a hosted member (setMailboxAddressTx) and the sign-in email in a
// single-tenant install (updateUserTx). Once Mail carries a change out, remove this file and
// its two callers.
var (
	// ErrMailAddressInUse refuses the change.
	ErrMailAddressInUse = errors.New("Mail already uses the account's address")
	// ErrMailAddressMoved refuses it too, but the address was changed before: staff may put
	// back the one Mail has (PutBackMailboxAddress).
	ErrMailAddressMoved = errors.New("Mail already uses an address of this account")
	// ErrMailAddressNotPrevious refuses putting back an address without a record that the
	// account left it.
	ErrMailAddressNotPrevious = errors.New("the account did not have this address before")
	// ErrMailAddressSeveral refuses it when the account left more than one address: which of
	// them Mail has is not recorded here.
	ErrMailAddressSeveral = errors.New("the account had several addresses before")
	// ErrMailDoesNotUseEmail refuses a confirmed change of an upstream directory's email when
	// Mail has no record of the account: the email then stays the upstream's.
	ErrMailDoesNotUseEmail = errors.New("the email is the upstream directory's and Mail does not use it")
)

// mailHasUserTx reports whether Mail was ever told of the account: the connector keeps its
// record when the account loses the app or is disabled, as Mail keeps the mailbox.
func mailHasUserTx(tx *sql.Tx, org, userID string) (has bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sync_resource_state st JOIN paired_systems p ON p.id=st.system_id
 WHERE st.org_id=? AND st.resource_id=? AND st.kind='user' AND (p.system_type='kypost' OR EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=p.id AND a.client_id='kypost')))`, org, userID).Scan(&has)
	return has, err
}

// checkMailboxMoveTx refuses moving a hosted member's mailbox address while Mail has them.
// With putBack staff say that addr is the one Mail already has: it must then be one this
// account left, which is kept as a hash since schema version 63, and the only one: nothing
// here says which of several Mail was told. Those, and a change from before that version, are
// settled by hand (docs/RUNBOOKS.md, "Mailbox addresses that stay unavailable").
func (s *Store) checkMailboxMoveTx(tx *sql.Tx, org, userID, addr string, putBack bool) error {
	if has, err := mailHasUserTx(tx, org, userID); err != nil || !has {
		return err
	}
	if !putBack {
		var left bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM retired_mailbox_addresses WHERE user_id=?)`, userID).Scan(&left); err != nil {
			return err
		}
		if left {
			return ErrMailAddressMoved
		}
		return ErrMailAddressInUse
	}
	hash, err := s.retiredAddressHash(tx, addr, false)
	if err != nil {
		return err
	}
	var left, theirs int
	if err := tx.QueryRow(`SELECT COUNT(*),COALESCE(SUM(CASE WHEN hash=? THEN 1 ELSE 0 END),0) FROM retired_mailbox_addresses WHERE user_id=?`, hash, userID).Scan(&left, &theirs); err != nil {
		return err
	}
	switch {
	case left > 1:
		return ErrMailAddressSeveral
	case theirs == 0:
		return ErrMailAddressNotPrevious
	}
	return nil
}

// checkMailEmailTx refuses changing the sign-in email of a single-tenant account Mail has. An
// administrator may confirm the change (User.MailAddressConfirmed): this server cannot tell
// whether Mail hosts the mailbox or only reads one elsewhere. The confirmation also passes for
// an email an upstream directory owns, but only here, where it means something.
//
// Taking the account's access away is never held up: the email then stays as it is, or the
// person would be locked out of Mail once the account is enabled again. An upstream sends the
// whole account each time, so its update of a disabled one is not refused either, whether it
// repeats that or enables the account again.
func checkMailEmailTx(tx *sql.Tx, org string, audit *AuditEvent, current, next *User) error {
	if org != DefaultOrgID || mailCase(current.Email) == mailCase(next.Email) {
		return nil
	}
	upstream := current.SourceConnectorID != ""
	has, err := mailHasUserTx(tx, org, current.ID)
	switch {
	case err != nil:
		return err
	case next.MailAddressConfirmed && has:
		return addAuditDetail(audit, "mailAddressConfirmed")
	case next.MailAddressConfirmed && upstream:
		return ErrMailDoesNotUseEmail
	case !has || current.Email == "":
		return nil
	case current.Status == "active" && next.Status == "disabled", upstream && current.Status == "disabled":
		next.Email = current.Email
		return addAuditDetail(audit, "emailKept")
	}
	return ErrMailAddressInUse
}

// mailCase is email with the one difference Mail does not see removed: the case of ASCII
// letters. Unicode folding would also take "ſam" for "sam".
func mailCase(email string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, email)
}

// addAuditDetail sets one flag beside the details the caller wrote.
func addAuditDetail(audit *AuditEvent, flag string) error {
	if audit == nil {
		return nil
	}
	details := map[string]any{}
	if audit.DetailsJSON != "" {
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return err
		}
	}
	details[flag] = true
	setAuditDetails(audit, details)
	return nil
}
