package store

import (
	"database/sql"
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
)

// mailHasUserTx reports whether Mail was ever told of the account: the connector keeps its
// record when the account loses the app or is disabled, as Mail keeps the mailbox.
func mailHasUserTx(tx *sql.Tx, org, userID string) (has bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sync_resource_state st JOIN paired_systems p ON p.id=st.system_id
 WHERE st.org_id=? AND st.resource_id=? AND st.kind='user' AND (p.system_type='kypost' OR EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=p.id AND a.client_id='kypost')))`, org, userID).Scan(&has)
	return has, err
}

// checkMailboxMoveTx refuses moving a hosted member's mailbox address while Mail has them.
// With putBack staff say that Mail has the new address already; that needs an earlier change.
func checkMailboxMoveTx(tx *sql.Tx, org, userID string, putBack bool) error {
	if has, err := mailHasUserTx(tx, org, userID); err != nil || !has {
		return err
	}
	var moved bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM retired_mailbox_addresses WHERE user_id=?)
 OR EXISTS(SELECT 1 FROM audit_events WHERE org_id=? AND target_id=? AND action='admin.user_mailbox_address_changed' AND outcome='success' AND details_json NOT LIKE '%"oldDomain":""%')`,
		userID, org, userID).Scan(&moved); err != nil {
		return err
	}
	switch {
	case !moved:
		return ErrMailAddressInUse
	case !putBack:
		return ErrMailAddressMoved
	}
	return nil
}

// checkMailEmailTx refuses changing the sign-in email of a single-tenant account Mail has. An
// administrator may confirm the change (User.MailAddressConfirmed): this server cannot tell
// whether Mail hosts the mailbox or only reads one elsewhere. Taking the account's access
// away is never held up.
func checkMailEmailTx(tx *sql.Tx, org string, current, next *User) error {
	if org != DefaultOrgID || next.MailAddressConfirmed || current.Email == "" || strings.EqualFold(current.Email, next.Email) ||
		current.Status == "active" && next.Status == "disabled" {
		return nil
	}
	if has, err := mailHasUserTx(tx, org, current.ID); err != nil || !has {
		return err
	}
	return ErrMailAddressInUse
}
