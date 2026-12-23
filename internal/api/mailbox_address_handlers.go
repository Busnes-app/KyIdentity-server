package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// mailAddressStays tells staff why a hosted member's address cannot change.
const mailAddressStays = "The address was not changed. This person already uses Mail, and Mail can't move a mailbox to another address yet: they would get no mail and could not open it."

// PutMailboxAddress is staff setting or changing a hosted member's mailbox address
// (tenancy design, "Mailbox address"). Multi-tenant only: a single-tenant install answers
// 404, as for a route it does not have.
func (h *AdminHandler) PutMailboxAddress(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if !h.allowNameWrite(w, r) {
		return
	}
	var req struct {
		MailboxAddress string `json:"mailboxAddress"`
		// PutBack says that it is the address Mail already has (store.PutBackMailboxAddress).
		PutBack bool `json:"putBack"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	admin := GetUserFromContext(r.Context())
	id := r.PathValue("id")
	event := h.audit.Prepare("admin.user_mailbox_address_changed", admin.ID, admin.Username, id, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	var user *store.User
	var changed bool
	var err error
	if req.PutBack {
		user, changed, err = orgStore(r).PutBackMailboxAddress(id, req.MailboxAddress, event.Row)
	} else {
		user, changed, err = orgStore(r).SetMailboxAddress(id, req.MailboxAddress, true, event.Row)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "user_not_found", "")
	case errors.Is(err, store.ErrMailboxDomain):
		writeAPIError(w, http.StatusBadRequest, "mailbox_domain", "The mailbox address must be on one of the suite mail domains")
	case errors.Is(err, store.ErrMailAddressInUse):
		writeAPIError(w, http.StatusConflict, "mail_address_in_use", mailAddressStays)
	case errors.Is(err, store.ErrMailAddressMoved):
		writeAPIError(w, http.StatusConflict, "mail_address_moved", mailAddressStays+" If their mail stopped after an earlier change, you can put back the address they had before it.")
	case errors.Is(err, store.ErrMailAddressNotPrevious):
		writeAPIError(w, http.StatusConflict, "mail_address_not_previous", "The address was not changed. KyIdentity has no record that this person had that address before. Check the spelling: only an address they had can be put back.")
	case errors.Is(err, store.ErrMailAddressSeveral):
		writeAPIError(w, http.StatusConflict, "mail_address_several", "The address was not changed. This person had more than one address before, and KyIdentity has no record of which one Mail uses. Look it up in Mail; the operator's runbook says how to put it back.")
	case errors.Is(err, store.ErrMailboxAddressTaken), errors.Is(err, store.ErrReservedName):
		writeAPIError(w, http.StatusConflict, "mailbox_address_taken", unavailableName)
	case errors.Is(err, store.ErrMailboxCustomerOnly):
		writeAPIError(w, http.StatusBadRequest, "mailbox_customer_only", "Only customer accounts have a mailbox address")
	case err != nil:
		if !writeNameError(w, err) {
			writeInputError(w, "invalid_request", err)
		}
	default:
		if changed {
			event.Committed()
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": user})
	}
}
