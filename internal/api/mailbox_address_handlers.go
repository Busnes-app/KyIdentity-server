package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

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
	user, changed, err := orgStore(r).SetMailboxAddress(id, req.MailboxAddress, true, event.Row)
	switch {
	case writeUserDeleted(w, err):
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "user_not_found", "")
	case errors.Is(err, store.ErrMailboxDomain):
		writeAPIError(w, http.StatusBadRequest, "mailbox_domain", "The mailbox address must be on one of the suite mail domains")
	case errors.Is(err, store.ErrMailAddressInUse):
		writeAPIError(w, http.StatusConflict, "mail_address_in_use", "The address was not changed. This person already uses Mail, and Mail can't move a mailbox to another address yet: they would get no mail and could not open it.")
	case errors.Is(err, store.ErrCalendarAddressInUse):
		writeAPIError(w, http.StatusConflict, "calendar_address_in_use", "The address was not changed. This person has access to Calendar, and the address can't be changed any more, because Calendar's encryption is tied to it.")
	case errors.Is(err, store.ErrVaultAddressInUse):
		writeAPIError(w, http.StatusConflict, "vault_address_in_use", "The address was not changed. This person has access to Vault, and the address can't be changed any more, because Vault keeps a person's first address for good.")
	case errors.Is(err, store.ErrMailboxSignsIn):
		writeAPIError(w, http.StatusConflict, "mailbox_signs_in", "The address was not changed. This person signs in with it, and the sign-in address can't move along: it would no longer be confirmed, and apps could refuse them.")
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
