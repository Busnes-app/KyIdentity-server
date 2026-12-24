package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An administrator's deletion can be taken back until the account is erased
// (store.DeleteUser, docs/ACCOUNTS-AND-ACCESS.md, "Deleting an account").

// writeUserDeleted answers a change of an account that waits for its erasure.
func writeUserDeleted(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, store.ErrUserDeleted) {
		return false
	}
	writeAPIError(w, http.StatusConflict, "user_deleted", "Nothing was changed. This account is deleted; restore it first.")
	return true
}

// DeletedUsers lists the accounts that wait for their erasure, and counts the people an
// earlier release deleted whose data is still in the apps.
func (h *AdminHandler) DeletedUsers(w http.ResponseWriter, r *http.Request) {
	users, earlier, err := orgStore(r).DeletedUsers()
	if err != nil {
		log.Printf("deleted users: %v", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users, "earlier": earlier})
}

// RestoreUser gives a deleted account back.
func (h *AdminHandler) RestoreUser(w http.ResponseWriter, r *http.Request) {
	admin, id := GetUserFromContext(r.Context()), r.PathValue("id")
	restored := h.audit.Prepare("admin.user_restored", admin.ID, admin.Username, id, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"userId": id})
	u, err := orgStore(r).RestoreUser(id, restored.Row)
	if err != nil {
		writeDeletionError(w, "restore user", err)
		return
	}
	restored.Committed()
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

// EraseUser erases a deleted account now. The administrator types its username. On a hosted
// server a customer's data goes only at the account holder's word (the platform API), never
// at the staff's.
func (h *AdminHandler) EraseUser(w http.ResponseWriter, r *http.Request) {
	admin, id := GetUserFromContext(r.Context()), r.PathValue("id")
	if staffCustomerOrg(r) {
		h.audit.Observe("account.erased", admin.ID, admin.Username, id, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "account_holder_only"})
		writeAPIError(w, http.StatusForbidden, "account_holder_only", "Only the account holder can erase a member of this organisation before the date.")
		return
	}
	var req struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	erased := h.audit.Prepare("account.erased", admin.ID, admin.Username, id, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"by": admin.ID})
	if err := orgStore(r).EraseDeletedUser(id, req.Confirm, erased.Row); err != nil {
		writeDeletionError(w, "erase user", err)
		return
	}
	erased.Committed()
	writeJSON(w, http.StatusOK, map[string]any{"erased": true})
}

// EraseEarlierDeletions says that the data of the people an earlier release deleted may go.
func (h *AdminHandler) EraseEarlierDeletions(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	asked := h.audit.Prepare("admin.earlier_deletions_erased", admin.ID, admin.Username, "", "", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	n, err := orgStore(r).EraseEarlierDeletions(asked.Row)
	if err != nil {
		writeDeletionError(w, "erase earlier deletions", err)
		return
	}
	asked.Committed()
	writeJSON(w, http.StatusOK, map[string]any{"count": n})
}

func writeDeletionError(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "user_not_found", "")
	case errors.Is(err, store.ErrUserNotDeleted):
		writeAPIError(w, http.StatusConflict, "user_not_deleted", "This account isn't deleted.")
	case errors.Is(err, store.ErrEraseConfirm):
		writeAPIError(w, http.StatusBadRequest, "confirm_mismatch", "Type the username exactly as shown.")
	case errors.Is(err, store.ErrOrgNotActive):
		writeAPIError(w, http.StatusConflict, "org_not_active", "The organisation is not active.")
	case errors.Is(err, store.ErrSeatLimit):
		writeAPIError(w, http.StatusConflict, "seat_limit", "The org has no free seat; remove a member or raise the seat limit")
	case errors.Is(err, store.ErrEnrollmentPolicy):
		enrollmentError(w, err)
	case writeNameError(w, err):
	default:
		log.Printf("%s: %v", what, err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
	}
}
