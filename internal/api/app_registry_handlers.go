package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func writeAppRegistryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrAppLinkConflict):
		// A named reason is a fixed text of the store and carries no data of its own.
		detail := "Connections overlap, or the selection is stale; refresh before trying again."
		if reason, ok := strings.CutPrefix(err.Error(), store.ErrAppLinkConflict.Error()+": "); ok {
			detail = "Nothing was changed: " + reason + "."
		}
		writeAPIError(w, http.StatusConflict, "link_conflict", detail)
	case errors.Is(err, store.ErrAppRecordMissing):
		http.Error(w, `{"error":"not_found","error_description":"Application record no longer exists"}`, http.StatusNotFound)
	default:
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
	}
}
func (h *AdminHandler) ListAppRecords(w http.ResponseWriter, r *http.Request) {
	p, err := parseGroupPage(r)
	if err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	// An app owner sees the apps they own and nothing about the rest.
	var records []store.AppRecord
	var total int
	if a := accessFromContext(r.Context()); a.Admin || a.Auditor {
		records, total, err = h.store.ListAppRecords(p.Query, p.Limit, p.Offset)
	} else {
		records, total, err = h.store.ListAppRecordsOwnedBy(GetUserFromContext(r.Context()).ID, p.Query, p.Limit, p.Offset)
	}
	if err != nil {
		writeAppRegistryError(w, err)
		return
	}
	writeGroupJSON(w, map[string]any{"records": records, "total": total, "limit": p.Limit, "offset": p.Offset})
}
func (h *AdminHandler) LinkAppRecords(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SourceID       string `json:"sourceId"`
		TargetRevision int    `json:"targetRevision"`
		SourceRevision int    `json:"sourceRevision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SourceID == "" || len(req.SourceID) > 200 || req.TargetRevision < 1 || req.SourceRevision < 1 {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	actor := GetUserFromContext(r.Context())
	event := h.audit.Prepare("admin.app_linked", actor.ID, actor.Username, r.PathValue("id"), "application", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := h.store.LinkAppRecords(r.PathValue("id"), req.SourceID, req.TargetRevision, req.SourceRevision, event.Row); err != nil {
		writeAppRegistryError(w, err)
		return
	}
	event.Committed()
	writeGroupJSON(w, map[string]bool{"success": true})
}
func (h *AdminHandler) UnlinkAppRecord(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string `json:"kind"`
		Revision int    `json:"revision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Revision < 1 || (req.Kind != "client" && req.Kind != "launcher" && req.Kind != "system") {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	actor := GetUserFromContext(r.Context())
	event := h.audit.Prepare("admin.app_unlinked", actor.ID, actor.Username, r.PathValue("id"), "application", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	id, err := h.store.UnlinkAppRecord(r.PathValue("id"), req.Kind, req.Revision, event.Row)
	if err != nil {
		writeAppRegistryError(w, err)
		return
	}
	event.Committed()
	writeGroupJSON(w, map[string]string{"id": id})
}

// SetStaffOrgApp turns an app on or off for the staff org (multi-tenant): billing's
// platform API reaches customer orgs only. Any other org answers 404.
func (h *AdminHandler) SetStaffOrgApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Enabled == nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	actor := GetUserFromContext(r.Context())
	event := h.audit.Prepare("admin.staff_org_app_changed", actor.ID, actor.Username, r.PathValue("id"), "application", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"enabled": *req.Enabled})
	err := orgStore(r).SetStaffApp(r.PathValue("id"), *req.Enabled, event.Row)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "Only the staff organisation's apps are set here.")
	case errors.Is(err, store.ErrInvalidApps):
		writeAPIError(w, http.StatusBadRequest, "invalid_apps", "The application has no OAuth client.")
	case err != nil:
		writeAppRegistryError(w, err)
	default:
		event.Committed()
		writeGroupJSON(w, map[string]bool{"enabled": *req.Enabled})
	}
}
