package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// SessionSettingsHandler serves the global browser session limits.
type SessionSettingsHandler struct {
	store       *store.Store
	audit       *audit.Logger
	middleware  *MiddlewareManager
	multiTenant bool
}

func (h *SessionSettingsHandler) Get(w http.ResponseWriter, r *http.Request) {
	writeGroupJSON(w, h.store.SessionLimits())
}

func (h *SessionSettingsHandler) Put(w http.ResponseWriter, r *http.Request) {
	var req store.SessionLimits
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	badLimits := func() {
		if h.multiTenant {
			http.Error(w, `{"error":"invalid_request","error_description":"Session lifetime must be 1 hour to 24 hours and idle limit 5 minutes to 8 hours, no longer than the lifetime"}`, http.StatusBadRequest)
			return
		}
		http.Error(w, `{"error":"invalid_request","error_description":"Session lifetime must be 1 hour to 7 days and idle limit 5 minutes to 24 hours, no longer than the lifetime"}`, http.StatusBadRequest)
	}
	if err := dec.Decode(&req); err != nil || !req.ValidForTenancy(h.multiTenant) {
		badLimits()
		return
	}
	actor := GetUserFromContext(r.Context())
	// The store fills in old, new and sessionsEnded inside its transaction.
	event := h.audit.Prepare("admin.session_limits_configured", actor.ID, actor.Username, "session_limits", "settings", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if _, err := h.store.SetSessionLimits(req, event.Row); err != nil {
		if errors.Is(err, store.ErrSessionLimits) {
			badLimits()
			return
		}
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	event.Committed()
	writeGroupJSON(w, req)
}
