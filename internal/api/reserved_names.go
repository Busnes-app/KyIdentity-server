package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const (
	nameCheckPath   = "/api/suite/v1/reserved-names/check"
	unavailableName = "This name isn’t available. Choose another or contact support."
)

func decodeNameRequest(w http.ResponseWriter, r *http.Request, req any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(req) != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return false
	}
	return true
}

func writeNameError(w http.ResponseWriter, err error) bool {
	var input store.InputError
	switch {
	case errors.Is(err, store.ErrStaffName):
		writeAPIError(w, http.StatusBadRequest, "staff_name_required", store.ErrStaffName.Error())
	case errors.Is(err, store.ErrReservedName):
		writeAPIError(w, http.StatusConflict, "name_unavailable", unavailableName)
	case errors.Is(err, store.ErrNamePolicy):
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "")
	case errors.As(err, &input), errors.Is(err, store.ErrMailboxDomain):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
	default:
		return false
	}
	return true
}

func (h *SuiteHandler) CheckNames(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if caller.ID != "kypost" && caller.ID != "kymessage" {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return
	}
	var req struct {
		Org    string            `json:"org_id"`
		Region string            `json:"home_region"`
		Target string            `json:"target"`
		Claims []store.NameClaim `json:"claims"`
	}
	if !decodeNameRequest(w, r, &req) {
		return
	}
	org, err := uuid.Parse(req.Org)
	if err != nil || org.String() != req.Org {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if !h.middleware.allowRateLimit("name_check_org:"+caller.ID+":"+req.Org, 30, 0.5) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return
	}
	revision, decision, err := h.store.CheckSuiteNames(r.Context(), caller.ID, req.Org, req.Region, req.Target, req.Claims)
	if err != nil {
		if !writeNameError(w, err) {
			writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"policy_revision": revision, "decision_id": decision})
}

func (h *AdminHandler) nameStaffActor(w http.ResponseWriter, r *http.Request) (*store.User, *store.AuditEvent) {
	u := GetUserFromContext(r.Context())
	if !h.middleware.allowRateLimit("name_policy_staff:"+u.ID, 20, 0.25) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return nil, nil
	}
	return u, &store.AuditEvent{ActorID: u.ID, ActorUsername: u.Username, IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent()}
}

func (h *AdminHandler) nameException(w http.ResponseWriter, r *http.Request) {
	u, actor := h.nameStaffActor(w, r)
	if u == nil {
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.store.Platform().RevokeNameException(r.Context(), u.Org(), r.PathValue("id"), actor); err != nil {
			if !writeNameError(w, err) {
				writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var req store.NameException
	if !decodeNameRequest(w, r, &req) {
		return
	}
	id, err := h.store.Platform().GrantNameException(r.Context(), u.Org(), req, actor)
	writeNameEditResult(w, id, err)
}

func (h *AdminHandler) nameRule(w http.ResponseWriter, r *http.Request) {
	u, actor := h.nameStaffActor(w, r)
	if u == nil {
		return
	}
	var req struct {
		Org   string `json:"org_id"`
		Value string `json:"value"`
	}
	if !decodeNameRequest(w, r, &req) {
		return
	}
	id, err := h.store.Platform().EditNameRule(r.Context(), u.Org(), req.Org, r.PathValue("id"), req.Value, actor)
	writeNameEditResult(w, id, err)
}

func writeNameEditResult(w http.ResponseWriter, id string, err error) {
	if err != nil {
		if !writeNameError(w, err) {
			writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (h *AdminHandler) nameReport(w http.ResponseWriter, r *http.Request) {
	if u, _ := h.nameStaffActor(w, r); u == nil {
		return
	}
	cursor := r.URL.Query().Get("cursor")
	if len(cursor) > 128 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	report, err := orgStore(r).ReservedNameReport(r.Context(), cursor)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (h *PlatformHandler) nameWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := platformTokenFrom(r)
		org, err := uuid.Parse(r.PathValue("id"))
		if !h.middleware.allowRateLimit("name_write_token:"+tok.ID, 60, 1) ||
			err == nil && !h.middleware.allowRateLimit("name_write_org:"+org.String(), 60, 1) {
			platformError(w, http.StatusTooManyRequests, "rate_limited", nil)
			return
		}
		next(w, r)
	}
}

func (h *AdminHandler) allowNameWrite(w http.ResponseWriter, r *http.Request) bool {
	if !h.multiTenant {
		return true
	}
	u := GetUserFromContext(r.Context())
	if !h.middleware.allowRateLimit("name_write_staff:"+u.ID, 60, 1) ||
		!h.middleware.allowRateLimit("name_write_org:"+orgStore(r).ID().String(), 60, 1) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return false
	}
	return true
}
