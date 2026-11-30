package api

import (
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func (h *PlatformHandler) refuseHolderToken(w http.ResponseWriter, r *http.Request, org string) {
	h.observe(r, platformTokenFrom(r), org, "platform.refused", "denied", map[string]any{"error": "holder_token_invalid", "method": r.Method, "path": r.URL.Path})
	platformError(w, http.StatusForbidden, "holder_token_invalid", nil)
}

func (h *PlatformHandler) issueOrgBlocksGrant(w http.ResponseWriter, r *http.Request) {
	org := r.PathValue("id")
	ht, ok := r.Context().Value(holderKey{}).(holderToken)
	if !ok || ht.client != h.portalClient || ht.org != org {
		h.refuseHolderToken(w, r, org)
		return
	}
	if body, err := io.ReadAll(io.LimitReader(r.Body, 1)); err != nil || len(body) != 0 {
		platformError(w, http.StatusBadRequest, "invalid_request", nil)
		return
	}
	grant, err := h.store.Platform().IssueOrgBlocksGrant(r.Context(), org, ht.sub, h.portalClient, ht.jti, h.caller(r),
		func(cell, id string, now time.Time) (string, error) {
			return h.oauth.SignOrgBlocksGrant(ht.sub, org, cell, id, now)
		})
	switch {
	case errors.Is(err, store.ErrHolderToken):
		h.refuseHolderToken(w, r, org)
	case err != nil:
		log.Printf("platform api: org blocks grant: %v", err)
		platformError(w, http.StatusServiceUnavailable, "unavailable", nil)
	default:
		writePlatformJSON(w, http.StatusCreated, map[string]string{"grant": grant})
	}
}
