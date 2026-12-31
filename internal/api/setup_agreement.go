package api

import (
	"log"
	"net/http"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// setupAgreement tells the first-setup page what the owner of a setup link or grant still has to
// agree to: {"agreement":null} for nothing. It is for the page only. The step that sets the
// account up checks again, in its own transaction.
func (s *Server) setupAgreement(w http.ResponseWriter, r *http.Request) {
	var req struct{ Kind, Token string }
	if !readHostedCeremony(w, r, &req) {
		return
	}
	var user string
	var err error
	switch req.Kind {
	case "activation":
		user, err = s.store.AccountTokenUser(req.Token, req.Kind)
	case "onboarding_grant":
		user, err = s.store.GuidedGrantUser(r.Context(), req.Token)
	case "hosted_passkey":
		var u *store.User
		if u, err = s.store.HostedPasskeyHolder(req.Token); u != nil {
			user = u.ID
		}
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err == nil && user == "" {
		writeInvalidLink(w)
		return
	}
	var needed *store.Agreement
	if err == nil {
		needed, err = s.store.AgreementNeeded(user)
	}
	if err != nil {
		log.Printf("setup agreement: %v", err)
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, map[string]any{"agreement": needed})
}

func writeAgreementRequired(w http.ResponseWriter) {
	writeAPIError(w, http.StatusConflict, "agreement_required", "Open the current documents and tick the box to agree to them.")
}
