package api

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func (h *OnboardingHandler) requestTerminationGrant(loadMailer func() func(proof, to, subject, body string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.multiTenant || !h.terminationGrantsEnabled || h.portalClient == "" {
			writeAPIError(w, http.StatusNotFound, "not_found", "")
			return
		}
		hasRedemptionPath, err := h.store.Platform().HasActiveScope(store.ScopeOrgsDelete)
		if err != nil {
			log.Printf("termination grant: check redemption scope: %v", err)
			writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
			return
		}
		if !hasRedemptionPath {
			writeAPIError(w, http.StatusNotFound, "not_found", "")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ip, ua := h.middleware.ClientIP(r), r.UserAgent()
		auditRequest := func(outcome, reason string) error {
			return h.audit.Record("account.termination_grant_requested", "", "", "", "", ip, ua, outcome, map[string]any{"reason": reason})
		}
		if !h.middleware.allowRateLimit("termination_request:"+h.middleware.rateLimitIP(r), 5, 0.05) {
			_ = auditRequest("denied", "rate_limited")
			writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "")
			return
		}
		var req struct {
			Email string `json:"email"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		bad := dec.Decode(&req) != nil || dec.Decode(&struct{}{}) != io.EOF
		if req.Email = powAccount(r, req.Email); bad || strings.TrimSpace(req.Email) == "" {
			_ = auditRequest("denied", "invalid_request")
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		if auditRequest("success", "accepted") != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
			return
		}
		writeGroupJSON(w, map[string]bool{"success": true})
		h.outbox.goSend(r.Context(), func() *outgoing {
			return h.terminationGrantMail(strings.ToLower(strings.TrimSpace(req.Email)), ip, ua, loadMailer())
		})
	}
}

// terminationGrantMail issues a code to the holder with that address and returns the mail with it.
func (h *OnboardingHandler) terminationGrantMail(email, ip, ua string, send func(proof, to, subject, body string) error) *outgoing {
	if send == nil || !h.terminationGrantsEnabled || h.portalClient == "" {
		return nil
	}
	allow := func(id string) bool { return h.middleware.allowRateLimit("termination_holder:"+id, 3, 3.0/3600) }
	grant, err := h.store.Platform().IssueTerminationGrant(email, ip, ua, allow)
	if err != nil {
		log.Printf("termination grant: issuance failed: %v", err)
		return nil
	}
	if grant == nil {
		return nil
	}
	body := "This code deletes your organisation and its data. This can't be undone. Your own access ends at once. Other members who can still sign in have up to 7 days to take their data out. If there are none, the deletion starts at once. The code cannot sign you in.\r\n\r\nEnter it only in the billing portal if you asked to terminate your organisation. It expires in 10 minutes.\r\n\r\n" + grant.Raw + "\r\n"
	return &outgoing{
		send: func() error { return send(grant.Proof, grant.Email, "Code to delete your organisation", body) },
		done: func(err error) {
			if err != nil {
				h.audit.Observe("account.termination_grant_delivery", "", "", grant.UserID, "user", ip, ua, "failure", map[string]any{"reason": mail.SafeError(err)})
			}
		},
	}
}

func (h *OnboardingHandler) loadTerminationMailer() func(proof, to, subject, body string) error {
	settings, err := h.mailSource()
	if err != nil {
		log.Print("termination grant: could not load mail settings")
	}
	if err != nil || settings == nil {
		return nil
	}
	return func(proof, to, subject, body string) error {
		return settings.SendCode(mail.DeletionCode, proof, to, subject, body)
	}
}
