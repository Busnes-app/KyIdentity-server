package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A hosted server's apps are connected by its deployment, so an admin answer there leaves out
// where the server reaches them. Self-hosted answers are unchanged. TestHostedAnswersNameNoAddress.

// hostedSystem's CallbackURL is never set: it hides the embedded one.
type hostedSystem struct {
	store.PairedSystem
	CallbackURL string `json:"callbackUrl,omitempty"`
	Waiting     int    `json:"waiting"`
	Refused     int    `json:"refused"`
}

// hostedClient's BackchannelLogoutURI is never set: it hides the embedded one.
type hostedClient struct {
	store.OAuthClient
	BackchannelLogoutURI string `json:"backchannelLogoutUri,omitempty"`
}

func (h *AdminHandler) systemView(ps store.PairedSystem, b store.SystemBacklog) any {
	if !h.multiTenant {
		return ps
	}
	return hostedSystem{PairedSystem: ps, Waiting: b.Waiting, Refused: b.Refused}
}

func (h *AdminHandler) clientView(c store.OAuthClient) any {
	if !h.multiTenant {
		return c
	}
	return hostedClient{OAuthClient: c}
}

// hostedLogoutError keeps the status number of the app's answer. It drops the reason phrase,
// which the app writes, and a transport error's text, which names the receiver.
func hostedLogoutError(text string) string {
	if text == "" {
		return ""
	}
	if answer, ok := strings.CutPrefix(text, "receiver answered "); ok {
		code, _, _ := strings.Cut(answer, " ")
		if n, err := strconv.Atoi(code); err == nil && n >= 100 && n <= 999 {
			return "receiver answered " + strconv.Itoa(n)
		}
	}
	return "delivery failed"
}

// hostedAlertError keeps why an alert mail was not tried and drops a relay's own text.
func hostedAlertError(text string) string {
	if text == "" || store.AlertNotTried(text) {
		return text
	}
	return "delivery failed"
}

// MatchSystemAddress tells a deployment script whether a connector still points where the script
// expects, without naming the stored address. Multi-tenant only.
func (h *AdminHandler) MatchSystemAddress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CallbackURL string `json:"callbackUrl"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req) != nil || req.CallbackURL == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	sys, err := h.store.GetPairedSystemByID(r.PathValue("id"))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	if sys == nil {
		writeAPIError(w, http.StatusNotFound, "system_not_found", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"match": sys.CallbackURL == req.CallbackURL})
}
