package api

import (
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An app may spend half of its budget (allowApp) on Standing, so its other calls go on.
const suiteStandingBurst, suiteStandingRate = 500, 50

// Standing tells an app what holds now for one person of an organisation it serves.
// GET /api/suite/standing (docs/SUITE-DIRECTORY.md). Multi-tenant only. What can't be read is
// never answered as false: the caller takes a complete "no" as final.
func (h *SuiteHandler) Standing(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if !h.middleware.allowRateLimit("suite_standing:"+caller.ID, suiteStandingBurst, suiteStandingRate) {
		suiteJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limit_exceeded"})
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	org, okOrg := oneID(q, "org")
	sub, okSub := oneID(q, "sub")
	if err != nil || !okOrg || !okSub {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	standing, ok, err := h.store.SuiteStanding(caller.ID, org, sub)
	switch {
	case err != nil:
		suiteUnavailable(w, err)
	case !ok:
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_org"})
	default:
		suiteJSON(w, http.StatusOK, standing)
	}
}

// oneID reads a query value that must be there once and be text a database takes.
func oneID(q url.Values, key string) (string, bool) {
	v := q[key]
	if len(v) != 1 || v[0] == "" || len(v[0]) > 256 || !utf8.ValidString(v[0]) || strings.ContainsRune(v[0], 0) {
		return "", false
	}
	return v[0], true
}
