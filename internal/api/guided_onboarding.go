package api

import "net/http"

const guidedCookie = "__Host-kyidentity_onboarding"

// Guided routes never take a password. The credential step completes only through
// store.CompleteGuidedCredential, called by OPAQUE register/finish.
func (s *Server) addGuidedRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/onboarding/status", s.middleware.RateLimit("guided_status", 30, 0.5)(http.HandlerFunc(s.guidedStatus)))
}

func (s *Server) guidedStatus(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(guidedCookie)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	live, err := s.store.GuidedSetupLive(r.Context(), cookie.Value)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !live {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	writePlatformJSON(w, http.StatusOK, map[string]string{
		"state": "setting_up", "csrfToken": s.middleware.IssueCSRFToken("guided:" + cookie.Value),
	})
}
