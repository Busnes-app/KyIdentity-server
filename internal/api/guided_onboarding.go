package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const guidedCookie = "__Host-kyidentity_onboarding"

func (s *Server) addGuidedRoutes(mux *http.ServeMux, preAuth func(http.Handler) http.Handler) {
	post := func(path string, fn http.HandlerFunc) {
		mux.Handle("POST /api/onboarding/"+path, s.middleware.RateLimit("guided_password", 5, 0.1)(preAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Origin") != s.cfg.Origin || s.cfg.Origin == "" {
				writeAPIError(w, http.StatusForbidden, "invalid_origin", "")
				return
			}
			if !s.middleware.allowRateLimit("guided_password_global", 60, 2) {
				writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
				return
			}
			fn(w, r)
		}))))
	}
	post("password", s.setGuidedPassword)
	post("resume", s.resumeGuidedSetup)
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

func (s *Server) setGuidedPassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Grant, Password string }
	if !decodeNameRequest(w, r, &req) {
		return
	}
	live, err := s.store.GuidedGrantLive(r.Context(), req.Grant)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !live {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	passwordHash, err := auth.HashPasswordContext(r.Context(), req.Password)
	if argonBusy(w, err) {
		return
	}
	if err != nil {
		writeInputError(w, "invalid_password", err)
		return
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	a := s.audit.Prepare("onboarding.password_set", "", "", "", "user", s.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := s.store.SetGuidedPassword(r.Context(), req.Grant, passwordHash, crypto.HashSHA256(raw), a.Row); err != nil {
		writeGuidedRefusal(w, err)
		return
	}
	a.Committed()
	s.issueGuidedSession(w, raw)
}

func (s *Server) resumeGuidedSetup(w http.ResponseWriter, r *http.Request) {
	var req struct{ Address, Password string }
	if !decodeNameRequest(w, r, &req) {
		return
	}
	u, err := s.store.GuidedPasswordCandidate(r.Context(), strings.ToLower(strings.TrimSpace(req.Address)))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	source := s.middleware.rateLimitIP(r)
	var attempts int
	if u != nil {
		attempts, err = s.store.ReserveFailedLogin(u.ID, source)
		if err != nil {
			stepUpInternalError(w)
			return
		}
	}
	if attempts == 0 {
		if !argonBusy(w, auth.DummyVerifyContext(r.Context(), req.Password)) {
			writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		}
		return
	}
	ok, err := auth.VerifyPasswordContext(r.Context(), req.Password, u.PasswordHash)
	if (ok || err != nil) && s.store.ReleaseFailedLogin(u.ID, source) != nil {
		stepUpInternalError(w)
		return
	}
	if argonBusy(w, err) {
		return
	}
	if !ok || err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	a := s.audit.Prepare("onboarding.resumed", "", "", "", "user", s.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := s.store.Org(u.Org()).ResumeGuidedSetup(r.Context(), u, crypto.HashSHA256(raw), a.Row); err != nil {
		writeGuidedRefusal(w, err)
		return
	}
	a.Committed()
	s.issueGuidedSession(w, raw)
}

func (s *Server) issueGuidedSession(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{Name: guidedCookie, Value: raw, Path: "/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(store.GuidedSessionTTL.Seconds())})
	writePlatformJSON(w, http.StatusOK, map[string]string{
		"state": "setting_up", "csrfToken": s.middleware.IssueCSRFToken("guided:" + raw),
	})
}

func writeGuidedRefusal(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	stepUpInternalError(w)
}
