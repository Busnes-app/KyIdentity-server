package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// SessionHandler lists and revokes browser sessions and per-app token grants. Revocation
// deliberately needs no step-up: shrinking access is the incident-response action a
// possibly-compromised operator must still be able to take quickly.
type SessionHandler struct {
	store      *store.Store
	audit      *audit.Logger
	middleware *MiddlewareManager
	// multiTenant leaves receiver hosts out of delivery errors.
	multiTenant bool
}

func NewSessionHandler(s *store.Store, audit *audit.Logger, mm *MiddlewareManager) *SessionHandler {
	return &SessionHandler{store: s, audit: audit, middleware: mm}
}

type sessionView struct {
	ID           string    `json:"id"`
	Current      bool      `json:"current"`
	IPAddress    string    `json:"ipAddress"`
	UserAgent    string    `json:"userAgent"`
	FactorMethod string    `json:"factorMethod"`
	CreatedAt    time.Time `json:"createdAt"`
	LastActiveAt time.Time `json:"lastActiveAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
	// Workstation sessions name their workstation app.
	WorkstationClientID string `json:"workstationClientId,omitempty"`
	WorkstationApp      string `json:"workstationApp,omitempty"`
}

// writeInventory renders a user's live browser sessions and the apps holding live tokens.
// App entries come from the token registry, not from the apps themselves, so they are
// not a complete inventory of downstream app sessions. Delivery errors name receiver
// hosts, so only an administrator's view carries them.
func (h *SessionHandler) writeInventory(w http.ResponseWriter, org *store.OrgStore, userID, currentSessionID string, admin bool) {
	sessions, err := org.ListUserSessions(userID, h.store.SessionLimits().IdleTTL())
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	apps, err := org.ListUserAppGrants(userID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	deliveries, err := org.ListLogoutDeliveries(userID, 50)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	logouts := logoutViews(deliveries, admin, h.multiTenant)
	views := make([]sessionView, 0, len(sessions))
	for _, s := range sessions {
		views = append(views, sessionView{
			ID: s.ID, Current: s.ID == currentSessionID, IPAddress: s.IPAddress, UserAgent: s.UserAgent,
			FactorMethod: s.FactorMethod, CreatedAt: s.CreatedAt, LastActiveAt: s.LastActiveAt, ExpiresAt: s.ExpiresAt,
			WorkstationClientID: s.WorkstationClientID, WorkstationApp: s.WorkstationApp,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"sessions": views, "apps": apps, "logouts": logouts})
}

// logoutViews is the only shape a delivery leaves the server in: never the claim token,
// the client-scoped sid or the receiver URI, and the transport error only for admins,
// without its text on a hosted server.
func logoutViews(deliveries []store.LogoutDelivery, admin, hosted bool) []logoutDeliveryView {
	out := make([]logoutDeliveryView, 0, len(deliveries))
	for _, d := range deliveries {
		v := logoutDeliveryView{ID: d.ID, ClientID: d.ClientID, ClientName: d.ClientName, Status: d.Status, Waiting: d.Waiting, Attempts: d.Attempts, NextAttemptAt: d.NextAttemptAt, UpdatedAt: d.UpdatedAt}
		if admin {
			v.LastError = d.LastError
			if hosted {
				v.LastError = hostedLogoutError(d.LastError)
			}
		}
		out = append(out, v)
	}
	return out
}

// logoutDeliveryView is one back-channel logout owed to an app: what the app was told, or not.
type logoutDeliveryView struct {
	ID            string    `json:"id"`
	ClientID      string    `json:"clientId"`
	ClientName    string    `json:"clientName"`
	Status        string    `json:"status"`
	Waiting       bool      `json:"waiting"` // queued until the app is on again: no due time, no retry
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"lastError"`
	NextAttemptAt time.Time `json:"nextAttemptAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

// AdminRetryLogout makes a stuck back-channel logout due again with a fresh attempt budget.
func (h *SessionHandler) AdminRetryLogout(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	userID, id := r.PathValue("id"), r.PathValue("deliveryId")
	pending := h.audit.Prepare("admin.logout_retry", admin.ID, admin.Username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"deliveryId": id})
	found, err := orgStore(r).RetryLogoutDeliveryNow(userID, id, pending.Row)
	if err != nil {
		log.Printf("logout retry failed: %v", err)
		stepUpInternalError(w)
		return
	}
	if !found {
		http.Error(w, `{"error":"delivery_not_found"}`, http.StatusNotFound)
		return
	}
	pending.Committed()
	writeSuccess(w)
}

func (h *SessionHandler) ListOwn(w http.ResponseWriter, r *http.Request) {
	h.writeInventory(w, orgStore(r), GetUserFromContext(r.Context()).ID, GetSessionFromContext(r.Context()).ID, false)
}

// RevokeOwn signs out one of the caller's sessions. Revoking the current one also clears
// the browser's cookies so the client does not keep presenting a dead credential.
func (h *SessionHandler) RevokeOwn(w http.ResponseWriter, r *http.Request) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	target := r.PathValue("id")
	pending := h.audit.Prepare("user.session_revoked", user.ID, user.Username, target, "session", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"current": target == sess.ID})
	end := orgStore(r).RevokeSession
	if target == sess.ID {
		end = orgStore(r).SignOut
	}
	if !h.revoke(w, r, pending, func() error { return end(user.ID, target, pending.Row) }) {
		return
	}
	if target == sess.ID {
		clearSessionCookies(w)
	}
	writeSuccess(w)
}

func (h *SessionHandler) RevokeOthers(w http.ResponseWriter, r *http.Request) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	pending := h.audit.Prepare("user.other_sessions_revoked", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if h.revoke(w, r, pending, func() error { return orgStore(r).RevokeOtherSessions(user.ID, sess.ID, pending.Row) }) {
		writeSuccess(w)
	}
}

func (h *SessionHandler) AdminList(w http.ResponseWriter, r *http.Request) {
	if !h.userExists(w, r, r.PathValue("id")) {
		return
	}
	h.writeInventory(w, orgStore(r), r.PathValue("id"), "", true)
}

func (h *SessionHandler) AdminRevokeSession(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	userID, target := r.PathValue("id"), r.PathValue("sid")
	pending := h.audit.Prepare("admin.session_revoked", admin.ID, admin.Username, target, "session", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"userId": userID})
	if h.revoke(w, r, pending, func() error { return orgStore(r).RevokeSession(userID, target, pending.Row) }) {
		writeSuccess(w)
	}
}

func (h *SessionHandler) AdminRevokeApp(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	userID, clientID := r.PathValue("id"), r.PathValue("clientId")
	if !h.userExists(w, r, userID) {
		return
	}
	pending := h.audit.Prepare("admin.app_access_revoked", admin.ID, admin.Username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"clientId": clientID})
	if h.revoke(w, r, pending, func() error { return orgStore(r).RevokeUserClientAccess(userID, clientID, pending.Row) }) {
		writeSuccess(w)
	}
}

// revoke runs a transactional revocation and reports it honestly: a failure must never
// read as success, because the operator stops looking once it does.
func (h *SessionHandler) revoke(w http.ResponseWriter, r *http.Request, pending *audit.Pending, fn func() error) bool {
	err := fn()
	if err == nil {
		pending.Committed()
		return true
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, `{"error":"session_not_found"}`, http.StatusNotFound)
		return false
	}
	log.Printf("%s failed: %v", pending.Row.Action, err)
	h.audit.Observe(pending.Row.Action, pending.Row.ActorID, pending.Row.ActorUsername, pending.Row.TargetID, pending.Row.TargetType, pending.Row.IPAddress, pending.Row.UserAgent, "failure", map[string]any{"error": err.Error()})
	http.Error(w, `{"error":"internal_error","error_description":"Revocation failed; access may still be active"}`, http.StatusInternalServerError)
	return false
}

func (h *SessionHandler) userExists(w http.ResponseWriter, r *http.Request, userID string) bool {
	u, err := orgStore(r).GetUserByID(userID)
	if err != nil || u == nil {
		http.Error(w, `{"error":"user_not_found"}`, http.StatusNotFound)
		return false
	}
	return true
}

func writeSuccess(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// clearSessionCookies expires both the session cookie and its CSRF pair.
func clearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{"kyidentity_session", "kyidentity_csrf"} {
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: "", Path: "/", Expires: time.Unix(0, 0), MaxAge: -1,
			SameSite: http.SameSiteLaxMode, HttpOnly: name == "kyidentity_session",
		})
	}
}
