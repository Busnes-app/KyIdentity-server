package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Account links: activation for invited accounts, reset for forgotten passwords. A GET
// on the link only opens the SPA form; only the POST below spends the token, so a mail
// scanner that follows the link cannot consume it.
const (
	ActivationTTL = 24 * time.Hour
	ResetTTL      = 30 * time.Minute
)

// OnboardingHandler owns activation, password reset, password change and mail settings.
type OnboardingHandler struct {
	store         *store.Store
	audit         *audit.Logger
	middleware    *MiddlewareManager
	issuerURL     string
	encryptionKey []byte
	mailSource    mail.Source
	multiTenant   bool
}

func NewOnboardingHandler(s *store.Store, audit *audit.Logger, mm *MiddlewareManager, issuerURL string, encryptionKey []byte) *OnboardingHandler {
	return &OnboardingHandler{store: s, audit: audit, middleware: mm, issuerURL: issuerURL, encryptionKey: encryptionKey,
		mailSource: mail.RuntimeSource(s, encryptionKey, false, "")}
}

func (h *OnboardingHandler) link(kind, raw string) string {
	path := "/reset"
	if kind == "activation" {
		path = "/activate"
	}
	return h.issuerURL + path + "?token=" + raw
}

// issue mints a link for userID and delivers it: by mail when asked and configured,
// otherwise it is returned for the administrator to hand over. The raw link is never
// written to the audit log.
func (h *OnboardingHandler) issue(r *http.Request, actor *store.User, u *store.User, kind string, send bool) (map[string]any, error) {
	ttl := ResetTTL
	if kind == "activation" {
		ttl = ActivationTTL
	}
	var settings *mail.Settings
	if send {
		var err error
		if settings, err = h.mailSource(); err != nil {
			return nil, err
		}
		if settings == nil {
			return nil, errMailNotConfigured
		}
	}
	delivery := "manual"
	if settings != nil {
		delivery = "email"
	}
	pending := h.audit.Prepare("admin.account_link_issued", actor.ID, actor.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"kind": kind, "delivery": delivery})
	org := h.store.Org(u.Org())
	var raw, recipient string
	var err error
	if send {
		raw, recipient, err = org.IssueAccountTokenToEmail(u.ID, kind, ttl, pending.Row)
	} else {
		raw, err = org.IssueAccountToken(u.ID, kind, delivery, ttl, pending.Row)
	}
	if err != nil {
		return nil, err
	}
	pending.Committed()
	out := map[string]any{"kind": kind, "delivery": delivery, "expiresAt": time.Now().UTC().Add(ttl)}
	if settings == nil {
		out["link"] = h.link(kind, raw)
		return out, nil
	}
	if err := settings.Send(recipient, h.subject(kind), h.body(u, kind, raw)); err != nil {
		h.audit.Observe("admin.account_link_delivery", actor.ID, actor.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"kind": kind, "error": err.Error()})
		return nil, errMailFailed
	}
	return out, nil
}

var (
	errMailNotConfigured = errors.New("mail delivery is not configured")
	errMailFailed        = errors.New("mail delivery failed")
)

func (h *OnboardingHandler) subject(kind string) string {
	if kind == "activation" {
		return "Activate your account"
	}
	return "Reset your password"
}

func (h *OnboardingHandler) body(u *store.User, kind, raw string) string {
	if kind == "activation" {
		return "Hello " + u.DisplayName + ",\r\n\r\nAn account named " + u.Username + " was created for you. Open this link within 24 hours to choose a password:\r\n\r\n" + h.link(kind, raw) + "\r\n\r\nIf you did not expect this, ignore this message.\r\n"
	}
	return "Hello " + u.DisplayName + ",\r\n\r\nA password reset was requested for " + u.Username + ". Open this link within 30 minutes to choose a new password:\r\n\r\n" + h.link(kind, raw) + "\r\n\r\nIf you did not request this, ignore this message; your password is unchanged.\r\n"
}

// AdminIssueLink mints an activation link (pending accounts) or a reset link (active
// accounts) at POST /api/admin/users/{id}/activation-link or /reset-link.
func (h *OnboardingHandler) AdminIssueLink(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := GetUserFromContext(r.Context())
		u, err := orgStore(r).GetUserByID(r.PathValue("id"))
		if err != nil || u == nil {
			http.Error(w, `{"error":"user_not_found"}`, http.StatusNotFound)
			return
		}
		var req struct {
			Send bool `json:"send"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		out, err := h.issue(r, admin, u, kind, req.Send || staffCustomerOrg(r))
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, `{"error":"link_not_applicable","error_description":"Activation links are for pending accounts and reset links for active ones"}`, http.StatusConflict)
		case errors.Is(err, errMailNotConfigured):
			http.Error(w, `{"error":"mail_not_configured"}`, http.StatusBadRequest)
		case errors.Is(err, errMailFailed):
			http.Error(w, `{"error":"mail_failed","error_description":"The link was issued but could not be sent; check Mail delivery and issue it again"}`, http.StatusBadGateway)
		case err != nil:
			log.Printf("issue %s link: %v", kind, err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		default:
			writeGroupJSON(w, out)
		}
	}
}

// Redeem spends a link and sets the password: POST /api/auth/activate and
// POST /api/auth/password/reset. Every failure is the same generic answer.
func (h *OnboardingHandler) Redeem(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token    string `json:"token"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" || req.Password == "" {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		action := "auth.password_reset"
		if kind == "activation" {
			action = "auth.account_activated"
		}
		if err := auth.CheckPolicy(req.Password); err != nil {
			writeInputError(w, "password_policy", err)
			return
		}
		// A dead link is refused before the Argon2id hash, so guessing links costs the
		// server one indexed read, not a hash slot every tenant shares. Redemption still
		// checks and spends the link in its own transaction.
		live, err := h.store.AccountTokenLive(req.Token, kind)
		if err != nil {
			log.Printf("redeem %s link: %v", kind, err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		if !live {
			h.invalidLink(w, r, action, kind)
			return
		}
		hash, err := auth.HashPasswordContext(r.Context(), req.Password)
		if argonBusy(w, err) {
			return
		}
		if err != nil {
			writeInputError(w, "password_policy", err)
			return
		}
		pending := h.audit.Prepare(action, "", "", "", "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"kind": kind})
		u, err := h.store.RedeemAccountToken(req.Token, kind, hash, pending.Row)
		if errors.Is(err, store.ErrNotFound) {
			h.invalidLink(w, r, action, kind)
			return
		}
		if err != nil {
			log.Printf("redeem %s link: %v", kind, err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		pending.Row.ActorID, pending.Row.ActorUsername, pending.Row.TargetID = u.ID, u.Username, u.ID
		pending.Committed()
		queueDirectoryPassword(store.NewADKeys(h.encryptionKey), h.store, h.audit, h.middleware, r, u.ID, u.Username, u.ID, hash, req.Password, false)
		writeGroupJSON(w, map[string]any{"success": true, "username": u.Username})
	}
}

func (h *OnboardingHandler) invalidLink(w http.ResponseWriter, r *http.Request, action, kind string) {
	h.audit.Observe(action, "", "", "", "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"kind": kind, "reason": "invalid_link"})
	http.Error(w, `{"error":"invalid_link","error_description":"This link is no longer valid. Ask for a new one."}`, http.StatusBadRequest)
}

// Forgot starts a reset: POST /api/auth/password/forgot. The answer never says whether
// the account exists or mail is configured; per-IP and per-account limits bound abuse.
func (h *OnboardingHandler) Forgot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	if req.Identifier = powAccount(r, req.Identifier); err != nil || strings.TrimSpace(req.Identifier) == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	generic := func() { writeGroupJSON(w, map[string]any{"success": true}) }
	id := strings.TrimSpace(req.Identifier)
	u, err := h.store.GetUserByUsername(id)
	if err == nil && u == nil && strings.Contains(id, "@") {
		u, err = h.store.GetUserByEmail(id)
	}
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if u == nil || u.Status != "active" || u.Pending {
		generic()
		return
	}
	if !h.middleware.allowRateLimit("reset:"+u.ID, 3, 1.0/3600) {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "rate_limited"})
		generic()
		return
	}
	// Only a proven address may receive a reset: an unverified one may belong to whoever
	// typed it in, or to an upstream that renamed the account.
	if u.EmailVerifiedAt == nil {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "email_unverified"})
		generic()
		return
	}
	// An address on a domain a customer org has bound is mail Krotri hosts or hosted: whoever
	// holds that binding can read it, so it never receives a reset.
	if hosted, err := h.store.EmailOnCustomDomain(u.Email); err != nil || hosted {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "custom_domain"})
		generic()
		return
	}
	settings, err := h.mailSource()
	if err != nil || settings == nil {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"reason": "mail_not_configured"})
		generic()
		return
	}
	pending := h.audit.Prepare("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"delivery": "email"})
	raw, err := h.store.Org(u.Org()).IssueAccountToken(u.ID, "reset", "email", ResetTTL, pending.Row)
	if err != nil {
		log.Printf("password reset for %s: %v", u.ID, err)
		generic()
		return
	}
	pending.Committed()
	// The answer goes out before the relay is contacted, so response time is the same
	// for an account that exists and one that does not.
	generic()
	ip, ua := h.middleware.ClientIP(r), r.UserAgent()
	goDB(r.Context(), func() {
		if err := settings.Send(u.Email, h.subject("reset"), h.body(u, "reset", raw)); err != nil {
			h.audit.Observe("auth.password_reset_delivery", u.ID, u.Username, u.ID, "user", ip, ua, "failure", map[string]any{"error": err.Error()})
		}
	})
}

// ResendActivation is the self-service activation resend (tenancy design, "Self-service
// activation resend"): POST /api/auth/activation/resend {"email"}, multi-tenant only. A
// never-activated account holder gets a new link at the address on file. The answer is
// written before any lookup, so neither it nor its timing says whether the address has an
// account; the route's per-IP limit and a per-holder limit bound abuse.
func (h *OnboardingHandler) ResendActivation(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	if req.Email = powAccount(r, req.Email); err != nil || strings.TrimSpace(req.Email) == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	writeGroupJSON(w, map[string]any{"success": true})
	ip, ua := h.middleware.ClientIP(r), r.UserAgent()
	goDB(r.Context(), func() {
		settings, err := h.mailSource()
		if err != nil || settings == nil {
			return // nothing issued, so the old link still works
		}
		// Per holder, so only real accounts hold a bucket: 3 an hour, whichever IP asks.
		allow := func(id string) bool { return h.middleware.allowRateLimit("activation_resend:"+id, 3, 3.0/3600) }
		inv, err := h.store.Platform().ResendHolderActivation(email, ip, ua, time.Now().UTC(), allow)
		if err != nil {
			log.Printf("activation resend: %v", err)
			return
		}
		if inv == nil {
			return
		}
		if err := settings.Send(inv.Email, "Activate your account", inviteMailBody(h.issuerURL, inv)); err != nil {
			h.audit.Observe("account.activation_delivery", inv.UserID, "", inv.UserID, "user", ip, ua, "failure", map[string]any{"error": err.Error()})
		}
	})
}

// ChangePassword is the signed-in path: a step-up grant, then every other session and grant
// ends. POST /api/user/password. Issuing the grant checked the password, so the spent grant is
// the proof; a current password, when sent, is still checked.
func (h *OnboardingHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NewPassword == "" || (req.CurrentPassword == "" && !stepUpSpent(r)) {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if req.CurrentPassword != "" {
		ok, err := auth.VerifyPasswordContext(r.Context(), req.CurrentPassword, user.PasswordHash)
		if argonBusy(w, err) {
			return
		}
		if err != nil || !ok {
			h.audit.Observe("user.password_changed", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"reason": "invalid_password"})
			http.Error(w, `{"error":"invalid_credentials","error_description":"Current password is incorrect"}`, http.StatusUnauthorized)
			return
		}
	}
	if user.PasswordChangeRequired {
		reused, err := auth.VerifyPasswordContext(r.Context(), req.NewPassword, user.PasswordHash)
		if argonBusy(w, err) {
			return
		}
		if err != nil {
			log.Printf("password change for %s: %v", user.ID, err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		if reused {
			writeAPIError(w, http.StatusBadRequest, "password_reused", "Choose a password different from the one you were given")
			return
		}
	}
	hash, err := auth.HashPasswordContext(r.Context(), req.NewPassword)
	if argonBusy(w, err) {
		return
	}
	if err != nil {
		writeInputError(w, "password_policy", err)
		return
	}
	// A constant, not the field: CodeQL treats any "Password…" value reaching the audit log as a secret.
	details := map[string]any{"required": false}
	if user.PasswordChangeRequired {
		details["required"] = true
	}
	pending := h.audit.Prepare("user.password_changed", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", details)
	if err := h.store.Org(user.Org()).ChangePassword(user.ID, sess.ID, hash, pending.Row); errors.Is(err, store.ErrNotFound) {
		// The session was revoked (a reset, a sign-out everywhere) while this request ran.
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	} else if err != nil {
		log.Printf("password change for %s: %v", user.ID, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	pending.Committed()
	queueDirectoryPassword(store.NewADKeys(h.encryptionKey), h.store, h.audit, h.middleware, r, user.ID, user.Username, user.ID, hash, req.NewPassword, false)
	writeSuccess(w)
}

// An account that must choose a new password may only read its identity, change the
// password through its step-up, or leave. Factor enrollment stays open so an account that
// signed in with a recovery code can replace the lost factor its step-up needs.
func passwordChangeRouteAllowed(method, path string) bool {
	return method+" "+path == "POST /api/user/password" || enrollmentRouteAllowed(method, path)
}
func passwordChangeOperationAllowed(operation string) bool {
	return operation == "POST /api/user/password" || enrollmentOperationAllowed(operation)
}
func writePasswordChangeRequired(w http.ResponseWriter) {
	writeAPIError(w, http.StatusForbidden, "password_change_required", "Choose a new password to continue.")
}

// Mail settings: GET returns everything but the password; PUT stores (blank password
// keeps the stored one, blank host clears delivery); POST test sends to the caller.
func (h *OnboardingHandler) GetMail(w http.ResponseWriter, r *http.Request) {
	settings, err := h.mailSource()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	writeGroupJSON(w, settings.View())
}

func (h *OnboardingHandler) PutMail(w http.ResponseWriter, r *http.Request) {
	if h.multiTenant {
		writeAPIError(w, http.StatusForbidden, "mail_deployment_managed", "Mail delivery is managed by the deployment")
		return
	}
	admin := GetUserFromContext(r.Context())
	var req mail.Settings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Host) == "" {
		cleared := h.audit.Prepare("admin.mail_configured", admin.ID, admin.Username, "mail", "settings", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"configured": false})
		if err := h.store.EditSettings(cleared.Row, func(st store.Settings) error { return mail.Clear(st) }); err != nil {
			log.Printf("mail settings clear failed: %v", err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		cleared.Committed()
		writeGroupJSON(w, (*mail.Settings)(nil).View())
		return
	}
	// Validate first: the audit row names the trimmed host.
	if err := req.Validate(); err != nil {
		writeInputError(w, "invalid_request", err)
		return
	}
	saved := h.audit.Prepare("admin.mail_configured", admin.ID, admin.Username, "mail", "settings", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"configured": true, "host": req.Host, "port": req.Port, "security": req.Security})
	if err := h.store.EditSettings(saved.Row, func(st store.Settings) error { return mail.Save(st, h.encryptionKey, &req) }); err != nil {
		writeInputError(w, "invalid_request", err)
		return
	}
	saved.Committed()
	writeGroupJSON(w, req.View())
}

func (h *OnboardingHandler) TestMail(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	settings, err := h.mailSource()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if settings == nil {
		http.Error(w, `{"error":"mail_not_configured"}`, http.StatusBadRequest)
		return
	}
	err = settings.Send(admin.Email, "KySignOn mail test", "This message confirms that KySignOn can send mail.\r\n")
	outcome, details := "success", map[string]any{"to": admin.Email}
	if err != nil {
		outcome, details["error"] = "failure", err.Error()
	}
	h.audit.Observe("admin.mail_tested", admin.ID, admin.Username, "mail", "settings", h.middleware.ClientIP(r), r.UserAgent(), outcome, details)
	if err != nil {
		// The relay's own refusal is what the administrator needs to fix it.
		writeAPIError(w, http.StatusBadGateway, "mail_failed", err.Error())
		return
	}
	writeSuccess(w)
}
