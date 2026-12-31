package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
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
	store                    *store.Store
	audit                    *audit.Logger
	middleware               *MiddlewareManager
	issuerURL                string
	encryptionKey            []byte
	mailSource               mail.Source
	multiTenant              bool
	terminationGrantsEnabled bool
	portalClient             string
	// activationSink answers a .test recipient's activation link instead of mailing it
	// (KYIDENTITY_ACTIVATION_SINK; staging and e2e builds only).
	activationSink bool
	pow            *auth.PoW      // nil with the check off
	background     sync.WaitGroup // work after the answer; tests and stopping wait on it
	outbox         *outbox
}

func NewOnboardingHandler(s *store.Store, audit *audit.Logger, mm *MiddlewareManager, issuerURL string, encryptionKey []byte) *OnboardingHandler {
	h := &OnboardingHandler{store: s, audit: audit, middleware: mm, issuerURL: issuerURL, encryptionKey: encryptionKey,
		mailSource: mail.RuntimeSource(s, encryptionKey, false, "", nil)}
	h.outbox = newOutbox(&h.background)
	return h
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
	org := h.store.Org(u.Org())
	// The sink is decided on the address read in the issuing transaction, not on u: a
	// change to a real address in between falls back to mail and returns no token.
	var raw, recipient string
	ordinaryOnly := !accessFromContext(r.Context()).Admin // permRecovery, again under the lock
	var settings *mail.Settings
	var err error
	if send && kind == "activation" && h.activationSink && isTestAddress(u.Email) {
		pending := h.audit.Prepare("admin.account_link_issued", actor.ID, actor.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"kind": kind, "delivery": "sink"})
		raw, err = org.IssueManualTokenIf(u.ID, kind, ttl, pending.Row, ordinaryOnly, isTestAddress)
		if err == nil {
			pending.Committed()
			return map[string]any{"kind": kind, "delivery": "sink", "expiresAt": time.Now().UTC().Add(ttl), "link": h.link(kind, raw)}, nil // the link rides a header, see AdminIssueLink
		}
		if !errors.Is(err, store.ErrAddressChanged) {
			return nil, err
		}
	}
	if send {
		if settings, err = h.mailSource(); err != nil {
			return nil, err
		}
		if settings == nil {
			return nil, errMailNotConfigured
		}
	}
	notice := ""
	if settings != nil && kind == "activation" && staffCustomerOrg(r) {
		holder, err := org.AccountHolder(u.ID)
		if err != nil {
			return nil, err
		}
		if !holder {
			notice = memberAddressNotice
		}
	}
	delivery := "manual"
	if settings != nil {
		delivery = "email"
	}
	pending := h.audit.Prepare("admin.account_link_issued", actor.ID, actor.Username, u.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"kind": kind, "delivery": delivery})
	if send {
		raw, recipient, err = org.IssueAccountTokenToEmail(u.ID, kind, ttl, pending.Row)
	} else {
		raw, err = org.IssueManualTokenIf(u.ID, kind, ttl, pending.Row, ordinaryOnly, nil)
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
	if err := settings.SendCode(linkMailKind(kind), crypto.HashSHA256(raw), recipient, h.subject(kind), h.body(u, kind, raw, notice)); err != nil {
		if errors.Is(err, mail.ErrQueued) {
			out["queued"] = true // not sent yet: it goes out, or a newer link takes its place
			return out, nil
		}
		h.audit.Observe("admin.account_link_delivery", actor.ID, "", u.ID, "user", h.middleware.ClientIP(r), "", "failure", map[string]any{"kind": kind, "reason": mail.SafeError(err)})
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

// body is the mail with a link. notice is memberAddressNotice in an activation mail to a
// customer org's member, otherwise empty; a reset mail has none.
func (h *OnboardingHandler) body(u *store.User, kind, raw, notice string) string {
	if kind == "activation" {
		return "Hello " + u.DisplayName + ",\r\n\r\nAn account named " + u.Username + " was created for you. Open this link within 24 hours to choose a password:\r\n\r\n" + h.link(kind, raw) + "\r\n\r\n" + notice + "If you did not expect this, ignore this message.\r\n"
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
		if u.EraseAfter != nil { // it is disabled, so no link would be issued anyway
			writeUserDeleted(w, store.ErrUserDeleted)
			return
		}
		var req struct {
			Send bool `json:"send"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		out, err := h.issue(r, admin, u, kind, req.Send || staffCustomerOrg(r))
		switch {
		case errors.Is(err, store.ErrAdminAccount):
			writeForbidden(w)
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, `{"error":"link_not_applicable","error_description":"Activation links are for pending accounts and reset links for active ones"}`, http.StatusConflict)
		case errors.Is(err, store.ErrEmailUnsettled):
			writeAPIError(w, http.StatusConflict, "email_unsettled", "This email may not be theirs any more, so nothing was sent to it. In Edit user, confirm it or enter the right one, or hand over the link yourself.")
		case errors.Is(err, errMailNotConfigured):
			http.Error(w, `{"error":"mail_not_configured"}`, http.StatusBadRequest)
		case errors.Is(err, errMailFailed):
			http.Error(w, `{"error":"mail_failed","error_description":"The link was issued but could not be sent; check Mail delivery and issue it again"}`, http.StatusBadGateway)
		case err != nil:
			log.Printf("issue %s link: %v", kind, err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		default:
			if out["delivery"] == "sink" {
				w.Header().Set(activationURLHeader, out["link"].(string))
				delete(out, "link")
			}
			writeGroupJSON(w, out)
		}
	}
}

func (h *OnboardingHandler) invalidLink(w http.ResponseWriter, r *http.Request, action, kind string) {
	h.audit.Observe(action, "", "", "", "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"kind": kind, "reason": "invalid_link"})
	http.Error(w, `{"error":"invalid_link","error_description":"This link is no longer valid. Ask for a new one."}`, http.StatusBadRequest)
}

// forgotTargetBurst and forgotTargetRate match the password_forgot address window.
const forgotTargetBurst, forgotTargetRate = 5, 0.05

// forgotTargetKey is the shared window on a reset target. PoWAccountBinding folds case and
// outer space, so every variant the lookup could match (it is exact) shares one bucket.
func forgotTargetKey(id string) string { return "password_forgot_target:" + auth.PoWAccountBinding(id) }

// forgotFriction is the PoW ceiling hook: a reset name whose shared window is spent gets the
// largest puzzle on every replica. It reads the window without spending it.
func (s *Server) forgotFriction(purpose, account string) bool {
	return purpose == "forgot" && !s.middleware.peekRateLimit(forgotTargetKey(account), forgotTargetBurst, forgotTargetRate)
}

// forgotTargetOpen spends one request of the shared window on a reset name and reports
// whether the request may go ahead; it has answered when not.
//
// The route's address window counts per replica (#477), so the fleet-wide bound is this
// shared one on the target, the address window's numbers. Spent, it is friction, never a
// refusal (owner: slow, never lock out): a 429 here let anyone with base proofs keep an
// owner's resets away for good. forgotFriction prices the name's puzzle at the ceiling,
// and a request carrying a proof that size goes ahead; the per-account reset:<id> cap
// still bounds the mail. It is read before any lookup, so it answers alike for every name.
// ponytail: with the check off there is no friction to apply, so a spent window admits
// the request and the route's address window and the mail cap are the bound.
func (h *OnboardingHandler) forgotTargetOpen(w http.ResponseWriter, r *http.Request, id string) bool {
	if !h.middleware.allowRateLimit(forgotTargetKey(id), forgotTargetBurst, forgotTargetRate) &&
		h.pow != nil && auth.PoWSolvedMax(r.Header.Get(PoWHeader)) < h.pow.Ceiling()/2 {
		writeAPIError(w, http.StatusPreconditionRequired, "pow_required", "Fetch a new challenge from /api/auth/pow, solve it and send it in the KyIdentity-PoW header.")
		return false
	}
	return true
}

// Forgot starts a reset: POST /api/auth/password/forgot. The answer is written before any
// lookup, so neither it nor its timing says whether the account exists, has a verified
// address or mail is configured (audit U1-3); per-IP and per-account limits bound abuse.
func (h *OnboardingHandler) Forgot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	if req.Identifier = powAccount(r, req.Identifier); err != nil || strings.TrimSpace(req.Identifier) == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	id, ip, ua := strings.TrimSpace(req.Identifier), h.middleware.ClientIP(r), r.UserAgent()
	if !h.forgotTargetOpen(w, r, id) {
		return
	}
	writeGroupJSON(w, map[string]any{"success": true})
	h.outbox.goSend(r.Context(), func() *outgoing { return h.forgot(id, ip, ua) })
}

// resetAccount is the activated account a reset name means, or nil.
func (h *OnboardingHandler) resetAccount(id string) *store.User {
	u, err := h.store.GetUserByUsername(id)
	if err == nil && u == nil && strings.Contains(id, "@") {
		u, err = h.store.GetUserByEmail(id)
	}
	if err != nil {
		log.Printf("password reset lookup: %v", err)
		return nil
	}
	if u == nil || u.Status != "active" || u.Pending {
		return nil
	}
	return u
}

// forgot issues a reset link for the account id names and returns the mail with it.
func (h *OnboardingHandler) forgot(id, ip, ua string) *outgoing {
	u := h.resetAccount(id)
	if u == nil {
		return nil
	}
	if !h.middleware.allowRateLimit("reset:"+u.ID, 3, 1.0/3600) {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "denied", map[string]any{"reason": "rate_limited"})
		return nil
	}
	// Only a proven address may receive a reset: an unverified one may belong to whoever
	// typed it in, or to an upstream that renamed the account.
	if u.EmailVerifiedAt == nil {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "denied", map[string]any{"reason": "email_unverified"})
		return nil
	}
	// An address on a domain a customer org has bound is mail Krotri hosts or hosted: whoever
	// holds that binding can read it, so it never receives a reset.
	if hosted, err := h.store.EmailOnCustomDomain(u.Email); err != nil || hosted {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "denied", map[string]any{"reason": "custom_domain"})
		return nil
	}
	settings, err := h.mailSource()
	if err != nil || settings == nil {
		h.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "failure", map[string]any{"reason": "mail_not_configured"})
		return nil
	}
	pending := h.audit.Prepare("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "success", map[string]any{"delivery": "email"})
	raw, recipient, err := h.store.Org(u.Org()).IssueVerifiedResetTokenToEmail(u.ID, u.Email, ResetTTL, pending.Row)
	if err != nil {
		log.Printf("password reset for %s: %v", u.ID, err)
		return nil
	}
	pending.Committed()
	return &outgoing{
		send: func() error {
			return settings.SendCode(mail.PasswordReset, crypto.HashSHA256(raw), recipient, h.subject("reset"), h.body(u, "reset", raw, ""))
		},
		done: func(err error) {
			if err != nil {
				h.audit.Observe("auth.password_reset_delivery", u.ID, "", u.ID, "user", ip, "", "failure", map[string]any{"reason": mail.SafeError(err)})
			}
		},
	}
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
	h.outbox.goSend(r.Context(), func() *outgoing {
		settings, err := h.mailSource()
		if err != nil || settings == nil {
			return nil // nothing issued, so the old link still works
		}
		// Per holder, so only real accounts hold a bucket: 3 an hour, whichever IP asks.
		allow := func(id string) bool { return h.middleware.allowRateLimit("activation_resend:"+id, 3, 3.0/3600) }
		inv, err := h.store.Platform().ResendHolderActivation(email, ip, ua, time.Now().UTC(), allow)
		if err != nil {
			log.Printf("activation resend: %v", err)
			return nil
		}
		if inv == nil {
			return nil
		}
		return &outgoing{
			send: func() error {
				return settings.SendCode(mail.Invitation, crypto.HashSHA256(inv.Raw), inv.Email, "Activate your account", inviteMailBody(h.issuerURL, inv))
			},
			done: func(err error) {
				if err != nil {
					h.audit.Observe("account.activation_delivery", inv.UserID, "", inv.UserID, "user", ip, "", "failure", map[string]any{"reason": mail.SafeError(err)})
				}
			},
		}
	})
}

// ChangePasswordStart answers the OPAQUE registration request for the signed-in account's
// next credential: POST /api/user/password/start. It spends nothing, and its answer is under
// a key no stored record uses, so it tells nothing about the current password.
func (h *OnboardingHandler) ChangePasswordStart(op *opaque.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Request string `json:"registrationRequest"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields() // a password field is refused, never read
		err := dec.Decode(&req)
		var blinded []byte
		if err == nil {
			blinded, err = opaqueB64.DecodeString(req.Request)
		}
		if err != nil || len(blinded) == 0 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		user := GetUserFromContext(r.Context())
		if !user.HasPassword {
			writeNoPassword(w)
			return
		}
		answer, err := registrationAnswer(op, h.store, h.encryptionKey, user.ID, blinded)
		if errors.Is(err, opaque.ErrInput) {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		if err != nil {
			log.Printf("password change start: %v", err)
			stepUpInternalError(w)
			return
		}
		writeGroupJSON(w, answer)
	}
}

// ChangePassword is the signed-in path: a spent step-up grant (which proved the current
// password over OPAQUE), then the new OPAQUE record, and every other session and grant
// ends. POST /api/user/password.
func (h *OnboardingHandler) ChangePassword(op *opaque.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
		var req struct {
			Record  string `json:"registrationRecord"`
			Context string `json:"registrationContext"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields() // a password field is refused, never read
		err := dec.Decode(&req)
		var record []byte
		if err == nil {
			record, err = opaqueB64.DecodeString(req.Record)
		}
		next, ok := openRegistrationContext(h.encryptionKey, user.ID, req.Context)
		if err != nil || !ok || !stepUpSpent(r) || op.CheckRecord(record) != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		// Changing replaces a password; it never gives a first one to an account without
		// (a hosted passkey-only account, one whose legacy hash was wiped). A link does that.
		if !user.HasPassword {
			writeNoPassword(w)
			return
		}
		// A constant, not the field: CodeQL treats any "Password…" value reaching the audit log as a secret.
		details := map[string]any{"required": false}
		if user.PasswordChangeRequired {
			details["required"] = true
		}
		pending := h.audit.Prepare("user.password_changed", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", details)
		if err := h.store.Org(user.Org()).ChangePassword(user.ID, sess.ID, opaque.Version, next, record, pending.Row); errors.Is(err, store.ErrNotFound) {
			// The session was revoked (a reset, a sign-out everywhere) while this request ran.
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		} else if errors.Is(err, store.ErrCredentialChanged) {
			writeCredentialChanged(w)
			return
		} else if err != nil {
			log.Printf("password change for %s: %v", user.ID, err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
		pending.Committed()
		writeSuccess(w)
	}
}

// An account that must choose a new password may only read its identity, change the
// password through its step-up, or leave. Factor enrollment stays open so an account that
// signed in with a recovery code can replace the lost factor its step-up needs.
func passwordChangeRouteAllowed(method, path string) bool {
	return method+" "+path == "POST /api/user/password" || method+" "+path == "POST /api/user/password/start" || enrollmentRouteAllowed(method, path)
}
func passwordChangeOperationAllowed(operation string) bool {
	return operation == "POST /api/user/password" || enrollmentOperationAllowed(operation)
}
func writeNoPassword(w http.ResponseWriter) {
	writeAPIError(w, http.StatusConflict, "no_password", "This account has no password to change.")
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
	view := settings.View()
	if h.multiTenant {
		view.Host, view.Username = "", ""
	}
	writeGroupJSON(w, view)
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

func linkMailKind(kind string) mail.Kind {
	if kind == "reset" {
		return mail.PasswordReset
	}
	return mail.Invitation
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
	if admin.EmailUnsettled {
		writeAPIError(w, http.StatusConflict, "email_unsettled", "Your own email may not be yours any more, so nothing was sent to it. Confirm it or enter the right one in Edit user.")
		return
	}
	product := config.ProductName(config.HostedBuild)
	err = settings.Send(mail.Test, admin.MailTo(), product+" mail test", "This message confirms that "+product+" can send mail.\r\n")
	outcome, details := "success", map[string]any{"recipientUserId": admin.ID}
	if err != nil {
		outcome, details["reason"] = "failure", mail.SafeError(err)
	}
	h.audit.Observe("admin.mail_tested", admin.ID, "", "mail", "settings", h.middleware.ClientIP(r), "", outcome, details)
	if err != nil {
		// The relay's own refusal is what the administrator needs to fix it.
		writeAPIError(w, http.StatusBadGateway, "mail_failed", err.Error())
		return
	}
	writeSuccess(w)
}
