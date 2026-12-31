package api

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// The platform provisioning API (tenancy design, "Platform provisioning API", build plan
// PR 4): billing and the customer portal manage customer orgs over /platform/v1 on their
// own listener, KYIDENTITY_PLATFORM_LISTEN. Nothing here is served on the public listener,
// and no browser or SCIM credential is accepted here: only a kyp_ bearer token.

// PlatformHandler is the platform listener's handler.
type PlatformHandler struct {
	store      *store.Store
	middleware *MiddlewareManager
	admission  *dbAdmission
	issuerURL  string
	encKey     []byte
	oauth      *oauth.Engine
	// portalClient is the OAuth client a member write's holder token must be issued to.
	portalClient string
	// terminationGrantsEnabled opts in suspended kyt_ redemption on /terminate.
	terminationGrantsEnabled bool
	// mailer returns the platform mail sender, nil when mail is not configured.
	mailer func() (platformSend, error)
	// smsSink is the test SMS sink, when configured (KYIDENTITY_SMS_SENDER=sink).
	smsSink *sms.Sink
	// activationSink answers a .test recipient's activation link in the response and never
	// mails it (KYIDENTITY_ACTIVATION_SINK; staging and e2e builds only).
	activationSink bool
}

type platformTokenKey struct{}

// holderKey carries the signed holder claims to the live authorization check.
type holderKey struct{}

type holderToken struct{ sub, jti, client, org string }

// holderHeader is the account holder's KyIdentity access token on every member write.
const holderHeader = "KyIdentity-Holder-Token"

// Failed authentications per IP: 10 at once, then one every 6 seconds.
const (
	platformFailBurst = 10
	platformFailRate  = 1.0 / 6
)

func newPlatformHandler(s *Server) http.Handler { return newPlatformAPI(s).routes() }

func newPlatformAPI(s *Server) *PlatformHandler {
	key := s.cfg.EncryptionKey
	h := &PlatformHandler{store: s.store, middleware: s.middleware, issuerURL: s.cfg.IssuerURL, encKey: key,
		oauth: s.oauthEngine, portalClient: s.cfg.PlatformPortalClientID,
		terminationGrantsEnabled: s.cfg.TerminationGrantsEnabled,
		admission:                s.admission, smsSink: s.smsSink,
		activationSink: s.cfg.ActivationSink}
	h.mailer = func() (platformSend, error) {
		settings, err := s.mailSource()
		if err != nil || settings == nil {
			return nil, err
		}
		return func(kind mail.Kind, user, proof, to, subject, body string) error {
			return settings.To(user).SendCode(kind, proof, to, subject, body)
		}, nil
	}
	return h
}

func (h *PlatformHandler) routes() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern, scope string, fn http.HandlerFunc) { mux.Handle(pattern, h.authenticate(scope, fn)) }
	route("POST /platform/v1/orgs", store.ScopeOrgsWrite, h.nameWrite(h.createOrg(false)))
	route("POST /platform/v1/orgs/passkey", store.ScopeOrgsWrite, h.nameWrite(h.createOrg(true)))
	route("POST /platform/v1/orgs/onboarding", store.ScopeOrgsWrite, h.nameWrite(h.createGuidedOrg))
	if h.smsSink != nil {
		route("GET /platform/v1/test/sms/{number}", store.ScopeOrgsRead, h.smsSinkMessages)
	}
	route("GET /platform/v1/orgs", store.ScopeOrgsRead, h.listOrgs)
	route("GET /platform/v1/orgs/{id}", store.ScopeOrgsRead, h.getOrg)
	route("PATCH /platform/v1/orgs/{id}", store.ScopeOrgsWrite, h.nameWrite(h.patchOrg))
	route("POST /platform/v1/orgs/{id}/suspend", store.ScopeOrgsWrite, h.suspendOrg)
	route("POST /platform/v1/orgs/{id}/resume", store.ScopeOrgsWrite, h.resumeOrg)
	route("POST /platform/v1/orgs/{id}/schedule-deletion", store.ScopeOrgsWrite, h.scheduleDeletion)
	route("POST /platform/v1/orgs/{id}/expire-hosted", store.ScopeOrgsWrite, h.expireHosted)
	route("POST /platform/v1/orgs/{id}/resume-hosted", store.ScopeOrgsWrite, h.resumeHosted)
	route("DELETE /platform/v1/orgs/{id}", store.ScopeOrgsDelete, h.deleteOrg)
	route("POST /platform/v1/orgs/{id}/terminate", store.ScopeOrgsDelete, h.terminateOrg)
	route("GET /platform/v1/emails/{hash}/available", store.ScopeOrgsRead, h.emailAvailable)
	route("GET /platform/v1/orgs/{id}/members", store.ScopeMembersRead, h.listMembers)
	route("POST /platform/v1/orgs/{id}/members", store.ScopeMembersWrite, h.holderWrite(h.nameWrite(h.addMember)))
	route("POST /platform/v1/orgs/{id}/members/{user_id}/resend-invite", store.ScopeMembersWrite, h.holderWrite(h.resendInvite))
	route("POST /platform/v1/orgs/{id}/members/{user_id}/disable", store.ScopeMembersWrite, h.holderWrite(h.setMember(false)))
	route("POST /platform/v1/orgs/{id}/members/{user_id}/enable", store.ScopeMembersWrite, h.holderWrite(h.setMember(true)))
	route("DELETE /platform/v1/orgs/{id}/members/{user_id}", store.ScopeMembersWrite, h.holderWrite(h.removeMember))
	route("GET /platform/v1/orgs/{id}/deleted-members", store.ScopeMembersRead, h.listDeletedMembers)
	route("POST /platform/v1/orgs/{id}/members/{user_id}/restore", store.ScopeMembersWrite, h.holderWrite(h.restoreMember))
	route("POST /platform/v1/orgs/{id}/members/{user_id}/erase", store.ScopeMembersWrite, h.holderWrite(h.eraseMember))
	route("POST /platform/v1/orgs/{id}/kypost/org-blocks-grant", store.ScopeKyPostOrgBlocks, h.holderWrite(h.issueOrgBlocksGrant))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { platformError(w, http.StatusNotFound, "not_found", nil) })
	// Its own places: what the public listener receives never keeps billing out.
	bodies := newBodyQueue(platformBodies, platformBodies/2, bodyTime)
	return withDeadline(limitRequestBody(bodies.wrap(h.middleware.rateLimitIP, h.admission.wrap(mux))), mux, requestDeadline)
}

func platformError(w http.ResponseWriter, status int, code string, extra map[string]any) {
	body := map[string]any{"error": code}
	for k, v := range extra {
		body[k] = v
	}
	writePlatformJSON(w, status, body)
}

func writePlatformJSON(w http.ResponseWriter, status int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"error":"internal_error"}`)
	}
	writePlatformRaw(w, status, b)
}

func writePlatformRaw(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// authenticate admits a live kyp_ token holding scope. Every request spends from the
// caller's IP bucket and the token's; a failed authentication also from a small per-IP
// failure bucket, so guessing is slow and a guesser is refused before the lookup.
func (h *PlatformHandler) authenticate(scope string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := h.middleware.rateLimitIP(r)
		if !h.middleware.allowRateLimit("platform:"+ip, 300, 5) || !h.middleware.peekLocal("platform_fail:"+ip, platformFailBurst, platformFailRate) {
			platformError(w, http.StatusTooManyRequests, "rate_limited", nil)
			return
		}
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var tok *store.PlatformToken
		var err error
		if ok {
			tok, err = h.store.Platform().AuthenticatePlatformToken(raw)
		}
		if err != nil {
			log.Printf("platform api: token lookup: %v", err)
			platformError(w, http.StatusServiceUnavailable, "unavailable", nil)
			return
		}
		if tok == nil {
			h.middleware.allowLocal("platform_fail:"+ip, platformFailBurst, platformFailRate, h.middleware.now())
			platformError(w, http.StatusUnauthorized, "invalid_token", nil)
			return
		}
		if !h.middleware.allowRateLimit("platform_token:"+tok.ID, 120, 2) {
			platformError(w, http.StatusTooManyRequests, "rate_limited", nil)
			return
		}
		if !tok.Has(scope) {
			h.observe(r, tok, r.PathValue("id"), "platform.refused", "denied", map[string]any{"error": "insufficient_scope"})
			platformError(w, http.StatusForbidden, "insufficient_scope", nil)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), platformTokenKey{}, tok)))
	})
}

func platformTokenFrom(r *http.Request) *store.PlatformToken {
	t, _ := r.Context().Value(platformTokenKey{}).(*store.PlatformToken)
	return t
}

func (h *PlatformHandler) caller(r *http.Request) store.PlatformCaller {
	return store.PlatformCaller{TokenID: platformTokenFrom(r).ID, IP: h.middleware.ClientIP(r), UserAgent: r.UserAgent()}
}

// observe audits a call the store did not: a read, a replay or a refusal. A call on one
// org goes in that org's log; a lost row is logged, as Observe does.
func (h *PlatformHandler) observe(r *http.Request, tok *store.PlatformToken, org, action, outcome string, details map[string]any) {
	b, _ := json.Marshal(details)
	e := &store.AuditEvent{ID: uuid.NewString(), ActorID: tok.ID, ActorUsername: "platform-token", Action: action, TargetID: org,
		TargetType: "org", IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent(), Outcome: outcome, DetailsJSON: string(b), CreatedAt: time.Now().UTC()}
	if org == "" {
		e.TargetType = ""
	}
	if err := h.store.Platform().RecordPlatformAudit(org, e); err != nil {
		log.Printf("platform api: audit %s: %v", action, err)
	}
}

// write is every POST, PATCH and DELETE: the Idempotency-Key, a strict JSON body into
// req (nil for none), and fn in the store's idempotent transaction. It reports whether fn's
// change committed now, so mail goes out only for a fresh write, never a replay. fn holds
// the writer lock: it must not wait on another connection, the network or mail.
func (h *PlatformHandler) write(w http.ResponseWriter, r *http.Request, req any, fn func(tx *sql.Tx, now time.Time) (int, any, error)) bool {
	return h.writeBound(w, r, req, "", nil, fn)
}

// writeBound refuses an organisation that a restore holds before anything else in the
// transaction, so that nothing in it changes until staff settle it (AdminHandler.SettleRestore).
func (h *PlatformHandler) writeBound(w http.ResponseWriter, r *http.Request, req any, binding string, orgScoped func() bool, fn func(tx *sql.Tx, now time.Time) (int, any, error)) bool {
	tok := platformTokenFrom(r)
	org := r.PathValue("id")
	key := r.Header.Get("Idempotency-Key")
	if key == "" || len(key) > 128 {
		platformError(w, http.StatusBadRequest, "idempotency_key_required", nil)
		return false
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		platformError(w, http.StatusRequestEntityTooLarge, "invalid_request", nil)
		return false
	}
	if req != nil {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if dec.Decode(req) != nil || dec.Decode(&struct{}{}) != io.EOF {
			h.observe(r, tok, org, "platform.refused", "denied", map[string]any{"error": "invalid_request"})
			platformError(w, http.StatusBadRequest, "invalid_request", nil)
			return false
		}
	} else if len(bytes.TrimSpace(body)) != 0 {
		platformError(w, http.StatusBadRequest, "invalid_request", nil)
		return false
	}
	hash := crypto.HashSHA256(r.Method + " " + r.URL.Path + "\n" + string(body))
	if binding != "" {
		hash = crypto.HashSHA256(hash + "\n" + binding)
	}
	if ht, ok := r.Context().Value(holderKey{}).(holderToken); ok {
		inner := fn
		fn = func(tx *sql.Tx, now time.Time) (int, any, error) {
			if err := h.store.Platform().CheckHolderToken(tx, now, org, ht.sub, h.portalClient, ht.jti); err != nil {
				return 0, nil, err
			}
			return inner(tx, now)
		}
	}
	if org != "" {
		inner := fn
		fn = func(tx *sql.Tx, now time.Time) (int, any, error) {
			if err := h.store.Platform().RestoreHeld(tx, org); err != nil {
				return 0, nil, err
			}
			return inner(tx, now)
		}
	}
	platform := h.store.Platform()
	var ans *store.PlatformAnswer
	var replayed bool
	if orgScoped != nil && orgScoped() {
		ans, replayed, err = platform.PlatformMemberWrite(r.Context(), org, tok.ID, key, hash, fn)
	} else {
		ans, replayed, err = platform.PlatformWrite(r.Context(), tok.ID, key, hash, fn)
	}
	if err != nil {
		status, code, extra := platformErrorFor(err)
		if status == http.StatusInternalServerError {
			log.Printf("platform api: write failed: %q", err.Error())
		}
		h.observe(r, tok, org, "platform.refused", "denied", map[string]any{"error": code, "method": r.Method, "path": r.URL.Path})
		w.Header().Del(activationURLHeader)
		platformError(w, status, code, extra)
		return false
	}
	if replayed {
		if org == "" {
			var created struct{ ID string }
			_ = json.Unmarshal(ans.Body, &created)
			org = created.ID
		}
		h.observe(r, tok, org, "platform.replayed", "success", map[string]any{"method": r.Method, "path": r.URL.Path})
	}
	writePlatformRaw(w, ans.Status, ans.Body)
	return !replayed
}

var errMailNotReady = errors.New("mail_not_configured")

// platformErrorFor maps a store refusal to its answer.
func platformErrorFor(err error) (int, string, map[string]any) {
	var stale *store.StaleRevisionError
	var seats *store.SeatsInUseError
	var pool *store.StorageOverPoolError
	var input store.InputError
	switch {
	case errors.As(err, &stale):
		return http.StatusConflict, "stale_revision", map[string]any{"revision": stale.Current}
	case errors.As(err, &seats):
		return http.StatusConflict, "seats_in_use", map[string]any{"seats_used": seats.SeatsUsed}
	case errors.As(err, &pool):
		return http.StatusConflict, "storage_over_pool", map[string]any{"pool_bytes": pool.PoolBytes, "used_bytes": pool.UsedBytes}
	case errors.Is(err, store.ErrIdempotencyConflict):
		return http.StatusUnprocessableEntity, "idempotency_conflict", nil
	case errors.Is(err, store.ErrBillingRefConflict):
		return http.StatusConflict, "billing_ref_conflict", nil
	case errors.Is(err, store.ErrRestoreReconciliation):
		return http.StatusConflict, "restore_reconciliation_required", nil
	case errors.Is(err, store.ErrOrgState):
		return http.StatusConflict, "org_state", nil
	case errors.Is(err, store.ErrOrgErased):
		return http.StatusConflict, "org_erased", nil
	case errors.Is(err, store.ErrHolderToken):
		return http.StatusForbidden, "holder_token_invalid", nil
	case errors.Is(err, store.ErrStepUpRequired):
		return http.StatusForbidden, "fresh_mfa_required", map[string]any{
			"prompt":       "login",
			"required_acr": oauth.MFAACR,
			"max_age":      int(store.HolderStepUpWindow.Seconds()),
		}
	case errors.Is(err, store.ErrAccountHolder):
		return http.StatusConflict, "account_holder", nil
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "not_found", nil
	case errors.Is(err, store.ErrEmailInUse):
		return http.StatusConflict, "email_in_use", nil
	case errors.Is(err, store.ErrReservedName):
		return http.StatusConflict, "name_unavailable", map[string]any{"error_description": unavailableName}
	case errors.Is(err, store.ErrNamePolicy):
		return http.StatusServiceUnavailable, "unavailable", nil
	case errors.Is(err, store.ErrSeatLimit):
		return http.StatusConflict, "seat_limit", nil
	case errors.Is(err, store.ErrMailboxDomain):
		return http.StatusBadRequest, "mailbox_domain", nil
	case errors.Is(err, store.ErrInvalidHomeRegion):
		return http.StatusBadRequest, "invalid_home_region", nil
	case errors.Is(err, store.ErrInvalidMaxSeats):
		return http.StatusBadRequest, "invalid_max_seats", nil
	case errors.Is(err, store.ErrInvalidStorage):
		return http.StatusBadRequest, "invalid_storage", nil
	case errors.Is(err, store.ErrInvalidApps):
		return http.StatusBadRequest, "invalid_apps", nil
	case errors.Is(err, store.ErrHolderNotMember):
		return http.StatusBadRequest, "invalid_account_holder", nil
	case errors.Is(err, store.ErrOrgNotActive):
		return http.StatusConflict, "org_not_active", nil
	case errors.Is(err, store.ErrNotPending):
		return http.StatusConflict, "not_pending", nil
	case errors.Is(err, store.ErrEmailUnsettled):
		return http.StatusConflict, "email_unsettled", nil
	case errors.Is(err, store.ErrUserDeleted):
		return http.StatusConflict, "member_deleted", nil
	case errors.Is(err, store.ErrUserNotDeleted):
		return http.StatusConflict, "member_not_deleted", nil
	case errors.Is(err, store.ErrEraseConfirm):
		return http.StatusBadRequest, "confirm_mismatch", nil
	case errors.Is(err, store.ErrMemberState):
		return http.StatusConflict, "member_state", nil
	case errors.Is(err, store.ErrMailboxAddressSet):
		return http.StatusConflict, "mailbox_address_set", nil
	case errors.Is(err, errMailNotReady):
		return http.StatusServiceUnavailable, "mail_not_configured", nil
	case errors.As(err, &input):
		return http.StatusBadRequest, "invalid_request", map[string]any{"error_description": string(input)}
	}
	return http.StatusInternalServerError, "internal_error", nil
}

func (h *PlatformHandler) createOrg(passkey bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req store.NewOrg
		var invite *store.Invite
		var m memberMail
		var mailErr error
		if !passkey {
			mailErr = h.needMail(&m)
		}
		fresh := h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
			if passkey != (req.PasskeyGrantHash != "") {
				return 0, nil, store.ErrInvalidOrg
			}
			if mailErr != nil {
				return 0, nil, mailErr
			}
			hash := crypto.HashSHA256(canonicalJSON(req))
			status, org, inv, err := h.store.Platform().CreateOrg(tx, now, h.caller(r), req, hash)
			invite = inv
			h.exposeLink(w, inv)
			return status, org, err
		})
		if fresh && invite != nil && !passkey {
			h.mailInvite(r, m.send, invite)
		}
	}
}

func (h *PlatformHandler) createGuidedOrg(w http.ResponseWriter, r *http.Request) {
	var req store.NewGuidedOrg
	h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		status, org, err := h.store.Platform().CreateGuidedOrg(tx, now, h.caller(r), req, crypto.HashSHA256(canonicalJSON(req)))
		if errors.Is(err, store.ErrEmailInUse) || errors.Is(err, store.ErrMailboxDomain) {
			err = store.ErrReservedName
		}
		return status, org, err
	})
}

// canonicalJSON is the create request as decoded, so create_request_hash does not depend
// on key order or spacing.
func canonicalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// memberAddressNotice tells an invited member of a customer org that the account holder,
// whoever holds the account later, can read their sign-in email (owner, 25 Dec 2026).
const memberAddressNotice = "The person who manages your organization's account can see this email address.\r\n\r\n"

// inviteMailBody is the multi-tenant activation mail (PlatformActivationTTL).
func inviteMailBody(issuer string, inv *store.Invite) string {
	notice := ""
	if inv.Member {
		notice = memberAddressNotice
	}
	return "Hello " + inv.Name + ",\r\n\r\nAn account for " + inv.Email + " was created for you. Open this link within 7 days to choose a password:\r\n\r\n" +
		issuer + "/activate?token=" + inv.Raw + "\r\n\r\n" + notice + "If you did not expect this, ignore this message.\r\n"
}

// mailInvite mails an activation link. A failure is audited; the invite can be sent again.
func (h *PlatformHandler) mailInvite(r *http.Request, send platformSend, inv *store.Invite) {
	if h.sinkRecipient(inv) {
		h.observe(r, platformTokenFrom(r), r.PathValue("id"), "platform.activation_link_captured", "success", map[string]any{"user_id": inv.UserID})
		return
	}
	if err := send(mail.Invitation, "", crypto.HashSHA256(inv.Raw), inv.Email, "Activate your account", inviteMailBody(h.issuerURL, inv)); err != nil {
		h.observe(r, platformTokenFrom(r), "", "platform.invite_delivery", "failure", map[string]any{"user_id": inv.UserID, "error": mail.SafeError(err)})
	}
}

func (h *PlatformHandler) getOrg(w http.ResponseWriter, r *http.Request) {
	o, err := h.store.Platform().PlatformOrg(r.PathValue("id"))
	if err != nil {
		status, code, _ := platformErrorFor(err)
		platformError(w, status, code, nil)
		return
	}
	h.observe(r, platformTokenFrom(r), o.ID, "platform.org_read", "success", nil)
	writePlatformJSON(w, http.StatusOK, o)
}

func (h *PlatformHandler) listOrgs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	const limit = 100
	orgs, err := h.store.Platform().PlatformOrgs(q.Get("status"), q.Get("billing_ref"), q.Get("cursor"), limit)
	if err != nil {
		log.Printf("platform api: list orgs: %v", err)
		platformError(w, http.StatusInternalServerError, "internal_error", nil)
		return
	}
	out := map[string]any{"orgs": orgs}
	if len(orgs) == limit {
		out["next"] = orgs[len(orgs)-1].ID
	}
	h.observe(r, platformTokenFrom(r), "", "platform.orgs_listed", "success", map[string]any{"count": len(orgs)})
	writePlatformJSON(w, http.StatusOK, out)
}

func (h *PlatformHandler) patchOrg(w http.ResponseWriter, r *http.Request) {
	var req store.OrgPatch
	var m memberMail
	m.send, m.mailErr = h.mailer() // before the transaction: it reads on another connection
	fresh := h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, notice, err := h.store.Platform().PatchOrg(tx, now, h.caller(r), r.PathValue("id"), req)
		m.notice = notice
		return http.StatusOK, o, err
	})
	// H4: the previous account holder hears that billing moved the role.
	h.deliver(fresh, r, &m)
}

type revisionBody struct {
	Revision int64 `json:"revision"`
}

func (h *PlatformHandler) suspendOrg(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason   string `json:"reason"`
		Revision int64  `json:"revision"`
	}
	h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, err := h.store.Platform().SuspendOrg(tx, now, h.caller(r), r.PathValue("id"), req.Reason, req.Revision)
		return http.StatusOK, o, err
	})
}

func (h *PlatformHandler) resumeOrg(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Revision          int64  `json:"revision"`
		RestoreGeneration string `json:"restore_generation,omitempty"` // accepted from older callers, no effect
	}
	h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, err := h.store.Platform().ResumeOrg(tx, now, h.caller(r), r.PathValue("id"), req.Revision)
		return http.StatusOK, o, err
	})
}

func (h *PlatformHandler) scheduleDeletion(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GraceDays int   `json:"grace_days"`
		Revision  int64 `json:"revision"`
	}
	h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, err := h.store.Platform().ScheduleDeletion(tx, now, h.caller(r), r.PathValue("id"), req.GraceDays, req.Revision)
		return http.StatusOK, o, err
	})
}

func (h *PlatformHandler) expireHosted(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Revision    int64  `json:"revision"`
		DeleteAfter int64  `json:"delete_after"`
		ActivatedAt *int64 `json:"activated_at"`
		CompletedAt *int64 `json:"onboarding_completed_at"`
	}
	h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, err := h.store.Platform().ExpireHostedOrg(tx, now, h.caller(r), r.PathValue("id"), req.Revision, req.ActivatedAt, req.CompletedAt, req.DeleteAfter)
		return http.StatusOK, o, err
	})
}

func (h *PlatformHandler) resumeHosted(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Revision    int64 `json:"revision"`
		DeleteAfter int64 `json:"delete_after"`
	}
	h.write(w, r, &req, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, err := h.store.Platform().ResumeHostedOrg(tx, now, h.caller(r), r.PathValue("id"), req.Revision, req.DeleteAfter)
		return http.StatusOK, o, err
	})
}

func (h *PlatformHandler) deleteOrg(w http.ResponseWriter, r *http.Request) {
	h.write(w, r, nil, func(tx *sql.Tx, now time.Time) (int, any, error) {
		o, err := h.store.Platform().DeleteOrg(tx, now, h.caller(r), r.PathValue("id"))
		return http.StatusOK, o, err
	})
}

func (h *PlatformHandler) terminateOrg(w http.ResponseWriter, r *http.Request) {
	terminate := func(w http.ResponseWriter, r *http.Request, grant string, holder *store.HolderTokenProof) {
		h.writeBound(w, r, nil, grant, nil, func(tx *sql.Tx, now time.Time) (int, any, error) {
			o, err := h.store.Platform().TerminateOrg(tx, now, h.caller(r), r.PathValue("id"), grant, holder)
			return http.StatusOK, o, err
		})
	}
	grant := r.Header.Get(holderHeader)
	if h.terminationGrantsEnabled && strings.HasPrefix(grant, store.TerminationGrantPrefix) && len(grant) == len(store.TerminationGrantPrefix)+64 {
		if h.allowHolderWrite(w, r) {
			terminate(w, r, grant, nil)
		}
		return
	}
	h.holderWrite(func(w http.ResponseWriter, r *http.Request) {
		ht, _ := r.Context().Value(holderKey{}).(holderToken)
		terminate(w, r, "", &store.HolderTokenProof{UserID: ht.sub, ClientID: h.portalClient, JTI: ht.jti})
	})(w, r)
}

// emailCheckLabel derives the sealing key from the events secret and is the AAD.
const emailCheckLabel = "kyidentity-email-availability/1"

// emailAvailable tells billing whether an address could hold a new org (tenancy design,
// "Email availability before checkout"). The path holds the address sealed under a key
// only KyIdentity and billing's worker hold, so a logged path or a stolen token alone
// learns nothing.
func (h *PlatformHandler) emailAvailable(w http.ResponseWriter, r *http.Request) {
	tok := platformTokenFrom(r)
	if !h.middleware.allowRateLimit("platform_email:"+tok.ID, 30, 0.2) {
		platformError(w, http.StatusTooManyRequests, "rate_limited", nil)
		return
	}
	secret, err := h.store.PlatformEventsSecret(h.encKey)
	if errors.Is(err, store.ErrNotFound) {
		platformError(w, http.StatusServiceUnavailable, "email_check_not_configured", nil)
		return
	}
	if err != nil {
		log.Printf("platform api: events secret: %v", err)
		platformError(w, http.StatusServiceUnavailable, "unavailable", nil)
		return
	}
	available, err := h.store.Platform().EmailAvailable(openSealedEmail(secret, r.PathValue("hash")))
	var input store.InputError
	if errors.As(err, &input) {
		h.observe(r, tok, "", "platform.refused", "denied", map[string]any{"error": "invalid_request", "path": "/platform/v1/emails/{hash}/available"})
		platformError(w, http.StatusBadRequest, "invalid_request", nil)
		return
	}
	if err != nil {
		log.Printf("platform api: email check: %v", err)
		platformError(w, http.StatusServiceUnavailable, "unavailable", nil)
		return
	}
	h.observe(r, tok, "", "platform.email_checked", "success", map[string]any{"available": available})
	writePlatformJSON(w, http.StatusOK, map[string]bool{"available": available})
}

// openSealedEmail opens base64url(nonce || AES-256-GCM(K, nonce, address, label)), K =
// HMAC-SHA256(secret, label); "" when it does not open.
func openSealedEmail(secret []byte, v string) string {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(v) > 512 || len(b) < 12+16 {
		return ""
	}
	block, err := aes.NewCipher(crypto.DeriveKey(secret, emailCheckLabel))
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	addr, err := gcm.Open(nil, b[:12], b[12:], []byte(emailCheckLabel))
	if err != nil {
		return ""
	}
	return string(addr)
}

func (h *PlatformHandler) allowHolderWrite(w http.ResponseWriter, r *http.Request) bool {
	if !h.middleware.allowRateLimit("platform_org:"+r.PathValue("id"), 30, 0.5) {
		platformError(w, http.StatusTooManyRequests, "rate_limited", nil)
		return false
	}
	if h.portalClient == "" {
		platformError(w, http.StatusServiceUnavailable, "portal_client_not_configured", nil)
		return false
	}
	return true
}

// The signature is checked here; the holder's live state is checked in the write transaction.
func (h *PlatformHandler) holderWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.allowHolderWrite(w, r) {
			return
		}
		org := r.PathValue("id")
		// The signature here; the client, holder and org are bound in CheckHolderToken.
		raw := r.Header.Get(holderHeader)
		var ht holderToken
		var ok bool
		if raw != "" && len(raw) <= 16384 {
			ht.sub, ht.client, ht.jti, ht.org, ok = h.oauth.KeyringAccessToken(raw)
		}
		if !ok {
			h.refuseHolderToken(w, r, org)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), holderKey{}, ht)))
	}
}

func (h *PlatformHandler) listMembers(w http.ResponseWriter, r *http.Request) {
	members, err := h.store.Platform().PlatformMembers(r.PathValue("id"))
	h.answerList(w, r, "platform.members_listed", members, len(members), err)
}

// listDeletedMembers lists the removed members who can still be given back.
func (h *PlatformHandler) listDeletedMembers(w http.ResponseWriter, r *http.Request) {
	members, err := h.store.Platform().DeletedMembers(r.PathValue("id"))
	h.answerList(w, r, "platform.deleted_members_listed", members, len(members), err)
}

func (h *PlatformHandler) answerList(w http.ResponseWriter, r *http.Request, action string, members any, n int, err error) {
	if err != nil {
		status, code, _ := platformErrorFor(err)
		if status == http.StatusInternalServerError {
			log.Printf("platform api: %s: %v", action, err)
		}
		platformError(w, status, code, nil)
		return
	}
	h.observe(r, platformTokenFrom(r), r.PathValue("id"), action, "success", map[string]any{"count": n})
	writePlatformJSON(w, http.StatusOK, map[string]any{"members": members})
}

// platformSend is mail.Settings.SendCode; user is whom a notice without a code or link is for.
type platformSend func(kind mail.Kind, user, proof, to, subject, body string) error

// memberMail is what a member write mails after it commits.
type memberMail struct {
	send    platformSend
	mailErr error
	invite  *store.Invite
	notice  *store.HolderNotice
}

// needMail loads the sender, before the write's transaction: loading it reads the
// database on another connection. A write that mails refuses without one.
func (h *PlatformHandler) needMail(m *memberMail) error {
	send, err := h.mailer()
	if err != nil {
		return err
	}
	if send == nil {
		return errMailNotReady
	}
	m.send = send
	return nil
}

func (h *PlatformHandler) deliver(fresh bool, r *http.Request, m *memberMail) {
	if !fresh {
		return
	}
	if m.send == nil {
		// The change committed but its notice cannot go out: unconfigured or unreadable mail.
		if m.notice != nil {
			reason := "mail_not_configured"
			if m.mailErr != nil {
				reason = "mail_unavailable"
			}
			h.observe(r, platformTokenFrom(r), r.PathValue("id"), "platform.notice_delivery", "failure", map[string]any{"change": m.notice.Change, "error": reason})
		}
		return
	}
	if m.invite != nil {
		h.mailInvite(r, m.send, m.invite)
	}
	if n := m.notice; n != nil {
		body := "Hello " + n.Name + ",\r\n\r\nA member of your organisation changed: " + n.Member + " was " + n.Change +
			".\r\n\r\nIf you did not expect this, contact support.\r\n"
		if err := m.send(mail.Notice, n.User, "", n.Email, "A change to your organisation", body); err != nil {
			h.observe(r, platformTokenFrom(r), r.PathValue("id"), "platform.notice_delivery", "failure", map[string]any{"change": n.Change, "error": mail.SafeError(err)})
		}
	}
}

func (h *PlatformHandler) addMember(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email          string `json:"email"`
		Name           string `json:"name"`
		MailboxAddress string `json:"mailbox_address,omitempty"`
	}
	var m memberMail
	mailErr := h.needMail(&m)
	fresh := h.writeBound(w, r, &req, "", func() bool { return req.MailboxAddress == "" }, func(tx *sql.Tx, now time.Time) (int, any, error) {
		if mailErr != nil {
			return 0, nil, mailErr
		}
		status, res, inv, notice, err := h.store.Platform().AddMember(tx, now, h.caller(r), r.PathValue("id"), req.Email, req.Name, req.MailboxAddress, h.portalClient)
		m.invite, m.notice = inv, notice
		h.exposeLink(w, inv)
		return status, res, err
	})
	h.deliver(fresh, r, &m)
}

func (h *PlatformHandler) resendInvite(w http.ResponseWriter, r *http.Request) {
	if !h.middleware.allowRateLimit("platform_resend:"+r.PathValue("user_id"), 3, 1.0/600) {
		platformError(w, http.StatusTooManyRequests, "rate_limited", nil)
		return
	}
	var m memberMail
	mailErr := h.needMail(&m)
	fresh := h.writeBound(w, r, nil, "", func() bool { return true }, func(tx *sql.Tx, now time.Time) (int, any, error) {
		if mailErr != nil {
			return 0, nil, mailErr
		}
		res, inv, _, err := h.store.Platform().ResendInvite(tx, now, h.caller(r), r.PathValue("id"), r.PathValue("user_id"))
		m.invite = inv
		h.exposeLink(w, inv)
		return http.StatusOK, res, err
	})
	h.deliver(fresh, r, &m)
}

func (h *PlatformHandler) setMember(enable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var m memberMail
		m.send, m.mailErr = h.mailer()
		fresh := h.writeBound(w, r, nil, "", func() bool { return true }, func(tx *sql.Tx, now time.Time) (int, any, error) {
			res, notice, err := h.store.Platform().SetMemberEnabled(tx, now, h.caller(r), r.PathValue("id"), r.PathValue("user_id"), enable)
			m.notice = notice
			return http.StatusOK, res, err
		})
		h.deliver(fresh, r, &m)
	}
}

func (h *PlatformHandler) removeMember(w http.ResponseWriter, r *http.Request) {
	var m memberMail
	m.send, m.mailErr = h.mailer()
	fresh := h.writeBound(w, r, nil, "", func() bool { return true }, func(tx *sql.Tx, now time.Time) (int, any, error) {
		res, notice, err := h.store.Platform().RemoveMember(tx, now, h.caller(r), r.PathValue("id"), r.PathValue("user_id"))
		m.notice = notice
		return http.StatusOK, res, err
	})
	h.deliver(fresh, r, &m)
}

func (h *PlatformHandler) restoreMember(w http.ResponseWriter, r *http.Request) {
	var m memberMail
	m.send, m.mailErr = h.mailer()
	fresh := h.writeBound(w, r, nil, "", func() bool { return true }, func(tx *sql.Tx, now time.Time) (int, any, error) {
		res, notice, err := h.store.Platform().RestoreMember(tx, now, h.caller(r), r.PathValue("id"), r.PathValue("user_id"))
		m.notice = notice
		return http.StatusOK, res, err
	})
	h.deliver(fresh, r, &m)
}

// eraseMember erases a removed member before the date. The holder types the member's address
// and proves a second factor just now, as for a termination.
func (h *PlatformHandler) eraseMember(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm string `json:"confirm"`
	}
	ht, _ := r.Context().Value(holderKey{}).(holderToken)
	proof := store.HolderTokenProof{UserID: ht.sub, ClientID: h.portalClient, JTI: ht.jti}
	h.writeBound(w, r, &req, "", func() bool { return true }, func(tx *sql.Tx, now time.Time) (int, any, error) {
		res, err := h.store.Platform().EraseMember(tx, now, h.caller(r), r.PathValue("id"), r.PathValue("user_id"), req.Confirm, proof)
		return http.StatusOK, res, err
	})
}

// activationURLHeader carries a .test recipient's activation link on the create answer.
// It is never stored, so an idempotent replay does not repeat it; resend-invite issues a
// fresh link.
const activationURLHeader = "X-Activation-Url"

// sinkRecipient: the sink is on and the address is under the reserved .test namespace
// (RFC 2606), which no real mailbox can have. Any other address is mailed as before.
func (h *PlatformHandler) sinkRecipient(inv *store.Invite) bool {
	if !h.activationSink || inv == nil {
		return false
	}
	return isTestAddress(inv.Email)
}

func isTestAddress(email string) bool {
	at := strings.LastIndexByte(email, '@')
	return at >= 0 && strings.HasSuffix(strings.ToLower(email[at+1:]), ".test")
}

func (h *PlatformHandler) exposeLink(w http.ResponseWriter, inv *store.Invite) {
	if h.sinkRecipient(inv) {
		w.Header().Set(activationURLHeader, h.issuerURL+"/activate?token="+inv.Raw)
	}
}
