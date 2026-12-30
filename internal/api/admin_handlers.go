package api

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
	"github.com/google/uuid"
)

type AdminHandler struct {
	store      *store.Store
	keyManager *crypto.JWTKeyManager
	syncEngine *sync.Engine
	audit      *audit.Logger
	middleware *MiddlewareManager
	issuerURL  string
	// multiTenant serves mailbox addresses (tenancy design).
	multiTenant bool
	// portalClient is the billing portal's client, never a member's app.
	portalClient string
}

func NewAdminHandler(s *store.Store, syncEngine *sync.Engine, audit *audit.Logger, mm *MiddlewareManager, issuerURL string) *AdminHandler {
	return &AdminHandler{
		store:      s,
		syncEngine: syncEngine,
		audit:      audit,
		middleware: mm,
		issuerURL:  issuerURL,
	}
}

func (h *AdminHandler) validateSigningAlg(raw string) (string, error) {
	alg, err := crypto.NormalizeSigningAlg(raw)
	if err != nil {
		return "", err
	}
	if alg == crypto.AlgMLDSA65 && (h.keyManager == nil || !h.keyManager.HasMLDSA()) {
		return "", errors.New("ML-DSA-65 signing is unavailable because no ML-DSA-65 signing key is configured on this server")
	}
	return alg, nil
}

// ListUsers lists all user accounts.
func (h *AdminHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := orgStore(r).ListUsers()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if users == nil {
		users = []store.User{}
	}

	body := map[string]any{"users": users}
	// A customer org's list tells the UI the domains its mailbox addresses may use and
	// the apps a new member gets.
	if h.multiTenant {
		ok, err := orgStore(r).MailboxEligible()
		if err == nil && ok {
			body["mailboxDomains"], err = h.store.SuiteEmailDomains()
		}
		// Only for who may create a user (POST /api/admin/users): it lists every enabled app,
		// which a helpdesk, auditor or app owner is not shown.
		if err == nil && ok && accessFromContext(r.Context()).allows(permAdmin, r) {
			body["memberApps"], err = h.memberApps(r)
			if errors.Is(err, store.ErrPortalClient) {
				body["memberApps"], body["memberAppsUnavailable"], err = []memberAppView{}, true, nil
			}
		}
		if err != nil {
			log.Printf("user list organisation facts: %v", err)
			writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
			return
		}
		// Present only for the staff org, whose user names can be edited.
		if !staffCustomerOrg(r) {
			ids, err := h.store.Platform().StaffNamesToChange()
			if err != nil {
				log.Printf("staff names: %v", err)
				writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
				return
			}
			body["staffNamesToChange"] = append([]string{}, ids...)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

// memberAppView is one app the create form offers for a new member of a customer org.
type memberAppView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Everyone bool   `json:"everyone"`
}

func (h *AdminHandler) memberApps(r *http.Request) ([]memberAppView, error) {
	apps, err := orgStore(r).MemberApps(h.portalClient)
	if err != nil {
		return nil, err
	}
	out := make([]memberAppView, 0, len(apps))
	for _, a := range apps {
		out = append(out, memberAppView{a.ID, clientDisplayName(config.HostedBuild, a.Client), a.Everyone})
	}
	slices.SortFunc(out, func(a, b memberAppView) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

type CreateUserRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Role        string `json:"role"`   // "user", "admin"
	Status      string `json:"status"` // "active", "disabled"
	// Apps are the app IDs a customer org's new member may open; absent is every app the
	// org has enabled (memberApps in the user list).
	Apps *[]string `json:"apps"`
}

// CreateUser creates a new user account and dispatches replication event.
func (h *AdminHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	if !h.allowNameWrite(w, r) {
		return
	}
	admin := GetUserFromContext(r.Context())
	var req CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.DisplayName = strings.TrimSpace(req.DisplayName)

	if req.Username == "" || req.Email == "" {
		http.Error(w, `{"error":"missing_fields","error_description":"Username and email are required"}`, http.StatusBadRequest)
		return
	}

	if req.Role != "admin" {
		req.Role = "user"
	}
	if req.Status != "disabled" {
		req.Status = "active"
	}

	// Every new account is an invitation: it stays pending and disabled until its owner
	// sets a password through the activation link. An administrator never sets or learns it.
	user := &store.User{
		ID:          uuid.New().String(),
		Username:    req.Username,
		DisplayName: req.DisplayName,
		Email:       req.Email,
		Role:        req.Role,
		Status:      "disabled",
		Pending:     true,
	}
	created := h.audit.Prepare("admin.user_created", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
		"userId":  user.ID,
		"role":    user.Role,
		"pending": user.Pending,
	})
	if err := h.syncEngine.CreateUserAndQueueSyncEvents(orgStore(r), user, store.MemberApps{Portal: h.portalClient, Chosen: req.Apps}, created.Row); err != nil {
		if errors.Is(err, store.ErrMemberApps) {
			writeAPIError(w, http.StatusConflict, "apps_changed", "The apps of this organisation have changed. Check the list and try again.")
			return
		}
		if errors.Is(err, store.ErrUserConflict) || errors.Is(err, store.ErrEmailInUse) {
			if held, err := orgStore(r).DeletedAccountHolds(user.Username, user.Email); err != nil {
				log.Printf("user creation: deleted accounts: %v", err)
			} else if held {
				writeAPIError(w, http.StatusConflict, "deleted_user_exists", "A deleted account still has this username or email. Restore it, or erase it now, under Deleted.")
				return
			}
			message := "Username or email already exists"
			if h.multiTenant {
				message = unavailableName
			}
			writeAPIError(w, http.StatusConflict, "user_exists", message)
			return
		}
		if errors.Is(err, store.ErrSeatLimit) {
			writeAPIError(w, http.StatusConflict, "seat_limit", "The org has no free seat; remove a member or raise the seat limit")
			return
		}
		if writeNameError(w, err) {
			return
		}
		log.Printf("user creation failed: %v", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	created.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true,
		"user":    user,
	})
}

// UpdateUser updates user profile and dispatches replication event.
func (h *AdminHandler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	if !h.allowNameWrite(w, r) {
		return
	}
	admin := GetUserFromContext(r.Context())
	userID := r.PathValue("id")

	var req struct {
		// Username is read only for a hosted server's staff org.
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Email       string `json:"email"`
		Role        string `json:"role"`
		Status      string `json:"status"`
		// EndsAt schedules the account's end: absent keeps the current schedule, an
		// empty string clears it, an instant sets it.
		EndsAt *string `json:"endsAt"`
		// MailAddressConfirmed changes the email of an account Mail has (store.checkMailEmailTx).
		MailAddressConfirmed bool `json:"mailAddressConfirmed"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	customer := staffCustomerOrg(r)
	req.DisplayName, req.Email = strings.TrimSpace(req.DisplayName), strings.TrimSpace(req.Email)
	if req.Username = strings.TrimSpace(req.Username); !h.multiTenant || customer {
		req.Username = ""
	}
	var endsAt *time.Time
	var endsAtErr error
	if req.EndsAt != nil {
		endsAt, endsAtErr = parseInstant(*req.EndsAt)
	}
	// The edit runs on the row as read under the write lock and sets only what this
	// request names, so a concurrent password reset or role change is never reverted.
	updated := h.audit.Prepare("admin.user_updated", admin.ID, admin.Username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	user, err := orgStore(r).EditUser(userID, updated.Row, func(user *store.User) (bool, error) {
		if customer && req.Email != "" && req.Email != user.Email {
			return false, errCustomerCredentialsProtected
		}
		usernameChanged := req.Username != "" && req.Username != user.Username
		if user.SourceConnectorID != "" && (usernameChanged || (req.DisplayName != "" && req.DisplayName != user.DisplayName) || (req.Email != "" && !strings.EqualFold(req.Email, user.Email) && (h.multiTenant || !req.MailAddressConfirmed))) {
			return false, errSourceOwned
		}
		if usernameChanged {
			user.Username = req.Username
		}
		if req.DisplayName != "" {
			user.DisplayName = req.DisplayName
		}
		if req.Email != "" {
			user.Email = req.Email
		}
		user.MailAddressConfirmed = req.MailAddressConfirmed
		wasAdmin, wasRole := user.Role == "admin", user.Role
		if req.Role == "user" || req.Role == "admin" {
			user.Role = req.Role
		}
		endsAtBefore := user.EndsAt
		if req.EndsAt != nil && !sameInstant(*req.EndsAt, user.EndsAt) {
			// Only a changed value must be a future instant; echoing the current one is fine.
			if endsAtErr != nil {
				return false, endsAtErr
			}
			user.EndsAt = endsAt
		}
		wasActive := user.Status == "active"
		if req.Status == "active" || req.Status == "disabled" {
			user.Status = req.Status
			if user.SourceConnectorID != "" {
				// A local disable is an override the upstream cannot lift; enabling lifts it
				// but only takes effect if the upstream also wants the account active.
				user.LocallyDisabled = req.Status == "disabled"
				user.ApplySourceState()
			}
		}
		if user.Pending && user.Status == "active" {
			return false, errAccountPending
		}
		// A role change is a revocation (the store applies it to every caller). An issued
		// ID token carries "role":"admin" as a signed claim, so a relying party keeps
		// granting administrator access for the life of that token unless the tokens
		// behind it are revoked along with the row; and the role is read live on every
		// request, so a session opened before a promotion would carry it.
		demoted := wasAdmin && user.Role != "admin"
		revokeAccess := (wasActive && user.Status == "disabled") || user.Role != wasRole
		facts := map[string]any{
			"userId":        user.ID,
			"role":          user.Role,
			"status":        user.Status,
			"endsAt":        user.EndsAt,
			"endsAtBefore":  endsAtBefore,
			"demoted":       demoted,
			"roleChanged":   user.Role != wasRole,
			"accessRevoked": revokeAccess,
		}
		if usernameChanged {
			facts["usernameChanged"] = true
		}
		details, _ := json.Marshal(facts)
		updated.Row.DetailsJSON = string(details)
		return revokeAccess, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			http.Error(w, `{"error":"user_not_found"}`, http.StatusNotFound)
		case writeUserDeleted(w, err):
		case errors.Is(err, errCustomerCredentialsProtected):
			writeCustomerCredentialsProtected(w)
		case errors.Is(err, errSourceOwned), errors.Is(err, store.ErrMailDoesNotUseEmail):
			http.Error(w, `{"error":"source_owned","error_description":"Name and email of this account are managed by its SCIM connector"}`, http.StatusBadRequest)
		case errors.Is(err, store.ErrMailAddressInUse):
			writeAPIError(w, http.StatusConflict, "mail_address_in_use", "Nothing was changed. This person already uses Mail. If Mail hosts their mailbox at this email address, it can't move it to another one yet: they would get no mail and could not open it.")
		case errors.Is(err, errAccountPending):
			http.Error(w, `{"error":"account_pending","error_description":"A pending account activates through its link"}`, http.StatusBadRequest)
		case errors.Is(err, store.ErrEnrollmentPolicy):
			enrollmentError(w, err)
		case errors.Is(err, store.ErrLastActiveAdmin):
			http.Error(w, `{"error":"cannot_remove_last_admin"}`, http.StatusBadRequest)
		case errors.Is(err, store.ErrExpiryInPast):
			http.Error(w, `{"error":"expiry_in_past","error_description":"The end date must be a future RFC 3339 instant"}`, http.StatusBadRequest)
		case h.multiTenant && (errors.Is(err, store.ErrUserConflict) || errors.Is(err, store.ErrEmailInUse)):
			writeAPIError(w, http.StatusConflict, "user_exists", unavailableName)
		default:
			if !h.multiTenant || !writeNameError(w, err) {
				http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			}
		}
		return
	}
	updated.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true,
		"user":    user,
	})
}

func writeCustomerCredentialsProtected(w http.ResponseWriter) {
	writeAPIError(w, http.StatusForbidden, "customer_credentials_protected", "Staff cannot change a customer email address.")
}

var (
	errCustomerCredentialsProtected = errors.New("customer credentials are protected")
	errSourceOwned                  = errors.New("name and email are managed by the account's connector")
	errAccountPending               = errors.New("a pending account cannot be activated directly")
)

// ResetUserMFA clears MFA methods/devices, revokes active sessions, and dispatches sync event.
func (h *AdminHandler) ResetUserMFA(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	userID := r.PathValue("id")

	user, err := orgStore(r).GetUserByID(userID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user_not_found"}`, http.StatusNotFound)
		return
	}

	// Factor removal, session deletion, token revocation, pairing-token expiry and the sync
	// event all commit together or not at all. Discarding these errors and reporting success
	// anyway told the admin — and the audit trail — that an account was locked down while the
	// attacker was still holding a live session.
	details := map[string]any{"userId": user.ID}
	requester := ""
	if staffCustomerOrg(r) {
		// D14: staff reset a customer's MFA only with a second staff administrator, so one
		// staff session cannot clear a customer's factors and then mail itself a reset link
		// (H5). The customer needs no factor, so this works when they have lost them all.
		if requester, err = orgStore(r).PendingMFAReset(user.ID); err == nil && (requester == "" || requester == admin.ID) {
			h.requestMFAReset(w, r, admin, user)
			return
		}
		if err != nil {
			log.Printf("MFA reset request for user %s: %v", user.ID, err)
			http.Error(w, `{"error":"internal_error","error_description":"MFA reset failed; nothing was changed"}`, http.StatusInternalServerError)
			return
		}
		details["requested_by"] = requester
	}
	reset := h.audit.Prepare("admin.user_mfa_reset", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", details)
	if requester != "" {
		err = orgStore(r).ApproveMFAReset(user.ID, requester, admin.ID, reset.Row)
	} else {
		err = h.syncEngine.ResetUserMFAAndRevoke(orgStore(r), user.ID, reset.Row)
	}
	if writeUserDeleted(w, err) {
		return
	}
	if errors.Is(err, store.ErrOnlyPasskey) {
		h.refuseOnlyPasskey(w, r, "admin.user_mfa_reset", admin, user)
		return
	}
	if errors.Is(err, store.ErrSecondApprover) {
		writeAPIError(w, http.StatusConflict, "second_approver_required", "The request expired or was approved meanwhile; ask again.")
		return
	}
	if errors.Is(err, store.ErrRequesterNotEligible) {
		h.audit.Observe("admin.user_mfa_reset", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"requested_by": requester, "reason": "requester_not_eligible"})
		writeAPIError(w, http.StatusForbidden, "requester_not_eligible", "The requester no longer meets the staff MFA reset requirements.")
		return
	}
	if errors.Is(err, store.ErrApproverNotEligible) {
		h.audit.Observe("admin.user_mfa_reset", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"userId": user.ID, "requested_by": requester, "reason": "approver_not_eligible"})
		writeAPIError(w, http.StatusForbidden, "approver_not_eligible", "To approve, you need a passkey you enrolled yourself and have signed in with, and both it and your administrator role must be at least 72 hours old.")
		return
	}
	if err != nil {
		log.Printf("MFA reset for user %s failed: %v", user.ID, err)
		h.audit.Observe("admin.user_mfa_reset", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{
			"userId": user.ID,
			"reason": "mfa_reset_failed",
		})
		http.Error(w, `{"error":"internal_error","error_description":"MFA reset failed; nothing was changed"}`, http.StatusInternalServerError)
		return
	}

	reset.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// requestMFAReset records admin's request to reset a customer's MFA, for a second staff
// administrator to approve, and answers 202.
func (h *AdminHandler) requestMFAReset(w http.ResponseWriter, r *http.Request, admin, user *store.User) {
	requested := h.audit.Prepare("admin.user_mfa_reset_requested", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"userId": user.ID})
	if _, err := orgStore(r).RequestMFAReset(user.ID, admin.ID, requested.Row); err != nil {
		if writeUserDeleted(w, err) {
			return
		}
		if errors.Is(err, store.ErrOnlyPasskey) {
			h.refuseOnlyPasskey(w, r, "admin.user_mfa_reset_requested", admin, user)
			return
		}
		if errors.Is(err, store.ErrRequesterNotEligible) {
			h.audit.Observe("admin.user_mfa_reset_requested", admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "requester_not_eligible"})
			writeAPIError(w, http.StatusForbidden, "requester_not_eligible", "To request a reset, you need a passkey you enrolled yourself and have signed in with, and both it and your administrator role must be at least 72 hours old.")
			return
		}
		log.Printf("MFA reset request for user %s failed: %v", user.ID, err)
		http.Error(w, `{"error":"internal_error","error_description":"MFA reset failed; nothing was changed"}`, http.StatusInternalServerError)
		return
	}
	requested.Committed()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "approval_required", "expires_in": int(store.MFAResetApprovalTTL.Seconds())})
}

func (h *AdminHandler) refuseOnlyPasskey(w http.ResponseWriter, r *http.Request, action string, admin, user *store.User) {
	h.audit.Observe(action, admin.ID, admin.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"userId": user.ID, "reason": "only_passkey"})
	writeAPIError(w, http.StatusConflict, "only_passkey", "Nothing was changed. This account has no password and signs in only with its passkey, so a reset would lock the person out. There is no reset for such an account.")
}

// RevokeUserSessions revokes all sessions for a user.
func (h *AdminHandler) RevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	userID := r.PathValue("id")
	if _, ok := orgUser(w, r, userID); !ok {
		return
	}

	// Revocation is the one place where reporting an unearned success is worse than
	// reporting failure: the admin stops looking.
	revoked := h.audit.Prepare("admin.sessions_revoked", admin.ID, admin.Username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := orgStore(r).RevokeUserAccess(userID, revoked.Row); err != nil {
		log.Printf("session revocation for user %s failed: %v", userID, err)
		h.audit.Observe("admin.sessions_revoked", admin.ID, admin.Username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{
			"error": err.Error(),
		})
		http.Error(w, `{"error":"internal_error","error_description":"Revocation failed; sessions may still be active"}`, http.StatusInternalServerError)
		return
	}
	revoked.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// DeleteUser deletes a user.
func (h *AdminHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	userID := r.PathValue("id")

	user, err := orgStore(r).GetUserByID(userID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user_not_found"}`, http.StatusNotFound)
		return
	}

	deleted := h.audit.Prepare("admin.user_deleted", admin.ID, admin.Username, userID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
		"userId": user.ID,
	})
	eraseAfter, err := orgStore(r).DeleteUser(userID, deleted.Row)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrLastActiveAdmin):
			http.Error(w, `{"error":"cannot_delete_last_admin","error_description":"Cannot delete the only active administrator"}`, http.StatusBadRequest)
		case errors.Is(err, store.ErrAccountHolder):
			writeAPIError(w, http.StatusConflict, "account_holder", "This person is the organisation's account holder. Name another one first.")
		case writeUserDeleted(w, err):
		default:
			log.Printf("delete user: %v", err)
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		}
		return
	}

	deleted.Committed()

	// eraseAfter is absent for an account that was never activated: it is erased already.
	body := map[string]any{"success": true}
	if eraseAfter != nil {
		body["eraseAfter"] = eraseAfter
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

// CreatePairedSystem directly connects a downstream SCIM target service.
func (h *AdminHandler) CreatePairedSystem(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())

	var req sync.CreateSystemRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	var created *audit.Pending
	ps, token, err := h.syncEngine.CreateSystem(&req, func(ps *store.PairedSystem) *store.AuditEvent {
		created = h.audit.Prepare("admin.system_created", admin.ID, admin.Username, ps.ID, "system", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
			"systemName": ps.Name,
			"systemType": ps.SystemType,
		})
		return created.Row
	})
	if err != nil {
		writeInputError(w, "invalid_request", err)
		return
	}
	created.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"system":      h.systemView(*ps, store.SystemBacklog{}),
		"bearerToken": token,
	})
}

// ListPairedSystems lists connected KySecurity products and SCIM targets.
func (h *AdminHandler) ListPairedSystems(w http.ResponseWriter, r *http.Request) {
	systems, err := h.store.ListAllPairedSystems()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	backlogs := map[string]store.SystemBacklog{}
	if h.multiTenant {
		if backlogs, err = h.store.SystemBacklogs(); err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
	}
	views := make([]any, 0, len(systems))
	for _, ps := range systems {
		views = append(views, h.systemView(ps, backlogs[ps.ID]))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"systems": views})
}

// ResyncSystem triggers manual full directory replication. The body is optional: with the nonce
// of a recovery run, the run's statement says that this resync was queued.
func (h *AdminHandler) ResyncSystem(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	systemID := r.PathValue("id")
	var req struct {
		Nonce json.RawMessage `json:"nonce"` // a null is refused, not taken for an ordinary resync
	}
	var nonce string
	if _, err := readRecoveryRequest(w, r, 1<<10, &req); err != nil && err != io.EOF || req.Nonce != nil && (json.Unmarshal(req.Nonce, &nonce) != nil || !lowerHex32(nonce)) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "Send no body, or the 64-character lowercase hex challenge of a recovery run as nonce")
		return
	}

	resynced := h.audit.Prepare("admin.system_resynced", admin.ID, admin.Username, systemID, "system", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	resync := h.syncEngine.ResyncAllAccounts
	if req.Nonce != nil {
		resync = func(id string, row *store.AuditEvent) (store.ResyncCounts, error) {
			return h.store.ResyncForRecovery(id, nonce, row)
		}
	}
	counts, err := resync(systemID, resynced.Row)
	if err != nil {
		if errors.Is(err, store.ErrRecoveryEvidenceUnavailable) {
			http.Error(w, recoveryUnavailable, http.StatusConflict)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "system_not_found", "")
			return
		}
		log.Printf("resync of system %s failed: %v", systemID, err)
		writeAPIError(w, http.StatusInternalServerError, "resync_failed", "")
		return
	}
	resynced.Committed()
	log.Printf("resync of system %s queued: active=%d inactive=%d deleted=%d erased=%d", systemID, counts.Active, counts.Inactive, counts.Deleted, counts.Erased)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Success bool `json:"success"`
		store.ResyncCounts
	}{true, counts})
}

// DeletePairedSystem removes a connected KySecurity product.
func (h *AdminHandler) DeletePairedSystem(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	systemID := r.PathValue("id")

	deleted := h.audit.Prepare("admin.system_deleted", admin.ID, admin.Username, systemID, "system", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	removed, err := h.store.DeletePairedSystem(systemID, deleted.Row)
	if err != nil {
		log.Printf("paired system %s deletion failed: %v", systemID, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, `{"error":"system_not_found"}`, http.StatusNotFound)
		return
	}
	deleted.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// OAuth Client Management
func (h *AdminHandler) ListOAuthClients(w http.ResponseWriter, r *http.Request) {
	clients, err := h.store.ListOAuthClients()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	views := make([]any, 0, len(clients))
	for _, c := range clients {
		views = append(views, h.clientView(c))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"clients": views})
}

type CreateClientRequest struct {
	ClientID      string   `json:"clientId"`
	ClientName    string   `json:"clientName"`
	ClientType    string   `json:"clientType"` // "public", "confidential"
	RedirectURIs  []string `json:"redirectUris"`
	AllowedScopes []string `json:"allowedScopes"`
	LaunchURL     string   `json:"launchUrl"`
	// PostLogoutRedirectURIs are the only places RP-initiated logout may send the browser.
	PostLogoutRedirectURIs []string `json:"postLogoutRedirectUris"`
	// BackchannelLogoutURI receives signed logout tokens; it is an outbound target, so it
	// must pass the same public-HTTPS guard as provisioning callbacks.
	BackchannelLogoutURI string `json:"backchannelLogoutUri"`
	// IDTokenSignedResponseAlg selects the JWS signing algorithm for tokens issued to this
	// client: "" or "RS256" (default, for third-party OIDC RPs) or "ML-DSA-65" (for PQ Ky RPs).
	IDTokenSignedResponseAlg string `json:"idTokenSignedResponseAlg"`
}

// suiteClientIDs are the KySecurity services, every one of which is a server-side backend
// that can hold a secret. They may not be registered as public clients.
//
// This list lives in the registration path on purpose. It is admin-time configuration
// policy, evaluated once when a client is created or edited. It must never migrate into
// internal/oauth: client-specific branching in the authorization or token path is what
// turned redirect URI validation into a suggestion, and this package is the boundary that
// keeps that from happening again.
var suiteClientIDs = map[string]bool{
	"kypost":      true,
	"kycalendar":  true,
	"kydrive":     true,
	"kymessage":   true,
	"kydns":       true,
	"kypasswords": true,
	"kynotes":     true,
	"kybookmarks": true,
	"kypulse":     true,
}

// requireConfidential reports whether a client ID names a suite service.
func requireConfidential(clientID string) bool {
	return suiteClientIDs[strings.ToLower(strings.TrimSpace(clientID))]
}

const suitePublicRejection = `{"error":"invalid_client_type","error_description":"This is a KySecurity suite service and must be registered as a confidential client. It runs server-side and can hold a client secret; a public client would drop that factor."}`

// generateClientSecret mints a client secret and its stored hash. The secret is 32 random
// bytes, so a plain SHA-256 is an appropriate one-way store: there is no low-entropy
// guess space for an attacker with the database to search.
func generateClientSecret() (raw, hash string, err error) {
	raw, err = crypto.GenerateRandomHex(32)
	if err != nil {
		return "", "", err
	}
	return raw, crypto.HashSHA256(raw), nil
}

func (h *AdminHandler) CreateOAuthClient(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	var req CreateClientRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ClientName == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	// Confidential is the default. For a public client PKCE is the only thing binding a
	// code to its requester; "public" stays available for SPAs and native apps, which
	// genuinely cannot keep a secret, but it has to be asked for.
	if req.ClientType != "public" {
		req.ClientType = "confidential"
	}
	if req.ClientType == "public" && requireConfidential(req.ClientID) {
		h.audit.Observe("admin.oauth_client_created", admin.ID, admin.Username, req.ClientID, "client",
			h.middleware.ClientIP(r), r.UserAgent(), "denied",
			map[string]any{"reason": "suite_client_must_be_confidential"})
		http.Error(w, suitePublicRejection, http.StatusBadRequest)
		return
	}
	if len(req.AllowedScopes) == 0 {
		req.AllowedScopes = []string{"openid", "profile", "email"}
	}
	if !knownScopes(req.AllowedScopes) {
		http.Error(w, `{"error":"unknown_scope","error_description":"Allowed scopes must be drawn from openid, profile and email"}`, http.StatusBadRequest)
		return
	}
	if len(req.RedirectURIs) == 0 {
		http.Error(w, `{"error":"invalid_request","error_description":"At least one redirect URI is required"}`, http.StatusBadRequest)
		return
	}

	var rawSecret, secretHash string
	if req.ClientType == "confidential" {
		var err error
		rawSecret, secretHash, err = generateClientSecret()
		if err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
	}

	if err := validateRegisteredURLs(req.RedirectURIs, req.LaunchURL); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	postLogoutJSON, err := encodePostLogoutURIs(req.PostLogoutRedirectURIs)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.BackchannelLogoutURI = strings.TrimSpace(req.BackchannelLogoutURI)
	if req.BackchannelLogoutURI != "" {
		if err := netguard.ValidateURL(req.BackchannelLogoutURI, "backchannelLogoutUri"); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}
	signingAlg, err := h.validateSigningAlg(req.IDTokenSignedResponseAlg)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	redirectURIsJSON, _ := json.Marshal(req.RedirectURIs)
	scopesJSON, _ := json.Marshal(req.AllowedScopes)

	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		clientID = uuid.New().String()
	}

	client := &store.OAuthClient{
		ID:                       clientID,
		ClientName:               req.ClientName,
		ClientType:               req.ClientType,
		ClientSecretHash:         secretHash,
		RedirectURIsJSON:         string(redirectURIsJSON),
		AllowedScopesJSON:        string(scopesJSON),
		LaunchURL:                strings.TrimSpace(req.LaunchURL),
		IDTokenSignedResponseAlg: signingAlg,
		Enabled:                  true,

		PostLogoutRedirectURIsJSON: postLogoutJSON,
		BackchannelLogoutURI:       req.BackchannelLogoutURI,
	}

	created := h.audit.Prepare("admin.oauth_client_created", admin.ID, admin.Username, client.ID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
		"clientName":               client.ClientName,
		"clientType":               client.ClientType,
		"idTokenSignedResponseAlg": client.IDTokenSignedResponseAlg,
	})
	if err := h.store.CreateOAuthClient(client, created.Row); err != nil {
		log.Printf("client %s creation failed: %v", strings.NewReplacer("\n", "", "\r", "").Replace(client.ID), err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	created.Committed()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":      true,
		"client":       h.clientView(*client),
		"clientSecret": rawSecret, // shown once; only the hash is kept
	})
}

type UpdateClientRequest struct {
	ClientName               *string   `json:"clientName,omitempty"`
	ClientType               *string   `json:"clientType,omitempty"`
	RedirectURIs             *[]string `json:"redirectUris,omitempty"`
	AllowedScopes            *[]string `json:"allowedScopes,omitempty"`
	LaunchURL                *string   `json:"launchUrl,omitempty"`
	IDTokenSignedResponseAlg *string   `json:"idTokenSignedResponseAlg,omitempty"`
	Enabled                  *bool     `json:"enabled,omitempty"`
	RotateSecret             bool      `json:"rotateSecret,omitempty"`

	PostLogoutRedirectURIs *[]string `json:"postLogoutRedirectUris,omitempty"`
	BackchannelLogoutURI   *string   `json:"backchannelLogoutUri,omitempty"`
}

// clientEditRead runs after a client edit reads the client and before it writes. Tests use
// it to land another edit in between.
var clientEditRead = func() {}

// UpdateOAuthClient edits a registered client in place.
//
// This exists so a client registered without a secret can be promoted to confidential, and
// so a secret can be rotated, without deleting the client. Delete-and-recreate is not a
// migration path: it breaks the integration it is meant to secure, which is a good way to
// ensure nobody ever does it.
func (h *AdminHandler) UpdateOAuthClient(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	clientID := r.PathValue("id")

	var req UpdateClientRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	client, err := h.store.GetOAuthClientByID(clientID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if client == nil {
		http.Error(w, `{"error":"client_not_found"}`, http.StatusNotFound)
		return
	}
	clientEditRead()
	read := *client
	wasEnabled, wasConfidential, prevScopes := client.Enabled, client.ClientType == "confidential", client.AllowedScopesJSON

	if req.ClientName != nil && strings.TrimSpace(*req.ClientName) != "" {
		client.ClientName = strings.TrimSpace(*req.ClientName)
	}
	if req.LaunchURL != nil {
		if err := validateExternalURL(*req.LaunchURL); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		client.LaunchURL = strings.TrimSpace(*req.LaunchURL)
	}
	if req.IDTokenSignedResponseAlg != nil {
		alg, err := h.validateSigningAlg(*req.IDTokenSignedResponseAlg)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		client.IDTokenSignedResponseAlg = alg
	}
	if req.Enabled != nil {
		client.Enabled = *req.Enabled
	}
	if req.RedirectURIs != nil {
		if len(*req.RedirectURIs) == 0 {
			http.Error(w, `{"error":"invalid_request","error_description":"At least one redirect URI is required"}`, http.StatusBadRequest)
			return
		}
		if err := validateRegisteredURLs(*req.RedirectURIs, ""); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		encoded, err := json.Marshal(*req.RedirectURIs)
		if err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		// A workstation app's redirects follow its Mac sign-in setting, nothing else.
		if string(encoded) != client.RedirectURIsJSON {
			if ws, err := h.store.GetWorkstationApp(client.ID); err != nil {
				writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
				return
			} else if ws != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "A workstation app's redirect URIs are set by its Mac sign-in setting")
				return
			}
		}
		client.RedirectURIsJSON = string(encoded)
	}
	if req.BackchannelLogoutURI != nil {
		uri := strings.TrimSpace(*req.BackchannelLogoutURI)
		if uri != "" {
			if err := netguard.ValidateURL(uri, "backchannelLogoutUri"); err != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
		}
		client.BackchannelLogoutURI = uri
	}
	if req.PostLogoutRedirectURIs != nil {
		encoded, err := encodePostLogoutURIs(*req.PostLogoutRedirectURIs)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		client.PostLogoutRedirectURIsJSON = encoded
	}
	if req.AllowedScopes != nil {
		if !knownScopes(*req.AllowedScopes) {
			http.Error(w, `{"error":"unknown_scope","error_description":"Allowed scopes must be drawn from openid, profile and email"}`, http.StatusBadRequest)
			return
		}
		encoded, err := json.Marshal(*req.AllowedScopes)
		if err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		client.AllowedScopesJSON = string(encoded)
	}

	// A promotion to confidential must come with a secret in the same response, or the
	// client is left declared confidential with nothing to authenticate with, and every
	// token exchange it attempts fails.
	rotate := req.RotateSecret
	// A workstation app stays the public client its device grant and refresh rules assume.
	if req.ClientType != nil || req.RotateSecret {
		if ws, err := h.store.GetWorkstationApp(client.ID); err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		} else if ws != nil && (req.RotateSecret || *req.ClientType != "public") {
			writeAPIError(w, http.StatusBadRequest, "invalid_client_type", "A workstation app is always a public client")
			return
		}
	}
	if req.ClientType != nil {
		switch *req.ClientType {
		case "confidential":
			if client.ClientType != "confidential" || client.ClientSecretHash == "" {
				rotate = true
			}
			client.ClientType = "confidential"
		case "public":
			// The rule has to hold on the edit path too, or it is only a speed bump on
			// the create form.
			if requireConfidential(client.ID) {
				h.audit.Observe("admin.oauth_client_updated", admin.ID, admin.Username, client.ID, "client",
					h.middleware.ClientIP(r), r.UserAgent(), "denied",
					map[string]any{"reason": "suite_client_must_be_confidential"})
				http.Error(w, suitePublicRejection, http.StatusBadRequest)
				return
			}
			client.ClientType = "public"
			client.ClientSecretHash = ""
			rotate = false
		default:
			http.Error(w, `{"error":"invalid_request","error_description":"clientType must be confidential or public"}`, http.StatusBadRequest)
			return
		}
	}

	var rawSecret string
	if rotate {
		if client.ClientType != "confidential" {
			http.Error(w, `{"error":"invalid_request","error_description":"Only a confidential client has a secret to rotate"}`, http.StatusBadRequest)
			return
		}
		var err error
		rawSecret, client.ClientSecretHash, err = generateClientSecret()
		if err != nil {
			http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
			return
		}
	}

	// Disabling a client, downgrading it to public, rotating its secret or removing an
	// allowed scope each withdraw the authority its outstanding tokens were issued under.
	// Leaving those tokens valid turns every one of these into a rename. The store also
	// finds a removed scope against the row it locks.
	revokeTokens := rotate ||
		(wasEnabled && !client.Enabled) ||
		(wasConfidential && client.ClientType != "confidential") ||
		store.ScopesReduced(prevScopes, client.AllowedScopesJSON)

	updated := h.audit.Prepare("admin.oauth_client_updated", admin.ID, admin.Username, client.ID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
		"clientType":               client.ClientType,
		"idTokenSignedResponseAlg": client.IDTokenSignedResponseAlg,
		"secretRotated":            rotate,
		"redirectsSet":             req.RedirectURIs != nil,
		"scopesSet":                req.AllowedScopes != nil,
		"enabledChanged":           req.Enabled != nil,
		"tokensRevoked":            revokeTokens,
	})
	// Written only if the row still matches what this request read: an edit from an old
	// copy would otherwise put back a scope, secret or state changed in the meantime.
	if err := h.store.EditOAuthClient(&read, client, revokeTokens, updated.Row); errors.Is(err, store.ErrClientChanged) {
		writeAPIError(w, http.StatusConflict, "client_changed", "The application was changed by someone else. Reload it and try again.")
		return
	} else if errors.Is(err, store.ErrNotFound) {
		http.Error(w, `{"error":"client_not_found"}`, http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	updated.Committed()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":      true,
		"client":       h.clientView(*client),
		"clientSecret": rawSecret, // empty unless a new secret was just issued
	})
}

func (h *AdminHandler) DeleteOAuthClient(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	clientID := r.PathValue("id")

	// The delete, the revocation of every token this client issued, and the record of who
	// did it are one commit. Reporting "deleted" for a client that is still registered and
	// still serving is the failure mode that matters here: the admin stops looking.
	client, _ := h.store.GetOAuthClientByID(clientID)
	deleted := h.audit.Prepare("admin.oauth_client_deleted", admin.ID, admin.Username, clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	removed, err := h.store.DeleteOAuthClient(clientID, deleted.Row)
	if err != nil {
		log.Printf("oauth client %s deletion failed: %v", clientID, err)
		http.Error(w, `{"error":"internal_error","error_description":"Deletion failed; the client is still registered"}`, http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, `{"error":"client_not_found"}`, http.StatusNotFound)
		return
	}
	deleted.Committed()
	if client != nil {
		h.dropIcon(client.IconName)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// launcherIcons is the closed set of icons a launcher card may use. The launcher renders
// whatever it is given, so an open field here is a rendering primitive an admin session can
// aim at every user's dashboard.
// The names are lucide icons; web/src/launcherIcons.ts holds the same list and a test
// keeps the two in step.
var launcherIcons = map[string]bool{
	"favicon": true,
	"globe":   true, "link": true, "mail": true, "message-square": true, "calendar": true,
	"sticky-note": true, "file-text": true, "book": true, "bookmark": true, "folder": true,
	"image": true, "camera": true, "video": true, "film": true, "music": true, "tv": true,
	"radio": true, "gamepad-2": true, "house": true, "users": true,
	"lock": true, "key": true, "shield": true, "server": true, "database": true,
	"hard-drive": true, "cloud": true, "container": true, "network": true, "wifi": true,
	"cpu": true, "monitor": true, "terminal": true, "code": true, "git-branch": true,
	"chart-line": true, "activity": true, "printer": true, "download": true, "rss": true,
	"wrench": true, "bug": true, "clock": true, "map": true,
}

// maxLauncherDescription bounds the blurb under a card. Long enough for a sentence, short
// enough that no card can push the rest of the launcher off the page.
const maxLauncherDescription = 200

// Applications Management
func (h *AdminHandler) ListApplications(w http.ResponseWriter, r *http.Request) {
	apps, err := h.store.ListApplications()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if apps == nil {
		apps = []store.Application{}
	}
	for i := range apps {
		apps[i].IconName = launcherIconName(apps[i].IconName, apps[i].Name)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"applications": apps})
}

func (h *AdminHandler) CreateApplication(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	var req struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		IconName    string `json:"iconName"`
		Description string `json:"description"`
		SortOrder   int    `json:"sortOrder"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.URL == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if err := validateExternalURL(req.URL); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.IconName == "" {
		req.IconName = "favicon"
	}
	if !h.iconAllowed(req.IconName) {
		http.Error(w, `{"error":"invalid_request","error_description":"Unknown application icon"}`, http.StatusBadRequest)
		return
	}

	app := &store.Application{
		ID:          uuid.New().String(),
		Name:        req.Name,
		URL:         req.URL,
		IconName:    req.IconName,
		Description: req.Description,
		SortOrder:   req.SortOrder,
		Enabled:     true,
	}

	created := h.audit.Prepare("admin.application_created", admin.ID, admin.Username, app.ID, "application", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := h.store.CreateApplication(app, created.Row); err != nil {
		log.Printf("application creation failed: %v", err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	created.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "application": app})
}

// encodePostLogoutURIs validates post-logout redirect URIs like redirect URIs (https, or
// http on loopback) and returns the stored JSON; an empty list disables redirects.
func encodePostLogoutURIs(uris []string) (string, error) {
	cleaned := make([]string, 0, len(uris))
	for _, raw := range uris {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if err := validateExternalURL(raw); err != nil {
			return "", fmt.Errorf("invalid post-logout redirect URI: %w", err)
		}
		cleaned = append(cleaned, raw)
	}
	encoded, err := json.Marshal(cleaned)
	return string(encoded), err
}

func validateRegisteredURLs(redirectURIs []string, launchURL string) error {
	for _, raw := range redirectURIs {
		if err := validateExternalURL(raw); err != nil {
			return fmt.Errorf("invalid redirect URI: %w", err)
		}
	}
	if launchURL != "" {
		return validateExternalURL(launchURL)
	}
	return nil
}

func validateExternalURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("URL must be an absolute URL without credentials or a fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		ip := net.ParseIP(host)
		if host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return errors.New("URL must use https (http is allowed only on loopback)")
}

// UpdateApplication edits a launcher card that lives in the applications table. Without it
// a mistyped name or a stale URL can only be fixed by deleting the card and adding it back.
func (h *AdminHandler) UpdateApplication(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	appID := r.PathValue("id")

	var req struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		IconName    string `json:"iconName"`
		Description string `json:"description"`
		SortOrder   int    `json:"sortOrder"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" || req.URL == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if err := validateExternalURL(req.URL); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.IconName == "" {
		req.IconName = "favicon"
	}
	if !h.iconAllowed(req.IconName) {
		http.Error(w, `{"error":"invalid_request","error_description":"Unknown application icon"}`, http.StatusBadRequest)
		return
	}
	description := strings.TrimSpace(req.Description)
	if len(description) > maxLauncherDescription {
		http.Error(w, `{"error":"invalid_request","error_description":"Description is too long"}`, http.StatusBadRequest)
		return
	}

	app, err := h.store.GetApplicationByID(appID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if app == nil {
		http.Error(w, `{"error":"application_not_found"}`, http.StatusNotFound)
		return
	}

	previousIcon := app.IconName
	app.Name = strings.TrimSpace(req.Name)
	app.URL = strings.TrimSpace(req.URL)
	app.IconName = req.IconName
	app.Description = description
	app.SortOrder = req.SortOrder
	if req.Enabled != nil {
		app.Enabled = *req.Enabled
	}

	updated := h.audit.Prepare("admin.application_updated", admin.ID, admin.Username, app.ID, "application", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := h.store.UpdateApplication(app, updated.Row); err != nil {
		log.Printf("application %s update failed: %v", app.ID, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	updated.Committed()
	h.dropIcon(previousIcon)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "application": app})
}

// UpdateClientLauncher edits only how a registered client is presented on the launcher: its
// blurb, icon, card name and audience. Omitted fields keep their value.
//
// It is deliberately a separate route from UpdateOAuthClient, which is step-up gated. Step-up
// grants are single-use, so describing seven cards through that handler costs seven MFA
// prompts, and an admin who is prompted seven times to fix cosmetic text learns to leave the
// text wrong. This handler cannot reach redirect URIs, scopes, the secret, the client type,
// enablement or access, so nothing it can write is worth a grant: an audience hides a card,
// it never removes access.
//
// On a hosted server it takes the audience alone: the deployment owns how a card reads, and
// staff only decide whether customers see it, such as billing's before orders open.
func (h *AdminHandler) UpdateClientLauncher(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	clientID := r.PathValue("id")

	var req struct {
		Description      *string `json:"description"`
		IconName         *string `json:"iconName"`
		LauncherName     *string `json:"launcherName"`
		LauncherAudience *string `json:"launcherAudience"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	if h.multiTenant && (req.LauncherAudience == nil || req.Description != nil || req.IconName != nil || req.LauncherName != nil) {
		http.Error(w, `{"error":"invalid_request","error_description":"Only launcherAudience can be changed here"}`, http.StatusBadRequest)
		return
	}

	client, err := h.store.GetOAuthClientByID(clientID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if client == nil {
		http.Error(w, `{"error":"client_not_found"}`, http.StatusNotFound)
		return
	}
	clientEditRead()
	previousIcon := client.IconName

	if req.Description != nil {
		client.Description = strings.TrimSpace(*req.Description)
		if len(client.Description) > maxLauncherDescription {
			http.Error(w, `{"error":"invalid_request","error_description":"Description is too long"}`, http.StatusBadRequest)
			return
		}
	}
	if req.IconName != nil {
		client.IconName = cmp.Or(strings.TrimSpace(*req.IconName), "favicon")
		if !h.iconAllowed(client.IconName) {
			http.Error(w, `{"error":"invalid_request","error_description":"Unknown application icon"}`, http.StatusBadRequest)
			return
		}
	}
	if req.LauncherName != nil {
		client.LauncherName = strings.TrimSpace(*req.LauncherName)
		if !store.ValidLauncherName(client.LauncherName) {
			http.Error(w, `{"error":"invalid_request","error_description":"Card name must be at most 128 characters without control characters"}`, http.StatusBadRequest)
			return
		}
	}
	if req.LauncherAudience != nil {
		client.LauncherAudience = *req.LauncherAudience
		if !store.ValidLauncherAudience(client.LauncherAudience) {
			http.Error(w, `{"error":"invalid_request","error_description":"Audience must be everyone or admins"}`, http.StatusBadRequest)
			return
		}
	}

	updated := h.audit.Prepare("admin.client_launcher_updated", admin.ID, admin.Username, clientID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success",
		map[string]any{"launcherName": client.LauncherName, "launcherAudience": client.LauncherAudience})
	// Only the launcher columns: writing the whole row read above would undo any edit to
	// scopes, secret, redirects or state that committed after the read.
	var description, iconName, launcherName, audience *string
	if req.Description != nil {
		description = &client.Description
	}
	if req.IconName != nil {
		iconName = &client.IconName
	}
	if req.LauncherName != nil {
		launcherName = &client.LauncherName
	}
	if req.LauncherAudience != nil {
		audience = &client.LauncherAudience
	}
	found, err := h.store.UpdateOAuthClientLauncher(clientID, description, iconName, launcherName, audience, updated.Row)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, `{"error":"client_not_found"}`, http.StatusNotFound)
		return
	}
	updated.Committed()
	h.dropIcon(previousIcon)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "client": h.clientView(*client)})
}

func (h *AdminHandler) DeleteApplication(w http.ResponseWriter, r *http.Request) {
	admin := GetUserFromContext(r.Context())
	appID := r.PathValue("id")

	app, _ := h.store.GetApplicationByID(appID)
	deleted := h.audit.Prepare("admin.application_deleted", admin.ID, admin.Username, appID, "application", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	removed, err := h.store.DeleteApplication(appID, deleted.Row)
	if err != nil {
		log.Printf("application %s deletion failed: %v", appID, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, `{"error":"application_not_found"}`, http.StatusNotFound)
		return
	}
	deleted.Committed()
	if app != nil {
		h.dropIcon(app.IconName)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// ListAuditEvents returns audit trail for admin inspection.

// ConfigureSystem reviews a legacy connector or replaces a generic SCIM token.
func (h *AdminHandler) ConfigureSystem(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SystemType  string `json:"systemType"`
		BearerToken string `json:"bearerToken"`
		Groups      *bool  `json:"groups"`
		// ReconcileHours schedules repair reconciliation; omitted keeps the current value.
		ReconcileHours *int `json:"reconcileHours"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	sys, err := h.store.GetPairedSystemByID(r.PathValue("id"))
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, 500)
		return
	}
	if sys == nil {
		http.NotFound(w, r)
		return
	}
	// An omitted flag keeps the current setting; only an explicit value changes it.
	groups := sys.GroupsEnabled
	if req.Groups != nil {
		groups = *req.Groups
	}
	hours := sys.ReconcileHours
	if req.ReconcileHours != nil {
		hours = *req.ReconcileHours
	}
	admin := GetUserFromContext(r.Context())
	event := h.audit.Prepare("admin.system_configured", admin.ID, admin.Username, sys.ID, "system", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"systemName": sys.Name, "systemType": req.SystemType, "groups": groups, "reconcileHours": hours, "credentialRotated": req.BearerToken != ""})
	if err = h.syncEngine.ReviewSystem(sys, req.SystemType, req.BearerToken, groups, hours, event.Row); err != nil {
		protocol := req.SystemType
		if protocol != "scim" && protocol != "suite_webhook" {
			protocol = "invalid"
		}
		h.audit.Observe("admin.system_configured", admin.ID, admin.Username, sys.ID, "system", h.middleware.ClientIP(r), r.UserAgent(), "failure", map[string]any{"systemName": sys.Name, "systemType": protocol})
		writeInputError(w, "invalid_connection", err)
		return
	}
	event.Committed()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func (h *AdminHandler) TestSystem(w http.ResponseWriter, r *http.Request) {
	sys, err := h.store.GetPairedSystemByID(r.PathValue("id"))
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, 500)
		return
	}
	if sys == nil {
		http.NotFound(w, r)
		return
	}
	err = h.syncEngine.TestSystem(r.Context(), sys)
	admin := GetUserFromContext(r.Context())
	result := "success"
	if err != nil {
		result = "failure"
	}
	h.audit.Observe("admin.system_tested", admin.ID, admin.Username, sys.ID, "system", h.middleware.ClientIP(r), r.UserAgent(), result, nil)
	if err != nil {
		http.Error(w, `{"error":"connection_test_failed","error_description":"Check the SCIM base URL, bearer token, network access and externalId filtering."}`, 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// knownScopes admits only the scopes this server defines claims for; an unknown scope
// can neither be granted nor quietly widen what a token says.
func knownScopes(scopes []string) bool {
	for _, sc := range scopes {
		switch sc {
		case "openid", "profile", "email":
		default:
			return false
		}
	}
	return true
}

// sameInstant reports whether raw names the instant the row already carries, so an
// edit that re-submits a stored (possibly past) end date is not a new schedule.
func sameInstant(raw string, current *time.Time) bool {
	if raw == "" || current == nil {
		return false
	}
	at, err := time.Parse(time.RFC3339, raw)
	return err == nil && at.Equal(*current)
}
