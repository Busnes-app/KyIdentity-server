package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// CustomDomainHandler is hosted custom-domain binding (design
// docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md, I1). The account
// holder adds, proves and removes domains under /api/user/org-domains; stepped-up
// platform staff hold the switch, the lookalike overrides and ending a binding. The
// routes answer 404 on a single-tenant install and while the staff switch is off.
type CustomDomainHandler struct {
	store      *store.Store
	audit      *audit.Logger
	middleware *MiddlewareManager
	lookup     store.TXTLookup
	// dns reads the holder's other records for CheckRecords.
	dns   dnscheck.Reader
	mail  mail.Source
	multi bool
	// resolver is false without KYIDENTITY_DOMAIN_RESOLVER: the scheduler then keeps
	// deadlines but makes no DNS rechecks.
	resolver bool
}

const domainUnavailableText = "This domain can’t be added. Check the name, or contact support."

func newCustomDomainHandler(s *Server) *CustomDomainHandler {
	resolver := dnscheck.Resolver{Addr: s.cfg.DomainResolver}
	return &CustomDomainHandler{store: s.store, audit: s.audit, middleware: s.middleware, lookup: resolver.TXT, dns: resolver, mail: s.mailSource,
		multi: s.cfg.Tenancy == "multi", resolver: s.cfg.DomainResolver != ""}
}

// only answers 404 on a single-tenant install, before any step-up grant is spent.
func (h *CustomDomainHandler) only(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.multi {
			writeAPIError(w, http.StatusNotFound, "not_found", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeDomainError(w http.ResponseWriter, err error) {
	var input store.InputError
	switch {
	case errors.Is(err, store.ErrDomainsUnavailable), errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "")
	case errors.Is(err, store.ErrDomainUnavailable):
		writeAPIError(w, http.StatusConflict, "domain_unavailable", domainUnavailableText)
	case errors.Is(err, store.ErrDomainChanged):
		writeAPIError(w, http.StatusConflict, "domain_changed", "This domain has changed since the page was loaded. Nothing was changed.")
	case errors.Is(err, store.ErrRotationUnavailable):
		writeAPIError(w, http.StatusConflict, "rotation_unavailable", "A new signing key can be requested once this domain is verified and its DKIM records are ready.")
	case errors.Is(err, store.ErrRotationOpen):
		writeAPIError(w, http.StatusConflict, "rotation_open", "A new signing key has already been requested.")
	case errors.Is(err, store.ErrDomainLimit):
		writeAPIError(w, http.StatusConflict, "domain_limit", "Your plan has no room for another domain right now.")
	case errors.Is(err, store.ErrNamePolicy):
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
	case errors.As(err, &input):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", string(input))
	default:
		log.Printf("custom domains: %v", err)
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "")
	}
}

func (h *CustomDomainHandler) actor(r *http.Request) *store.AuditEvent {
	u := GetUserFromContext(r.Context())
	return &store.AuditEvent{ActorID: u.ID, ActorUsername: u.Username, IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent()}
}

// List is GET /api/user/org-domains.
func (h *CustomDomainHandler) List(w http.ResponseWriter, r *http.Request) {
	u := GetUserFromContext(r.Context())
	list, err := h.store.ListOrgDomains(r.Context(), u.Org().String(), u.ID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"domains": list})
}

// Add is POST /api/user/org-domains {"domain"}, behind step-up.
func (h *CustomDomainHandler) Add(w http.ResponseWriter, r *http.Request) {
	u := GetUserFromContext(r.Context())
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeNameRequest(w, r, &req) {
		return
	}
	d, err := h.store.AddOrgDomain(r.Context(), u.Org().String(), u.ID, req.Domain, h.actor(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, d)
}

// Verify is POST /api/user/org-domains/{id}/verify: one live check of the record.
func (h *CustomDomainHandler) Verify(w http.ResponseWriter, r *http.Request) {
	u := GetUserFromContext(r.Context())
	org, id := u.Org().String(), r.PathValue("id")
	// The person's budget first, so made-up IDs cannot mint buckets, then a key per domain.
	// Per person: another member's refused requests must not use up the holder's.
	if len(id) > 64 || !h.middleware.allowRateLimit("org_domain_checks:"+u.ID, 60, 1.0/60) || !h.middleware.allowRateLimit("org_domain_check:"+u.ID+":"+id, 1, 0.1) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return
	}
	d, notices, err := h.store.VerifyOrgDomain(r.Context(), org, u.ID, id, h.lookup, h.actor(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.send(notices)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, d)
}

// CheckRecords is POST /api/user/org-domains/{id}/check-records: it reads a proved domain's
// records from public DNS for the page, and changes nothing.
func (h *CustomDomainHandler) CheckRecords(w http.ResponseWriter, r *http.Request) {
	u := GetUserFromContext(r.Context())
	org, id := u.Org().String(), r.PathValue("id")
	// As in Verify, with a budget of its own: the page checks every proved domain when it
	// opens, which must not use up the holder's ownership checks.
	if len(id) > 64 || !h.middleware.allowRateLimit("org_domain_records_all:"+u.ID, 120, 0.1) || !h.middleware.allowRateLimit("org_domain_records:"+u.ID+":"+id, 1, 0.1) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return
	}
	checks, err := h.store.CheckDomainRecords(r.Context(), org, u.ID, id, h.dns)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"checked_at": time.Now().Unix(), "checks": checks})
}

// Remove is DELETE /api/user/org-domains/{id}, behind step-up.
func (h *CustomDomainHandler) Remove(w http.ResponseWriter, r *http.Request) {
	u := GetUserFromContext(r.Context())
	if err := h.store.RemoveOrgDomain(r.Context(), u.Org().String(), u.ID, r.PathValue("id"), h.actor(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RotateKey is POST /api/user/org-domains/{id}/rotate-key, behind step-up: it stores a
// request KyPost picks up, and changes no key.
func (h *CustomDomainHandler) RotateKey(w http.ResponseWriter, r *http.Request) {
	u := GetUserFromContext(r.Context())
	org := u.Org().String()
	// Per person: another member's refused requests must not use up the holder's.
	if !h.middleware.allowRateLimit("org_domain_rotate:"+u.ID, 5, 1.0/3600) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return
	}
	if err := h.store.RequestDomainRotation(r.Context(), org, u.ID, r.PathValue("id"), h.actor(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// send mails holder notices after their change committed; a failure is logged only.
func (h *CustomDomainHandler) send(notices []store.DomainNotice) {
	if len(notices) == 0 {
		return
	}
	settings, err := h.mail()
	if err != nil || settings == nil {
		log.Printf("custom domains: %d holder notices not sent: mail unavailable", len(notices))
		return
	}
	for _, n := range notices {
		if err := settings.To(n.User).Send(mail.Notice, n.Email, n.Subject, n.Body); err != nil {
			log.Printf("custom domains: holder notice not sent: %s", mail.SafeError(err))
		}
	}
}

// Recheck is the scheduler's pass.
func (h *CustomDomainHandler) Recheck(ctx context.Context) {
	look := h.lookup
	if !h.resolver {
		look = nil
	}
	notices, err := h.store.RecheckDomains(ctx, look, 200)
	if err != nil {
		log.Printf("custom domains: recheck: %v", err)
	}
	h.send(notices)
}

func (h *CustomDomainHandler) staff(w http.ResponseWriter, r *http.Request) (*store.User, *store.AuditEvent) {
	u := GetUserFromContext(r.Context())
	if !h.middleware.allowRateLimit("custom_domain_staff:"+u.ID, 20, 0.25) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "")
		return nil, nil
	}
	return u, h.actor(r)
}

// StaffList is GET /api/admin/custom-domains[?domain=]: the bindings, narrowed to domain,
// with every open review case and override.
func (h *CustomDomainHandler) StaffList(w http.ResponseWriter, r *http.Request) {
	u, actor := h.staff(w, r)
	if u == nil {
		return
	}
	domain := r.URL.Query().Get("domain")
	if domain != "" {
		var err error
		if domain, err = store.NormalizeCustomDomain(domain); err != nil {
			writeDomainError(w, err)
			return
		}
	}
	list, err := h.store.Platform().StaffListDomains(r.Context(), u.Org(), domain, actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	reviews, overrides, err := h.store.Platform().StaffDomainWork(r.Context(), u.Org(), actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"domains": list, "reviews": reviews, "overrides": overrides, "enabled": h.store.CustomDomainsEnabled()})
}

// StaffSwitch is PUT /api/admin/custom-domains/settings {"enabled"}, behind step-up.
func (h *CustomDomainHandler) StaffSwitch(w http.ResponseWriter, r *http.Request) {
	u, actor := h.staff(w, r)
	if u == nil {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeNameRequest(w, r, &req) {
		return
	}
	if err := h.store.Platform().SetCustomDomainsEnabled(r.Context(), u.Org(), req.Enabled, actor); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": req.Enabled})
}

// StaffOverride is POST /api/admin/custom-domains/overrides and DELETE
// /api/admin/custom-domains/overrides/{id}?in_use=true|false, behind step-up. in_use is what
// the caller saw; an override that differs by now is refused.
func (h *CustomDomainHandler) StaffOverride(w http.ResponseWriter, r *http.Request) {
	u, actor := h.staff(w, r)
	if u == nil {
		return
	}
	if r.Method == http.MethodDelete {
		inUse := r.URL.Query().Get("in_use")
		if inUse != "true" && inUse != "false" {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "in_use must be true or false, as shown in the staff list")
			return
		}
		if err := h.store.Platform().RevokeDomainOverride(r.Context(), u.Org(), r.PathValue("id"), inUse == "true", actor); err != nil {
			writeDomainError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var req store.DomainOverride
	if !decodeNameRequest(w, r, &req) {
		return
	}
	id, err := h.store.Platform().GrantDomainOverride(r.Context(), u.Org(), req, actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

// StaffEnd is POST /api/admin/custom-domains/{id}/end {"state","case_reference"},
// behind step-up. state is the one the caller saw; another one now is refused.
func (h *CustomDomainHandler) StaffEnd(w http.ResponseWriter, r *http.Request) {
	u, actor := h.staff(w, r)
	if u == nil {
		return
	}
	var req struct {
		Reason string `json:"reason"` // older callers send it; it is dropped
		State  string `json:"state"`
		Case   string `json:"case_reference"`
	}
	if !decodeNameRequest(w, r, &req) {
		return
	}
	if err := h.store.Platform().EndDomainBinding(r.Context(), u.Org(), r.PathValue("id"), req.State, req.Case, actor); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SuiteDomains is KyPost's custom-domain feed, GET /api/suite/v1/org-domains, paged like
// /api/suite/orgs (since, cursor, limit, next), optionally for one org_id. Only the kypost
// client; multi-tenant only.
func (h *SuiteHandler) SuiteDomains(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant || caller.ID != "kypost" {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	after, afterID, limit, ok := suitePage(r.URL.Query())
	if !ok {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	org := r.URL.Query().Get("org_id")
	if org != "" {
		if id, err := uuid.Parse(org); err != nil || id.String() != org {
			suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
	}
	domains, err := h.store.Platform().SuiteDomains(caller.ID, org, after, afterID, limit)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	body := map[string]any{"domains": domains}
	if len(domains) == limit {
		last := domains[len(domains)-1]
		body["next"] = strconv.FormatInt(last.Revision, 10) + "." + last.ID
	}
	suiteJSON(w, http.StatusOK, body)
}

// DomainCells is the domain → cell table, GET /api/suite/v1/domain-cells[?cell=]: every
// cell's domains for the shared MX, or one cell's for its outbound gateway. The ETag is a
// hash of the body, so an unchanged table answers 304. Only the kypost client.
func (h *SuiteHandler) DomainCells(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant || caller.ID != "kypost" {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	cell := r.URL.Query().Get("cell")
	if cell != "" && !store.ValidHomeRegion(cell) {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	rows, err := h.store.Platform().DomainCells(caller.ID, cell)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	var body any = map[string]any{"domains": rows}
	if cell != "" {
		names := make([]string, len(rows))
		for i, d := range rows {
			names[i] = d.Domain
		}
		body = map[string]any{"cell": cell, "domains": names}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		suiteJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	sum := sha256.Sum256(raw)
	tag := `"` + base64.RawURLEncoding.EncodeToString(sum[:]) + `"`
	w.Header().Set("ETag", tag)
	for _, header := range r.Header.Values("If-None-Match") {
		for value := range strings.SplitSeq(header, ",") {
			if strings.TrimSpace(value) == tag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(raw, '\n'))
}

// DomainRotations is GET /api/suite/v1/org-domains/rotations[?cell=]: the holders' open
// key rotation requests, oldest first. Only the kypost client.
func (h *SuiteHandler) DomainRotations(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant || caller.ID != "kypost" {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	cell := r.URL.Query().Get("cell")
	if cell != "" && !store.ValidHomeRegion(cell) {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	rows, err := h.store.Platform().DomainRotations(caller.ID, cell)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	suiteJSON(w, http.StatusOK, map[string]any{"rotations": rows})
}

// SuiteDomainReport is a KyPost write on one binding: PUT .../{id}/mail-status with
// store.DomainMailStatus, PUT .../{id}/dkim-label, POST .../{id}/rotation to answer a
// rotation request, or POST .../{id}/miss after a definitive miss on its live check.
func (h *SuiteHandler) SuiteDomainReport(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant || caller.ID != "kypost" {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	id := r.PathValue("id")
	if len(id) > 64 || !h.middleware.allowRateLimit("domain_report:"+caller.ID, 600, 10) {
		suiteJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limit_exceeded"})
		return
	}
	var err error
	switch path.Base(r.URL.Path) {
	case "mail-status":
		var m store.DomainMailStatus
		if !decodeNameRequest(w, r, &m) {
			return
		}
		err = h.store.SetDomainMailStatus(r.Context(), caller.ID, id, m)
	case "dkim-label":
		var req struct {
			Revision int64  `json:"binding_revision"`
			Label    string `json:"label"`
		}
		if !decodeNameRequest(w, r, &req) {
			return
		}
		err = h.store.SetDomainDKIMLabel(r.Context(), caller.ID, id, req.Revision, req.Label)
	case "rotation":
		var req struct {
			Request string `json:"request_id"`
			Outcome string `json:"outcome"`
		}
		if !decodeNameRequest(w, r, &req) {
			return
		}
		err = h.store.AnswerDomainRotation(r.Context(), caller.ID, id, req.Request, req.Outcome)
	default:
		err = h.store.ReportDomainMiss(r.Context(), caller.ID, id)
	}
	var input store.InputError
	var stale store.StaleReportError
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrNotFound):
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	case errors.Is(err, store.ErrStaleBinding):
		suiteJSON(w, http.StatusConflict, map[string]string{"error": "stale_binding"})
	case errors.Is(err, store.ErrLabelConflict):
		suiteJSON(w, http.StatusConflict, map[string]string{"error": "label_conflict"})
	case errors.Is(err, store.ErrLabelMissing):
		suiteJSON(w, http.StatusConflict, map[string]string{"error": "label_missing"})
	case errors.Is(err, store.ErrRotationClosed):
		suiteJSON(w, http.StatusConflict, map[string]string{"error": "rotation_closed"})
	case errors.As(err, &stale):
		suiteJSON(w, http.StatusConflict, map[string]any{"error": "stale_report", "report_seq": int64(stale)})
	case errors.As(err, &input):
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	default:
		log.Printf("custom domains: kypost report: %v", err)
		suiteJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	}
}
