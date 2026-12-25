package api

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// FindOrgs is the staff org finder (GET /api/admin/orgs?q=): the staff org for an empty q,
// else the org with that ID or billing_ref, or holding an account with that exact email.
// A cross-org read, audited as one platform row naming every org returned. 404 in a
// single-tenant install.
func (h *AdminHandler) FindOrgs(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query().Get("q")
	if len(q) > 254 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "The search is too long.")
		return
	}
	orgs, err := h.store.Platform().FindOrgs(q)
	if err != nil {
		log.Printf("admin: find orgs: %v", err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	ids := make([]string, len(orgs))
	for i, o := range orgs {
		ids[i] = o.ID
	}
	u := GetUserFromContext(r.Context())
	b, _ := json.Marshal(map[string]any{"orgs": ids})
	if err := h.store.Platform().RecordPlatformAudit("", &store.AuditEvent{ID: uuid.NewString(), ActorID: u.ID, ActorUsername: u.Username, Action: "staff.orgs_read",
		TargetType: "org", IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent(), Outcome: "success", DetailsJSON: string(b), CreatedAt: time.Now().UTC()}); err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	writeGroupJSON(w, map[string]any{"orgs": orgs})
}

// pinnedPolicy refuses a change to the administrators policy in a multi-tenant install,
// where it is pinned to passkeys (store.StaffPasskeyPolicy).
func (h *AdminHandler) pinnedPolicy(w http.ResponseWriter, r *http.Request, action string, p store.EnrollmentPolicy) bool {
	if !h.multiTenant || p.Scope != store.StaffPasskeyPolicy.Scope {
		return false
	}
	u := GetUserFromContext(r.Context())
	if err := h.audit.Record(action, u.ID, u.Username, p.Scope, "enrollment_policy", h.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "pinned_policy"}); err != nil {
		stepUpInternalError(w)
		return true
	}
	writeAPIError(w, http.StatusConflict, "pinned_policy", "Staff sign in with a passkey in a multi-tenant install; this policy cannot change.")
	return true
}

// AuditByActor is staff-administrator-only and has no tenant-selected OrgStore.
func (h *AdminHandler) AuditByActor(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	f, err := auditFilterFrom(r)
	if err != nil {
		invalidFilter(w, err)
		return
	}
	f.Limit = 100
	f.Offset, err = strconv.Atoi(r.URL.Query().Get("offset"))
	if r.URL.Query().Get("offset") == "" {
		f.Offset = 0
		err = nil
	}
	if err != nil || f.Actor == "" || f.Offset < 0 || f.Offset > 1000000 {
		writeAPIError(w, 400, "invalid_request", "Supply an actor and an offset from 0 to 1000000.")
		return
	}
	events, total, err := h.store.Platform().AuditByActor(r.Context(), f)
	if err != nil {
		stepUpInternalError(w)
		return
	}
	u := GetUserFromContext(r.Context())
	auditDetails := map[string]any{"offset": f.Offset, "returned": len(events)}
	if uuid.Validate(f.Actor) == nil {
		auditDetails["actorId"] = f.Actor
	}
	details, _ := json.Marshal(auditDetails)
	if err := h.store.Platform().RecordPlatformAudit("", &store.AuditEvent{ID: uuid.NewString(), ActorID: u.ID, ActorUsername: u.Username, Action: "staff.audit_read", TargetType: "audit", Outcome: "success", IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent(), DetailsJSON: string(details), CreatedAt: time.Now().UTC()}); err != nil {
		stepUpInternalError(w)
		return
	}
	writeGroupJSON(w, map[string]any{"auditEvents": events, "total": total, "offset": f.Offset, "limit": f.Limit})
}

func (h *AdminHandler) OrgLimits(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		org, err := h.store.Platform().PlatformOrg(orgStore(r).ID().String())
		if err != nil {
			staffPlatformError(w, err)
			return
		}
		facts := &store.HeldFacts{}
		if org.RestoreHold != "" {
			if facts, err = h.store.Platform().HeldFacts(orgStore(r).ID()); err != nil {
				staffPlatformError(w, err)
				return
			}
		}
		block, err := h.store.Platform().StaffBlock(orgStore(r).ID())
		if err != nil {
			staffPlatformError(w, err)
			return
		}
		writeGroupJSON(w, struct {
			*store.PlatformOrg
			*store.HeldFacts
			Block *store.StaffBlock `json:"block,omitempty"`
		}{org, facts, block})
		return
	}
	var req struct {
		MaxSeats            int64 `json:"max_seats"`
		StorageBytes        int64 `json:"storage_bytes"`
		StoragePerSeatBytes int64 `json:"storage_per_seat_bytes"`
		Ack                 bool  `json:"storage_over_pool_ack"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		writeAPIError(w, 400, "invalid_request", "")
		return
	}
	u := GetUserFromContext(r.Context())
	event := h.audit.Prepare("org.limits_changed", u.ID, u.Username, orgStore(r).ID().String(), "org", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := h.store.Platform().SetOrgLimits(orgStore(r).ID(), store.OrgLimits{MaxSeats: req.MaxSeats, StorageBytes: req.StorageBytes, StoragePerSeatBytes: req.StoragePerSeatBytes}, req.Ack, event.Row); err != nil {
		staffPlatformError(w, err)
		return
	}
	event.Committed()
	writeGroupJSON(w, map[string]bool{"success": true})
}

func staffPlatformError(w http.ResponseWriter, err error) {
	status, code, extra := platformErrorFor(err)
	platformError(w, status, code, extra)
}

// RestoreHolds lists the organisations a restore still holds, which staff settle one
// by one (SettleRestore).
func (h *AdminHandler) RestoreHolds(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	holds, err := h.store.Platform().RestoreHolds()
	if err != nil {
		staffPlatformError(w, err)
		return
	}
	writeGroupJSON(w, holds)
}

// SettleRestore ends the restore's hold on the selected org as staff decided: open, or closed
// for a reason. Billing isn't asked. The org's own revision is the concurrency token, and
// billing_revision stays as it is.
func (h *AdminHandler) SettleRestore(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	var req store.RestoreSettlement
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		writeAPIError(w, 400, "invalid_request", "")
		return
	}
	u := GetUserFromContext(r.Context())
	org, err := h.store.Platform().SettleRestore(orgStore(r).ID(), req, &store.AuditEvent{ID: uuid.NewString(), ActorID: u.ID, ActorUsername: u.Username, IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent()})
	if err != nil {
		staffPlatformError(w, err)
		return
	}
	writeGroupJSON(w, org)
}

// BlockOrg closes the selected org for abuse, with a reason for staff's own record.
func (h *AdminHandler) BlockOrg(w http.ResponseWriter, r *http.Request) {
	var req store.OrgBlock
	h.decideOrg(w, r, "staff.org_blocked", &req, func(e *store.AuditEvent) (*store.PlatformOrg, error) {
		return h.store.Platform().BlockOrg(orgStore(r).ID(), req, e)
	})
}

// LiftOrgBlock takes a block for abuse or by staff off the selected org.
func (h *AdminHandler) LiftOrgBlock(w http.ResponseWriter, r *http.Request) {
	var req store.OrgBlockLift
	h.decideOrg(w, r, "staff.org_block_lifted", &req, func(e *store.AuditEvent) (*store.PlatformOrg, error) {
		return h.store.Platform().LiftOrgBlock(orgStore(r).ID(), req, e)
	})
}

func (h *AdminHandler) decideOrg(w http.ResponseWriter, r *http.Request, action string, req any, decide func(*store.AuditEvent) (*store.PlatformOrg, error)) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(req) != nil || d.Decode(new(any)) != io.EOF {
		writeAPIError(w, 400, "invalid_request", "")
		return
	}
	u := GetUserFromContext(r.Context())
	event := h.audit.Prepare(action, u.ID, u.Username, orgStore(r).ID().String(), "org", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	org, err := decide(event.Row)
	if err != nil {
		staffPlatformError(w, err)
		return
	}
	event.Committed()
	writeGroupJSON(w, org)
}

func (h *AdminHandler) ExportOrg(w http.ResponseWriter, r *http.Request) {
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	auditOffset, err := parseOrgExportOffset(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	u := GetUserFromContext(r.Context())
	event := h.audit.Prepare("staff.org_exported", u.ID, u.Username, orgStore(r).ID().String(), "org", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	data, err := orgStore(r).ExportOrgForStaff(r.Context(), event.Row, store.OrgExportOptions{AuditOffset: auditOffset})
	if err != nil {
		writeInputError(w, "export_failed", err)
		return
	}
	event.Committed()
	w.Header().Set("Content-Disposition", `attachment; filename="organisation.json"`)
	writeGroupJSON(w, data)
}
