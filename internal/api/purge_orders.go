package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"

	"github.com/Busnes-app/kyidentity-server/internal/purgeorder"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const purgeOrderPath = "/api/suite/purge-orders"

// maxPurgeOrderBody holds the list of an org with 10,000 people: about 3 MB, as base64.
const maxPurgeOrderBody = 8 << 20

// opaqueID is what may be logged of a value the caller sent: an ID, never an address.
var (
	opaqueID   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	databaseID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// PurgeOrder signs the erasure of a deleted org's mail, or of an erased member's, for one
// KyPost database. POST /api/suite/purge-orders, multi-tenant only, KyPost's own client only
// (docs/SUITE-DIRECTORY.md). The answer is final only once its audit row is stored, and every
// refusal is audited too and raises an alert.
func (h *SuiteHandler) PurgeOrder(w http.ResponseWriter, r *http.Request) {
	var caller *store.OAuthClient
	if !h.purge.db.during(w, r, func(r *http.Request) {
		h.Authenticate(func(_ http.ResponseWriter, _ *http.Request, c *store.OAuthClient) { caller = c }).ServeHTTP(w, r)
	}) || caller == nil {
		return
	}
	if !h.multiTenant {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	var req struct {
		OrgID    string `json:"org_id"`
		Issuer   string `json:"issuer"`  // with subject: that member; both empty: the org
		Subject  string `json:"subject"` // the member's KyIdentity ID
		Database string `json:"database"`
		List     []byte `json:"list"`
	}
	details := map[string]any{"scope": "org"}
	// answer sends body once the audit row is stored.
	answer := func(status int, outcome string, body any) {
		target := req.OrgID
		if !opaqueID.MatchString(target) {
			target = ""
		}
		h.purge.db.during(w, r, func(r *http.Request) {
			if err := h.audit.Record("suite.purge_order", "", "", target, "org", h.middleware.ClientIP(r), r.UserAgent(), outcome, details); err != nil {
				suiteUnavailable(w, err)
				return
			}
			suiteJSON(w, status, body)
		})
	}
	refuse := func(status int, reason, subject string) {
		details["reason"] = reason
		if opaqueID.MatchString(subject) {
			details["subject"] = subject
		}
		answer(status, "denied", map[string]string{"error": reason})
	}
	// An administrator chooses another app's client ID, so no audit detail names it.
	if caller.ID != "kypost" {
		refuse(http.StatusNotFound, "not_found", "")
		return
	}
	h.purge.places.during(w, r, func(r *http.Request) {
		body, err := readWhole(r)
		// One order at a time is decoded and checked, and one signed; the others wait as they
		// arrived, or with their list's subjects only.
		var list purgeorder.List
		password := false
		if !h.purge.checking.during(w, r, func(*http.Request) {
			if err == nil {
				if password = refusedPassword(w, body); password {
					return
				}
				dec := json.NewDecoder(bytes.NewReader(body))
				dec.DisallowUnknownFields()
				err = dec.Decode(&req)
			}
			if err == nil {
				list, err = purgeorder.ParseList(req.List)
			}
			body, req.List = nil, nil
		}) || password {
			return
		}
		if err != nil || !opaqueID.MatchString(req.OrgID) || !databaseID.MatchString(req.Database) ||
			(req.Subject == "") != (req.Issuer == "") || req.Subject != "" && !opaqueID.MatchString(req.Subject) {
			refuse(http.StatusBadRequest, "invalid_request", "")
			return
		}
		details["list"], details["mailboxes"], details["users"], details["subjects"] = list.SHA256, list.Mailboxes, list.Users, len(list.Subjects)
		order := purgeorder.Order{Kind: "org", OrgID: req.OrgID, Issuer: req.Issuer, Subject: req.Subject, Database: req.Database,
			ListSHA256: list.SHA256, ListCount: list.Count}
		if req.Subject != "" {
			order.Kind, details["scope"], details["subject"] = "member", "member", req.Subject
		}
		for _, issuer := range append(list.Issuers, req.Issuer) {
			if issuer != "" && issuer != h.issuerURL {
				refuse(http.StatusConflict, "other_issuer", "")
				return
			}
		}
		h.purge.signing.during(w, r, func(r *http.Request) {
			var facts *store.PurgeFacts
			if !h.purge.db.during(w, r, func(r *http.Request) {
				facts, err = h.store.Platform().CheckPurge(r.Context(), caller.ID, req.OrgID, req.Subject, list.Subjects)
			}) {
				return
			}
			var refusal *store.PurgeRefusal
			switch {
			case errors.As(err, &refusal):
				refuse(http.StatusConflict, refusal.Reason, refusal.Subject)
				return
			case err != nil:
				suiteUnavailable(w, err)
				return
			}
			order.Cell = facts.Cell
			signed, err := h.purgeKeys.Sign(r.Context(), order)
			switch {
			case errors.Is(err, purgeorder.ErrNoKey):
				refuse(http.StatusConflict, "no_signing_key", "")
				return
			case err != nil:
				suiteUnavailable(w, err)
				return
			}
			details["order"], details["key"], details["cell"], details["unlisted"] = signed.Hash(), signed.KeyID, facts.Cell, facts.Unlisted
			answer(http.StatusOK, "success", signed)
		})
	})
}
