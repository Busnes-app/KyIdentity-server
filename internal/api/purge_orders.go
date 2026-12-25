package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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
func (h *SuiteHandler) PurgeOrder(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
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
	record := func(outcome string) error {
		target := req.OrgID
		if !opaqueID.MatchString(target) {
			target = ""
		}
		return h.audit.Record("suite.purge_order", "", "", target, "org", h.middleware.ClientIP(r), r.UserAgent(), outcome, details)
	}
	refuse := func(status int, reason, subject string) {
		details["reason"] = reason
		if opaqueID.MatchString(subject) {
			details["subject"] = subject
		}
		if err := record("denied"); err != nil {
			suiteUnavailable(w, err)
			return
		}
		suiteJSON(w, status, map[string]string{"error": reason})
	}
	// An administrator chooses another app's client ID, so no audit detail names it.
	if caller.ID != "kypost" {
		refuse(http.StatusNotFound, "not_found", "")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err == nil {
		if refusedPassword(w, body) {
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		err = dec.Decode(&req)
	}
	list, listErr := purgeorder.ParseList(req.List)
	if err != nil || listErr != nil || !opaqueID.MatchString(req.OrgID) || !databaseID.MatchString(req.Database) ||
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
	facts, err := h.store.Platform().CheckPurge(r.Context(), caller.ID, req.OrgID, req.Subject, list.Subjects)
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
	if err := record("success"); err != nil {
		suiteUnavailable(w, err)
		return
	}
	suiteJSON(w, http.StatusOK, signed)
}
