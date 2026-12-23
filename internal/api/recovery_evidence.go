package api

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// recoveryRequest is a request for evidence. Version 1 has only a nonce and subjects.
type recoveryRequest struct {
	Version   *int     `json:"version"`
	Nonce     string   `json:"nonce"`
	Part      *int     `json:"part"`
	Parts     *int     `json:"parts"`
	SetCount  *int     `json:"setCount"`
	SetSHA256 *string  `json:"setSha256"`
	Subjects  []string `json:"subjects"`
}

const (
	recoveryRequestBytes     = 64 << 10
	recoveryPartRequestBytes = 256 << 10
)

// part returns what a version 2 request asks for; ok is false for anything but a complete one.
func (q recoveryRequest) part() (p store.RecoveryPart, ok bool) {
	if q.Version == nil || *q.Version != 2 || q.Part == nil || q.Parts == nil || q.SetCount == nil || q.SetSHA256 == nil {
		return p, false
	}
	p = store.RecoveryPart{Part: *q.Part, Parts: *q.Parts, SetCount: *q.SetCount, SetSHA256: *q.SetSHA256}
	n := len(q.Subjects)
	return p, p.Parts >= 1 && p.Parts <= store.MaxRecoveryParts && p.Part >= 1 && p.Part <= p.Parts &&
		n >= 1 && n <= store.MaxRecoveryPartPeople && ascending(q.Subjects) && lowerHex32(p.SetSHA256) &&
		// Every other part holds between one person and a full part.
		p.SetCount >= n+p.Parts-1 && p.SetCount <= n+(p.Parts-1)*store.MaxRecoveryPartPeople
}

func (q recoveryRequest) version1(size int) bool {
	return size <= recoveryRequestBytes && q.Version == nil && q.Part == nil && q.Parts == nil && q.SetCount == nil && q.SetSHA256 == nil &&
		len(q.Subjects) > 0 && len(q.Subjects) <= 256
}

func ascending(ids []string) bool {
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			return false
		}
	}
	return true
}

func lowerHex32(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func recoverySubjectsValid(ids []string) bool {
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if len(id) < 1 || len(id) > 128 || seen[id] || strings.IndexFunc(id, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_')
		}) != -1 {
			return false
		}
		seen[id] = true
	}
	return true
}

// readRecoveryRequest decodes one JSON object without unknown fields and returns its size.
func readRecoveryRequest(w http.ResponseWriter, r *http.Request, limit int64, into any) (int, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return 0, err
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return 0, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return 0, errors.New("trailing JSON")
	}
	return len(body), nil
}

// ExportRecoveryEvidence supplies a signed snapshot, not a restore release grant.
func (h *AdminHandler) ExportRecoveryEvidence(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req recoveryRequest
	size, err := readRecoveryRequest(w, r, recoveryPartRequestBytes, &req)
	part, version2 := req.part()
	if err != nil || !lowerHex32(req.Nonce) || !recoverySubjectsValid(req.Subjects) || !version2 && !req.version1(size) {
		// Whoever doesn't ask for version 2 gets version 1's answer, unchanged.
		text := `{"error":"invalid_request","error_description":"Use a 64-character lowercase hex challenge and 1–256 unique subject identifiers"}`
		if req.Version != nil && *req.Version == 2 {
			text = `{"error":"invalid_request","error_description":"Use a 64-character lowercase hex challenge and one complete part of version 2 with 1–1000 unique subject identifiers in ascending order"}`
		}
		http.Error(w, text, 400)
		return
	}
	if !version2 {
		h.exportRecovery(w, r, "admin.recovery_evidence_exported", "recovery.evidence", req.Nonce, map[string]any{"subjectCount": len(req.Subjects)}, func(id string, row *store.AuditEvent, sign recoverySigner) ([]byte, error) {
			return h.store.ExportRecoveryEvidence(id, h.issuerURL, req.Nonce, req.Subjects, row, sign)
		})
		return
	}
	details := map[string]any{"subjectCount": len(req.Subjects), "part": part.Part, "parts": part.Parts}
	h.exportRecovery(w, r, "admin.recovery_evidence_exported", "recovery.evidence.part", req.Nonce+"."+strconv.Itoa(part.Part), details, func(id string, row *store.AuditEvent, sign recoverySigner) ([]byte, error) {
		return h.store.ExportRecoveryPart(id, h.issuerURL, h.multiTenant, req.Nonce, part, req.Subjects, row, sign)
	})
}

// ExportRecoveryRelease signs whose updates have not reached KyPost right now. KyPost takes it
// with the release and decides; it lifts nothing here.
func (h *AdminHandler) ExportRecoveryRelease(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Version int    `json:"version"`
		Nonce   string `json:"nonce"`
	}
	if _, err := readRecoveryRequest(w, r, 1<<10, &req); err != nil || req.Version != 2 || !lowerHex32(req.Nonce) {
		http.Error(w, `{"error":"invalid_request","error_description":"Use version 2 and the 64-character lowercase hex challenge of the run"}`, 400)
		return
	}
	h.exportRecovery(w, r, "admin.recovery_release_exported", "recovery.release", req.Nonce+".release", nil, func(id string, row *store.AuditEvent, sign recoverySigner) ([]byte, error) {
		return h.store.ExportRecoveryRelease(id, h.issuerURL, req.Nonce, row, sign)
	})
}

const recoveryUnavailable = `{"error":"recovery_evidence_unavailable","error_description":"Review pairing, connection status and authority restore hold first"}`

type recoverySigner = func(*store.PairedSystem, []byte, time.Time) error

// exportRecovery runs one export with its audit row and answers with the signed bytes, or with
// an error and no signature.
func (h *AdminHandler) exportRecovery(w http.ResponseWriter, r *http.Request, action, eventType, eventID string, details map[string]any, export func(string, *store.AuditEvent, recoverySigner) ([]byte, error)) {
	admin := GetUserFromContext(r.Context())
	event := h.audit.Prepare(action, admin.ID, admin.Username, r.PathValue("id"), "system", h.middleware.ClientIP(r), r.UserAgent(), "success", details)
	var signed syncauth.Headers
	payload, err := export(r.PathValue("id"), event.Row, func(sys *store.PairedSystem, body []byte, now time.Time) error {
		secret, err := h.syncEngine.SigningSecret(sys)
		if err != nil {
			return store.ErrRecoveryEvidenceUnavailable
		}
		signed, err = syncauth.Sign([]byte(secret), now, eventType, eventID, body)
		if err != nil {
			return store.ErrRecoveryEvidenceUnavailable
		}
		return nil
	})
	var person *store.RecoveryPersonTooLargeError
	switch {
	case errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
		return
	case errors.Is(err, store.ErrRecoveryEvidenceUnavailable):
		http.Error(w, recoveryUnavailable, 409)
		return
	case errors.As(err, &person):
		writeAPIError(w, http.StatusRequestEntityTooLarge, "recovery_person_too_large", "The roles or the user name of "+person.ID+" are too long for the evidence. Shorten them and ask for this part again.")
		return
	case errors.Is(err, store.ErrRecoveryEvidenceTooLarge):
		http.Error(w, `{"error":"recovery_evidence_too_large","error_description":"Complete evidence exceeds 256 KiB; keep restore held"}`, 413)
		return
	case err != nil:
		http.Error(w, `{"error":"internal_error"}`, 500)
		return
	}
	event.Committed()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(syncauth.HeaderSignature, signed.Signature)
	w.Header().Set(syncauth.HeaderTimestamp, signed.Timestamp)
	w.Header().Set(syncauth.HeaderEventType, signed.EventType)
	w.Header().Set(syncauth.HeaderEventID, signed.EventID)
	_, _ = w.Write(payload)
}
