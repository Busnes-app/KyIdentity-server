package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// Directory delivery visibility (audit F-2-05, F-2-09). Each attempt that got an HTTP
// answer records the receiver's status and, for a signed webhook, a bounded sanitised
// start of its body. A permanent refusal (explicit permanent status or machine-readable
// permanent error code) stamps refused_at once; it stays until the event, or the one that
// took it over, is delivered or superseded, or an administrator retries it.

var deliveryStatusColumns = [][3]string{
	{"account_sync_events", "last_http_status", "INTEGER"},
	{"account_sync_events", "last_error_body", "TEXT NOT NULL DEFAULT ''"},
	{"account_sync_events", "refused_at", "DATETIME"},
}

// refusedIndex keeps the task list and the per-scrape gauge off a full outbox scan.
const refusedIndex = `CREATE INDEX IF NOT EXISTS account_sync_events_refused ON account_sync_events(refused_at) WHERE refused_at IS NOT NULL`

func migrateDeliveryStatus(tx *sql.Tx) error {
	for _, c := range deliveryStatusColumns {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)`, c[0], c[1]).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(refusedIndex)
	return err
}

func migrateDeliveryStatusPostgres(tx *sql.Tx) error {
	for _, c := range deliveryStatusColumns {
		kind := strings.NewReplacer("DATETIME", "TIMESTAMPTZ", "INTEGER", "BIGINT").Replace(c[2])
		if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN IF NOT EXISTS ` + c[1] + ` ` + kind); err != nil {
			return err
		}
	}
	_, err := tx.Exec(refusedIndex)
	return err
}

// DeliveryAnswer records a receiver's HTTP response to one delivery attempt.
// ErrorCode holds only an allowlisted machine-readable code parsed in memory (never raw
// SCIM text); Body holds the bounded printable start of a signed webhook's body (always
// empty for SCIM).
type DeliveryAnswer struct {
	HTTPStatus int
	ErrorCode  string
	Body       string
	// RetryAfter is how long a receiver that answers busy (503) asks to be left alone; 0 is unsaid.
	RetryAfter time.Duration
}

var permanentErrorCodes = map[string]bool{
	"last_admin":                 true,
	"username_conflict":          true,
	"name_taken":                 true,
	"duplicate_username":         true,
	"subject_conflict":           true,
	"issuer_conflict":            true,
	"org_mismatch":               true,
	"managed_externally":         true,
	"directory_conflict":         true,
	"stale_revision":             true,
	"sync_configuration_changed": true,
	"member_refused":             true,
	"directory_refused":          true,
	"invalid_request":            true,
	"invalid_json":               true,
	"invalid_event":              true,
	"invalid_payload":            true,
	"unsupported_event":          true,
	// Permanent 401/403 codes (bare 401/403 keep retrying across clock skew or secret rollover).
	"invalid_token":       true,
	"revoked_token":       true,
	"unauthorized_client": true,
	"invalid_credentials": true,
	"permission_denied":   true,
	"insufficient_scope":  true,
	"forbidden":           true,
	"access_denied":       true,
	"sync_disabled":       true,
	"not_configured":      true,
	// RFC 7644 SCIM permanent scimType tokens (lowercased).
	"uniqueness":    true,
	"mutability":    true,
	"invalidsyntax": true,
	"invalidpath":   true,
	"notarget":      true,
	"invalidvalue":  true,
	"invalidvers":   true,
	"invalidfilter": true,
	"sensitive":     true,
}

var transientErrorCodes = map[string]bool{
	"temporarily_unavailable": true,
	"try_again":               true,
	"retry_later":             true,
	"rate_limited":            true,
	"too_many_requests":       true,
	"locked":                  true,
	"resource_locked":         true,
	"busy":                    true,
	"database_busy":           true,
	"too_early":               true,
	"concurrent_modification": true,
	"optimistic_lock":         true,
	"stale_timestamp":         true,
	"timestamp_skew":          true,
}

// NormalizeKnownErrorCode returns the lowercased code when it matches a known permanent
// or transient machine-readable receiver error code, or "" otherwise. Unrecognised values
// are dropped so echoed credentials or free-form text can never escape.
func NormalizeKnownErrorCode(raw string) string {
	code := strings.ToLower(strings.TrimSpace(raw))
	if permanentErrorCodes[code] || transientErrorCodes[code] {
		return code
	}
	return ""
}

// ExtractErrorCode extracts a known machine-readable error code from a JSON error body
// ("code", "scimType", or "error"), returning "" if absent or unrecognised.
func ExtractErrorCode(raw []byte) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return ""
	}
	var env struct {
		Code     string `json:"code"`
		SCIMType string `json:"scimType"`
		Error    string `json:"error"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return ""
	}
	for _, candidate := range []string{env.Code, env.SCIMType, env.Error} {
		if code := NormalizeKnownErrorCode(candidate); code != "" {
			return code
		}
	}
	return ""
}

// PermanentRefusal reports whether an HTTP answer is a permanent refusal that must stop
// automatic retries. Only explicit permanent-eligible statuses (400, 401, 403, 404, 409,
// 410, 422) can be permanent; transient and unlisted statuses (408, 423, 425, 429, other
// 4xx, 5xx) always keep retrying. Machine-readable receiver error codes take precedence
// over bare status codes. 401 and 403 require a permanent code (a bare one may be clock
// skew or secret rollover). A 409 fails closed: receivers answer an unapplied username or
// org conflict in prose, so only an explicit transient code keeps it retrying. The caller
// gives a suite app's bare 404 a transient code (sync.postWebhook).
func PermanentRefusal(status int, errorCode, body string) bool {
	switch status {
	case 400, 401, 403, 404, 409, 410, 422:
	default:
		return false
	}
	code := NormalizeKnownErrorCode(errorCode)
	if code == "" && body != "" {
		code = ExtractErrorCode([]byte(body))
	}
	if transientErrorCodes[code] {
		return false
	}
	if permanentErrorCodes[code] {
		return true
	}
	switch status {
	case 400, 404, 409, 410, 422:
		return true
	default:
		return false
	}
}

// StuckRemovalAge is how long a removal may stay undelivered before its connector
// shows failing whatever later, unrelated deliveries do.
const StuckRemovalAge = time.Hour

// stuckWorkSQL is true while connector paired_systems.id holds work that needs an
// operator or has waited too long: an undelivered event the receiver refused, a removal
// undelivered for StuckRemovalAge, or an attempt held past its recovery time. Takes
// now-StuckRemovalAge, then now.
func (s *Store) stuckWorkSQL() string {
	return `(EXISTS(SELECT 1 FROM account_sync_events e WHERE e.system_id=paired_systems.id AND e.status IN ('pending','failed')
   AND (e.refused_at IS NOT NULL OR (e.created_at<=? AND ` + s.removalSQL() + `)))
 OR EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.system_id=paired_systems.id AND a.recover_after<=?))`
}

// recordAnswerTx stores the receiver's answer for one finished attempt. No answer
// (status 0: transport failure, AD, shutdown) leaves the last answer as it was. A
// delivered event is never refused (a SCIM removal's 404 means already gone).
func recordAnswerTx(tx *sql.Tx, eventID string, ans DeliveryAnswer, delivered bool, now time.Time) error {
	if ans.HTTPStatus == 0 {
		return nil
	}
	refused := !delivered && PermanentRefusal(ans.HTTPStatus, ans.ErrorCode, ans.Body)
	if !delivered && !refused { // a refusal taken over from an earlier event stays on record
		_, err := tx.Exec(`UPDATE account_sync_events SET last_http_status=?, last_error_body=? WHERE id=? AND refused_at IS NULL`, ans.HTTPStatus, ans.Body, eventID)
		return err
	}
	_, err := tx.Exec(`UPDATE account_sync_events SET last_http_status=?, last_error_body=?,
 refused_at=CASE WHEN ? THEN COALESCE(refused_at, ?) ELSE NULL END WHERE id=?`, ans.HTTPStatus, ans.Body, refused, now, eventID)
	return err
}

// RefusedRemoval is an operator task: a removal the receiver definitively refused, so
// the account may still be live there. It stays until delivered or superseded.
type RefusedRemoval struct {
	SystemID      string    `json:"systemId"`
	SystemName    string    `json:"systemName"`
	UserID        string    `json:"userId"`
	Username      string    `json:"username"`
	EventType     string    `json:"eventType"`
	HTTPStatus    int       `json:"httpStatus"`
	ErrorBody     string    `json:"errorBody"`
	Attempts      int       `json:"attempts"`
	FirstSeenAt   time.Time `json:"firstSeenAt"`
	LastAttemptAt time.Time `json:"lastAttemptAt"`
}

const refusedRemovalWhere = ` e.status IN ('pending','failed') AND e.refused_at IS NOT NULL AND `

// ListRefusedRemovals lists every connector's refused removals, oldest first, at most 200.
func (s *Store) ListRefusedRemovals() ([]RefusedRemoval, error) {
	rows, err := s.rdb.Query(`SELECT e.system_id, p.name, e.user_id, COALESCE(u.username,''), e.event_type,
 COALESCE(e.last_http_status,0), e.last_error_body, e.attempts, e.refused_at, e.updated_at
 FROM account_sync_events e JOIN paired_systems p ON p.id=e.system_id LEFT JOIN users u ON u.id=e.user_id
 WHERE` + refusedRemovalWhere + s.removalSQL() + ` ORDER BY e.refused_at, e.id LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RefusedRemoval{}
	for rows.Next() {
		var r RefusedRemoval
		if err := rows.Scan(&r.SystemID, &r.SystemName, &r.UserID, &r.Username, &r.EventType, &r.HTTPStatus, &r.ErrorBody, &r.Attempts, &r.FirstSeenAt, &r.LastAttemptAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountRefusedRemovals is the metric gauge behind ListRefusedRemovals.
func (s *Store) CountRefusedRemovals() (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM account_sync_events e WHERE` + refusedRemovalWhere + s.removalSQL()).Scan(&n)
	return n, err
}
