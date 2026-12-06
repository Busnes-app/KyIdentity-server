package store

import (
	"database/sql"
	"strings"
	"time"
)

// Directory delivery visibility (audit F-2-05, F-2-09). Each attempt that got an HTTP
// answer records the receiver's status and, for a signed webhook, a bounded sanitised
// start of its body. A definitive refusal (4xx other than 408 and 429) stamps refused_at
// once; it stays until the receiver answers something else or the work is superseded.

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

// RefusedStatus reports whether an HTTP answer is a definitive refusal: the receiver
// read the request and will refuse it again. 408 and 429 are not definitive.
func RefusedStatus(code int) bool {
	return code >= 400 && code < 500 && code != 408 && code != 429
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
// delivered event is never refused (a removal's 404 means already gone).
func recordAnswerTx(tx *sql.Tx, eventID string, status int, body string, delivered bool, now time.Time) error {
	if status == 0 {
		return nil
	}
	_, err := tx.Exec(`UPDATE account_sync_events SET last_http_status=?, last_error_body=?,
 refused_at=CASE WHEN ? THEN COALESCE(refused_at, ?) ELSE NULL END WHERE id=?`, status, body, !delivered && RefusedStatus(status), now, eventID)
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
