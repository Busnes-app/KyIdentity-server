package store

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
)

// A staff exception names the ticket that explains it, never the explanation: what staff type
// about a case can name people, and the audit log must not.
var caseReference = regexp.MustCompile(`^[A-Za-z0-9/#-]{1,40}$`)

func validCaseReference(s string) bool {
	return caseReference.MatchString(s) && strings.ContainsAny(s, "0123456789")
}

func requireCaseReference(s string) error {
	if !validCaseReference(s) {
		return InputError("case_reference must be a ticket number: at most 40 letters, digits, '-', '#' or '/', with at least one digit")
	}
	return nil
}

// cleanStaffText (schema version 71) takes what staff typed out of the audit rows of earlier
// releases, except a ticket number.
func cleanStaffText(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT id,details_json FROM audit_events WHERE action IN ('reserved_name.exception_granted','custom_domain.override_granted','custom_domain.ended_by_staff')`)
	if err != nil {
		return err
	}
	defer rows.Close()
	clean := map[string]string{}
	for rows.Next() {
		var id string
		var details sql.NullString
		if err := rows.Scan(&id, &details); err != nil {
			return err
		}
		var d map[string]json.RawMessage
		if json.Unmarshal([]byte(details.String), &d) != nil {
			continue // not an object, so not one of those rows
		}
		n := len(d)
		delete(d, "reason")
		if ref, ok := d["case_reference"]; ok {
			var s string
			if json.Unmarshal(ref, &s) != nil || !validCaseReference(s) {
				delete(d, "case_reference")
			}
		}
		if len(d) == n {
			continue
		}
		b, err := json.Marshal(d)
		if err != nil {
			return err
		}
		clean[id] = string(b)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for id, details := range clean {
		if _, err := tx.Exec(`UPDATE audit_events SET details_json=? WHERE id=?`, details, id); err != nil {
			return err
		}
	}
	return nil
}

// cleanLoginAlertKeys (schema version 71) replaces the key of each login alert that an earlier
// release named by its source's address. No failure matches the new key, so an open one resolves
// at the next pass (resolveQuietLoginAlerts), and the same source opens an alert of its own.
func cleanLoginAlertKeys(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE alerts SET key='earlier-source:'||id WHERE rule='login_failures' AND key NOT IN ('many-sources','unknown-source')
 AND key NOT LIKE 'iph\_%' ESCAPE '\' AND key NOT LIKE '________-____-____-____-____________' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=alerts.key)`)
	return err
}
