package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"strings"
)

// An audit row names a person by ID only (AGENTS.md, no PII in audits). A group or an app may
// be named. Whoever reads the log gets the present username from namePeople.

// withGroupName adds the name of the group a grant is about; "" is a person, named by ID.
func withGroupName(details map[string]any, name string) map[string]any {
	if name != "" {
		details["principalName"] = name
	}
	return details
}

// personOf is the user ID an event is about: its target, else the person its details name.
func personOf(e AuditEvent) string {
	if e.TargetType == "user" {
		return e.TargetID
	}
	var d struct{ Kind, PrincipalID, UserID any }
	if json.Unmarshal([]byte(e.DetailsJSON), &d) != nil {
		return ""
	}
	id, _ := d.UserID.(string)
	if d.Kind == "users" {
		id, _ = d.PrincipalID.(string)
	}
	return id
}

// namePeople sets PersonUsername from the org's accounts as they are now.
func (o *OrgStore) namePeople(ctx context.Context, events []AuditEvent) error {
	ids := []string{}
	for _, e := range events {
		if id := personOf(e); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	in, list := inListSQL("id", ids)
	rows, err := o.s.db.QueryContext(ctx, `SELECT id,username FROM users WHERE org_id=? AND `+in, o.org, list)
	if err != nil {
		return err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		names[id] = name
	}
	for i := range events {
		events[i].PersonUsername = names[personOf(events[i])]
	}
	return rows.Err()
}

// alertNamesTitles are the alert rules whose text named people before 5c4d7559, each with the
// title its alerts get at the upgrade. A stored text doesn't show which release wrote it.
var alertNamesTitles = map[string]string{
	"privilege_change":      "Privileges changed",
	"recovery_use":          "Recovery used",
	"push_fatigue":          "Unanswered sign-in pushes",
	"mfa_reset_approved":    "Customer MFA reset approved",
	"connector_credentials": "Connector credentials changed",
	"access_removal_failed": "Scheduled access removal failed",
	"login_failures":        "Repeated login failures",
}

const alertNamesSummary = "See the audit log for who and when."

// auditNamesPage bounds the rows migrateAuditNames holds at once.
const auditNamesPage = 500

// migrateAuditNames (schema version 70) takes the names of people out of the audit rows
// and alerts written by earlier releases. Both stay, with the IDs they always had.
func migrateAuditNames(tx *sql.Tx) error {
	labels := make([]string, 0, len(systemActorIDs))
	for label := range systemActorIDs {
		labels = append(labels, label)
	}
	fixed, list := inListSQL("actor_username", labels)
	if _, err := tx.Exec(`UPDATE audit_events SET actor_username='' WHERE actor_username<>'' AND NOT (`+fixed+`)`, list); err != nil {
		return err
	}
	for rule, title := range alertNamesTitles {
		if _, err := tx.Exec(`UPDATE alerts SET title=?,summary=? WHERE rule=?`, title, alertNamesSummary, rule); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE alerts SET acknowledged_by=NULL WHERE acknowledged_by IS NOT NULL AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=alerts.acknowledged_by)`); err != nil {
		return err
	}
	for after := ""; ; {
		type row struct{ id, action, details string }
		rows, err := tx.Query(`SELECT id,action,details_json FROM audit_events WHERE id>? AND (details_json LIKE '%"username"%' OR details_json LIKE '%"principalName"%'
 OR details_json LIKE '%"deviceName"%' OR details_json LIKE '%"error"%@%' OR action IN ('admin.mail_tested','admin.alerts_configured') OR action LIKE 'admin.audit_export%') ORDER BY id LIMIT ?`, after, auditNamesPage)
		if err != nil {
			return err
		}
		page := []row{}
		for rows.Next() {
			var r row
			var details sql.NullString
			if err := rows.Scan(&r.id, &r.action, &details); err != nil {
				rows.Close()
				return err
			}
			r.details = details.String
			page = append(page, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, r := range page {
			clean, changed, err := withoutNames(r.action, r.details)
			if err != nil {
				return err
			}
			if changed {
				if _, err := tx.Exec(`UPDATE audit_events SET details_json=? WHERE id=?`, clean, r.id); err != nil {
					return err
				}
			}
		}
		if len(page) < auditNamesPage {
			return nil
		}
		after = page[len(page)-1].id
	}
}

// auditExportFilterKeys are what the filter of an export's row may hold (ExportAuditEvents):
// earlier releases kept what was typed.
var auditExportFilterKeys = map[string]bool{"actorFiltered": true, "targetFiltered": true, "targetTypeFiltered": true, "actionFiltered": true, "outcome": true, "from": true, "to": true}

// withoutNames drops the fields earlier releases kept a person's name or address in, and
// reports whether there was one. Everything else keeps its exact value.
func withoutNames(action, details string) (string, bool, error) {
	var d map[string]json.RawMessage
	if json.Unmarshal([]byte(details), &d) != nil {
		return "", false, nil // not an object, so not one of those rows
	}
	n := len(d)
	delete(d, "username")
	delete(d, "deviceName")
	if string(d["kind"]) == `"users"` {
		delete(d, "principalName")
	}
	if strings.Contains(string(d["error"]), "@") {
		delete(d, "error") // a mail server's answer that repeats the address
	}
	switch action {
	case "admin.mail_tested":
		delete(d, "to")
	case "admin.alerts_configured":
		delete(d, "recipients") // IDs since this version
	}
	changed := len(d) != n
	if strings.HasPrefix(action, "admin.audit_export") {
		var filter map[string]json.RawMessage
		if json.Unmarshal(d["filter"], &filter) == nil {
			f := len(filter)
			maps.DeleteFunc(filter, func(key string, _ json.RawMessage) bool { return !auditExportFilterKeys[key] })
			if len(filter) != f {
				b, err := json.Marshal(filter)
				if err != nil {
					return "", false, err
				}
				d["filter"], changed = b, true
			}
		}
	}
	if !changed {
		return "", false, nil
	}
	b, err := json.Marshal(d)
	return string(b), true, err
}
