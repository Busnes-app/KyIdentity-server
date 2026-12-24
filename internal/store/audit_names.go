package store

import (
	"context"
	"database/sql"
	"encoding/json"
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

// auditNamesPage bounds the rows migrateAuditNames holds at once.
const auditNamesPage = 500

// migrateAuditNames (schema version 68) takes the names of people out of rows written by
// earlier releases. The rows stay, with the IDs they always had.
func migrateAuditNames(tx *sql.Tx) error {
	labels := make([]string, 0, len(systemActorIDs))
	for label := range systemActorIDs {
		labels = append(labels, label)
	}
	fixed, list := inListSQL("actor_username", labels)
	if _, err := tx.Exec(`UPDATE audit_events SET actor_username='' WHERE actor_username<>'' AND NOT (`+fixed+`)`, list); err != nil {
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
	if strings.HasPrefix(action, "admin.audit_export") { // the filter as it was typed
		var filter map[string]json.RawMessage
		if json.Unmarshal(d["filter"], &filter) == nil {
			f := len(filter)
			delete(filter, "actor")
			delete(filter, "target")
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
