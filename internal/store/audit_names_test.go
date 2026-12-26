package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Rows of earlier releases lose the names of people and nothing else (schema version 70).
func TestAuditNamesLeaveOldRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.db")
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version >= 70 })
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct{ action, actor, details, want, wantActor string }{
		{"admin.user_created", "somebody", `{"username":"leaver","role":"user","n":12345678901234567890}`, `{"n":12345678901234567890,"role":"user"}`, ""},
		{"admin.user_deleted", "kyidentity-cli", `{"username":"leaver"}`, `{}`, "kyidentity-cli"},
		{"admin.app_assignment_added", "", `{"kind":"users","principalId":"u1","principalName":"leaver"}`, `{"kind":"users","principalId":"u1"}`, ""},
		{"admin.app_role_mapped", "", `{"principalName":"Sales","kind":"groups"}`, `{"principalName":"Sales","kind":"groups"}`, ""},
		{"device.registered", "", `{"deviceName":"Leaver's phone","deviceId":"d1"}`, `{"deviceId":"d1"}`, ""},
		{"admin.mail_tested", "", `{"to":"leaver@example.test"}`, `{}`, ""},
		{"admin.alerts_configured", "", `{"recipients":["leaver"],"loginFailureThreshold":5}`, `{"loginFailureThreshold":5}`, ""},
		{"admin.other", "", `{"to":"b", "from":"a"}`, `{"to":"b", "from":"a"}`, ""},
		{"auth.password_reset_delivery", "", `{"error":"550 leaver@example.test unknown","kind":"reset"}`, `{"kind":"reset"}`, ""},
		{"auth.password_reset_delivery", "", `{"error":"timeout"}`, `{"error":"timeout"}`, ""},
		{"auth.login", "", `{"error":"timeout","username":"leaver"}`, `{"error":"timeout"}`, ""},
		{"admin.audit_exported", "", `{"rows":2,"filter":{"actor":"leaver","target":"x","action":"auth."}}`, `{"filter":{},"rows":2}`, ""},
		{"admin.audit_export_started", "", `{"rows":2,"filter":{"targetType":"leaver","outcome":"failure","from":"2026-12-01T00:00:00Z","to":null,"actorFiltered":true}}`,
			`{"filter":{"actorFiltered":true,"from":"2026-12-01T00:00:00Z","outcome":"failure","to":null},"rows":2}`, ""},
		{"admin.audit_exported", "", `{"rows":2, "filter":{"actorFiltered":false,"targetFiltered":true,"targetTypeFiltered":false,"actionFiltered":true,"outcome":"","from":null,"to":null}}`,
			`{"rows":2, "filter":{"actorFiltered":false,"targetFiltered":true,"targetTypeFiltered":false,"actionFiltered":true,"outcome":"","from":null,"to":null}}`, ""},
		{"admin.odd", "", `["username"]`, `["username"]`, ""},
		{"admin.broken", "", `{"username"`, `{"username"`, ""},
	}
	ids := make([]string, len(rows))
	insert := func(id, actor, action, details string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 VALUES(?,?,'a1',?,?,'t1','user','','','success',?,?)`, DefaultOrgID, id, actor, action, details, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range rows {
		ids[i] = uuid.NewString()
		insert(ids[i], r.actor, r.action, r.details)
	}
	for range auditNamesPage { // more than one page
		insert(uuid.NewString(), "", "scim.user_updated", `{"username":"leaver"}`)
	}
	if _, err := s.db.Exec(`INSERT INTO audit_events(id,action,ip_address,user_agent,outcome,created_at) VALUES('bare','admin.mail_tested','','','success',?)`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	total := count(t, s, `SELECT COUNT(*) FROM audit_events`)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	if s, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, r := range rows {
		var actor, details, target string
		if err := s.db.QueryRow(`SELECT actor_username,details_json,target_id FROM audit_events WHERE id=?`, ids[i]).Scan(&actor, &details, &target); err != nil {
			t.Fatal(err)
		}
		if actor != r.wantActor || details != r.want || target != "t1" {
			t.Errorf("%s %s became actor %q, %s", r.action, r.details, actor, details)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events`); n != total {
		t.Errorf("%d rows, there were %d", n, total)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='scim.user_updated' AND details_json<>'{}'`); n != 0 {
		t.Errorf("%d rows of a later page still name somebody", n)
	}
}

// An alert of an earlier release is listed and mailed without the names it was stored with; it
// keeps its ID, key, count, times and deliveries (schema version 70).
func TestAuditNamesLeaveOldAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version >= 70 })
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	reader := alertAdmin(t, s, "alert-reader")
	seen := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	insert := func(rule, by string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen,acknowledged_by) VALUES(?,?,?,'0f8fad5b-d9cb-469f-a165-70867728950e','warning','About leaver','boss did it to leaver.','open',3,?,?,?)`,
			DefaultOrgID, "al-"+rule, rule, seen, seen, by); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO alert_deliveries(alert_id,kind,status,user_id,next_attempt_at,created_at,updated_at) VALUES(?,'opened','pending',?,?,?,?)`,
			"al-"+rule, reader.ID, seen, seen, seen); err != nil {
			t.Fatal(err)
		}
	}
	for rule := range alertNamesTitles {
		insert(rule, "boss")
	}
	insert("provisioning_outage", reader.ID) // names a connector, never a person
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	if s, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	alerts := openAlerts(t, s)
	if len(alerts) != len(alertNamesTitles)+1 {
		t.Fatalf("%d alerts are listed", len(alerts))
	}
	for key, a := range alerts {
		title, summary, by := "About leaver", "boss did it to leaver.", reader.Username
		if fixed := alertNamesTitles[a.Rule]; fixed != "" {
			title, summary, by = fixed, alertNamesSummary, ""
		}
		if a.ID != "al-"+a.Rule || a.Key != "0f8fad5b-d9cb-469f-a165-70867728950e" || a.Count != 3 || !a.FirstSeen.Equal(seen) || !a.LastSeen.Equal(seen) || a.Delivery.Pending != 1 {
			t.Errorf("%s changed: %+v", key, a)
		}
		if a.Title != title || a.Summary != summary || a.AcknowledgedBy != by {
			t.Errorf("%s: %q, %q, acknowledged by %q", key, a.Title, a.Summary, a.AcknowledgedBy)
		}
	}
	named := 0
	sent, err := s.DeliverAlerts(t.Context(), time.Now().UTC(), func(_, subject, body string) error {
		if strings.Contains(subject+body, "leaver") {
			named++
		}
		return nil
	})
	if err != nil || sent != len(alerts) || named != 1 { // the connector's alert keeps its text
		t.Errorf("%d of %d mails have the old text: %v", named, sent, err)
	}
}

// The page shows who an event is about by the name the account has now, within the org; the
// stored row and the export have the ID.
func TestAuditNamesAreLookedUpLive(t *testing.T) {
	s, closeStore := setupTestStore(t)
	defer closeStore()
	o := s.DefaultOrg()
	u := createTestUserNamed(t, s, "before-rename")
	other, err := CreateOrgForTest(s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	foreign := &User{ID: uuid.NewString(), Username: "elsewhere", DisplayName: "elsewhere", Email: "elsewhere@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.Org(other).CreateUser(foreign); err != nil {
		t.Fatal(err)
	}
	record := func(action, target, targetType, details string) {
		t.Helper()
		if err := o.RecordAudit(&AuditEvent{ID: uuid.NewString(), Action: action, TargetID: target, TargetType: targetType, Outcome: "success", DetailsJSON: details, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	record("t.target", u.ID, "user", `{}`)
	record("t.person", "app", "application", `{"kind":"users","principalId":"`+u.ID+`"}`)
	record("t.member", "group", "group", `{"userId":"`+u.ID+`"}`)
	record("t.group", u.ID, "application", `{"kind":"groups","principalId":"`+u.ID+`"}`)
	record("t.foreign", foreign.ID, "user", `{}`)
	record("t.plain", "app", "application", ``)
	if _, err := s.db.Exec(`UPDATE users SET username='after-rename' WHERE org_id=? AND id=?`, DefaultOrgID, u.ID); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"t.target": "after-rename", "t.person": "after-rename", "t.member": "after-rename", "t.group": "", "t.foreign": "", "t.plain": ""}
	check := func() {
		t.Helper()
		events, _, err := o.SearchAuditEvents(AuditFilter{Action: "t.", Limit: 20})
		if err != nil || len(events) != len(want) {
			t.Fatal(len(events), err)
		}
		for _, e := range events {
			if e.PersonUsername != want[e.Action] {
				t.Errorf("%s names %q, want %q", e.Action, e.PersonUsername, want[e.Action])
			}
		}
	}
	check()
	if _, err := o.StreamAuditEvents(t.Context(), AuditFilter{Action: "t."}, 20, func(e AuditEvent) error {
		if e.PersonUsername != "" {
			t.Errorf("the export of %s names %q", e.Action, e.PersonUsername)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := o.DeleteUserAtOnceForTest(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	for action := range want {
		want[action] = ""
	}
	check()
}

// A person who gets or loses an app or a role is in the log by ID, a group by name as well.
func TestGrantAuditsNamePeopleByIDOnly(t *testing.T) {
	s, closeStore := setupTestStore(t)
	defer closeStore()
	o := s.DefaultOrg()
	u := createTestUserNamed(t, s, "granted-person")
	g := &Group{ID: uuid.NewString(), Name: "Granted group"}
	if err := o.CreateGroup(g, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOAuthClient(&OAuthClient{ID: "named", ClientName: "Named", ClientType: "confidential", RedirectURIsJSON: `[]`, AllowedScopesJSON: `[]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='named'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	role, err := s.CreateAppRole(app, "reader", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for kind, id := range map[string]string{"users": u.ID, "groups": g.ID} {
		for _, assigned := range []bool{true, false} {
			for _, change := range []func(*AuditEvent) error{
				func(a *AuditEvent) error { return o.SetAppAssignment(app, kind, id, assigned, a) },
				func(a *AuditEvent) error { return o.SetAppRoleAssignment(app, role.ID, kind, id, assigned, a) },
			} {
				a := &AuditEvent{ID: uuid.NewString(), Action: "t.grant", Outcome: "success", CreatedAt: time.Now().UTC()}
				if err := change(a); err != nil {
					t.Fatal(kind, assigned, err)
				}
				if !strings.Contains(a.DetailsJSON, `"principalId":"`+id+`"`) || strings.Contains(a.DetailsJSON, `"principalName":"Granted group"`) != (kind == "groups") {
					t.Errorf("%s: %s", kind, a.DetailsJSON)
				}
			}
		}
	}
}

// The check every test set-up ends with finds a name under any key.
func TestAuditNameCheckFindsAnyKey(t *testing.T) {
	s, err := NewTest(filepath.Join(t.TempDir(), "check.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u := createTestUserNamed(t, s, "somebody-known")
	for details, want := range map[string]int{
		`{"whatever":{"deep":["Somebody-Known"]}}`:      1,
		`{"note":"sent to ` + u.Email + ` today"}`:      1,
		`{"username":"already-deleted"}`:                1,
		`{"id":"` + u.ID + `","role":"admin","rows":3}`: 0,
	} {
		if _, err := s.db.Exec(`DELETE FROM audit_events`); err != nil {
			t.Fatal(err)
		}
		if err := s.DefaultOrg().RecordAudit(&AuditEvent{ID: uuid.NewString(), Action: "t.check", Outcome: "success", DetailsJSON: details, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		if found, err := s.AuditDetailsNamingPeopleForTest(); err != nil || len(found) != want {
			t.Errorf("%s: %q %v", details, found, err)
		}
	}
}
