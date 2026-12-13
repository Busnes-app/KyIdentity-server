package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The listing and the export share one filter, an auditor may use both, formula-shaped
// cells cannot execute, secrets are redacted, and each export is itself audited.
func TestAuditSearchAndExport(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	exp := time.Now().UTC().Add(time.Hour)
	admin := newSession(t, db, newUser(t, db, "admin"), exp)
	auditor := newUser(t, db, "user")
	auditorCookie := newSession(t, db, auditor, exp)
	if err := db.DefaultOrg().SetDelegations(auditor.ID, store.Delegations{Auditor: true}, nil); err != nil {
		t.Fatal(err)
	}
	formulaUser := &store.User{
		ID: "formula-actor-id", Username: "=cmd|' /C calc'!A0", DisplayName: "Formula",
		Email: "formula@test.invalid", PasswordHash: "h", Role: "user", Status: "active",
	}
	if err := db.DefaultOrg().CreateUser(formulaUser); err != nil {
		t.Fatal(err)
	}
	// Seed three events, one with a formula-shaped live actor name and a secret-shaped detail.
	for _, e := range []struct {
		action, actorID, outcome string
		details                  map[string]any
	}{
		{"oauth.authorize", formulaUser.ID, "denied", map[string]any{"reason": "not_assigned", "refreshToken": "abc"}},
		{"admin.user_updated", auditor.ID, "success", map[string]any{"endsAt": nil}},
		{"scim.user_replaced", "", "failure", nil},
	} {
		if err := srv.audit.Record(e.action, e.actorID, "", "t1", "user", "::1", "ua", e.outcome, e.details); err != nil {
			t.Fatal(err)
		}
	}

	list := call(t, srv, auditorCookie, "GET", "/api/admin/audit-events?action=oauth.&outcome=denied")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"total":1`) || !strings.Contains(list.Body.String(), "oauth.authorize") {
		t.Fatalf("filtered listing: %d %s", list.Code, list.Body.String())
	}
	if res := call(t, srv, auditorCookie, "GET", "/api/admin/audit-events?outcome=maybe"); res.Code != http.StatusBadRequest {
		t.Fatalf("unknown outcome accepted: %d", res.Code)
	}
	if res := call(t, srv, auditorCookie, "GET", "/api/admin/audit-events?from=2030-01-01T00:00:00Z&to=2020-01-01T00:00:00Z"); res.Code != http.StatusBadRequest {
		t.Fatalf("empty range accepted: %d", res.Code)
	}
	// Exports hand over the whole log: each spends a step-up grant (gap 9).
	if res := call(t, srv, auditorCookie, "GET", "/api/admin/audit-events/export?format=csv"); res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "step_up_required") {
		t.Fatalf("audit export without a grant: %d %s", res.Code, res.Body.String())
	}
	if res := stepUpCall(t, srv, auditorCookie, "GET", "/api/admin/audit-events/export?format=xlsx"); res.Code != http.StatusBadRequest {
		t.Fatalf("unknown format accepted: %d", res.Code)
	}

	csvRes := stepUpCall(t, srv, auditorCookie, "GET", "/api/admin/audit-events/export?format=csv&action=oauth.")
	if csvRes.Code != http.StatusOK || !strings.HasPrefix(csvRes.Header().Get("Content-Type"), "text/csv") || !strings.Contains(csvRes.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("csv export: %d %v", csvRes.Code, csvRes.Header())
	}
	records, err := csv.NewReader(strings.NewReader(csvRes.Body.String())).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatalf("csv rows: %d %v", len(records), err)
	}
	row := records[1]
	if !strings.HasPrefix(row[5], "'=") {
		t.Fatalf("formula cell not neutralised: %q", row[5])
	}
	if strings.Contains(row[10], "abc") || !strings.Contains(row[10], "[redacted]") || !strings.Contains(row[10], "not_assigned") {
		t.Fatalf("csv details not redacted: %q", row[10])
	}
	if csvRes.Header().Get("X-KySignOn-Export-Total") != "1" || csvRes.Header().Get("X-KySignOn-Export-Truncated") != "" {
		t.Fatalf("export headers: %v", csvRes.Header())
	}

	// Free-form filter text never reaches the export's own audit rows.
	const canary = "canary-filter-pii@example.invalid"
	if res := stepUpCall(t, srv, auditorCookie, "GET", "/api/admin/audit-events/export?format=csv&target="+canary+"&targetType="+canary+"&action="+canary); res.Code != http.StatusOK {
		t.Fatalf("canary export: %d %s", res.Code, res.Body.String())
	}
	jsonl := stepUpCall(t, srv, admin, "GET", "/api/admin/audit-events/export?format=jsonl")
	if strings.Contains(jsonl.Body.String(), "canary-filter-pii") || !strings.Contains(jsonl.Body.String(), `\"targetFiltered\":true`) {
		t.Fatalf("export audit rows carry filter text: %s", jsonl.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(jsonl.Body.String()), "\n")
	if jsonl.Code != http.StatusOK || len(lines) < 4 || strings.Contains(jsonl.Body.String(), `"refreshToken":"abc"`) {
		t.Fatalf("jsonl export: %d lines=%d %s", jsonl.Code, len(lines), jsonl.Body.String())
	}
	// The auditor's CSV export was itself audited, intent and completion, and both show
	// up in the admin's JSONL.
	if !strings.Contains(jsonl.Body.String(), `"action":"admin.audit_export_started"`) || !strings.Contains(jsonl.Body.String(), `"action":"admin.audit_exported"`) || !strings.Contains(jsonl.Body.String(), `\"format\":\"csv\"`) {
		t.Fatalf("export not audited: %s", jsonl.Body.String())
	}
	// A helpdesk delegate is not an audit reader.
	helpdesk := newUser(t, db, "user")
	if err := db.DefaultOrg().SetDelegations(helpdesk.ID, store.Delegations{Helpdesk: true}, nil); err != nil {
		t.Fatal(err)
	}
	if res := call(t, srv, newSession(t, db, helpdesk, exp), "GET", "/api/admin/audit-events/export?format=csv"); res.Code != http.StatusForbidden {
		t.Fatalf("helpdesk exported the audit log: %d", res.Code)
	}
}

// failingWriter accepts headers and refuses every body write, like a client that hung up.
type failingWriter struct {
	httptest.ResponseRecorder
}

func (f *failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

// An export that stopped short of the filtered set says so in the file, whatever
// stopped it, and a write failure is recorded as a failure rather than a success.
func TestAuditExportMarksIncompleteOutput(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	for i := 0; i < 10; i++ {
		if err := srv.audit.Record("oauth.authorize", "", "u", "t", "user", "::1", "ua", "denied", nil); err != nil {
			t.Fatal(err)
		}
	}
	lastLine := func(body string) map[string]any {
		lines := strings.Split(strings.TrimSpace(body), "\n")
		var m map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &m); err != nil {
			t.Fatalf("last line is not JSON: %q", lines[len(lines)-1])
		}
		return m
	}
	// Row bound: three rows, then the marker.
	auditExportMaxRows = 3
	defer func() { auditExportMaxRows = 50000 }()
	res := stepUpCall(t, srv, admin, "GET", "/api/admin/audit-events/export?format=jsonl&action=oauth.")
	m := lastLine(res.Body.String())
	if res.Code != http.StatusOK || m["_export"] != "incomplete" || m["reason"] != "limit" || m["rows"] != float64(3) || res.Header().Get("X-KySignOn-Export-Truncated") != "true" {
		t.Fatalf("limit marker = %v (%d)", m, res.Code)
	}
	if lines := strings.Split(strings.TrimSpace(res.Body.String()), "\n"); len(lines) != 4 {
		t.Fatalf("expected 3 rows plus a marker, got %d lines", len(lines))
	}
	csvRes := stepUpCall(t, srv, admin, "GET", "/api/admin/audit-events/export?format=csv&action=oauth.")
	records, err := csv.NewReader(strings.NewReader(csvRes.Body.String())).ReadAll()
	if err != nil || len(records) != 5 || records[4][0] != "_export" || records[4][3] != "limit" {
		t.Fatalf("csv marker rows = %d %v: %v", len(records), err, records)
	}
	// The bound equals the count taken before the export's own intent row lands: the
	// stream itself must notice the overflow, and the oldest row must be missing.
	_, exact, _ := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Limit: 1})
	oldest, _, _ := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Limit: 1, Offset: exact - 1})
	auditExportMaxRows = exact
	res = stepUpCall(t, srv, admin, "GET", "/api/admin/audit-events/export?format=jsonl")
	m = lastLine(res.Body.String())
	if res.Code != http.StatusOK || m["_export"] != "incomplete" || m["reason"] != "limit" || m["id"] != "_export" || m["action"] != "incomplete" {
		t.Fatalf("exact-bound marker = %v (%d)", m, res.Code)
	}
	if strings.Contains(res.Body.String(), `"id":"`+oldest[0].ID+`"`) {
		t.Fatal("oldest row survived an export that overflowed the bound")
	}
	auditExportMaxRows = 50000
	// Deadline already passed: nothing streams, the marker says timeout.
	auditExportTimeout = 0
	defer func() { auditExportTimeout = 30 * time.Second }()
	res = stepUpCall(t, srv, admin, "GET", "/api/admin/audit-events/export?format=jsonl&action=oauth.")
	auditExportTimeout = 30 * time.Second
	if res.Code != http.StatusOK && res.Code != http.StatusInternalServerError {
		t.Fatalf("timeout export: %d %s", res.Code, res.Body.String())
	}
	if res.Code == http.StatusOK {
		if m := lastLine(res.Body.String()); m["_export"] != "incomplete" || m["reason"] != "timeout" {
			t.Fatalf("timeout marker = %v", m)
		}
	}
	// A client that refuses the bytes: the completion row is a failure, not a success.
	req := httptest.NewRequest("GET", "/api/admin/audit-events/export?format=csv&action=oauth.", nil)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: admin})
	req.Header.Set(StepUpHeader, mintStepUp(t, srv, admin, "GET /api/admin/audit-events/export"))
	fw := &failingWriter{ResponseRecorder: *httptest.NewRecorder()}
	srv.httpServer.Handler.ServeHTTP(fw, req)
	events, _, _ := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: "admin.audit_exported", Limit: 5})
	if len(events) == 0 || events[0].Outcome != "failure" || !strings.Contains(events[0].DetailsJSON, `"incomplete":"error"`) {
		t.Fatalf("failed write recorded as: %+v", events)
	}
	started, _, _ := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: "admin.audit_export_started", Limit: 1})
	if len(started) == 0 {
		t.Fatal("export intent not recorded before streaming")
	}
}

func TestStaffAuditListKeepsConsecutivePagesStable(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	staff, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), time.Now().Add(time.Hour))
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		rr := staffRequest(t, srv, http.MethodGet, path, admin, org.String(), "", false)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rr.Code, rr.Body.String())
		}
		return rr
	}
	for range 2 {
		get("/api/admin/users")
	}
	prior := staffAudit(t, db, org, "staff.read")
	if len(prior) != 2 {
		t.Fatalf("expected the two user-list reads, got %d", len(prior))
	}
	page := func(n int) (string, int) {
		t.Helper()
		rr := get("/api/admin/audit-events?action=staff.read&limit=1&page=" + strconv.Itoa(n))
		var body struct {
			Events []store.AuditEvent `json:"auditEvents"`
			Total  int                `json:"total"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || len(body.Events) != 1 {
			t.Fatalf("page %d: %v %s", n, err, rr.Body.String())
		}
		return body.Events[0].ID, body.Total
	}
	first, firstTotal := page(1)
	second, secondTotal := page(2)
	if first == second {
		t.Fatalf("page two repeated page one's audit event %s", first)
	}
	if first != prior[0].ID || second != prior[1].ID || firstTotal != 2 || secondTotal != 2 {
		t.Fatalf("pages = %s/%d, %s/%d, want %s/2, %s/2", first, firstTotal, second, secondTotal, prior[0].ID, prior[1].ID)
	}
	reads := staffAudit(t, db, org, "staff.read")
	if len(reads) != 4 {
		t.Fatalf("expected a stored audit event for each of the four reads, got %d", len(reads))
	}
	export := staffRequest(t, srv, http.MethodGet, "/api/admin/audit-events/export?format=jsonl&action=staff.read", admin, org.String(), "", true).Body.String()
	for _, event := range reads {
		if !strings.Contains(export, `"id":"`+event.ID+`"`) {
			t.Fatalf("export omitted read %s", event.ID)
		}
	}
}

func TestStaffMutationAuditUsesSelectedOrg(t *testing.T) {
	srv, db, customer, staff := staffCredentialOrgs(t)
	actor := newOrgUser(t, db, staff, "admin")
	cookie := newSession(t, db, actor, time.Now().Add(time.Hour))
	member := newOrgUser(t, db, customer, "user")
	const clientID = "audit-app"
	if err := db.CreateOAuthClient(&store.OAuthClient{
		ID: clientID, ClientName: clientID, ClientType: "public",
		RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	app := suiteAppRecord(t, db, clientID)
	role, err := db.CreateAppRole(app, "editor", "", nil)
	if err != nil {
		t.Fatal(err)
	}

	path := "/api/admin/app-registry/" + app
	for _, tc := range []struct{ action, suffix string }{
		{"admin.app_assignment_added", "/assignments/users/" + member.ID},
		{"admin.app_role_mapped", "/roles/" + role.ID + "/assignments/users/" + member.ID},
	} {
		rr := staffCall(t, srv, http.MethodPut, path+tc.suffix, cookie, customer.String(), "{}")
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: mutation returned %d: %s", tc.action, rr.Code, rr.Body)
		}
		filter := "action=" + tc.action
		checkEvent := func(t *testing.T, e store.AuditEvent) {
			t.Helper()
			if e.Action != tc.action || e.Outcome != "success" || e.TargetID != app ||
				e.ActorID != actor.ID || e.ActorUsername != actor.Username {
				t.Fatalf("wrong audit event: %+v", e)
			}
		}
		t.Run(tc.action+"/list", func(t *testing.T) {
			rr := staffRequest(t, srv, http.MethodGet, "/api/admin/audit-events?"+filter, cookie, customer.String(), "", false)
			var body struct {
				Events []store.AuditEvent `json:"auditEvents"`
				Total  int                `json:"total"`
			}
			if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil || body.Total != 1 || len(body.Events) != 1 {
				t.Fatalf("customer audit list: %d %s", rr.Code, rr.Body)
			}
			checkEvent(t, body.Events[0])
		})
		t.Run(tc.action+"/export", func(t *testing.T) {
			rr := staffRequest(t, srv, http.MethodGet, "/api/admin/audit-events/export?format=jsonl&"+filter, cookie, customer.String(), "", true)
			var e store.AuditEvent
			if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &e) != nil {
				t.Fatalf("customer audit export: %d %s", rr.Code, rr.Body)
			}
			checkEvent(t, e)
		})
		if rows := staffAudit(t, db, staff, tc.action); len(rows) != 0 {
			t.Errorf("%s appeared in the actor's org: %d rows", tc.action, len(rows))
		}
	}
}
