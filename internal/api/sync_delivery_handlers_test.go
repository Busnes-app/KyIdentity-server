package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
)

func TestSyncDeliveryRecoveryRequiresStepUpAndConfirmation(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	sys := &store.PairedSystem{ID: "recovery-target", Name: "Recovery target", SystemType: "suite_webhook", CallbackURL: "https://example.com/hook", Status: "active"}
	if err := db.CreatePairedSystem(sys, nil); err != nil {
		t.Fatal(err)
	}
	insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: "attempt", UserID: admin.ID, SystemID: sys.ID, EventType: "user.updated", Status: "pending", PayloadJSON: `{}`})
	events, err := db.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if ok, err := db.BeginSyncDelivery(events[0], -time.Second); err != nil || !ok {
		t.Fatal(ok, err)
	}
	base := "/api/admin/systems/" + sys.ID + "/deliveries"
	rr := adminRequest(t, srv, "GET", base, cookie, "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), events[0].ClaimToken) {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = adminRequest(t, srv, "POST", base+"/"+events[0].ClaimToken+"/read-back", cookie, "")
	if rr.Code != 200 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	// A local credential failure exercises the failed probe without sending a token
	// to an external service. Its error/credential text must never enter audit details.
	if err := db.ConfigureSystem(sys.ID, "suite_webhook", "scim", "sensitive-credential-fixture", false, 0, nil); err != nil {
		t.Fatal(err)
	}
	rr = adminRequest(t, srv, "POST", base+"/"+events[0].ClaimToken+"/read-back", cookie, "")
	if rr.Code != 502 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	if err := db.ConfigureSystem(sys.ID, "scim", "suite_webhook", "", false, 0, nil); err != nil {
		t.Fatal(err)
	}
	path := base + "/" + events[0].ClaimToken + "/resume"
	if rr := adminRequestNoStepUp(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true}`); rr.Code != 403 {
		t.Fatal("no step-up", rr.Code)
	}
	for _, body := range []string{`{}`, `{"confirmedQuiescent":false}`, `{"confirmedQuiescent":"true"}`} {
		if rr := adminRequest(t, srv, "POST", path, cookie, body); rr.Code != 400 {
			t.Fatal(body, rr.Code)
		}
	}
	if rr := adminRequest(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true,"allowCreateRetry":true}`); rr.Code != 409 {
		t.Fatal("suite create reset accepted", rr.Code)
	}
	rr = adminRequest(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true}`)
	if rr.Code != 200 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	if rr := adminRequest(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true}`); rr.Code != 409 {
		t.Fatal("stale attempt replay", rr.Code)
	}
	audit, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	successes, probes, failedProbes := 0, 0, 0
	failures := map[string]int{}
	for _, a := range audit {
		if a.Action != "admin.sync_delivery_resumed" && a.Action != "admin.sync_delivery_read_back" {
			continue
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(a.DetailsJSON), &details); err != nil {
			t.Fatal(err)
		}
		if details["systemName"] != sys.Name || details["attemptToken"] != events[0].ClaimToken || a.ActorID != admin.ID || a.TargetID != sys.ID {
			t.Fatalf("incomplete audit: %+v", a)
		}
		if strings.Contains(a.DetailsJSON, "sensitive-credential-fixture") {
			t.Fatal("credential/error text entered audit")
		}
		if a.Action == "admin.sync_delivery_read_back" {
			if len(details) != 3 || details["userId"] != admin.ID {
				t.Fatal("probe details contain nonlocal information", details)
			}
			if a.Outcome == "success" {
				probes++
			} else if a.Outcome == "failure" {
				failedProbes++
			}
		}
		if a.Action == "admin.sync_delivery_resumed" {
			if a.Outcome == "success" {
				successes++
			} else {
				reason, ok := details["reason"].(string)
				if !ok {
					t.Fatal("missing rejection reason", a)
				}
				failures[reason]++
			}
		}
	}
	if failedProbes != 1 {
		t.Errorf("failed read-back audit count=%d", failedProbes)
	}
	if probes != 1 {
		t.Errorf("read-back audit count=%d", probes)
	}
	if successes != 1 {
		t.Errorf("recovery success audit count=%d", successes)
	}
	want := map[string]int{"confirm_remote_quiescence": 3, "create_retry_requires_absent_remote_user": 1, "attempt_changed_or_still_running": 1}
	for reason, count := range want {
		if failures[reason] != count {
			t.Errorf("%s: got %d failures, want %d", reason, failures[reason], count)
		}
	}
	if len(failures) != len(want) {
		t.Errorf("unexpected/unbounded rejection reasons: %v", failures)
	}
}

func TestBulkSyncDeliveryResumeKeepsEveryGate(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	for _, id := range []string{"bulk-target", "bulk-other"} {
		if err := db.CreatePairedSystem(&store.PairedSystem{ID: id, Name: id, SystemType: "suite_webhook", CallbackURL: "https://example.com/hook", Status: "active"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	window := map[string]time.Duration{"a": -time.Second, "b": -time.Second, "running": time.Minute, "other": -time.Second}
	for id := range window {
		system := "bulk-target"
		if id == "other" {
			system = "bulk-other"
		}
		insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: id, UserID: id, SystemID: system, EventType: "user.updated", Status: "pending", PayloadJSON: `{}`})
	}
	events, err := db.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != 4 {
		t.Fatal(events, err)
	}
	for _, ev := range events {
		if ok, err := db.BeginSyncDelivery(ev, window[ev.ID]); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	path := "/api/admin/systems/bulk-target/deliveries/resume"
	if rr := adminRequestNoStepUp(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true}`); rr.Code != 403 {
		t.Fatal("no step-up", rr.Code)
	}
	for _, body := range []string{`{}`, `{"confirmedQuiescent":"true"}`} {
		if rr := adminRequest(t, srv, "POST", path, cookie, body); rr.Code != 400 {
			t.Fatal(body, rr.Code)
		}
	}
	if rr := adminRequest(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true,"allowCreateRetry":true}`); rr.Code != 400 {
		t.Fatal("bulk create reset accepted", rr.Code)
	}
	rr := adminRequest(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true}`)
	if rr.Code != 200 || strings.TrimSpace(rr.Body.String()) != `{"resumed":2}` {
		t.Fatal(rr.Code, rr.Body.String())
	}
	if rr := adminRequest(t, srv, "POST", path, cookie, `{"confirmedQuiescent":true}`); rr.Code != 409 {
		t.Fatal("empty resume", rr.Code)
	}
	for system, want := range map[string]string{"bulk-target": "running", "bulk-other": "other"} {
		left, err := db.ListSyncDeliveryAttempts(system)
		if err != nil || len(left) != 1 || left[0].EventID != want {
			t.Fatal(system, left, err)
		}
	}
	audit, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	successes := 0
	failures := map[string]int{}
	for _, a := range audit {
		if a.Action != "admin.sync_deliveries_resumed" {
			continue
		}
		var details struct {
			SystemName       string
			Reason           string
			ReleasedAttempts []string
		}
		if err := json.Unmarshal([]byte(a.DetailsJSON), &details); err != nil || details.SystemName != "bulk-target" || a.ActorID != admin.ID {
			t.Fatalf("incomplete audit: %+v", a)
		}
		if a.Outcome == "success" {
			successes++
			if len(details.ReleasedAttempts) != 2 {
				t.Fatal("audit tokens", details.ReleasedAttempts)
			}
		} else {
			failures[details.Reason]++
		}
	}
	want := map[string]int{"confirm_remote_quiescence": 2, "create_retry_requires_single_attempt": 1, "no_expired_attempts": 1}
	if successes != 1 || len(failures) != len(want) {
		t.Fatal(successes, failures)
	}
	for reason, n := range want {
		if failures[reason] != n {
			t.Errorf("%s: %d", reason, failures[reason])
		}
	}
}

// insertSyncEvent writes an outbox row directly: recovery needs an attempt on a connector
// the mutation paths would only queue after configuring scope.
// The matching account's ID is the app's text, so a hosted answer leaves it out.
func TestReadBackNamesTheRemoteIDOnlySelfHosted(t *testing.T) {
	t.Parallel()
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprint("hosted ", hosted), func(t *testing.T) {
			t.Parallel()
			var srv *Server
			var db *store.Store
			var org store.OrgID
			if hosted {
				srv, db, _, org = staffCredentialOrgs(t)
			} else {
				var cleanup func()
				srv, db, _, _, _, cleanup = setupTestServer(t)
				defer cleanup()
				org = db.DefaultOrg().ID()
			}
			admin := newOrgUser(t, db, org, "admin")
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/scim+json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"}, "totalResults": 1, "startIndex": 1, "itemsPerPage": 1,
					"Resources": []map[string]any{{"id": "chosen-by-the-app", "externalId": admin.ID, "userName": "somebody"}},
				})
			}))
			defer target.Close()
			srv.syncEngine.SetHTTPClientForTest(target.Client())
			sys, _, err := srv.syncEngine.CreateSystem(&sync.CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: "https://example.com", BearerToken: "target-token"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: "attempt", UserID: admin.ID, SystemID: sys.ID, EventType: "user.updated", Status: "pending", PayloadJSON: `{}`})
			events, err := db.ClaimDueSyncEvents(50, time.Minute)
			if err != nil || len(events) != 1 {
				t.Fatal(events, err)
			}
			if ok, err := db.BeginSyncDelivery(events[0], -time.Second); err != nil || !ok {
				t.Fatal(ok, err)
			}
			cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
			rr := staffRequest(t, srv, "POST", "/api/admin/systems/"+sys.ID+"/deliveries/"+events[0].ClaimToken+"/read-back", cookie, "", "", true)
			want := `{"remoteId":"chosen-by-the-app","state":"present"}`
			if hosted {
				want = `{"state":"present"}`
			}
			if got := strings.TrimSpace(rr.Body.String()); rr.Code != 200 || got != want {
				t.Fatalf("%d %s, want %s", rr.Code, got, want)
			}
		})
	}
}

func insertSyncEvent(t *testing.T, dbPath string, ev store.AccountSyncEvent) {
	t.Helper()
	raw, err := store.OpenRawForTest(dbPath + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	now := time.Now().UTC()
	if _, err := raw.Exec(`INSERT INTO account_sync_events (org_id, id, user_id, system_id, event_type, payload_json, attempts, status, created_at, updated_at, revision) VALUES ('00000000-0000-0000-0000-000000000001', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.UserID, ev.SystemID, ev.EventType, ev.PayloadJSON, ev.Attempts, ev.Status, now, now, ev.Revision); err != nil {
		t.Fatal(err)
	}
}

func TestFailingSyncDeliveriesListsRetryingRemovals(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	sys := &store.PairedSystem{ID: "down-target", Name: "Down target", SystemType: "suite_webhook", CallbackURL: "https://example.com/hook", Status: "active"}
	if err := db.CreatePairedSystem(sys, nil); err != nil {
		t.Fatal(err)
	}
	insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: "removal", UserID: "gone", SystemID: sys.ID, EventType: "user.updated", Status: "pending", PayloadJSON: `{"active":false}`, Attempts: store.SyncAttemptBudget + 3})
	insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: "fresh", UserID: "new", SystemID: sys.ID, EventType: "user.created", Status: "pending", PayloadJSON: `{}`, Attempts: 1})
	rr := adminRequest(t, srv, "GET", "/api/admin/systems/"+sys.ID+"/deliveries/failing", cookie, "")
	var rows []store.FailingSyncEvent
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].UserID != "gone" || rows[0].Status != "pending" || rows[0].Attempts != store.SyncAttemptBudget+3 {
		t.Fatal(rr.Code, rr.Body.String())
	}
}

// Refused removals are listed across connectors for administrators only.
func TestDirectoryTasksListRefusedRemovals(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	sys := &store.PairedSystem{ID: "refusing-target", Name: "Refusing target", SystemType: "kypost", CallbackURL: "https://example.com/hook", Status: "failing"}
	if err := db.CreatePairedSystem(sys, nil); err != nil {
		t.Fatal(err)
	}
	insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: "refused", UserID: admin.ID, SystemID: sys.ID, EventType: "user.updated", Status: "failed", PayloadJSON: `{"active":false}`, Attempts: 1})
	insertSyncEvent(t, srv.cfg.DBPath, store.AccountSyncEvent{ID: "refused-create", UserID: "other", SystemID: sys.ID, EventType: "user.created", Status: "failed", PayloadJSON: `{}`, Attempts: 1})
	raw, err := store.OpenRawForTest(srv.cfg.DBPath + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE account_sync_events SET last_http_status=422, last_error_body='last admin', refused_at=? WHERE id IN ('refused','refused-create')`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rr := adminRequest(t, srv, "GET", "/api/admin/directory-tasks", cookie, "")
	var rows []store.RefusedRemoval
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &rows) != nil || len(rows) != 1 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	if r := rows[0]; r.SystemName != sys.Name || r.UserID != admin.ID || r.Username != admin.Username || r.HTTPStatus != 422 || r.ErrorBody != "last admin" || r.FirstSeenAt.IsZero() {
		t.Fatalf("%+v", r)
	}
	if _, err := db.ReplayRemovals(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	mreq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mreq.Host = "127.0.0.1"
	mw := httptest.NewRecorder()
	srv.DBMetrics().ServeHTTP(mw, mreq)
	if !strings.Contains(mw.Body.String(), "kyidentity_directory_refused_removals 1\n") ||
		!strings.Contains(mw.Body.String(), "kyidentity_directory_removals_repeated_timestamp_seconds{system=\"refusing-target\"} 1") {
		t.Fatal("metric missing:", mw.Body.String())
	}
	member := newUser(t, db, "user")
	if rr := adminRequest(t, srv, "GET", "/api/admin/directory-tasks", newSession(t, db, member, time.Now().UTC().Add(time.Hour)), ""); rr.Code != http.StatusForbidden {
		t.Fatal("member read tasks", rr.Code)
	}
}
