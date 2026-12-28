package sync

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// refusingReceiver is a suite receiver that answers removals with refuse (0: 200) and
// a body, as KyPost answers a removal of its last active administrator; others get 200.
// With refuseAll set, active updates are refused too (e.g. demoting the last admin).
type refusingReceiver struct {
	refuse     atomic.Int32
	refuseAll  atomic.Bool
	refusals   atomic.Int32
	lastEvent  atomic.Value
	body       atomic.Value // optional custom response body (string); defaults to refusalBody + padding
	retryAfter atomic.Value // optional Retry-After header (string)
}

const refusalBody = "cannot deactivate the last active admin\x00\n"

func (f *refusingReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.lastEvent.Store(r.Header.Get("X-KySignOn-Event-Type"))
	var body SCIMUserResource
	_ = json.NewDecoder(r.Body).Decode(&body)
	if code := int(f.refuse.Load()); code != 0 && (!body.Active || f.refuseAll.Load()) {
		f.refusals.Add(1)
		if ra, _ := f.retryAfter.Load().(string); ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.WriteHeader(code)
		if custom, ok := f.body.Load().(string); ok && custom != "" {
			_, _ = w.Write([]byte(custom))
			return
		}
		_, _ = w.Write([]byte(refusalBody + strings.Repeat("x", 2000)))
		return
	}
	w.WriteHeader(200)
}

// visibilityFixture: one suite connector holding two members, both delivered.
func visibilityFixture(t *testing.T) (*Engine, *store.Store, *store.PairedSystem, *refusingReceiver, *store.User, *store.User) {
	t.Helper()
	e, s, _, cleanup := setupTestSyncEngine(t)
	t.Cleanup(cleanup)
	recv := &refusingReceiver{}
	srv := httptest.NewServer(recv)
	t.Cleanup(srv.Close)
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "KyPost", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := member(t, s)
	b := &store.User{ID: uuid.NewString(), Username: "sam", DisplayName: "Sam", Email: "sam@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(b); err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID).ID
	for _, u := range []*store.User{a, b} {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	dispatch(t, e)
	if connectorStatus(t, s, sys.ID) != "active" {
		t.Fatal("fixture connector not active")
	}
	return e, s, sys, recv, a, b
}

func connectorStatus(t *testing.T, s *store.Store, id string) string {
	t.Helper()
	sys, err := s.GetPairedSystemByID(id)
	if err != nil || sys == nil {
		t.Fatal(sys, err)
	}
	return sys.Status
}

// touch queues an ordinary update for u, unrelated to any removal.
func touch(t *testing.T, s *store.Store, u *store.User) {
	t.Helper()
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(next *store.User) (bool, error) {
		next.DisplayName += "!"
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A refused removal stops automatic retries at once, keeps the receiver's status and a
// bounded, printable body, becomes an operator task, is counted for the metric and logs
// once for fleet alerting. It clears once an operator resolves the cause and retries.
func TestRefusedRemovalIsRecordedAndBecomesATask(t *testing.T) {
	e, s, sys, recv, a, _ := visibilityFixture(t)
	recv.refuse.Store(422)
	setStatus(t, s, a, "disabled")
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	start := time.Now().UTC().Add(-time.Second)
	dispatch(t, e)
	// Neither further dispatch passes nor reconciliation may retry a permanent refusal.
	elapse(t, s)
	dispatch(t, e)
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	elapse(t, s)
	dispatch(t, e)
	log.SetOutput(os.Stderr)

	if got := recv.refusals.Load(); got != 1 {
		t.Fatalf("refused removal retried automatically: %d refusals, want 1", got)
	}
	failing, err := s.ListFailingSyncEvents(sys.ID)
	if err != nil || len(failing) != 1 {
		t.Fatal(failing, err)
	}
	f := failing[0]
	if f.Status != "failed" || f.NextAttempt != nil || f.HTTPStatus != 422 || f.LastError != "receiver answered HTTP 422" || f.RefusedAt == nil || f.Attempts != 1 {
		t.Fatalf("answer not recorded as terminal refusal: %+v", f)
	}
	if !strings.HasPrefix(f.ErrorBody, "cannot deactivate the last active admin") || len([]rune(f.ErrorBody)) > answerBodyLimit ||
		strings.IndexFunc(f.ErrorBody, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		t.Fatalf("body not bounded or sanitised: %q", f.ErrorBody)
	}
	tasks, err := s.ListRefusedRemovals()
	if err != nil || len(tasks) != 1 {
		t.Fatal(tasks, err)
	}
	task := tasks[0]
	if task.SystemName != "KyPost" || task.UserID != a.ID || task.Username != a.Username || task.HTTPStatus != 422 || task.EventType != "user.updated" {
		t.Fatalf("task %+v", task)
	}
	if !task.FirstSeenAt.Equal(*f.RefusedAt) || task.FirstSeenAt.Before(start) {
		t.Fatalf("first seen %s, start %s", task.FirstSeenAt, start)
	}
	if n, err := s.CountRefusedRemovals(); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if !outageOpen(t, s, sys.ID) {
		t.Fatal("refused removal raised no outage alert")
	}
	line := logs.String()
	if strings.Count(line, `"event":"directory_removal_refused"`) != 1 || !strings.Contains(line, `"http_status":422`) || !strings.Contains(line, sys.ID) {
		t.Fatalf("log line missing or duplicated: %s", line)
	}
	if strings.Contains(line, "last active admin") || strings.Contains(line, a.Username) {
		t.Fatalf("log carries remote text or a name: %s", line)
	}

	// Fixing the far end does not auto-retry until an operator triggers retry; then delivery clears the task.
	recv.refuse.Store(0)
	elapse(t, s)
	dispatch(t, e)
	if n, err := s.CountRefusedRemovals(); err != nil || n != 1 {
		t.Fatal("refused task cleared without operator retry", n, err)
	}
	if err := s.RetryProvisioning(sys.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if n, err := s.CountRefusedRemovals(); err != nil || n != 0 {
		t.Fatal("task outlived delivery", n, err)
	}
	if outageOpen(t, s, sys.ID) {
		t.Fatal("outage alert still open after delivery")
	}
}

// A 5xx is not definitive: recorded, but no task.
func TestServerErrorOnRemovalIsNoTask(t *testing.T) {
	e, s, sys, recv, a, _ := visibilityFixture(t)
	recv.refuse.Store(500)
	setStatus(t, s, a, "disabled")
	dispatch(t, e)
	failing, err := s.ListFailingSyncEvents(sys.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountRefusedRemovals(); n != 0 || len(failing) != 0 {
		t.Fatalf("5xx became a task: %d %+v", n, failing)
	}
}

// Connector health follows stuck work, not the last attempt: a refused removal, or one
// undelivered past StuckRemovalAge, keeps it failing through an unrelated success.
func TestStuckRemovalKeepsConnectorFailing(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int32
		age  time.Duration
	}{{"refused", 422, 0}, {"overdue", 503, store.StuckRemovalAge + time.Minute}} {
		t.Run(tc.name, func(t *testing.T) {
			e, s, sys, recv, a, b := visibilityFixture(t)
			recv.refuse.Store(tc.code)
			setStatus(t, s, a, "disabled")
			dispatch(t, e)
			if connectorStatus(t, s, sys.ID) != "failing" {
				t.Fatal("refusal did not mark failing")
			}
			if tc.age != 0 {
				execRaw(t, s, `UPDATE account_sync_events SET created_at=? WHERE user_id=? AND status='pending'`, time.Now().UTC().Add(-tc.age), a.ID)
			}
			touch(t, s, b)
			busyOver(t, s)
			dispatch(t, e) // the removal is not due: only b's update is sent
			if got := outbox(t, s, sys.ID, b.ID); len(got) != 0 {
				t.Fatalf("unrelated update not delivered: %+v", got)
			}
			if got := connectorStatus(t, s, sys.ID); got != "failing" {
				t.Fatalf("connector %s after an unrelated success while a removal is stuck", got)
			}

			recv.refuse.Store(0)
			if tc.name == "refused" {
				if err := s.RetryProvisioning(sys.ID, a.ID, nil); err != nil {
					t.Fatal(err)
				}
			} else {
				elapse(t, s)
			}
			dispatch(t, e)
			if got := connectorStatus(t, s, sys.ID); got != "active" {
				t.Fatalf("connector %s after the removal was delivered", got)
			}
		})
	}
}

// A young removal that failed once does not pin the connector: the threshold is age.
func TestFreshRemovalFailureDoesNotPinConnector(t *testing.T) {
	e, s, sys, recv, a, b := visibilityFixture(t)
	recv.refuse.Store(503)
	setStatus(t, s, a, "disabled")
	dispatch(t, e)
	touch(t, s, b)
	busyOver(t, s)
	dispatch(t, e)
	if got := connectorStatus(t, s, sys.ID); got != "active" {
		t.Fatalf("connector %s", got)
	}
}

// Permanent refusals (explicit permanent statuses like 400/410/422, or 401/403/409 with
// a permanent machine-readable code such as last_admin) stop retrying on the first attempt
// for removals (disable, delete, erase) and active updates alike, alert the org admin via
// provisioning_outage, and are never revived by reconciliation. Explicit operator retry
// re-queues them, preserving user.deleted and user.erased event types, and stops again if
// the receiver still refuses.
func TestPermanentRefusalStopsRetryingAndSupportsOperatorRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int32
		body       string
		trigger    func(t *testing.T, s *store.Store, sys *store.PairedSystem, a *store.User)
		event      string
		retryEvent string
		removal    bool
	}{
		{
			name: "disable 409 last_admin",
			code: 409,
			body: `{"error":"cannot deactivate the last active admin","code":"last_admin"}`,
			trigger: func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) {
				setStatus(t, s, a, "disabled")
			},
			event:      "user.updated",
			retryEvent: "user.updated",
			removal:    true,
		},
		{
			name: "disable 409 last_admin after long message",
			code: 409,
			body: `{"detail":"` + strings.Repeat("a", 250) + `","code":"last_admin"}`,
			trigger: func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) {
				setStatus(t, s, a, "disabled")
			},
			event:      "user.updated",
			retryEvent: "user.updated",
			removal:    true,
		},
		{
			name: "disable 401 revoked_token",
			code: 401,
			body: `{"code":"revoked_token"}`,
			trigger: func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) {
				setStatus(t, s, a, "disabled")
			},
			event:      "user.updated",
			retryEvent: "user.updated",
			removal:    true,
		},
		{
			name: "disable 400 bad request",
			code: 400,
			body: "invalid SCIM User",
			trigger: func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) {
				setStatus(t, s, a, "disabled")
			},
			event:      "user.updated",
			retryEvent: "user.updated",
			removal:    true,
		},
		{
			name: "delete 422",
			code: 422,
			trigger: func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) {
				if err := s.DefaultOrg().DeleteUserAtOnceForTest(a.ID, nil); err != nil {
					t.Fatal(err)
				}
			},
			event:      "user.deleted",
			retryEvent: "user.deleted",
			removal:    true,
		},
		{
			name: "erase 410",
			code: 410,
			trigger: func(t *testing.T, s *store.Store, sys *store.PairedSystem, a *store.User) {
				if err := s.DefaultOrg().DeleteUserAtOnceForTest(a.ID, nil); err != nil {
					t.Fatal(err)
				}
				execRaw(t, s, `UPDATE account_sync_events SET event_type='user.erased' WHERE system_id=? AND user_id=? AND status='pending'`, sys.ID, a.ID)
			},
			event:      "user.erased",
			retryEvent: "user.erased",
			removal:    true,
		},
		{
			name:       "demote update 422",
			code:       422,
			trigger:    func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) { touch(t, s, a) },
			event:      "user.updated",
			retryEvent: "user.updated",
			removal:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, s, sys, recv, a, _ := visibilityFixture(t)
			recv.refuse.Store(tc.code)
			recv.refuseAll.Store(!tc.removal)
			if tc.body != "" {
				recv.body.Store(tc.body)
			}
			tc.trigger(t, s, sys, a)

			dispatch(t, e)
			for i := 0; i < 3; i++ {
				elapse(t, s)
				dispatch(t, e)
				if err := s.ReconcileProvisioning(); err != nil {
					t.Fatal(err)
				}
			}
			if got := recv.refusals.Load(); got != 1 {
				t.Fatalf("got %d refusals, want 1 (must not retry)", got)
			}
			got := outbox(t, s, sys.ID, a.ID)
			if len(got) != 1 || got[0].status != "failed" || got[0].attempts != 1 || got[0].eventType != tc.event || got[0].wait != 0 {
				t.Fatalf("outbox %+v", got)
			}
			if connectorStatus(t, s, sys.ID) != "failing" {
				t.Fatal("connector not failing")
			}
			if !outageOpen(t, s, sys.ID) {
				t.Fatal("permanent refusal did not open provisioning_outage alert")
			}
			wantTasks := 0
			if tc.removal {
				wantTasks = 1
			}
			if n, err := s.CountRefusedRemovals(); err != nil || n != wantTasks {
				t.Fatalf("refused removals = %d (want %d), err=%v", n, wantTasks, err)
			}

			// Operator retry while still refused sends one attempt and stops again.
			if err := s.RetryProvisioning(sys.ID, a.ID, nil); err != nil {
				t.Fatal(err)
			}
			dispatch(t, e)
			elapse(t, s)
			dispatch(t, e)
			if got := recv.refusals.Load(); got != 2 {
				t.Fatalf("after one operator retry while still refused: %d refusals, want 2", got)
			}

			// Fix receiver, then operator retry delivers with the exact event type and clears state.
			recv.refuse.Store(0)
			if err := s.RetryProvisioning(sys.ID, a.ID, nil); err != nil {
				t.Fatal(err)
			}
			dispatch(t, e)
			if got := outbox(t, s, sys.ID, a.ID); len(got) != 0 {
				t.Fatalf("event not delivered after operator retry: %+v", got)
			}
			if last, _ := recv.lastEvent.Load().(string); last != tc.retryEvent {
				t.Fatalf("retried event type = %q, want %q", last, tc.retryEvent)
			}
			if n, err := s.CountRefusedRemovals(); err != nil || n != 0 {
				t.Fatalf("refused removals = %d after delivery, err=%v", n, err)
			}
			if connectorStatus(t, s, sys.ID) != "active" {
				t.Fatal("connector did not return to active after delivery")
			}
			if outageOpen(t, s, sys.ID) {
				t.Fatal("outage alert still open after delivery")
			}
		})
	}
}

// Transient and unlisted 4xx statuses (408, 423 Locked, 425 Too Early, 429, bare
// 401/403, generic unlisted 4xx like 418/421, and 422 with a transient error code)
// keep retrying removals automatically, honour Retry-After, and deliver once cleared.
func TestTransientAndGeneric4xxStatusesStillRetryRemoval(t *testing.T) {
	for _, tc := range []struct {
		name           string
		code           int32
		body           string
		retryAfter     string
		retryAfterDate time.Duration
		minWait        time.Duration
	}{
		{name: "408 Request Timeout", code: 408},
		{name: "423 Locked", code: 423, body: `{"code":"resource_locked"}`, retryAfter: "180", minWait: 175 * time.Second},
		{name: "425 Too Early", code: 425, retryAfter: "120", minWait: 115 * time.Second},
		{name: "429 Retry-After seconds", code: 429, retryAfter: "600", minWait: 595 * time.Second},
		{name: "429 Retry-After HTTP-date", code: 429, retryAfterDate: 10 * time.Minute, minWait: 590 * time.Second},
		{name: "409 transient code", code: 409, body: `{"code":"concurrent_modification"}`},
		{name: "401 bare unauthorized", code: 401, body: "Invalid directory signature"},
		{name: "403 bare forbidden", code: 403, body: "blocked by proxy"},
		{name: "418 generic 4xx", code: 418, body: "generic 4xx"},
		{name: "421 generic 4xx", code: 421, body: "misdirected"},
		{name: "422 transient code overrides bare status", code: 422, body: `{"code":"temporarily_unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, s, sys, recv, a, _ := visibilityFixture(t)
			recv.refuse.Store(tc.code)
			if tc.body != "" {
				recv.body.Store(tc.body)
			}
			ra := tc.retryAfter
			if tc.retryAfterDate > 0 {
				ra = time.Now().UTC().Add(tc.retryAfterDate).Format(http.TimeFormat)
			}
			if ra != "" {
				recv.retryAfter.Store(ra)
			}
			setStatus(t, s, a, "disabled")

			before := time.Now().UTC()
			dispatch(t, e)
			if tc.minWait > 0 {
				pending, err := s.GetPendingSyncEvents(10)
				if err != nil || len(pending) != 1 || pending[0].Status != "pending" || pending[0].NextAttempt == nil {
					t.Fatalf("HTTP %d did not stay pending with next_attempt_at: %+v %v", tc.code, pending, err)
				}
				if pending[0].NextAttempt.Before(before.Add(tc.minWait)) {
					t.Fatalf("HTTP %d ignored Retry-After %q: next=%s before+%s=%s", tc.code, ra, pending[0].NextAttempt, tc.minWait, before.Add(tc.minWait))
				}
			}

			elapse(t, s)
			dispatch(t, e)
			if got := recv.refusals.Load(); got != 2 {
				t.Fatalf("HTTP %d stopped retrying: %d hits, want 2", tc.code, got)
			}
			if n, err := s.CountRefusedRemovals(); err != nil || n != 0 {
				t.Fatalf("HTTP %d created a refused removal task: %d %v", tc.code, n, err)
			}
			recv.refuse.Store(0)
			elapse(t, s)
			dispatch(t, e)
			if got := outbox(t, s, sys.ID, a.ID); len(got) != 0 {
				t.Fatalf("removal not delivered once %d cleared: %+v", tc.code, got)
			}
		})
	}
}

// Retrying a refused active user.updated must keep sending user.updated (never forcing
// user.created). A suite webhook 409 Conflict (prose or coded) must
// never count as delivery of an update or clear the outage alert until the update itself
// is actually accepted and applied.
func TestRetryRefusedActiveUpdateDoesNotClearAlertOnCreateConflict(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()

	mu := struct {
		events      []string
		exists      map[string]bool
		displayName map[string]string
		roles       map[string][]string
		updateCode  int
		updateBody  string
	}{
		exists:      map[string]bool{},
		displayName: map[string]string{},
		roles:       map[string][]string{},
	}
	guard := make(chan struct{}, 1)
	withLock := func(fn func()) {
		guard <- struct{}{}
		defer func() { <-guard }()
		fn()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evType := r.Header.Get("X-KySignOn-Event-Type")
		var body SCIMUserResource
		_ = json.NewDecoder(r.Body).Decode(&body)
		var status int
		var respBody string
		withLock(func() {
			mu.events = append(mu.events, evType)
			roleValues := make([]string, 0, len(body.Roles))
			for _, role := range body.Roles {
				roleValues = append(roleValues, role.Value)
			}
			switch evType {
			case "user.created":
				if mu.exists[body.ID] {
					// Real suite webhook behavior: duplicate create conflicts without applying updates.
					status = http.StatusConflict
					respBody = `{"error":"user already exists"}`
					return
				}
				mu.exists[body.ID] = true
				mu.displayName[body.ID] = body.DisplayName
				mu.roles[body.ID] = roleValues
				status = http.StatusCreated
			case "user.updated":
				if mu.updateCode != 0 {
					status = mu.updateCode
					respBody = mu.updateBody
					return
				}
				mu.displayName[body.ID] = body.DisplayName
				mu.roles[body.ID] = roleValues
				status = http.StatusOK
			default:
				status = http.StatusOK
			}
		})
		w.WriteHeader(status)
		if respBody != "" {
			_, _ = w.Write([]byte(respBody))
		}
	}))
	defer srv.Close()

	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "KyPost", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	appID := appRecordFor(t, s, sys.ID).ID
	adminRole, err := s.CreateAppRole(appID, "admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	a := member(t, s)
	if err := s.DefaultOrg().SetAppAssignment(appID, "users", a.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, adminRole.ID, "users", a.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if connectorStatus(t, s, sys.ID) != "active" {
		t.Fatal("initial provisioning did not leave connector active")
	}

	// Refuse the demotion update with 422 (e.g. last active admin in KyPost).
	withLock(func() {
		mu.updateCode = http.StatusUnprocessableEntity
		mu.updateBody = `{"code":"last_admin","error":"cannot demote last active admin"}`
	})
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, adminRole.ID, "users", a.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().EditUser(a.ID, nil, func(next *store.User) (bool, error) {
		next.DisplayName = "Demoted Admin"
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if got := outbox(t, s, sys.ID, a.ID); len(got) != 1 || got[0].eventType != "user.updated" || got[0].status != "failed" {
		t.Fatalf("refused active update outbox = %+v, want 1 failed user.updated", got)
	}
	if !outageOpen(t, s, sys.ID) {
		t.Fatal("refused active update did not raise provisioning_outage alert")
	}

	// Retry #1: receiver answers 409 in prose, as KyMessage-Server does for a username
	// conflict. Must send user.updated, stop retrying, never count as delivered, and keep
	// the outage alert raised.
	withLock(func() {
		mu.updateCode = http.StatusConflict
		mu.updateBody = `{"error":"directory username is held by another KyMessages account"}`
	})
	if err := s.RetryProvisioning(sys.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	withLock(func() {
		if last := mu.events[len(mu.events)-1]; last != "user.updated" {
			t.Fatalf("retry #1 sent %q, want user.updated", last)
		}
		if len(mu.roles[a.ID]) != 1 || mu.roles[a.ID][0] != "admin" || mu.displayName[a.ID] == "Demoted Admin" {
			t.Fatalf("receiver state changed unexpectedly on 409: roles=%v name=%q", mu.roles[a.ID], mu.displayName[a.ID])
		}
	})
	if got := outbox(t, s, sys.ID, a.ID); len(got) != 1 || got[0].eventType != "user.updated" || got[0].status != "failed" {
		t.Fatalf("prose 409 on retried user.updated outbox = %+v, want 1 failed user.updated", got)
	}
	if connectorStatus(t, s, sys.ID) != "failing" {
		t.Fatal("prose 409 on retried update cleared connector failing status")
	}
	if !outageOpen(t, s, sys.ID) {
		t.Fatal("prose 409 on retried update cleared provisioning_outage alert")
	}

	// Retry #2: receiver returns 409 with permanent refusal code. Stops retrying, stays failed,
	// and keeps the outage alert raised.
	withLock(func() {
		mu.updateCode = http.StatusConflict
		mu.updateBody = `{"code":"last_admin","error":"cannot demote last active admin"}`
	})
	elapse(t, s)
	dispatch(t, e)
	if got := outbox(t, s, sys.ID, a.ID); len(got) != 1 || got[0].eventType != "user.updated" || got[0].status != "failed" {
		t.Fatalf("permanent 409 on retried user.updated outbox = %+v, want 1 failed user.updated", got)
	}
	if !outageOpen(t, s, sys.ID) {
		t.Fatal("permanent 409 on retried update cleared provisioning_outage alert")
	}

	// A full resync after the refused demotion must also send user.updated (never a
	// user.created the receiver answers 409), and the 409 must leave it undelivered.
	elapse(t, s)
	if _, err := s.ResyncSystem(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	withLock(func() {
		if last := mu.events[len(mu.events)-1]; last != "user.updated" {
			t.Fatalf("resync sent %q, want user.updated", last)
		}
	})
	if got := outbox(t, s, sys.ID, a.ID); len(got) != 1 || got[0].eventType != "user.updated" || got[0].status != "failed" {
		t.Fatalf("resync after refused demotion outbox = %+v, want 1 failed user.updated", got)
	}
	if !outageOpen(t, s, sys.ID) {
		t.Fatal("resync 409 cleared provisioning_outage alert")
	}

	// Once the receiver accepts user.updated (still returning 409 to duplicate user.created),
	// operator retry delivers user.updated, applies the demotion and profile edit, and only
	// then clears the connector and alert.
	withLock(func() {
		mu.updateCode = 0
		mu.updateBody = ""
	})
	if err := s.RetryProvisioning(sys.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	withLock(func() {
		if last := mu.events[len(mu.events)-1]; last != "user.updated" {
			t.Fatalf("final retry sent %q, want user.updated", last)
		}
		if len(mu.roles[a.ID]) != 0 || mu.displayName[a.ID] != "Demoted Admin" {
			t.Fatalf("final retry did not apply demotion/profile update: roles=%v name=%q", mu.roles[a.ID], mu.displayName[a.ID])
		}
	})
	if got := outbox(t, s, sys.ID, a.ID); len(got) != 0 {
		t.Fatalf("outbox not drained after update applied: %+v", got)
	}
	if connectorStatus(t, s, sys.ID) != "active" {
		t.Fatal("connector did not return to active after update applied")
	}
	if outageOpen(t, s, sys.ID) {
		t.Fatal("provisioning_outage alert stayed open after update applied")
	}
}

// A 409 on user.created is never proof of delivery: receivers use it for a username or org
// conflict they did not apply, so the create stays undelivered and the connector failing.
func TestCreateConflictIsNotDelivery(t *testing.T) {
	e, s, sys, recv, _, _ := visibilityFixture(t)
	recv.refuse.Store(http.StatusConflict)
	recv.refuseAll.Store(true)
	recv.body.Store(`{"error":"directory user org_id does not match existing KyMessages account"}`)
	c := &store.User{ID: uuid.NewString(), Username: "casey", DisplayName: "Casey", Email: "casey@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(c); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", c.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if got := outbox(t, s, sys.ID, c.ID); len(got) != 1 || got[0].eventType != "user.created" || got[0].status != "failed" {
		t.Fatalf("create 409 outbox = %+v, want 1 failed user.created", got)
	}
	if connectorStatus(t, s, sys.ID) != "failing" || !outageOpen(t, s, sys.ID) {
		t.Fatal("create 409 was treated as delivered")
	}
}

// lostAckReceiver holds every user already: a create gets 409 (no Idempotency-Key support),
// an update gets updateCode.
type lostAckReceiver struct {
	updateCode int32
	events     atomic.Value // []string
	mu         chan struct{}
}

func (f *lostAckReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ev := r.Header.Get("X-KySignOn-Event-Type")
	f.mu <- struct{}{}
	got, _ := f.events.Load().([]string)
	f.events.Store(append(got, ev))
	<-f.mu
	if ev == "user.created" {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"user already exists"}`))
		return
	}
	w.WriteHeader(int(atomic.LoadInt32(&f.updateCode)))
}

func lostAckCreate(t *testing.T, updateCode int32) (*Engine, *store.Store, *store.PairedSystem, *store.User, *lostAckReceiver) {
	t.Helper()
	e, s, _, cleanup := setupTestSyncEngine(t)
	t.Cleanup(cleanup)
	recv := &lostAckReceiver{updateCode: updateCode, mu: make(chan struct{}, 1)}
	srv := httptest.NewServer(recv)
	t.Cleanup(srv.Close)
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "KyMessages", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &store.User{ID: uuid.NewString(), Username: "casey", DisplayName: "Casey", Email: "casey@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(c); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", c.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	return e, s, sys, c, recv
}

// A create whose first answer was lost is refused as a duplicate (409), but the receiver
// applies the same user as an update, so it holds the user: delivered, no alert.
func TestLostAckCreateDeliversViaUpdate(t *testing.T) {
	_, s, sys, c, recv := lostAckCreate(t, http.StatusOK)
	if got, _ := recv.events.Load().([]string); len(got) != 2 || got[0] != "user.created" || got[1] != "user.updated" {
		t.Fatalf("events = %v, want create then update", got)
	}
	if got := outbox(t, s, sys.ID, c.ID); len(got) != 0 {
		t.Fatalf("lost-ack create not delivered: %+v", got)
	}
	if connectorStatus(t, s, sys.ID) != "active" || outageOpen(t, s, sys.ID) {
		t.Fatal("lost-ack create left the connector failing or the alert open")
	}
}

// A real conflict (the username belongs to another account): the update finds no such
// user, so the create stays failed with the alert raised.
func TestRealCreateConflictStaysFailedWhenUpdateIsNotFound(t *testing.T) {
	_, s, sys, c, recv := lostAckCreate(t, http.StatusNotFound)
	if got, _ := recv.events.Load().([]string); len(got) != 2 || got[1] != "user.updated" {
		t.Fatalf("events = %v, want create then update", got)
	}
	if got := outbox(t, s, sys.ID, c.ID); len(got) != 1 || got[0].eventType != "user.created" || got[0].status != "failed" {
		t.Fatalf("real conflict outbox = %+v, want 1 failed user.created", got)
	}
	if connectorStatus(t, s, sys.ID) != "failing" || !outageOpen(t, s, sys.ID) {
		t.Fatal("real conflict was treated as delivered")
	}
}

// scriptedReceiver answers each event type as scripted (default 200) and records the events.
type scriptedReceiver struct {
	guard   chan struct{}
	answers map[string]scriptedAnswer
	events  []string
}

type scriptedAnswer struct {
	code       int
	body       string
	retryAfter string
}

func (f *scriptedReceiver) set(answers map[string]scriptedAnswer) {
	f.guard <- struct{}{}
	defer func() { <-f.guard }()
	f.answers, f.events = answers, nil
}

func (f *scriptedReceiver) seen() []string {
	f.guard <- struct{}{}
	defer func() { <-f.guard }()
	return slices.Clone(f.events)
}

func (f *scriptedReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ev := r.Header.Get("X-KySignOn-Event-Type")
	f.guard <- struct{}{}
	f.events = append(f.events, ev)
	a := f.answers[ev]
	<-f.guard
	if a.retryAfter != "" {
		w.Header().Set("Retry-After", a.retryAfter)
	}
	if a.code == 0 {
		a.code = http.StatusOK
	}
	w.WriteHeader(a.code)
	_, _ = w.Write([]byte(a.body))
}

// scriptedSystem is a suite connector over a scriptedReceiver, holding one member user.
func scriptedSystem(t *testing.T) (*Engine, *store.Store, *store.PairedSystem, *scriptedReceiver, *store.User) {
	t.Helper()
	e, s, _, cleanup := setupTestSyncEngine(t)
	t.Cleanup(cleanup)
	recv := &scriptedReceiver{guard: make(chan struct{}, 1)}
	srv := httptest.NewServer(recv)
	t.Cleanup(srv.Close)
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "KyMessages", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e, s, sys, recv, member(t, s)
}

func assignMember(t *testing.T, s *store.Store, sys *store.PairedSystem, u *store.User) {
	t.Helper()
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
}

// resyncAfter delivers the user, then scripts the receiver and dispatches a resync.
func resyncAfter(t *testing.T, answers map[string]scriptedAnswer) (*store.Store, *store.PairedSystem, *store.User, *scriptedReceiver) {
	t.Helper()
	e, s, sys, recv, u := scriptedSystem(t)
	assignMember(t, s, sys, u)
	dispatch(t, e)
	recv.set(answers)
	if _, err := s.ResyncSystem(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	return s, sys, u, recv
}

// createRefused queues a create the receiver refuses with 409, then dispatches it.
func createRefused(t *testing.T, answers map[string]scriptedAnswer) (*store.Store, *store.PairedSystem, *store.User, *scriptedReceiver) {
	t.Helper()
	e, s, sys, recv, u := scriptedSystem(t)
	recv.set(answers)
	assignMember(t, s, sys, u)
	dispatch(t, e)
	return s, sys, u, recv
}

var conflict = scriptedAnswer{code: http.StatusConflict, body: `{"error":"user already exists"}`}

// A receiver that lost an already-provisioned account answers the resync update with 404;
// the same user is then delivered as a create, and only that create's 201 counts.
func TestResyncRecreatesLostAccount(t *testing.T) {
	s, sys, u, recv := resyncAfter(t, map[string]scriptedAnswer{"user.updated": {code: http.StatusNotFound}, "user.created": {code: http.StatusCreated}})
	if got := recv.seen(); !slices.Equal(got, []string{"user.updated", "user.created"}) {
		t.Fatalf("events = %v, want update then create", got)
	}
	if got := outbox(t, s, sys.ID, u.ID); len(got) != 0 {
		t.Fatalf("lost account not recreated: %+v", got)
	}
	if connectorStatus(t, s, sys.ID) != "active" || outageOpen(t, s, sys.ID) {
		t.Fatal("recreated account left the connector failing or the alert open")
	}
}

// A 409 on the fallback create is not delivery, and the fallback is never chained.
func TestLostAccountCreateConflictIsNotDelivery(t *testing.T) {
	s, sys, u, recv := resyncAfter(t, map[string]scriptedAnswer{"user.updated": {code: http.StatusNotFound}, "user.created": conflict})
	if got := recv.seen(); !slices.Equal(got, []string{"user.updated", "user.created"}) {
		t.Fatalf("events = %v, want exactly update then create", got)
	}
	if got := outbox(t, s, sys.ID, u.ID); len(got) != 1 || got[0].eventType != "user.updated" || got[0].status != "failed" {
		t.Fatalf("outbox = %+v, want 1 failed user.updated", got)
	}
	if connectorStatus(t, s, sys.ID) != "failing" || !outageOpen(t, s, sys.ID) {
		t.Fatal("fallback create 409 was treated as delivered")
	}
}

// The fallback's own answer classifies the delivery, whichever way the fallback runs.
func TestFallbackAnswerClassifiesDelivery(t *testing.T) {
	revoked := scriptedAnswer{code: http.StatusUnauthorized, body: `{"code":"revoked_token"}`}
	limited := scriptedAnswer{code: http.StatusTooManyRequests, retryAfter: "600"}
	for _, tc := range []struct {
		name    string
		run     func(*testing.T, map[string]scriptedAnswer) (*store.Store, *store.PairedSystem, *store.User, *scriptedReceiver)
		first   string
		fall    string
		answer  scriptedAnswer
		failed  bool
		minWait time.Duration
	}{
		{"update then create 401 revoked_token", resyncAfter, "user.updated", "user.created", revoked, true, 0},
		{"create then update 401 revoked_token", createRefused, "user.created", "user.updated", revoked, true, 0},
		{"update then create 429 Retry-After", resyncAfter, "user.updated", "user.created", limited, false, 595 * time.Second},
		{"create then update 429 Retry-After", createRefused, "user.created", "user.updated", limited, false, 595 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			firstAnswer := scriptedAnswer{code: http.StatusNotFound}
			if tc.first == "user.created" {
				firstAnswer = conflict
			}
			s, sys, u, recv := tc.run(t, map[string]scriptedAnswer{tc.first: firstAnswer, tc.fall: tc.answer})
			if got := recv.seen(); !slices.Equal(got, []string{tc.first, tc.fall}) {
				t.Fatalf("events = %v, want %s then %s", got, tc.first, tc.fall)
			}
			got := outbox(t, s, sys.ID, u.ID)
			if len(got) != 1 || got[0].eventType != tc.first {
				t.Fatalf("outbox = %+v, want 1 undelivered %s", got, tc.first)
			}
			if tc.failed != (got[0].status == "failed") {
				t.Fatalf("status = %s, want failed=%v", got[0].status, tc.failed)
			}
			if got[0].wait < tc.minWait {
				t.Fatalf("wait = %v, want at least %v", got[0].wait, tc.minWait)
			}
		})
	}
}

// A fallback that gets no answer must not inherit the first request's status, or a
// dropped connection would read as the receiver's permanent refusal.
func TestTransportErrorClearsLastStatus(t *testing.T) {
	tr := &deliveryTransport{base: failingTransport{}}
	tr.status.Store(http.StatusNotFound)
	req, err := http.NewRequest(http.MethodPost, "http://receiver.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("transport error expected")
	}
	if got := tr.status.Load(); got != 0 {
		t.Fatalf("status after a transport error = %d, want 0", got)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}
