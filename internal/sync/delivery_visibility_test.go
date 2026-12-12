package sync

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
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
	refuse    atomic.Int32
	refuseAll atomic.Bool
	refusals  atomic.Int32
	lastEvent atomic.Value
}

const refusalBody = "cannot deactivate the last active admin\x00\n"

func (f *refusingReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.lastEvent.Store(r.Header.Get("X-KySignOn-Event-Type"))
	var body SCIMUserResource
	_ = json.NewDecoder(r.Body).Decode(&body)
	if code := int(f.refuse.Load()); code != 0 && (!body.Active || f.refuseAll.Load()) {
		f.refusals.Add(1)
		w.WriteHeader(code)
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
	dispatch(t, e)
	if got := connectorStatus(t, s, sys.ID); got != "active" {
		t.Fatalf("connector %s", got)
	}
}

// Permanent 4xx refusals (409, 422, etc.) stop retrying on the first attempt for
// removals (disable, delete, erase) and active updates alike, and are never revived by
// reconciliation. Explicit operator retry re-queues them, preserving user.deleted and
// user.erased event types, and stops again if the receiver still refuses.
func TestPermanentRefusalStopsRetryingAndSupportsOperatorRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int32
		trigger    func(t *testing.T, s *store.Store, sys *store.PairedSystem, a *store.User)
		event      string
		retryEvent string
		removal    bool
	}{
		{
			name:       "disable 409",
			code:       409,
			trigger:    func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) { setStatus(t, s, a, "disabled") },
			event:      "user.updated",
			retryEvent: "user.updated",
			removal:    true,
		},
		{
			name: "delete 422",
			code: 422,
			trigger: func(t *testing.T, s *store.Store, _ *store.PairedSystem, a *store.User) {
				if err := s.DefaultOrg().DeleteUserWithSyncEvents(a.ID, nil); err != nil {
					t.Fatal(err)
				}
			},
			event:      "user.deleted",
			retryEvent: "user.deleted",
			removal:    true,
		},
		{
			name: "erase 422",
			code: 422,
			trigger: func(t *testing.T, s *store.Store, sys *store.PairedSystem, a *store.User) {
				if err := s.DefaultOrg().DeleteUserWithSyncEvents(a.ID, nil); err != nil {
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
			retryEvent: "user.created",
			removal:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, s, sys, recv, a, _ := visibilityFixture(t)
			recv.refuse.Store(tc.code)
			recv.refuseAll.Store(!tc.removal)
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
		})
	}
}

// 408 and 429 are transient, not permanent refusals: removals keep retrying automatically.
func TestTransient4xxStatusesStillRetryRemoval(t *testing.T) {
	for _, code := range []int32{408, 429} {
		t.Run(http.StatusText(int(code)), func(t *testing.T) {
			e, s, sys, recv, a, _ := visibilityFixture(t)
			recv.refuse.Store(code)
			setStatus(t, s, a, "disabled")
			dispatch(t, e)
			elapse(t, s)
			dispatch(t, e)
			if got := recv.refusals.Load(); got != 2 {
				t.Fatalf("HTTP %d stopped retrying: %d hits, want 2", code, got)
			}
			if n, err := s.CountRefusedRemovals(); err != nil || n != 0 {
				t.Fatalf("HTTP %d created a refused removal task: %d %v", code, n, err)
			}
			recv.refuse.Store(0)
			elapse(t, s)
			dispatch(t, e)
			if got := outbox(t, s, sys.ID, a.ID); len(got) != 0 {
				t.Fatalf("removal not delivered once %d cleared: %+v", code, got)
			}
		})
	}
}
