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
type refusingReceiver struct{ refuse atomic.Int32 }

const refusalBody = "cannot deactivate the last active admin\x00\n"

func (f *refusingReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body SCIMUserResource
	_ = json.NewDecoder(r.Body).Decode(&body)
	if code := int(f.refuse.Load()); code != 0 && !body.Active {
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

// A refused removal keeps the receiver's status and a bounded, printable body, becomes
// an operator task, is counted for the metric and logs a line the fleet can alert on.
func TestRefusedRemovalIsRecordedAndBecomesATask(t *testing.T) {
	e, s, sys, recv, a, _ := visibilityFixture(t)
	recv.refuse.Store(422)
	setStatus(t, s, a, "disabled")
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	start := time.Now().UTC().Add(-time.Second)
	dispatch(t, e)
	elapse(t, s)
	dispatch(t, e)
	log.SetOutput(os.Stderr)

	failing, err := s.ListFailingSyncEvents(sys.ID)
	if err != nil || len(failing) != 1 {
		t.Fatal(failing, err)
	}
	f := failing[0]
	if f.HTTPStatus != 422 || f.LastError != "receiver answered HTTP 422" || f.RefusedAt == nil || f.Attempts != 2 {
		t.Fatalf("answer not recorded: %+v", f)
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
	// First seen is the first refusal, not the latest retry.
	if !task.FirstSeenAt.Equal(*f.RefusedAt) || task.FirstSeenAt.Before(start) || !task.LastAttemptAt.After(task.FirstSeenAt) {
		t.Fatalf("first seen %s, last attempt %s", task.FirstSeenAt, task.LastAttemptAt)
	}
	if n, err := s.CountRefusedRemovals(); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	line := logs.String()
	if strings.Count(line, `"event":"directory_removal_refused"`) != 2 || !strings.Contains(line, `"http_status":422`) || !strings.Contains(line, sys.ID) {
		t.Fatalf("log line missing: %s", line)
	}
	if strings.Contains(line, "last active admin") || strings.Contains(line, a.Username) {
		t.Fatalf("log carries remote text or a name: %s", line)
	}

	// Delivered: the task goes.
	recv.refuse.Store(0)
	elapse(t, s)
	dispatch(t, e)
	if n, err := s.CountRefusedRemovals(); err != nil || n != 0 {
		t.Fatal("task outlived delivery", n, err)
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
			elapse(t, s)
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
