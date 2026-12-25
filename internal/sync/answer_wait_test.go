package sync

import (
	"context"
	"net/http"
	"net/http/httptest"
	stdsync "sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// heldEvent is a connector with one update that is claimed, and a transaction of somebody else
// that nothing can write the event beside.
func heldEvent(t *testing.T, handler http.HandlerFunc) (e *Engine, s *store.Store, events []store.AccountSyncEvent, lock func(q string) (release func())) {
	t.Helper()
	e, s, u, cleanup := setupTestSyncEngine(t)
	t.Cleanup(cleanup)
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "app", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if events, err = s.ClaimDueSyncEvents(50, deliveryLease); err != nil || len(events) != 1 {
		t.Fatalf("claimed %d: %v", len(events), err)
	}
	raw, err := store.OpenRawForTest(syncTestDBs[s])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	return e, s, events, func(q string) func() {
		tx, err := raw.Begin()
		if err == nil {
			_, err = tx.Exec(q)
		}
		if err != nil {
			t.Error(err)
		}
		return func() { _ = tx.Rollback() }
	}
}

const writeEvents = `UPDATE account_sync_events SET updated_at=updated_at`

// An answer waits for a busy database longer than one try takes (5 s), but not past the attempt's
// time, and not while the server stops.
func TestAnAnswerWaitsForABusyDatabase(t *testing.T) {
	var cases stdsync.WaitGroup // all at once: each takes as long as the database's own limit
	for _, c := range []struct {
		name     string
		began    time.Duration // ago
		stopping bool
		written  bool
	}{
		{name: "waits", written: true},
		{name: "the attempt's time is up", began: deliveryLease - finishLockLimit},
		{name: "the server stops meanwhile", stopping: true},
	} {
		e, s, events, lock := heldEvent(t, func(http.ResponseWriter, *http.Request) {})
		if ok, err := s.BeginSyncDelivery(events[0], deliveryLease); err != nil || !ok {
			t.Fatal(ok, err)
		}
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		release := lock(writeEvents)
		defer release()
		if c.stopping {
			stop()
		}
		cases.Go(func() {
			started, done := time.Now(), make(chan error, 1)
			go func() {
				done <- e.finish(ctx, started.Add(-c.began), events[0], "delivered", "", 1, nil, store.DeliveryAnswer{HTTPStatus: 200})
			}()
			select {
			case err := <-done:
				if c.written || !store.IsUnavailable(err) {
					t.Errorf("%s: gave up after %v: %v", c.name, time.Since(started), err)
				}
			case <-time.After(9 * time.Second):
				release()
				if err := <-done; err != nil || !c.written {
					t.Errorf("%s: still waited after 9 s, then %v", c.name, err)
				}
			}
		})
	}
	cases.Wait()
}

// A conflict is answered while nobody can read the outbox. The answer is written all the same, and
// the update is tried again.
func TestPostgresAConflictIsRecordedBesideABusyDatabase(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("PostgreSQL only: on SQLite a writer does not hold up a read")
	}
	var lock func(string) func()
	var once stdsync.Once // a create that conflicts is sent again as an update
	e, s, events, l := heldEvent(t, func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() {
			release := lock(`LOCK TABLE account_sync_events IN ACCESS EXCLUSIVE MODE`)
			time.AfterFunc(7*time.Second, release) // past the 5 s limit of one statement
		})
		w.WriteHeader(http.StatusConflict)
	})
	lock = l
	if err := e.dispatchSystem(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	if attempts, err := s.ListSyncDeliveryAttempts(events[0].SystemID); err != nil || len(attempts) != 0 {
		t.Errorf("held %+v %v", attempts, err)
	}
	failing, err := s.SyncBacklog(events[0].SystemID)
	if err != nil || failing.Pending != 1 || failing.Failed != 0 {
		t.Errorf("backlog %+v %v, want the update to wait for its next attempt", failing, err)
	}
}

// A connector put on hold after the claim gets nothing.
func TestAHoldAfterTheClaimStopsTheDelivery(t *testing.T) {
	sent := 0
	e, s, events, _ := heldEvent(t, func(http.ResponseWriter, *http.Request) { sent++ })
	execRaw(t, s, `UPDATE paired_systems SET provisioning_hold=TRUE`)
	if err := e.dispatchSystem(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	if attempts, err := s.ListSyncDeliveryAttempts(events[0].SystemID); err != nil || len(attempts) != 0 || sent != 0 {
		t.Errorf("sent %d, held %+v %v", sent, attempts, err)
	}
	execRaw(t, s, `UPDATE paired_systems SET provisioning_hold=FALSE`)
	dispatch(t, e)
	if sent != 1 {
		t.Errorf("sent %d after the hold, want 1", sent)
	}
}
