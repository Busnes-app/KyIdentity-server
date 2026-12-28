package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	stdsync "sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// nameApp is an app that gives each username to one account, as the suite's apps do, and refuses
// it to a second one until the first is deleted.
type nameApp struct {
	mu        stdsync.Mutex
	holder    map[string]string // username -> account
	conflicts int
	order     []string
	// deletion, if set, answers a deletion instead of applying it.
	deletion func(w http.ResponseWriter) bool
	slow     time.Duration
	// silent, if set, leaves a deletion without an answer until it is closed.
	silent chan struct{}
}

func (a *nameApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID, UserName string
		Active       bool
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	deletion := r.Header.Get(syncauth.HeaderEventType) == "user.deleted"
	if deletion {
		time.Sleep(a.slow)
		if a.silent != nil {
			<-a.silent
			return
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.order = append(a.order, r.Header.Get(syncauth.HeaderEventType))
	if deletion {
		if a.deletion != nil && a.deletion(w) {
			return
		}
		for name, id := range a.holder {
			if id == body.ID {
				delete(a.holder, name)
			}
		}
		return
	}
	if held := a.holder[body.UserName]; body.Active && held != "" && held != body.ID {
		a.conflicts++
		http.Error(w, "username is taken", http.StatusConflict)
		return
	}
	if body.Active {
		a.holder[body.UserName] = body.ID
	}
}

func (a *nameApp) holds(name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.holder[name]
}

// restoredNameApp is an app restored from an older backup: it still holds a deleted account under
// each name that somebody new has now, whom it doesn't know.
func restoredNameApp(t *testing.T, names int) (e *Engine, s *store.Store, sys *store.PairedSystem, app *nameApp, former, holders map[string]string) {
	t.Helper()
	e, s, _, cleanup := setupTestSyncEngine(t)
	t.Cleanup(cleanup)
	app = &nameApp{holder: map[string]string{}}
	srv := httptest.NewTLSServer(app)
	t.Cleanup(srv.Close)
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "app", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	record := appRecordFor(t, s, sys.ID).ID
	person := func(name string) string {
		t.Helper()
		id := uuid.NewString()
		if err := s.DefaultOrg().CreateUser(&store.User{ID: id, Username: name, DisplayName: name, Email: name + "@example.com", PasswordHash: "x", Role: "user", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DefaultOrg().SetAppAssignment(record, "users", id, true, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}
	backup, former, holders := map[string]string{}, map[string]string{}, map[string]string{}
	for i := range names {
		name := fmt.Sprintf("name%d", i)
		backup[name] = person(name)
	}
	settle(t, s, sys.ID, e)
	for _, id := range backup {
		if err := s.DefaultOrg().DeleteUserAtOnceForTest(id, nil); err != nil {
			t.Fatal(err)
		}
	}
	settle(t, s, sys.ID, e)
	for name := range backup {
		former[name], holders[name] = backup[name], person(name)
	}
	settle(t, s, sys.ID, e)
	app.mu.Lock()
	app.holder, app.order, app.conflicts = backup, nil, 0
	app.mu.Unlock()
	return e, s, sys, app, former, holders
}

// A name that stays taken is a refusal in the end, as for any other conflict.
func TestANameThatStaysTakenIsRefusedInTheEnd(t *testing.T) {
	e, s, sys, app, _, holders := restoredNameApp(t, 1)
	app.deletion = func(w http.ResponseWriter) bool { w.WriteHeader(http.StatusUnprocessableEntity); return true }
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e) // the removal
	for i := range store.SyncAttemptBudget {
		dispatch(t, e)
		elapse(t, s)
		failing, err := s.ListFailingSyncEvents(sys.ID)
		if err != nil {
			t.Fatal(err)
		}
		refused := slices.ContainsFunc(failing, func(ev store.FailingSyncEvent) bool {
			return ev.UserID == holders["name0"] && ev.Status == "failed" && ev.RefusedAt != nil && ev.HTTPStatus == http.StatusConflict
		})
		if last := i == store.SyncAttemptBudget-1; refused != last {
			t.Fatalf("attempt %d: refused %v: %+v", i+1, refused, failing)
		}
	}
	if app.conflicts != store.SyncAttemptBudget {
		t.Errorf("%d attempts, want %d", app.conflicts, store.SyncAttemptBudget)
	}
}

// An app that never answers the first deletion costs the others the time of that one request.
func TestAnUnansweredRemovalHoldsOthersForOneRequest(t *testing.T) {
	e, s, sys, app, _, _ := restoredNameApp(t, 1)
	app.silent = make(chan struct{})
	t.Cleanup(func() { close(app.silent) }) // before the server closes
	e.httpClient.Timeout = 2 * time.Second
	newcomer := func(name string) string {
		t.Helper()
		u := &store.User{ID: uuid.NewString(), Username: name, DisplayName: name, Email: name + "@example.com", PasswordHash: "x", Role: "user", Status: "active"}
		if err := s.DefaultOrg().CreateUser(u); err != nil {
			t.Fatal(err)
		}
		if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	second := newcomer("second")
	dispatch(t, e) // the deletion, until its time is up
	if len(app.order) != 0 {
		t.Fatalf("sent beside the deletion: %v", app.order)
	}
	dispatch(t, e)
	if app.holds("second") != second {
		t.Fatal("somebody new still waits after the deletion's time was up")
	}
}

// settle dispatches from every engine at once until nothing waits.
func settle(t *testing.T, s *store.Store, system string, engines ...*Engine) {
	t.Helper()
	for range 200 {
		var wg stdsync.WaitGroup
		for _, e := range engines {
			wg.Go(func() {
				if err := e.DispatchPendingEvents(context.Background()); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if b, err := s.SyncBacklog(system); err != nil {
			t.Fatal(err)
		} else if b.Pending == 0 {
			return
		}
	}
	t.Fatal("updates still wait")
}

// An app restored from an older backup holds names of deleted people that others have now. One
// resync is enough: it hears of the deletions first, also when several servers deliver.
func TestResyncFreesNamesBeforeItGivesThem(t *testing.T) {
	for _, servers := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("%d servers", servers), func(t *testing.T) {
			e, s, sys, app, _, holders := restoredNameApp(t, 60) // more than one claim takes
			app.slow = 2 * time.Millisecond
			engines := []*Engine{e}
			for len(engines) < servers {
				other := *e
				engines = append(engines, &other)
			}
			if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
				t.Fatal(err)
			}
			settle(t, s, sys.ID, engines...)
			if app.conflicts != 0 {
				t.Errorf("%d updates met a name that was still taken", app.conflicts)
			}
			for name, id := range holders {
				if app.holds(name) != id {
					t.Errorf("%s belongs to somebody else at the app", name)
				}
			}
			if b, err := s.SyncBacklog(sys.ID); err != nil || b.Failed != 0 {
				t.Errorf("%+v, %v", b, err)
			}
		})
	}
}

// Everybody else waits for a removal's first answer, not for its success: an app that is down for
// deletions, or refuses one, still gets its other people.
func TestUpdatesWaitOnlyForTheFirstAnswerToARemoval(t *testing.T) {
	for name, answer := range map[string]func(w http.ResponseWriter){
		"busy":    func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) },
		"refuses": func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnprocessableEntity) },
		"hangs up": func(w http.ResponseWriter) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, s, sys, app, former, holders := restoredNameApp(t, 1)
			app.deletion = func(w http.ResponseWriter) bool { answer(w); return true }
			other := &store.User{ID: uuid.NewString(), Username: "other", DisplayName: "Other", Email: "other@example.com", PasswordHash: "x", Role: "user", Status: "active"}
			if err := s.DefaultOrg().CreateUser(other); err != nil {
				t.Fatal(err)
			}
			if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", other.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
				t.Fatal(err)
			}
			dispatch(t, e)
			if !slices.Equal(app.order, []string{"user.deleted"}) {
				t.Fatalf("first round: %v, want the deletion alone", app.order)
			}
			busyOver(t, s)
			dispatch(t, e)
			if app.holds("other") != other.ID {
				t.Error("somebody whose name was free still waits")
			}
			// The one whose name is still taken is tried again after the removal has gone through.
			if app.conflicts != 1 {
				t.Fatalf("%d conflicts, want one", app.conflicts)
			}
			if b, err := s.SyncBacklog(sys.ID); err != nil || b.Pending == 0 {
				t.Fatalf("the update was given up at once: %+v, %v", b, err)
			}
			app.mu.Lock()
			app.deletion = nil
			app.mu.Unlock()
			if name == "refuses" {
				if err := s.RetryProvisioning(sys.ID, former["name0"], nil); err != nil {
					t.Fatal(err)
				}
			}
			for range 3 {
				elapse(t, s)
				dispatch(t, e)
			}
			if got := app.holds("name0"); got != holders["name0"] {
				t.Errorf("name0 belongs to %s, want its new holder", got)
			}
		})
	}
}
