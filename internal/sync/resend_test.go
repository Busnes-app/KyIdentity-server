package sync

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An app that applies by version gets an unanswered update again without an operator, and what
// comes after it. The lost answer may hide that the update was applied: the repeat has the same
// event ID and content, so it is no second one.
func TestUnansweredUpdateReachesAnAppThatAppliesByVersion(t *testing.T) {
	e, s, u, sys, recv := suiteFixture(t)
	execRaw(t, s, `UPDATE paired_systems SET system_type='kynotes'`)
	recv.fence = true
	dispatch(t, e)
	answer := func(status ...int) {
		recv.mu.Lock()
		defer recv.mu.Unlock()
		recv.script = status
	}
	answer(500)
	if err := e.ResetUserMFAAndRevoke(s.DefaultOrg(), u.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	dispatch(t, e)
	if got := recv.seen(); len(got) != 2 {
		t.Fatalf("sent again at once: %+v", got)
	}
	held, err := s.ListSyncDeliveryAttempts(sys.ID)
	if err != nil || len(held) != 1 {
		t.Fatalf("attempts %+v %v", held, err)
	}
	elapse(t, s)
	var logs bytes.Buffer
	before := log.Writer()
	log.SetOutput(&logs)
	dispatch(t, e) // released, and pauses
	log.SetOutput(before)
	if line := `"event":"unanswered_updates_released","count":1,"audited":0`; strings.Count(logs.String(), line) != 1 {
		t.Fatalf("the release is not logged once: %s", logs.String())
	}
	elapse(t, s)
	dispatch(t, e)
	want := []hit{{"user.created", true}, {"user.mfa_reset", true}, {"user.mfa_reset", true}}
	if got := recv.seen(); !slices.Equal(got, want) {
		t.Fatalf("receiver saw %+v", got)
	}

	// A lost update, then a disable: the disable goes out as soon as the attempt is over.
	answer(502)
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(next *store.User) (bool, error) { next.DisplayName = "New Name"; return true, nil }); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	setStatus(t, s, u, "disabled")
	elapse(t, s)
	dispatch(t, e)
	want = append(want, hit{"user.updated", true}, hit{"user.updated", false})
	if got := recv.seen(); !slices.Equal(got, want) {
		t.Fatalf("receiver saw %+v", got)
	}
	if left := outbox(t, s, sys.ID, u.ID); len(left) != 0 {
		t.Fatalf("still waiting: %+v", left)
	}
	if outageOpen(t, s, sys.ID) {
		t.Fatal("the alert stays open")
	}
}

// The log speaks of a release only once it is committed.
func TestAReleaseThatFailsIsNotLogged(t *testing.T) {
	e, s, u, _, recv := suiteFixture(t)
	execRaw(t, s, `UPDATE paired_systems SET system_type='kynotes'`)
	recv.fence = true
	dispatch(t, e)
	recv.mu.Lock()
	recv.script = []int{500}
	recv.mu.Unlock()
	if err := e.ResetUserMFAAndRevoke(s.DefaultOrg(), u.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	elapse(t, s)
	execRaw(t, s, `UPDATE account_sync_events SET last_error=''`) // so that it is audited
	// Everything in the transaction succeeds, and its commit fails.
	if store.OnPostgresTest() {
		execRaw(t, s, `ALTER TABLE audit_events ADD CONSTRAINT refuse_commit FOREIGN KEY (id) REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED NOT VALID`)
	} else {
		execRaw(t, s, `CREATE TABLE refuse_commit(id TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)`)
		execRaw(t, s, `CREATE TRIGGER refuse_release_commit AFTER INSERT ON audit_events BEGIN INSERT INTO refuse_commit VALUES('nobody'); END`)
	}
	var logs bytes.Buffer
	before := log.Writer()
	log.SetOutput(&logs)
	_, err := s.ClaimDueSyncEvents(50, time.Minute)
	log.SetOutput(before)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "foreign key") || strings.Contains(logs.String(), "unanswered_updates_released") {
		t.Fatalf("%v, logged %s", err, logs.String())
	}
}

// Some apps refuse every reset. The person still gets what comes after it: here a disable and
// the enable that lifts it.
func TestAppThatRefusesResetsGetsLaterUpdates(t *testing.T) {
	e, s, u, _, _ := suiteFixture(t)
	var got []hit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body SCIMUserResource
		_ = json.NewDecoder(r.Body).Decode(&body)
		event := r.Header.Get("X-KySignOn-Event-Type")
		if event == "user.mfa_reset" {
			w.WriteHeader(http.StatusBadRequest)
		}
		got = append(got, hit{event, body.Active})
	}))
	t.Cleanup(srv.Close)
	execRaw(t, s, `UPDATE paired_systems SET callback_url=?`, srv.URL)
	dispatch(t, e)
	if err := e.ResetUserMFAAndRevoke(s.DefaultOrg(), u.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	for _, status := range []string{"disabled", "active"} {
		setStatus(t, s, u, status)
		dispatch(t, e)
	}
	if want := []hit{{"user.created", true}, {"user.mfa_reset", true}, {"user.updated", false}, {"user.updated", true}}; !slices.Equal(got, want) {
		t.Fatalf("receiver saw %+v", got)
	}
}
