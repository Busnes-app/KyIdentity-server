package sync

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// After a 503 the rest of the claimed batch goes back unsent and unspent, except a removal,
// and the app's Retry-After sets the wait.
func TestBusyAnswerStopsTheBatch(t *testing.T) {
	var mu sync.Mutex
	var got []string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Header.Get("X-KySignOn-Event-Id"))
		if len(got) == 1 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer recv.Close()
	e, s, _, cleanup := setupSync(t)
	defer cleanup()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "busy", SystemType: "suite_webhook", CallbackURL: recv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range [][3]string{{"first", "user.updated", `{"active":true}`}, {"second", "user.updated", `{"active":true}`}, {"removal", "user.updated", `{"active":false}`}} {
		insertSyncEvent(t, s, store.AccountSyncEvent{ID: ev[0], UserID: "u-" + ev[0], SystemID: sys.ID, EventType: ev[1], PayloadJSON: ev[2], Status: "pending"})
	}
	dispatch(t, e)
	if !slices.Equal(got, []string{"first", "removal"}) {
		t.Fatal("sent", got)
	}
	first, second := outbox(t, s, sys.ID, "u-first"), outbox(t, s, sys.ID, "u-second")
	if len(first) != 1 || first[0].attempts != 0 || first[0].wait < 90*time.Second || first[0].wait > 3*time.Minute {
		t.Fatalf("busy event %+v", first)
	}
	if len(second) != 1 || second[0].attempts != 0 || second[0].status != "pending" {
		t.Fatalf("released event %+v", second)
	}
	dispatch(t, e)
	if len(got) != 2 {
		t.Fatal("sent during the hold", got)
	}
	elapse(t, s)
	dispatch(t, e)
	dispatch(t, e)
	if !slices.Contains(got, "second") || !slices.Contains(got, "first") || len(got) != 4 {
		t.Fatal("after the hold", got)
	}
}
