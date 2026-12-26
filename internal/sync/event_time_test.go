package sync

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
)

// A signed update that ends sign-ins says when that happened, the same at every attempt, so that
// one which arrives late ends no sign-in made since. No other update has the field.
func TestEventTimeOfUpdatesThatEndSignIns(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	u := member(t, s)
	var secret string
	type sent struct {
		kind, id string
		at       any
	}
	var got []sent
	down := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err == nil {
			_, err = syncauth.Verify([]byte(secret), syncauth.FromRequest(r), raw, syncauth.Options{})
		}
		var body map[string]any
		if err == nil {
			err = json.Unmarshal(raw, &body)
		}
		if err != nil {
			t.Error(err)
		}
		got = append(got, sent{r.Header.Get(syncauth.HeaderEventType), r.Header.Get("Idempotency-Key"), body["ky_event_at"]})
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, token, err := e.CreateSystem(&CreateSystemRequest{Name: "times", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	secret = token
	app := appRecordFor(t, s, sys.ID)
	assign := func(on bool) {
		t.Helper()
		if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, on, nil); err != nil {
			t.Fatal(err)
		}
	}
	// happened puts what is queued an hour back: the app was down since.
	hourAgo := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	happened := func() { execRaw(t, s, `UPDATE account_sync_events SET created_at=? WHERE status='pending'`, hourAgo) }

	assign(true)
	dispatch(t, e)
	if err := e.ResetUserMFAAndRevoke(s.DefaultOrg(), u.ID, nil); err != nil {
		t.Fatal(err)
	}
	happened()
	down = true
	dispatch(t, e)
	down = false
	elapse(t, s)
	dispatch(t, e)
	assign(false)
	happened()
	dispatch(t, e)
	assign(true)
	dispatch(t, e)
	if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	happened()
	dispatch(t, e)

	at := float64(hourAgo.Unix())
	want := []struct {
		kind string
		at   any
	}{{"user.created", nil}, {"user.mfa_reset", at}, {"user.mfa_reset", at}, {"user.updated", at}, {"user.updated", nil}, {"user.deleted", at}}
	if len(got) != len(want) {
		t.Fatalf("sent %+v", got)
	}
	for i, w := range want {
		if got[i].kind != w.kind || got[i].at != w.at {
			t.Errorf("%d: sent %s at %v, want %s at %v", i, got[i].kind, got[i].at, w.kind, w.at)
		}
	}
	if got[1].id != got[2].id {
		t.Error("the second attempt is another event")
	}
}

// A reset says when it took place, also when it waited for the database first.
func TestEventTimeOfAResetIsNow(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	u := member(t, s)
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "now", SystemType: "suite_webhook", CallbackURL: "https://now.example/cb"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	execRaw(t, s, `UPDATE account_sync_events SET status='delivered'`)
	before := time.Now().Unix()
	if err := e.ResetUserMFAAndRevoke(s.DefaultOrg(), u.ID, nil); err != nil {
		t.Fatal(err)
	}
	after := time.Now().Unix()
	evs, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(evs) != 1 {
		t.Fatal(len(evs), err)
	}
	body, err := FormatUserAsSCIM(json.RawMessage(evs[0].PayloadJSON))
	if err != nil || body.KyEventAt < before || body.KyEventAt > after {
		t.Fatalf("the reset says %d, want %d to %d (%v)", body.KyEventAt, before, after, err)
	}
	if evs[0].EventType != "user.mfa_reset" || !strings.Contains(evs[0].PayloadJSON, `"active":true`) {
		t.Fatalf("%+v", evs[0])
	}
}
