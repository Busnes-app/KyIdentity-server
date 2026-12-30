package sync

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An app that lost a removal hears it again with a version above everything it was sent for that
// person, and the time of the removal itself; for a deletion that of the deletion.
func TestAReplayedRemovalIsNewerAndSaysWhenItHappened(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	u := member(t, s)
	var secret, kind string
	version, sent := 0, 0
	at := int64(0)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err == nil {
			_, err = syncauth.Verify([]byte(secret), syncauth.FromRequest(r), raw, syncauth.Options{})
		}
		var body struct {
			ID     string
			Active bool
			At     int64 `json:"ky_event_at"`
		}
		if err == nil {
			err = json.Unmarshal(raw, &body)
		}
		if err != nil {
			t.Error(err)
			return
		}
		if body.ID != u.ID {
			return
		}
		v, _ := strconv.Atoi(webhookVersionOf(t, raw))
		if v <= version {
			t.Errorf("version %d after %d", v, version)
		}
		sent, version, at, kind = sent+1, v, body.At, r.Header.Get(syncauth.HeaderEventType)
		if sent > 1 && body.Active {
			t.Error("an active update")
		}
	}))
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, token, err := e.CreateSystem(&CreateSystemRequest{Name: "app", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	secret = token
	assign := func(on bool) {
		t.Helper()
		if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, on, nil); err != nil {
			t.Fatal(err)
		}
	}
	assign(true)
	dispatch(t, e)
	assign(false)
	dispatch(t, e)
	repeat := func(want string, counts store.ResyncCounts) {
		t.Helper()
		removed := time.Now().UTC().AddDate(0, 0, -7).Truncate(time.Second)
		execRaw(t, s, `UPDATE sync_resource_state SET removed_at=?,offboarded_at=? WHERE resource_id=?`, removed, removed.AddDate(0, 0, 5), u.ID)
		before := sent
		run, err := s.ReplayRemovals(sys.ID, nil)
		if err != nil || run.Accounts != counts {
			t.Fatalf("%+v, %v", run, err)
		}
		dispatch(t, e)
		if sent != before+1 || kind != want || at != removed.Unix() {
			t.Fatalf("%d sent, %s at %d; want one %s at %d", sent-before, kind, at, want, removed.Unix())
		}
	}
	repeat("user.updated", store.ResyncCounts{Inactive: 1})
	if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if d := time.Since(time.Unix(at, 0)); kind != "user.deleted" || d > time.Minute {
		t.Fatalf("%s, %v ago", kind, d)
	}
	repeat("user.deleted", store.ResyncCounts{Deleted: 1})
	// The full resync still says when it was asked for.
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if d := time.Since(time.Unix(at, 0)); d > time.Minute {
		t.Fatalf("a full resync says %v ago", d)
	}
}
