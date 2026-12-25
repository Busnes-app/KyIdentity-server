package sync

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/ldaptest"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// A hosted app needs the organisation in the signed body, also when a resync tells it again of
// a deletion, after the account is gone. One that knows the deletion answers success and does
// nothing; one restored from an older backup takes it, as its version is newer.
func TestResyncTellsAHostedAppAgainOfADeletion(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	e.SetMultiTenant(true)
	id, err := store.CreateOrgForTest(s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	org := s.Org(id)
	var secret string
	held, version, deletions, events := map[string]bool{}, 0, 0, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err == nil {
			_, err = syncauth.Verify([]byte(secret), syncauth.FromRequest(r), raw, syncauth.Options{})
		}
		var body struct {
			ID     string
			OrgID  string `json:"org_id"`
			Active bool
		}
		if err == nil {
			err = json.Unmarshal(raw, &body)
		}
		if err != nil || body.OrgID != id.String() {
			t.Errorf("org_id %q, want %s (%v): %s", body.OrgID, id, err, raw)
			w.WriteHeader(400)
			return
		}
		events++
		v, _ := strconv.Atoi(webhookVersionOf(t, raw))
		if v <= version {
			t.Errorf("version %d after %d", v, version)
			return
		}
		version = v
		if r.Header.Get(syncauth.HeaderEventType) == "user.deleted" && held[body.ID] {
			delete(held, body.ID)
			deletions++
		} else if body.Active {
			held[body.ID] = true
		}
	}))
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, token, err := e.CreateSystem(&CreateSystemRequest{Name: "app", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	secret = token
	u := &store.User{ID: uuid.NewString(), Username: "left", DisplayName: "Left", Email: "left@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := org.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	if err := store.EnableOrgAppForTest(s, id, app.ID, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := org.SetAppAssignment(app.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	if err := org.DeleteUserWithSyncEvents(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	dispatch(t, e)
	for i, c := range []struct {
		app     string
		restore bool
		want    int
	}{{"knows the deletion", false, 1}, {"was restored", true, 2}} {
		if c.restore {
			held[u.ID] = true
		}
		if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
			t.Fatal(err)
		}
		dispatch(t, e)
		if deletions != c.want || events != 3+i || held[u.ID] {
			t.Errorf("an app that %s: %d deletions, want %d; %d events; held: %v", c.app, deletions, c.want, events, held[u.ID])
		}
		if b, err := s.SyncBacklog(sys.ID); err != nil || b.Pending != 0 || b.Failed != 0 {
			t.Errorf("an app that %s: %+v, %v", c.app, b, err)
		}
	}
}

// Nothing is ever deleted in Active Directory: a resync disables the account of somebody
// deleted here again, as before.
func TestADResyncOnlyDisablesDeletedPeople(t *testing.T) {
	e, s, _, dc, sys := adFixture(t)
	u := &store.User{ID: uuid.NewString(), Username: "left", DisplayName: "Left", Email: "left@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if err := s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	enabled := func() *ldaptest.Entry { return adUser(t, dc, sys.ID, u.ID) }
	if got := first(enabled(), "userAccountControl"); got != "514" {
		t.Fatal("not disabled by the deletion", got)
	}
	enabled().Attrs["userAccountControl"] = []string{"512"}
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got := first(enabled(), "userAccountControl"); got != "514" {
		t.Fatal("not disabled by the resync", got)
	}
}
