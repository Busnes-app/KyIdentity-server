package sync

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A repeat about somebody who is disabled once its attempt has begun is not sent.
func TestARoleRepeatIsNotSentOnceThePersonIsOut(t *testing.T) {
	for _, out := range []bool{false, true} {
		e, s, _, cleanup := setupTestSyncEngine(t)
		defer cleanup()
		u := member(t, s)
		var sent atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent.Add(1) }))
		defer srv.Close()
		e.httpClient = srv.Client()
		sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "app", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
		if err != nil {
			t.Fatal(err)
		}
		app := appRecordFor(t, s, sys.ID).ID
		if err := s.CreateOAuthClient(&store.OAuthClient{ID: "kynotes", ClientName: "KyNotes", ClientType: "public", RedirectURIsJSON: `["https://app/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		execRaw(t, s, `DELETE FROM app_registry WHERE client_id='kynotes'`)
		execRaw(t, s, `UPDATE app_registry SET client_id='kynotes' WHERE id=?`, app)
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		dispatch(t, e)
		// The only update of the last days, and not the first ever: a role may have gone with it.
		execRaw(t, s, `UPDATE account_sync_events SET revision=2,created_at=? WHERE user_id=?`, time.Now().UTC().Add(-13*time.Hour), u.ID)
		run, err := s.ReplayRemovals(sys.ID, nil)
		if err != nil || run.Accounts != (store.ResyncCounts{Active: 1}) {
			t.Fatalf("%+v, %v", run, err)
		}
		if out {
			const disable = `UPDATE sync_resource_state SET active=FALSE,revision=revision+1 WHERE system_id=NEW.system_id AND resource_id=NEW.user_id;`
			if store.OnPostgresTest() {
				execRaw(t, s, `CREATE FUNCTION disabled_now() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+disable+` RETURN NULL; END $$`)
				execRaw(t, s, `CREATE TRIGGER disabled_now AFTER INSERT ON sync_delivery_attempts FOR EACH ROW EXECUTE FUNCTION disabled_now()`)
			} else {
				execRaw(t, s, `CREATE TRIGGER disabled_now AFTER INSERT ON sync_delivery_attempts BEGIN `+disable+` END`)
			}
		}
		before := sent.Load()
		dispatch(t, e)
		if n := sent.Load() - before; (n == 0) != out {
			t.Fatalf("out=%v: %d sent", out, n)
		}
	}
}
