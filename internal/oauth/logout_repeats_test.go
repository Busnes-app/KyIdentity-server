package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The worker sends KyDrive a confirmed logout again, the same one in a new token. A busy answer
// ends the run and neither counts nor pauses the app; other apps get no repeat.
func TestLogoutWorkerRepeatsAConfirmedLogout(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	logoutPollInterval, logoutRepeatEvery = 10*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() {
		netguard.AllowPrivate, netguard.AllowLoopback = false, false
		logoutPollInterval, logoutRepeatEvery = 3*time.Second, time.Hour
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	db, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := NewEngine(db, loadTestRSAKey(t, filepath.Join(dir, "jwt.key")), "http://localhost:5867")
	u := testUser(t, db)
	type request struct{ app, sid, jti, reason string }
	got := make(chan request, 20)
	answer := make(chan int, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := logoutClaims(e, r.FormValue("logout_token"))
		if err != nil {
			t.Error(err)
		}
		text := func(name string) string { s, _ := claims[name].(string); return s }
		got <- request{r.URL.Path[1:], text("sid"), text("jti"), text("ky_reason")}
		w.WriteHeader(<-answer)
	}))
	defer srv.Close()
	sess := oauthSession(t, db, u.ID)
	for _, id := range []string{"kydrive", "another"} {
		c := testClient(t, db, id, "public", []string{"https://app/cb"}, []string{"openid"})
		c.BackchannelLogoutURI = srv.URL + "/" + id
		if err := db.UpdateOAuthClient(c); err != nil {
			t.Fatal(err)
		}
		if _, err := db.EnsureClientSession(id, sess, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DefaultOrg().SignOut(u.ID, sess, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.StartLogoutWorker(ctx) }()
	defer func() { cancel(); close(answer); <-stopped }()
	next := func(status int) request {
		t.Helper()
		select {
		case r := <-got:
			answer <- status
			return r
		case <-time.After(30 * time.Second):
			t.Fatal("no request")
			return request{}
		}
	}
	first := map[string]request{}
	for range 2 {
		r := next(http.StatusOK)
		first[r.app] = r
	}
	raw, err := store.OpenRawForTest(path + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	read := func() (repeats, open int) {
		t.Helper()
		if err := raw.QueryRow(`SELECT COALESCE(SUM(repeats),0),COALESCE(SUM(CASE WHEN status<>'delivered' OR lease_until IS NOT NULL THEN 1 ELSE 0 END),0) FROM logout_deliveries`).Scan(&repeats, &open); err != nil {
			t.Fatal(err)
		}
		return repeats, open
	}
	settled := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			repeats, open := read()
			if repeats == want && open == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d repeats and %d open, want %d and none", repeats, open, want)
			}
		}
	}
	settled(0)
	ago := func(d time.Duration) time.Time { return time.Now().UTC().Add(-d) }
	age := func() {
		t.Helper()
		if _, err := raw.Exec(`UPDATE logout_deliveries SET created_at=?,updated_at=?,next_attempt_at=?`, ago(13*time.Hour), ago(13*time.Hour), ago(13*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`UPDATE logout_deliveries SET repeat_tried_at=? WHERE repeat_tried_at IS NOT NULL`, ago(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	for i, status := range []int{http.StatusServiceUnavailable, http.StatusOK} {
		age()
		r := next(status)
		was := first["kydrive"]
		if r.app != "kydrive" || r.sid != was.sid || r.reason != store.LogoutSignInAgain || r.jti == "" || r.jti == was.jti {
			t.Fatalf("repeat %+v, first %+v", r, was)
		}
		settled(i)
	}
	time.Sleep(300 * time.Millisecond)
	if len(got) != 0 {
		t.Fatalf("one request too many: %+v", <-got)
	}
	// The person's access ends between the claim and the request: the app hears only of that.
	const revoke = `UPDATE logout_deliveries SET reason='access_revoked',status='queued',attempts=0,created_at=NEW.repeat_tried_at,updated_at=NEW.repeat_tried_at,next_attempt_at=NEW.repeat_tried_at WHERE id=NEW.id;`
	trigger := []string{`CREATE TRIGGER revoked_now AFTER UPDATE OF repeat_tried_at ON logout_deliveries WHEN NEW.lease_until IS NOT NULL BEGIN ` + revoke + ` END`}
	if store.OnPostgresTest() {
		trigger = []string{`CREATE FUNCTION revoked_now() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + revoke + ` RETURN NULL; END $$`,
			`CREATE TRIGGER revoked_now AFTER UPDATE OF repeat_tried_at ON logout_deliveries FOR EACH ROW WHEN (NEW.lease_until IS NOT NULL) EXECUTE FUNCTION revoked_now()`}
	}
	for _, q := range trigger {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`UPDATE logout_deliveries SET repeats=NULL WHERE client_id='kydrive'`); err != nil {
		t.Fatal(err)
	}
	age()
	if r := next(http.StatusOK); r.app != "kydrive" || r.reason != store.LogoutAccessRevoked {
		t.Fatalf("sent %+v", r)
	}
	settled(0)
	time.Sleep(300 * time.Millisecond)
	if len(got) != 0 {
		t.Fatalf("one request too many: %+v", <-got)
	}
}
