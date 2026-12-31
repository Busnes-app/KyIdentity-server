package oauth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// After a restore every app is told once to end what each person has there, and the queue gets
// empty by itself. RESTORE_TEST_PEOPLE and RESTORE_TEST_ANSWER (how long an app takes to answer)
// make it a measurement.
func TestTheLogoutsOfARestoreDrain(t *testing.T) {
	people, answer := 30, time.Duration(0)
	if v := os.Getenv("RESTORE_TEST_PEOPLE"); v != "" {
		var err1, err2 error
		people, err1 = strconv.Atoi(v)
		answer, err2 = time.ParseDuration(os.Getenv("RESTORE_TEST_ANSWER"))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
	} else {
		logoutPollInterval = 10 * time.Millisecond
	}
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() {
		netguard.AllowPrivate, netguard.AllowLoopback = false, false
		logoutPollInterval = 3 * time.Second
	})
	dir := t.TempDir()
	db, err := store.NewTest(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := NewEngine(db, loadTestRSAKey(t, filepath.Join(dir, "jwt.key")), "http://localhost:5867")
	var mu sync.Mutex
	told := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := logoutClaims(e, r.FormValue("logout_token"))
		if sid, ok := claims["sid"]; err != nil || ok || claims["ky_reason"] != store.LogoutSignInAgain {
			t.Errorf("%v: sid %v, reason %v", err, sid, claims["ky_reason"])
		}
		time.Sleep(answer)
		mu.Lock()
		defer mu.Unlock()
		told[fmt.Sprint(r.URL.Path, " ", claims["sub"])]++
	}))
	defer srv.Close()
	apps := []string{"kydrive", "kypost", "kymessage", "kycalendar", "kynotes", "kyvault"}
	for _, id := range apps {
		c := testClient(t, db, id, "public", []string{"https://app/cb"}, []string{"openid"})
		c.BackchannelLogoutURI = srv.URL + "/" + id
		if err := db.UpdateOAuthClient(c); err != nil {
			t.Fatal(err)
		}
	}
	for i := range people {
		now := time.Now().UTC()
		name := fmt.Sprintf("person%d", i)
		if err := db.DefaultOrg().CreateUser(&store.User{ID: uuid.NewString(), Username: name, DisplayName: name, Email: name + "@x.test", Role: "user", Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	report, err := db.ApplyRestoredState(time.Now().UTC(), nil)
	if err != nil || report.PeopleLoggedOut != people*len(apps) {
		t.Fatalf("%d logouts of %d people at %d apps: %v", report.PeopleLoggedOut, people, len(apps), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped, start := make(chan struct{}), time.Now()
	go func() {
		defer close(stopped)
		e.StartLogoutWorker(ctx)
	}()
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(told)
	}
	for count() < people*len(apps) && time.Since(start) < time.Hour && !t.Failed() {
		time.Sleep(10 * time.Millisecond)
	}
	took := time.Since(start)
	cancel()
	<-stopped
	t.Logf("%d logouts in %s", count(), took.Round(time.Millisecond))
	if d, err := db.Platform().ClaimLogoutDelivery(time.Minute); err != nil || d != nil {
		t.Errorf("still queued: %+v, %v", d, err)
	}
	for who, n := range told {
		if n != 1 {
			t.Errorf("%s: told %d times", who, n)
		}
	}
	if len(told) != people*len(apps) {
		t.Errorf("%d of %d told", len(told), people*len(apps))
	}
}
