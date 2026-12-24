package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Run 15: the alert pass and logout claims took the global writer lock about four times a
// second across three replicas, and every sign-in waited for each one. They now share the
// barrier and take turns on their own key; an idle pass takes no writer lock at all.
func TestPostgresBackgroundWritersSkipTheGlobalLock(t *testing.T) {
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pass := func() {
		t.Helper()
		evaluate(t, s)
		if _, err := s.DeliverAlerts(t.Context(), time.Now().UTC(), func(string, string, string) error { return nil }); err != nil {
			t.Fatal(err)
		}
		d, err := s.Platform().ClaimLogoutDelivery(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if d != nil {
			if err := s.Platform().FinishLogoutDelivery(d, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	evaluate(t, s) // settle startup's own audit events
	before := lockAttempts()
	pass()
	for scope, n := range lockAttempts() {
		if n != before[scope] {
			t.Fatalf("an idle pass took %d %s writer locks", n-before[scope], scope)
		}
	}

	admin := alertAdmin(t, s, "bg-admin")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 2, LoginFailureWindowSeconds: 600, LoginSprayAccounts: 5, LoginSprayWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	victim := createTestUserNamed(t, s, "bg-victim")
	for range 3 {
		audited(t, s, "auth.login", victim.Username, victim.ID, "user", "failure", `{"reason":"invalid_password"}`)
	}
	for i := range 5 { // one failure each on five accounts: a spray
		u := createTestUserNamed(t, s, fmt.Sprintf("bg-spray-%d", i))
		audited(t, s, "auth.login", u.Username, u.ID, "user", "failure", `{"reason":"invalid_password"}`)
	}
	seedLogoutClient(t, s, "bg-app", "https://bg.example/bc")
	queueLogout(t, s, "bg-app", 1)
	before = lockAttempts()
	pass()
	after := lockAttempts()
	if n := after["global"] - before["global"]; n != 0 {
		t.Fatalf("a busy pass took %d global writer locks", n)
	}
	if after["shared_and_user"] == before["shared_and_user"] {
		t.Fatal("a busy pass wrote nothing")
	}
	got := openAlerts(t, s)
	if got["login_failures/"+victim.ID].Count != 3 || got["login_spray/install"].Count == 0 {
		t.Fatalf("alerts %+v", got)
	}
	if n := countDeliveries(t, s, "status='delivered'"); n != 1 {
		t.Fatalf("%d logouts delivered", n)
	}
}

// queueLogout queues n deliveries for client, as a revocation would.
func queueLogout(t *testing.T, s *Store, client string, n int) {
	t.Helper()
	now := time.Now().UTC().Add(-time.Second)
	for i := range n {
		if _, err := s.db.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, status, attempts, next_attempt_at, created_at, updated_at)
 VALUES (?,?,?,?,?,'queued',0,?,?,?)`, DefaultOrgID, uuid.NewString(), client, "u", fmt.Sprint(i), now, now, now); err != nil {
			t.Fatal(err)
		}
	}
}

// onceUnlocked runs fn again while the database answers that another writer kept its lock past
// the 5 s limit (SQLite's busy timeout, PostgreSQL's lock_timeout). The server's workers do the same on their next pass, and on a loaded machine
// the wait can end that way without anything being wrong.
func onceUnlocked[T any](fn func() (T, error)) (T, error) {
	for deadline := time.Now().Add(time.Minute); ; {
		v, err := fn()
		if !IsUnavailable(err) || time.Now().After(deadline) {
			return v, err
		}
	}
}

// Alert passes on every replica at once still classify each audit event exactly once:
// counts are exact and the opening is mailed once.
func TestAlertPassesAcrossReplicas(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	admin := alertAdmin(t, s, "rep-admin")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 5, LoginFailureWindowSeconds: 3600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	evaluate(t, s)
	victim := createTestUserNamed(t, s, "rep-victim")
	const failures = 400
	start := time.Now().UTC().Add(-30 * time.Minute)
	for round := range 3 {
		for i := range failures / 4 {
			at := start.Add(time.Duration(round*failures+i) * time.Millisecond)
			auditedAt(t, s, at, "198.51.100.9", "auth.login", victim.Username, victim.ID, "user", "failure", `{"reason":"invalid_password"}`)
		}
		for _, err := range race(replicasOf(t, s, 3), 2, func(_ int, h *Store) error {
			_, err := onceUnlocked(func() (struct{}, error) { return struct{}{}, h.EvaluateAlerts(time.Now().UTC()) })
			return err
		}) {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	want := 3 * failures / 4
	if a := openAlerts(t, s)["login_failures/"+victim.ID]; a.Count != want {
		t.Fatalf("alert counted %d failures, want %d", a.Count, want)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM alert_queue`); n != 0 {
		t.Fatalf("%d events left in the queue", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM alert_deliveries`); n != 1 {
		t.Fatalf("the opening was queued for mail %d times", n)
	}
}

// Claims on every replica at once lease at most one delivery per client, and every
// delivery is delivered.
func TestLogoutClaimsAcrossReplicas(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const clients, each = 4, 10
	for c := range clients {
		id := fmt.Sprintf("rep-%d", c)
		seedLogoutClient(t, s, id, "https://"+id+".example/bc")
		queueLogout(t, s, id, each)
	}
	replicas := replicasOf(t, s, 3)
	for range clients * each {
		claims := race(replicas, 4, func(_ int, h *Store) *LogoutDelivery {
			d, err := onceUnlocked(func() (*LogoutDelivery, error) { return h.Platform().ClaimLogoutDelivery(time.Minute) })
			if err != nil {
				t.Error(err)
			}
			return d
		})
		held := map[string]int{}
		for _, d := range claims {
			if d != nil {
				held[d.ClientID]++
			}
		}
		for client, n := range held {
			if n > 1 {
				t.Fatalf("%d deliveries of %s in flight at once", n, client)
			}
		}
		if len(held) == 0 {
			break
		}
		for _, d := range claims {
			if d != nil {
				if err := s.Platform().FinishLogoutDelivery(d, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if n := countDeliveries(t, s, "status='delivered'"); n != clients*each {
		t.Fatalf("%d of %d delivered", n, clients*each)
	}
}
