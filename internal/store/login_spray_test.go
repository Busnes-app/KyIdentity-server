package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func sprayFailures(t *testing.T, s *Store, at time.Time, from, n int, tag string) {
	t.Helper()
	for i := from; i < from+n; i++ {
		auditedAt(t, s, at, fmt.Sprintf("198.18.%d.%d", i/250, i%250+1), "auth.login", fmt.Sprintf("%s-%d@victim.test", tag, i), "", "user", "failure", `{"reason":"user_not_found"}`)
	}
}

// Many accounts each failing once open one login_spray alert, mailed once per cooldown
// however long or wide the spray; it carries numbers, never a name, and resolves unmailed.
func TestLoginSprayAlertIsBoundedAndNameFree(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	admin := alertAdmin(t, s, "root")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 3, LoginFailureWindowSeconds: 600, LoginSprayAccounts: 20, LoginSprayWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-48 * time.Hour)
	mails := func() int {
		return countRows(t, s, `SELECT COUNT(*) FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE a.rule='login_spray'`)
	}
	eval := func() {
		t.Helper()
		if err := s.EvaluateAlerts(at); err != nil {
			t.Fatal(err)
		}
	}
	sprayFailures(t, s, at, 0, 19, "a")
	// One account failing many times is brute force, not spraying: it does not count.
	for range 10 {
		auditedAt(t, s, at, "203.0.113.5", "auth.login", "", admin.ID, "user", "failure", `{"reason":"invalid_password"}`)
	}
	eval()
	if n := countRows(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='login_spray'`); n != 0 {
		t.Fatal("opened below the threshold:", n)
	}
	sprayFailures(t, s, at, 19, 1, "a")
	eval()
	var title, summary string
	var count int
	if err := s.db.QueryRow(`SELECT title, summary, count FROM alerts WHERE rule='login_spray' AND key='install' AND org_id IS NULL AND status='open'`).Scan(&title, &summary, &count); err != nil {
		t.Fatal("no open platform alert at the threshold:", err)
	}
	if count != 20 || strings.Contains(title+summary, "victim") || strings.Contains(title+summary, "@") {
		t.Fatalf("alert %d %q %q", count, title, summary)
	}
	if mails() != 1 {
		t.Fatal("opening mails each recipient once; got", mails())
	}
	if openAlerts(t, s)["login_spray/install"].ID == "" {
		t.Fatal("the default org's administrators cannot see the platform alert")
	}
	// A wider spray, many passes later: one alert, its count follows, no more mail.
	for pass := 0; pass < 5; pass++ {
		at = at.Add(time.Minute)
		sprayFailures(t, s, at, 100+pass*200, 200, "b")
		eval()
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='login_spray'`); n != 1 || mails() != 1 {
		t.Fatalf("%d alerts, %d mails while the spray went on", n, mails())
	}
	if n := countRows(t, s, `SELECT count FROM alerts WHERE rule='login_spray'`); n != 1020 {
		t.Fatalf("the open alert's count is %d, want the 1020 accounts now in the window", n)
	}
	// Acknowledged, it stays acknowledged and unmailed while the same spray goes on.
	if err := s.DefaultOrg().AcknowledgeAlert(openAlerts(t, s)["login_spray/install"].ID, admin.ID, nil); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Minute)
	sprayFailures(t, s, at, 2000, 10, "b")
	eval()
	if n := countRows(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='login_spray' AND status='acknowledged'`); n != 1 || mails() != 1 {
		t.Fatalf("after acknowledging: %d acknowledged, %d mails", n, mails())
	}
	// Quiet for a window: resolved without mail. A new spray inside the cooldown opens
	// a fresh alert without mail; after the cooldown it is mailed again.
	at = at.Add(11 * time.Minute)
	eval()
	if n := countRows(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='login_spray' AND status<>'resolved'`); n != 0 || mails() != 1 {
		t.Fatalf("after a quiet window: %d live, %d mails", n, mails())
	}
	at = at.Add(time.Hour)
	sprayFailures(t, s, at, 5000, 25, "c")
	eval()
	if n := countRows(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='login_spray' AND status='open'`); n != 1 || mails() != 1 {
		t.Fatalf("respray within the cooldown: %d open, %d mails", n, mails())
	}
	at = at.Add(11 * time.Minute)
	eval()
	at = at.Add(loginAlertCooldown)
	sprayFailures(t, s, at, 6000, 25, "d")
	eval()
	if mails() != 2 {
		t.Fatal("a spray after the cooldown is news again; mails:", mails())
	}
}

func TestLoginSpraySettingsAreValidated(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	base := AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600}
	for _, c := range []struct{ accounts, window int }{{4, 600}, {10001, 600}, {20, 59}, {20, 86401}, {-1, 600}} {
		a := base
		a.LoginSprayAccounts, a.LoginSprayWindowSeconds = c.accounts, c.window
		if err := s.SetAlertSettings(a, nil); !errors.Is(err, ErrAlertSettings) {
			t.Errorf("%+v accepted: %v", c, err)
		}
	}
	a := base
	a.LoginSprayAccounts, a.LoginSprayWindowSeconds = 50, 1800
	if err := s.SetAlertSettings(a, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.AlertSettings(); got.LoginSprayAccounts != 50 || got.LoginSprayWindowSeconds != 1800 {
		t.Fatalf("saved %+v", got)
	}
	// An older client that does not send them keeps the defaults.
	if err := s.SetAlertSettings(base, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.AlertSettings(); got.LoginSprayAccounts != defaultSprayAccounts || got.LoginSprayWindowSeconds != defaultSprayWindow {
		t.Fatalf("omitted fields: %+v", got)
	}
}

func TestConcurrentSprayObservationsKeepOneFreshName(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	stores := replicasOf(t, s, 3)
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.RecordLoginSpray("a-keyed-name", "a.test", now, 1); err != nil {
		t.Fatal(err)
	}
	for _, err := range race(stores, 3, func(_ int, h *Store) error {
		return h.RecordLoginSpray("a-keyed-name", "a.test", now.Add(-time.Minute), 1)
	}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	total, domains, err := stores[2].LoginSprayCounts(now.Add(-time.Second), 1)
	if err != nil || total != 1 || domains["a.test"] != 1 {
		t.Fatalf("late writes lost or duplicated the fresh observation: %d %v %v", total, domains, err)
	}
}

// The spray table is shared, bounded and swept.
func TestLoginSprayRowsAreBoundedAndSwept(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := time.Now()
	for i := range 12 {
		if err := s.RecordLoginSpray(fmt.Sprintf("h%d", i), "a.test", now, 10); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordLoginSpray("h0", "a.test", now.Add(time.Minute), 10); err != nil { // a known name still refreshes
		t.Fatal(err)
	}
	total, domains, err := s.LoginSprayCounts(now.Add(-time.Minute), 3)
	if err != nil || total != 10 || domains["a.test"] != 10 {
		t.Fatalf("%d %v %v", total, domains, err)
	}
	if err := s.SweepLoginSpray(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if total, _, _ := s.LoginSprayCounts(now.Add(-time.Hour), 3); total != 1 {
		t.Fatalf("after the sweep %d rows, want the refreshed one", total)
	}
}
