package api

import (
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Direct FCM pushes are capped at 300 an hour per org and 20,000 a day per install, however
// many replicas share the work; one org at its cap leaves the others theirs.
func TestPushBudgetPerOrgAndInstall(t *testing.T) {
	limiters := replicaLimiters(t, 2)
	s := limiters[0].store
	a := s.DefaultOrg().ID()
	b, err := store.CreateOrgForTest(s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	for i := range pushesPerOrgHour + 20 {
		if limiters[i%2].pushBudget(a) {
			sent++
		}
	}
	if sent != pushesPerOrgHour {
		t.Fatalf("one org sent %d pushes in the hour over 2 replicas, want %d", sent, pushesPerOrgHour)
	}
	if !limiters[1].pushBudget(b) {
		t.Fatal("another org was refused by the first org's cap")
	}
	// The install's day: spend it down from many orgs, then every org is refused.
	m := limiters[0]
	m.shared = false // the in-memory half of the same limiter; keeps 20,000 calls quick
	if !m.allowRateLimit("push_install", pushesPerInstallDay, pushesPerInstallDay/86400.0) {
		t.Fatal("install budget spent early")
	}
	for range pushesPerInstallDay - 1 {
		m.allowRateLimit("push_install", pushesPerInstallDay, pushesPerInstallDay/86400.0)
	}
	if m.pushBudget(b) {
		t.Fatal("a push passed the install's daily budget")
	}
}
