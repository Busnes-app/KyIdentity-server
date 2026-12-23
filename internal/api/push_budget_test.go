package api

import (
	"fmt"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// stoppedReplicas is replicaLimiters with the clock stopped, so that no budget refills
// however long the test takes.
func stoppedReplicas(t *testing.T, n int) []*MiddlewareManager {
	limiters, now := replicaLimiters(t, n), time.Now()
	for _, m := range limiters {
		m.now = func() time.Time { return now }
	}
	return limiters
}

// Direct FCM pushes are capped at 300 an hour per org and 20,000 a day per install, however
// many replicas share the work; one org at its cap leaves the others theirs.
func TestPushBudgetPerOrgAndInstall(t *testing.T) {
	limiters := stoppedReplicas(t, 2)
	s := limiters[0].store
	a := s.DefaultOrg().ID()
	b, err := store.CreateOrgForTest(s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	for i := range pushesPerOrgHour + 20 {
		if limiters[i%2].pushBudget(a, fmt.Sprint("user-", i)) {
			sent++
		}
	}
	if sent != pushesPerOrgHour {
		t.Fatalf("one org sent %d pushes in the hour over 2 replicas, want %d", sent, pushesPerOrgHour)
	}
	if !limiters[1].pushBudget(b, "user-b") {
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
	if m.pushBudget(b, "user-c") {
		t.Fatal("a push passed the install's daily budget")
	}
}

// One account cannot spend its org's hour: past its own cap its pushes stop, the org is
// charged for none of them, and another user in the same org still gets theirs.
func TestPushBudgetPerUser(t *testing.T) {
	limiters := stoppedReplicas(t, 2)
	org := limiters[0].store.DefaultOrg().ID()
	sent := 0
	for i := range pushesPerUserHour + 50 {
		if limiters[i%2].pushBudget(org, "alice") {
			sent++
		}
	}
	if sent != pushesPerUserHour {
		t.Fatalf("one user sent %d pushes in the hour over 2 replicas, want %d", sent, pushesPerUserHour)
	}
	if !limiters[1].pushBudget(org, "bob") {
		t.Fatal("another user in the org was refused by the first user's cap")
	}
	// The org has been charged alice's allowance and bob's push only: its remainder is left.
	left := 0
	for range pushesPerOrgHour {
		if limiters[0].allowRateLimit("push_org:"+org.String(), pushesPerOrgHour, pushesPerOrgHour/3600.0) {
			left++
		}
	}
	if want := pushesPerOrgHour - pushesPerUserHour - 1; left != want {
		t.Fatalf("org has %d pushes left, want %d: refused pushes were charged to it", left, want)
	}
}
