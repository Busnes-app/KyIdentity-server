package store

import (
	"strings"
	"testing"
	"time"
)

// The decoy reservation is the member's statement with only the names changed, so a start
// for a name that may not sign in runs the same SQL as a member's.
func TestDecoyReservationIsTheMembersStatement(t *testing.T) {
	t.Parallel()
	swap := strings.NewReplacer("login_decoys", "login_failures", "decoy_id", "user_id")
	for _, pair := range [][2]string{
		{failureCounters.reserveSQL, decoyCounters.reserveSQL},
		{failureCounters.accountWideSQL, decoyCounters.accountWideSQL},
		{failureCounters.reserveCTE, decoyCounters.reserveCTE},
		{failureCounters.accountCTE, decoyCounters.accountCTE},
	} {
		if got := swap.Replace(pair[1]); got != pair[0] {
			t.Fatalf("decoy statement differs from the member's:\n%s\n---\n%s", got, pair[0])
		}
		if !strings.Contains(pair[1], "login_decoys") || strings.Contains(pair[1], "login_failures") {
			t.Fatalf("decoy statement does not write login_decoys alone:\n%s", pair[1])
		}
	}
}

// A decoy reservation counts in login_decoys and nowhere else, and the sweep drops it on
// the lockout window; it never locks an account.
func TestDecoyReservationTouchesOnlyDecoys(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for range MaxFailedLogins + 2 {
		if err := s.ReserveDecoyAttempt(Rates{}, "decoy-key", "iph_0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM login_failures`); n != 0 {
		t.Fatalf("%d login_failures rows, want none", n)
	}
	if n := count(t, s, `SELECT failures FROM login_decoys WHERE decoy_id='decoy-key' AND source='iph_0123456789abcdef'`); n != MaxFailedLogins {
		t.Fatalf("decoy counter %d, want it to stop at %d as a member's does", n, MaxFailedLogins)
	}
	if n := count(t, s, `SELECT failures FROM login_decoys WHERE decoy_id='decoy-key' AND source='*'`); n != MaxFailedLogins {
		t.Fatalf("decoy account-wide count %d, want %d (only reserved attempts count)", n, MaxFailedLogins)
	}
	if _, err := s.db.Exec(`UPDATE login_decoys SET last_failure_at=?`, time.Now().UTC().Add(-2*LockoutDuration)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExpiredLoginFailures(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM login_decoys`); n != 0 {
		t.Fatalf("%d decoy rows after the sweep, want none", n)
	}
}
