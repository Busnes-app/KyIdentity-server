package store

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Sign-in's atomic writes run as one statement each on Postgres (ReservePasswordAttempt,
// TakeOpaqueLogin with Rates, the session's SessionSignIn). These hold the properties the
// separate statements held, on both backends and across replicas.

func signInReplicas(t *testing.T, n int) ([]*Store, *User) {
	t.Helper()
	stores := replicas(t, n)
	u := &User{ID: "u-batch", Username: "batch", DisplayName: "Batch", Email: "batch@example.test", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := stores[0].DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return stores, u
}

func failures(t *testing.T, s *Store, userID, source string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COALESCE((SELECT failures FROM login_failures WHERE user_id=? AND source=?), 0)`, userID, source).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func rates(now time.Time, burst float64, buckets ...string) Rates {
	r := Rates{Now: now}
	for _, b := range buckets {
		r.Spend = append(r.Spend, RateSpend{Bucket: b, Burst: burst, PerSecond: burst / 3600})
	}
	return r
}

// A refused bucket stops the chain: no later bucket is spent and nothing is reserved or
// counted, as when the handler answered 429 before reserving.
func TestReservePasswordAttemptStopsAtARefusedBucket(t *testing.T) {
	t.Parallel()
	stores, u := signInReplicas(t, 1)
	s, now := stores[0], time.Now()
	if ok, err := s.AllowRate("acct", 1, 1.0/3600, now, true); err != nil || !ok {
		t.Fatal(ok, err)
	}
	_, err := s.ReservePasswordAttempt(rates(now, 1, "acct", "addr"), u.ID, "192.0.2.1")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("an empty first bucket answered %v, want ErrRateLimited", err)
	}
	if n := failures(t, s, u.ID, "192.0.2.1") + failures(t, s, u.ID, AccountWideSource); n != 0 {
		t.Fatalf("a refused attempt left %d failures", n)
	}
	if ok, err := s.AllowRate("addr", 1, 1.0/3600, now, true); err != nil || !ok {
		t.Fatal("the bucket after a refused one was spent", ok, err)
	}
	// The second bucket refusing still spent the first, as allowLogin did.
	if _, err := s.ReservePasswordAttempt(rates(now, 1, "acct2", "addr"), u.ID, "192.0.2.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("an empty second bucket answered %v", err)
	}
	if ok, _ := s.AllowRate("acct2", 1, 1.0/3600, now, true); ok {
		t.Fatal("the bucket before the refusing one was not spent")
	}
	if n := failures(t, s, u.ID, "192.0.2.1"); n != 0 {
		t.Fatalf("a refused attempt reserved %d", n)
	}
}

// With the counter full nothing more is reserved and nothing is counted account-wide;
// an unknown account spends the buckets and reserves nothing.
func TestReservePasswordAttemptCountsOnlyAReservedAttempt(t *testing.T) {
	t.Parallel()
	stores, u := signInReplicas(t, 1)
	s, now := stores[0], time.Now()
	for i := 1; i <= MaxFailedLogins; i++ {
		n, err := s.ReservePasswordAttempt(rates(now, 100, "a"), u.ID, "192.0.2.1")
		if err != nil || n != i {
			t.Fatalf("attempt %d: %d %v", i, n, err)
		}
	}
	n, err := s.ReservePasswordAttempt(rates(now, 100, "a"), u.ID, "192.0.2.1")
	if err != nil || n != 0 {
		t.Fatalf("a full counter reserved: %d %v", n, err)
	}
	if got := failures(t, s, u.ID, AccountWideSource); got != MaxFailedLogins {
		t.Fatalf("account-wide count %d, want %d: a refused reservation was counted", got, MaxFailedLogins)
	}
	if n, err := s.ReservePasswordAttempt(rates(now, 100, "b"), "", "192.0.2.1"); err != nil || n != 0 {
		t.Fatalf("an unknown account: %d %v", n, err)
	}
	if spent(t, s, "b", now, 100) != 1 {
		t.Fatal("an unknown account's attempt did not spend its bucket once")
	}
}

// Replicas racing one account and address reserve exactly MaxFailedLogins attempts and
// count exactly those account-wide; racing one bucket they spend exactly its burst.
func TestReservePasswordAttemptRacesHoldTheLimits(t *testing.T) {
	t.Parallel()
	stores, u := signInReplicas(t, 6)
	now := time.Now()
	var reserved, allowed atomic.Int32
	together(t, stores, func(_ int, s *Store) error {
		for range 5 {
			n, err := s.ReservePasswordAttempt(rates(now, 1000, "wide"), u.ID, "192.0.2.9")
			if err != nil {
				return err
			}
			if n > 0 {
				reserved.Add(1)
			}
		}
		return nil
	})
	if reserved.Load() != MaxFailedLogins {
		t.Fatalf("30 racing attempts reserved %d, want %d", reserved.Load(), MaxFailedLogins)
	}
	if got := failures(t, stores[0], u.ID, AccountWideSource); got != MaxFailedLogins {
		t.Fatalf("account-wide count %d, want %d", got, MaxFailedLogins)
	}
	const burst = 7
	together(t, stores, func(i int, s *Store) error {
		for range 3 {
			_, err := s.ReservePasswordAttempt(rates(now, burst, "narrow", "after"), "", "")
			if errors.Is(err, ErrRateLimited) {
				continue
			}
			if err != nil {
				return err
			}
			allowed.Add(1)
		}
		return nil
	})
	if allowed.Load() != burst {
		t.Fatalf("18 racing requests on a bucket of %d were allowed %d times", burst, allowed.Load())
	}
	if n := spent(t, stores[0], "after", now, burst); n != burst {
		t.Fatalf("the second bucket was spent %d times, want %d", n, burst)
	}
}

// spent is how many requests a bucket of burst (refilling burst an hour) holds spent at
// now, read from its row: each spend moves tat on one interval.
func spent(t *testing.T, s *Store, bucket string, now time.Time, burst float64) int64 {
	t.Helper()
	var tat int64
	if err := s.db.QueryRow(`SELECT COALESCE((SELECT tat FROM rate_limits WHERE bucket=?), 0)`, bucket).Scan(&tat); err != nil {
		t.Fatal(err)
	}
	if tat == 0 {
		return 0
	}
	n, interval, _ := gcra(burst, burst/3600, now)
	return (tat - n) / interval
}

func putHandle(t *testing.T, s *Store, u *User, handle string, expires time.Time) {
	t.Helper()
	if err := s.PutOpaqueLogin(handle, u.ID, u.Username, "login", 1, "sealed", expires, OpaquePressure{NameHash: "n"}, "", ""); err != nil {
		t.Fatal(err)
	}
}

// A handle is spent once however many replicas race to finish it, and a refused bucket
// leaves it unspent.
func TestTakeOpaqueLoginWithRates(t *testing.T) {
	t.Parallel()
	stores, u := signInReplicas(t, 6)
	s, now := stores[0], time.Now()
	putHandle(t, s, u, "h-race", now.Add(time.Minute))
	var taken atomic.Int32
	together(t, stores, func(_ int, s *Store) error {
		l, err := s.TakeOpaqueLogin(rates(now, 100, "finish"), "h-race", "login", now)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if l.UserID != u.ID || l.SealedState != "sealed" || l.Credential != 1 || l.Pressure.NameHash != "n" {
			t.Errorf("took %+v", l)
		}
		taken.Add(1)
		return nil
	})
	if taken.Load() != 1 {
		t.Fatalf("one handle was spent %d times", taken.Load())
	}

	putHandle(t, s, u, "h-limited", now.Add(time.Minute))
	if ok, _ := s.AllowRate("spent", 1, 1.0/3600, now, true); !ok {
		t.Fatal("setup")
	}
	if _, err := s.TakeOpaqueLogin(rates(now, 1, "spent"), "h-limited", "login", now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("an empty bucket answered %v", err)
	}
	if _, err := s.TakeOpaqueLogin(rates(now, 1, "fresh"), "h-limited", "login", now); err != nil {
		t.Fatalf("a refused finish spent its handle: %v", err)
	}
	putHandle(t, s, u, "h-old", now.Add(-time.Second))
	if _, err := s.TakeOpaqueLogin(rates(now, 1, "old"), "h-old", "login", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired handle answered %v", err)
	}
	if ok, _ := s.AllowRate("old", 1, 1.0/3600, now, true); ok {
		t.Fatal("a finish on an expired handle did not spend its bucket")
	}
}

// The session's sign-in bookkeeping commits with it: the address's and second-factor
// failures go, other addresses' and the account-wide count stay, the audit row is there;
// a session that is refused, or whose audit row fails, clears nothing and records nothing.
func TestSessionSignInCommitsWithTheSession(t *testing.T) {
	t.Parallel()
	stores, u := signInReplicas(t, 1)
	s := stores[0]
	for _, src := range []string{"192.0.2.1", "192.0.2.2", "", AccountWideSource} {
		if _, err := s.RecordFailedLogin(u.ID, src); err != nil {
			t.Fatal(err)
		}
	}
	createWith := func(id, auditID string) (string, error) {
		audit := &AuditEvent{ID: auditID, ActorID: u.ID, Action: "auth.login_success", TargetID: u.ID, TargetType: "user", Outcome: "success"}
		return audit.ID, s.CreateSession(&Session{ID: id, UserID: u.ID, SessionTokenHash: id, ExpiresAt: time.Now().Add(time.Hour), Org: u.Org(),
			SignIn: &SessionSignIn{Source: "192.0.2.1", Audit: audit}})
	}
	create := func(id string) (string, error) { return createWith(id, uuid.NewString()) }
	audited := func(id string) bool {
		var ok bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=? AND org_id=?)`, id, u.Org().id).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if _, err := s.db.Exec(`UPDATE users SET status='disabled' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	refused, err := create("s-refused")
	if !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("a disabled account's session: %v", err)
	}
	if failures(t, s, u.ID, "192.0.2.1") != 1 || failures(t, s, u.ID, "") != 1 || audited(refused) {
		t.Fatal("a refused session cleared failures or left its audit row")
	}
	if _, err := s.db.Exec(`UPDATE users SET status='active' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	taken := uuid.NewString() // an audit row that cannot be written: its ID is in use
	if err := s.RecordAuditEvent(&AuditEvent{ID: taken, Action: "other", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	if _, err := createWith("s-unaudited", taken); err == nil {
		t.Fatal("a session whose audit row failed was created")
	}
	var sessions int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id='s-unaudited'`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatal("a session whose audit row failed was kept", sessions, err)
	}
	if failures(t, s, u.ID, "192.0.2.1") != 1 || failures(t, s, u.ID, "") != 1 {
		t.Fatal("a session whose audit row failed cleared failures")
	}
	ok, err := create("s-ok")
	if err != nil {
		t.Fatal(err)
	}
	if failures(t, s, u.ID, "192.0.2.1") != 0 || failures(t, s, u.ID, "") != 0 {
		t.Fatal("the session left the address's or second-factor failures")
	}
	if failures(t, s, u.ID, "192.0.2.2") != 1 || failures(t, s, u.ID, AccountWideSource) != 1 {
		t.Fatal("the session cleared another address's failures or the account-wide count")
	}
	if !audited(ok) {
		t.Fatal("the sign-in's audit row did not commit with the session")
	}
}
