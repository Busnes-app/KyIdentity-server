package store

import (
	"sync"
	"testing"
	"time"
)

// Two sweepers may race, but an expired handle contributes exactly one failure.
func TestExpiredOpaqueLoginsAreSwept(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.PutOpaqueLogin("stale", "", "someone", "login", -1, "sealed", time.Now().Add(-time.Second), OpaquePressure{"hashed", "tenant.test", "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOpaqueLogin("fresh", "", "someone", "login", -1, "sealed", time.Now().Add(time.Minute), OpaquePressure{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := s.SweepOpaqueLogins(t.Context(), now, now.Add(-time.Minute)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_login_failures WHERE name_hash='hashed' AND source='192.0.2.1'`); n != 1 {
		t.Fatalf("%d failures, want one", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_logins`); n != 1 {
		t.Fatalf("%d login states left, want only the live one", n)
	}
}
