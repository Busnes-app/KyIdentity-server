package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A salt is spent once, and stays spent past its expiry by the grace, so a replica whose
// clock runs behind the sweeper's cannot accept its solution again.
func TestSpendPoWOnceAndSweepAfterTheGrace(t *testing.T) {
	t.Parallel()
	s, err := NewTest(filepath.Join(t.TempDir(), "pow.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	salt := "00112233445566778899aabbccddeeff"
	if ok, err := s.SpendPoW(ctx, salt, now); err != nil || !ok {
		t.Fatalf("first spend: %v %v", ok, err)
	}
	if ok, err := s.SpendPoW(ctx, salt, now); err != nil || ok {
		t.Fatalf("second spend: %v %v", ok, err)
	}
	// Swept by a replica whose clock is five minutes ahead: still spent.
	if err := s.SweepPoW(now.Add(5 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SpendPoW(ctx, salt, now); ok {
		t.Fatal("a sweep inside the grace freed a spent salt")
	}
	if err := s.SweepPoW(now.Add(PoWSpentGrace + time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SpendPoW(ctx, salt, now); !ok {
		t.Fatal("the sweep after the grace kept the row")
	}
}
