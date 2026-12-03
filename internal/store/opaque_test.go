package store

import (
	"testing"
	"time"
)

// Login states whose finish never came do not pile up: every start sweeps them.
func TestExpiredOpaqueLoginsAreSwept(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.PutOpaqueLogin("stale", "", "someone", "login", -1, "sealed", time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOpaqueLogin("fresh", "", "someone", "login", -1, "sealed", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM opaque_logins`); n != 1 {
		t.Fatalf("%d login states left, want only the live one", n)
	}
}
