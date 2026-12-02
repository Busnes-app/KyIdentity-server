package store

import (
	"errors"
	"testing"
	"time"
)

func TestPostgresIdleWorkersSkipWriterLock(t *testing.T) {
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, poll := range []struct {
		name string
		run  func() error
	}{
		{"logout", func() error { _, err := s.Platform().ClaimLogoutDelivery(time.Minute); return err }},
		{"sync", func() error { _, err := s.ClaimDueSyncEvents(5, time.Minute); return err }},
		{"platform events", func() error { _, err := s.Platform().ClaimPlatformEvent(time.Minute); return err }},
		{"reconcile", func() error { _, err := s.ClaimReconcileJob(time.Minute); return err }},
		{"HR", func() error {
			_, err := s.ClaimHR()
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}},
		{"alert mail", func() error {
			_, err := s.DeliverAlerts(t.Context(), time.Now(), func(string, string, string) error {
				t.Error("sent mail from an empty queue")
				return nil
			})
			return err
		}},
	} {
		t.Run(poll.name, func(t *testing.T) {
			before := lockAttempts()["global"]
			if err := poll.run(); err != nil {
				t.Fatal(err)
			}
			if n := lockAttempts()["global"] - before; n != 0 {
				t.Fatalf("empty poll took %d global writer locks", n)
			}
		})
	}
}
