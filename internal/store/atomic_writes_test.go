package store

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// On Postgres the per-request writes (rate limits, the session touch, sign-in counters,
// audit rows, a platform token's last use) run on the pool without the writer lock: while
// another transaction holds it, each still answers at once instead of after lock_timeout.
func TestHotWritesDoNotWaitForTheWriterLock(t *testing.T) {
	s, u := newStoreWithUser(t, "user")
	if !s.Postgres() {
		t.Skip("SQLite has one writer; the unlocked pool is Postgres only")
	}
	if err := s.CreateSession(&Session{ID: "live", UserID: u.ID, SessionTokenHash: "live", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.Platform().CreatePlatformToken("hot", []string{ScopeOrgsRead}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := tok
	if err := s.CreateMFAToken(&MFAToken{ID: "hot-mfa", UserID: u.ID, TokenHash: "hot-mfa", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	holder, err := s.db.Begin() // holds the writer lock until rolled back
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if busy, err := s.WriterLockHeldForTest(); err != nil || !busy {
		t.Fatalf("the lock is not held: %v %v", busy, err)
	}
	for name, write := range map[string]func() error{
		"AllowRate":       func() error { _, err := s.AllowRate("hot", 5, 1, time.Now(), true); return err },
		"SweepRateLimits": func() error { _, err := s.SweepRateLimits(time.Now()); return err },
		"TouchSession":    func() error { return s.TouchSession("live") },
		"ReserveFailed":   func() error { _, err := s.ReserveFailedLogin(u.ID, "192.0.2.1"); return err },
		"ReleaseFailed":   func() error { return s.ReleaseFailedLogin(u.ID, "192.0.2.1") },
		"RecordFailed":    func() error { _, err := s.RecordFailedLogin(u.ID, "192.0.2.1"); return err },
		"ClearFailed":     func() error { return s.ClearFailedLogins(u.ID, "192.0.2.1") },
		"ExpireFailed":    func() error { return s.DeleteExpiredLoginFailures() },
		"SpendPoW": func() error {
			_, err := s.SpendPoW(t.Context(), "hot-pow", time.Now().Add(time.Minute))
			return err
		},
		"RecordLoginSpray":  func() error { return s.RecordLoginSpray("hot-name", "hot.test", time.Now(), 100) },
		"ReserveMFAAttempt": func() error { _, err := s.ReserveMFAAttempt("hot-mfa", 5); return err },
		"ConsumeMFAToken":   func() error { _, err := s.ConsumeMFAToken("hot-mfa"); return err },
		"ConsumeWebAuthnChallenge": func() error {
			_, err := s.ConsumeWebAuthnChallenge("hot-challenge", "login", u.ID)
			return err
		},
		"RecordAuditEvent": func() error {
			return s.RecordAuditEvent(&AuditEvent{ID: uuid.NewString(), Action: "hot", Outcome: "success"})
		},
		"StaffRead": func() error {
			return s.DefaultOrg().RecordStaffRead(&AuditEvent{Action: "staff.read", Outcome: "success"})
		},
		"PlatformAudit": func() error {
			return s.Platform().RecordPlatformAudit("", &AuditEvent{ID: uuid.NewString(), Action: "platform.hot", Outcome: "success", CreatedAt: time.Now()})
		},
		"PlatformTokenUse": func() error { _, err := s.Platform().AuthenticatePlatformToken(raw); return err },
	} {
		start := time.Now()
		if err := write(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s waited %s behind the writer lock", name, d)
		}
	}
}
