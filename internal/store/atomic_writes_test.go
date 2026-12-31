package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// On Postgres the per-request writes (rate limits, leases, MFA challenge/token updates,
// sweeps, the session touch, sign-in counters, audit rows, a platform token's last use)
// run on the pool without the writer lock: while another transaction holds it, each still
// answers at once instead of after lock_timeout.
func TestHotWritesDoNotWaitForTheWriterLock(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	if !s.Postgres() {
		t.Skip("SQLite has one writer; the unlocked pool is Postgres only")
	}
	if err := s.CreateSession(&Session{ID: "live", UserID: u.ID, SessionTokenHash: "live", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateMFAChallenge(&MFAChallenge{ID: "ch-1", UserID: u.ID, MethodType: "push", Status: "pending", Purpose: "login", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateMFAToken(&MFAToken{ID: "mfa-1", UserID: u.ID, TokenHash: "mfa-hash-1", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateWebAuthnChallenge(&WebAuthnChallenge{ID: "wa-1", UserID: u.ID, Challenge: "wa-chal-1", Purpose: "login", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.Platform().CreatePlatformToken("hot", []string{ScopeOrgsRead}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := tok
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
		"AcquireLease": func() error {
			rel, ok, err := s.AcquireLease("hot-lease", time.Minute)
			if err != nil {
				return err
			}
			if ok {
				rel()
			}
			return nil
		},
		"HoldLease": func() error {
			_, rel, ok, err := s.HoldLease(context.Background(), "hot-hold", 4*time.Second)
			if err != nil {
				return err
			}
			if ok {
				rel()
			}
			return nil
		},
		"TouchSession":  func() error { return s.TouchSession("live") },
		"ReserveFailed": func() error { _, err := s.ReserveFailedLogin(u.ID, "192.0.2.1"); return err },
		"ReleaseFailed": func() error { return s.ReleaseFailedLogin(u.ID, "192.0.2.1") },
		"RecordFailed":  func() error { _, err := s.RecordFailedLogin(u.ID, "192.0.2.1"); return err },
		"ClearFailed":   func() error { return s.ClearFailedLogins(u.ID, "192.0.2.1") },
		"ExpireFailed":  func() error { return s.DeleteExpiredLoginFailures() },
		"FailStepUp":    func() error { return s.FailStepUpChallenge("missing-hash") },
		"CreateMFAChallenge": func() error {
			return s.CreateMFAChallenge(&MFAChallenge{ID: uuid.NewString(), UserID: u.ID, MethodType: "push", Status: "pending", Purpose: "step_up", ExpiresAt: time.Now().UTC().Add(time.Minute)})
		},
		"TransitionMFAChallenge": func() error {
			_, err := s.TransitionMFAChallengeStatus("ch-1", "pending", "approved")
			return err
		},
		"ReserveMFAAttempt": func() error {
			_, err := s.ReserveMFAAttempt("mfa-1", 5)
			return err
		},
		"ConsumeMFAToken": func() error {
			_, err := s.ConsumeMFAToken("mfa-1")
			return err
		},
		"CreateWebAuthnChallenge": func() error {
			return s.CreateWebAuthnChallenge(&WebAuthnChallenge{ID: uuid.NewString(), UserID: u.ID, Challenge: uuid.NewString(), Purpose: "login", ExpiresAt: time.Now().UTC().Add(time.Minute)})
		},
		"ConsumeWebAuthnChallenge": func() error {
			_, err := s.ConsumeWebAuthnChallenge("wa-chal-1", "login", u.ID)
			return err
		},
		"SweepSessions":          func() error { return s.CleanupExpiredSessions() },
		"SweepAuthCodes":         func() error { return s.DeleteExpiredAuthorizationCodes() },
		"SweepIssuedTokens":      func() error { return s.DeleteExpiredIssuedTokens() },
		"SweepMFAChallenges":     func() error { return s.DeleteExpiredMFAChallenges() },
		"SweepMFATokens":         func() error { return s.DeleteExpiredMFATokens() },
		"SweepWebAuthn":          func() error { return s.DeleteExpiredWebAuthnChallenges() },
		"SweepPairingTokens":     func() error { return s.DeleteExpiredDevicePairingTokens() },
		"SweepStepUp":            func() error { return s.DeleteExpiredStepUpTokens() },
		"SweepDeviceCodes":       func() error { return s.DeleteExpiredDeviceCodes() },
		"SweepAuditEvents":       func() error { return s.DeleteAuditEventsOlderThan(time.Now().UTC().Add(-time.Hour)) },
		"SweepKeyringTransfers":  func() error { return s.DeleteExpiredKeyringTransfers() },
		"SweepPasskeyBrowsers":   func() error { return s.DeleteOldPasskeyBrowsers() },
		"SweepAlerts":            func() error { return s.DeleteAlertsOlderThan(time.Now().UTC().Add(-time.Hour)) },
		"SweepHeldNotices":       func() error { return s.DeleteHeldNoticesOlderThan(time.Now().Add(-time.Hour)) },
		"SweepAccountTokensIdle": func() error { return s.DeleteExpiredAccountTokens() },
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
