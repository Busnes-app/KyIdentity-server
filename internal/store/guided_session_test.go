package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// A setup credential slides with use, stops at the cap from creation, never revives once
// expired, and a resume replaces it with one that works only for a pending guided holder.
func TestGuidedSessionSlidesToCapAndResumes(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	grant := strings.Repeat("a", 64)
	org, err := lifecycle(s, "create", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		_, o, err := s.Platform().CreateGuidedOrg(tx, at, testCaller, NewGuidedOrg{
			NewOrg: NewOrg{
				Name: "Guided slide", HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
				HolderEmail: "slide@mail.example.test", HolderName: "Test Holder", HolderMailboxAddress: "slide@mail.example.test",
				BillingRef: "guided-slide", Revision: 1,
			}, OnboardingGrantHash: crypto.HashSHA256(grant), OnboardingDeadline: rowTime().Add(29 * time.Minute).Unix(),
		}, "guided-slide")
		return o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	user := org.AccountHolderUserID
	// login/start reads the same answer in its one LoginSubject read.
	agrees := func(want bool) {
		t.Helper()
		u, err := s.PrincipalByID(user)
		if err != nil || u == nil {
			t.Fatal(err)
		}
		if subject, err := s.LoginSubject(u.Username, "iph_0123456789abcdef"); err != nil || subject.GuidedResumable != want {
			t.Fatalf("LoginSubject.GuidedResumable = %v (%v), GuidedResumable = %v", subject.GuidedResumable, err, want)
		}
	}
	if ok, err := s.GuidedResumable(ctx, user); err != nil || ok {
		t.Fatalf("resumable before the credential step: %v %v", ok, err)
	}
	agrees(false)
	if _, err := s.ResumeGuided(ctx, user); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resume before the credential step: %v", err)
	}
	setup, err := s.RegisterGuidedCredential(ctx, user, grant, 1, 1, []byte("record"))
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// expiresIn reports whether the credential expires between lo and hi from now.
	expiresIn := func(raw string, lo, hi time.Duration) bool {
		t.Helper()
		now := time.Now().UTC()
		return count(t, s, `SELECT COUNT(*) FROM webauthn_challenges WHERE challenge=? AND purpose=? AND expires_at>? AND expires_at<=?`,
			crypto.HashSHA256(raw), guidedSessionPurpose, now.Add(lo), now.Add(hi)) == 1
	}
	live := func(raw string) bool {
		t.Helper()
		ok, err := s.GuidedSetupLive(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	age := func(created, left time.Duration) {
		t.Helper()
		exec(`UPDATE users SET guided_credential_at=? WHERE id=?`, time.Now().Add(-created).Unix(), user)
		exec(`UPDATE webauthn_challenges SET expires_at=? WHERE user_id=? AND purpose=?`, time.Now().UTC().Add(left), user, guidedSessionPurpose)
	}
	if !expiresIn(setup, 9*time.Minute, GuidedSessionTTL) {
		t.Fatal("the first credential does not get the sliding window")
	}

	// (The deadline is at most 30 minutes out, so the test ages guided_credential_at instead.)
	// Sliding: use 20 minutes in extends the credential to a full window from now.
	age(20*time.Minute, time.Minute)
	if err := s.ExtendGuidedSession(ctx, setup); err != nil || !expiresIn(setup, 9*time.Minute, GuidedSessionTTL) {
		t.Fatalf("slide: %v", err)
	}
	// The cap: at 55 minutes the window stops at 60 minutes from creation, and stays there.
	age(55*time.Minute, time.Minute)
	for range 2 {
		if err := s.ExtendGuidedSession(ctx, setup); err != nil || !expiresIn(setup, 4*time.Minute, 5*time.Minute) {
			t.Fatalf("cap: %v", err)
		}
	}
	// A step's rotation obeys the same cap.
	age(58*time.Minute, time.Minute)
	completed, next, err := s.ApplyGuidedSetupStep(ctx, setup, func(*sql.Tx, time.Time, OrgID, string) error { return nil })
	if err != nil || completed || !expiresIn(next, time.Minute, 2*time.Minute) {
		t.Fatalf("rotation past the cap: %v %v", completed, err)
	}
	if live(setup) {
		t.Fatal("the rotated credential still works")
	}
	setup = next
	// Expired stays refused, by every entry.
	age(30*time.Minute, -time.Second)
	if err := s.ExtendGuidedSession(ctx, setup); !errors.Is(err, ErrNotFound) || live(setup) {
		t.Fatalf("extend revived an expired credential: %v", err)
	}
	if _, _, err := s.ApplyGuidedSetupStep(ctx, setup, func(*sql.Tx, time.Time, OrgID, string) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("step on an expired credential: %v", err)
	}

	// Resume: the holder is back with a fresh credential and a fresh cap; the old one is gone.
	if ok, err := s.GuidedResumable(ctx, user); err != nil || !ok {
		t.Fatalf("resumable: %v %v", ok, err)
	}
	agrees(true)
	fresh, err := s.ResumeGuided(ctx, user)
	if err != nil || !live(fresh) || live(setup) || !expiresIn(fresh, 9*time.Minute, GuidedSessionTTL) {
		t.Fatalf("resume: %v", err)
	}
	if _, err := newSessionFor(s, user); err == nil {
		t.Fatal("a resumed holder obtained a normal session")
	}
	// Not for another account.
	if _, err := s.ResumeGuided(ctx, "someone-else"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resume for another user: %v", err)
	}
	// Once a factor is proved the password buys only the right to prove that factor.
	exec(`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES('fixture-factor',?,'fixture-credential','fixture-key',0,'fixture',?,?)`, user, time.Now(), time.Now())
	exec(`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at) VALUES('fixture-other',?,'fixture-other-credential','fixture-other-key',0,'fixture',?)`, user, time.Now())
	exec(`UPDATE users SET guided_factor_id='fixture-factor',guided_factor_bit=4 WHERE id=?`, user)
	agrees(true)
	confirm, err := s.ResumeGuided(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.GuidedConfirmState(ctx, confirm)
	if err != nil || st == nil || st.Confirm != "passkey" || st.FactorID != "fixture-factor" {
		t.Fatalf("confirm state: %+v %v", st, err)
	}
	if live(confirm) || !live(fresh) {
		t.Fatal("the password alone reached setup, or ended the running one")
	}
	if st, err := s.GuidedConfirmState(ctx, fresh); st != nil || err != nil {
		t.Fatalf("a setup credential reads as a confirming one: %+v %v", st, err)
	}
	if err := s.ExtendGuidedSession(ctx, confirm); !errors.Is(err, ErrNotFound) {
		t.Fatalf("extend: %v", err)
	}
	none := func(*sql.Tx, time.Time, OrgID, string) error { return nil }
	if _, _, err := s.ApplyGuidedSetupStep(ctx, confirm, none); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a step on a confirming credential: %v", err)
	}
	prove := func(id string) func(*sql.Tx, time.Time, OrgID, string) error {
		return func(tx *sql.Tx, now time.Time, org OrgID, user string) error {
			return GuidedPasskeyProvedTx(tx, now, org, user, id, 1, false)
		}
	}
	if _, err := s.ConfirmGuidedFactor(ctx, confirm, prove("fixture-other")); !errors.Is(err, ErrGuidedFactor) {
		t.Fatalf("another passkey than the factor: %v", err)
	}
	if _, err := s.ConfirmGuidedFactor(ctx, fresh, prove("fixture-factor")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("confirm with a setup credential: %v", err)
	}
	age(30*time.Minute, 5*time.Minute)
	resumed, err := s.ConfirmGuidedFactor(ctx, confirm, prove("fixture-factor"))
	if err != nil || !live(resumed) || live(fresh) || !expiresIn(resumed, 9*time.Minute, GuidedSessionTTL) {
		t.Fatalf("confirm: %v", err)
	}
	if _, err := s.ConfirmGuidedFactor(ctx, confirm, prove("fixture-factor")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a spent confirming credential: %v", err)
	}

	// Neither works past the onboarding deadline, and a new password sign-in doesn't move it.
	if confirm, err = s.ResumeGuided(ctx, user); err != nil {
		t.Fatal(err)
	}
	exec(dialect(s, `DROP TRIGGER orgs_guided_write_once`))
	exec(`UPDATE orgs SET onboarding_deadline=? WHERE id=?`, time.Now().Add(-time.Second).Unix(), org.ID)
	if _, err := s.ConfirmGuidedFactor(ctx, confirm, prove("fixture-factor")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("confirm after the deadline: %v", err)
	}
	if _, err := s.ResumeGuided(ctx, user); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resume after the deadline: %v", err)
	}
	agrees(false)
}
