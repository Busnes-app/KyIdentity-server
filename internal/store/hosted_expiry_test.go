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

func TestExpireHostedDeleteAfterBounds(t *testing.T) {
	t.Parallel()
	for _, lane := range []string{"passkey", "guided"} {
		t.Run(lane, func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name   string
				offset time.Duration
				wantOK bool
			}{
				{"past", -time.Hour, false},
				{"now+7d-1s", 7*24*time.Hour - time.Second, false},
				{"now+7d", 7 * 24 * time.Hour, true},
				{"now+90d", 90 * 24 * time.Hour, true},
				{"now+90d+1s", 90*24*time.Hour + time.Second, false},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					s, cleanup := setupTestStore(t)
					defer cleanup()
					platformTestTokenRow(t, s)
					if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{ID: "domains-" + lane + "-" + tc.name, Action: "test", Outcome: "success"}); err != nil {
						t.Fatal(err)
					}

					var orgID string
					var activatedAt, completedAt *int64
					var started int64
					ref := lane + "-" + strings.NewReplacer("+", "p", "-", "m").Replace(tc.name)
					if lane == "passkey" {
						orgID, started = setupActivatedPasskeyOrg(t, s, ref)
						activatedAt = &started
					} else {
						orgID, started = setupCompletedGuidedOrg(t, s, ref)
						completedAt = &started
					}

					// Evaluate 2h after activation/completion so past (at-1h) is strictly
					// after started and strictly before at.
					at := time.Unix(started, 0).UTC().Add(2 * time.Hour)
					deleteAfter := at.Add(tc.offset).Unix()

					o, err := lifecycle(s, "expire-"+ref, func(tx *sql.Tx, _ time.Time) (*PlatformOrg, error) {
						return s.Platform().ExpireHostedOrg(tx, at, testCaller, orgID, 2, activatedAt, completedAt, deleteAfter)
					})
					if !tc.wantOK {
						if !isInputError(err) {
							t.Fatalf("%s (%d): err = %v, want InputError", tc.name, deleteAfter, err)
						}
						cur, err := s.Platform().PlatformOrg(orgID)
						if err != nil || cur.Status != "active" || cur.DeleteAfter != nil {
							t.Fatalf("%s mutated org: %+v (%v)", tc.name, cur, err)
						}
						return
					}
					if err != nil || o.Status != "deletion_scheduled" || o.DeleteAfter == nil || *o.DeleteAfter != deleteAfter {
						t.Fatalf("%s (%d): %+v (%v)", tc.name, deleteAfter, o, err)
					}
					if _, err := lifecycle(s, "delete-early-"+ref, func(tx *sql.Tx, _ time.Time) (*PlatformOrg, error) {
						return s.Platform().DeleteOrg(tx, at, testCaller, orgID)
					}); !errors.Is(err, ErrOrgState) {
						t.Fatalf("delete before delete_after: %v, want ErrOrgState", err)
					}
				})
			}
		})
	}
}

func TestExpireHostedAbandonmentStillAllowsPastDeadline(t *testing.T) {
	t.Parallel()
	for _, lane := range []string{"passkey", "guided"} {
		t.Run(lane, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			platformTestTokenRow(t, s)
			if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{ID: "domains-abandon-" + lane, Action: "test", Outcome: "success"}); err != nil {
				t.Fatal(err)
			}

			now := rowTime()
			grant := strings.Repeat("b", 64)
			var orgID string
			var at time.Time
			if lane == "passkey" {
				org, err := lifecycle(s, "create-abandon-pk", func(tx *sql.Tx, t0 time.Time) (*PlatformOrg, error) {
					_, o, _, err := s.Platform().CreateOrg(tx, t0, testCaller, NewOrg{
						Name: "Abandon PK", HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
						HolderEmail: "abandon-pk@mail.example.test", HolderName: "Holder", HolderMailboxAddress: "abandon-pk@mail.example.test",
						BillingRef: "abandon-pk", Revision: 1, PasskeyGrantHash: crypto.HashSHA256(grant),
					}, "abandon-pk")
					return o, err
				})
				if err != nil {
					t.Fatal(err)
				}
				orgID = org.ID
				at = now.Add(time.Hour)
			} else {
				deadline := now.Add(20 * time.Minute).Unix()
				org, err := lifecycle(s, "create-abandon-gd", func(tx *sql.Tx, t0 time.Time) (*PlatformOrg, error) {
					_, o, err := s.Platform().CreateGuidedOrg(tx, t0, testCaller, NewGuidedOrg{
						NewOrg: NewOrg{
							Name: "Abandon GD", HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
							HolderEmail: "abandon-gd@mail.example.test", HolderName: "Holder", HolderMailboxAddress: "abandon-gd@mail.example.test",
							BillingRef: "abandon-gd", Revision: 1,
						}, OnboardingGrantHash: crypto.HashSHA256(grant), OnboardingDeadline: deadline,
					}, "abandon-gd")
					return o, err
				})
				if err != nil {
					t.Fatal(err)
				}
				orgID = org.ID
				at = time.Unix(deadline, 0).UTC().Add(time.Minute)
			}

			// Zero and over-ceiling are still refused for unactivated abandonments.
			for _, tc := range []struct {
				name        string
				deleteAfter int64
			}{
				{"zero", 0},
				{"now+90d+1s", at.Add(90*24*time.Hour + time.Second).Unix()},
			} {
				if _, err := lifecycle(s, "refuse-"+tc.name, func(tx *sql.Tx, _ time.Time) (*PlatformOrg, error) {
					return s.Platform().ExpireHostedOrg(tx, at, testCaller, orgID, 2, nil, nil, tc.deleteAfter)
				}); !isInputError(err) {
					t.Fatalf("abandon %s: err = %v, want InputError", tc.name, err)
				}
			}

			// Billing passes its queued "now" timestamp when cleaning up an abandoned signup.
			abandonAt := at.Add(-time.Minute).Unix()
			o, err := lifecycle(s, "accept-abandon", func(tx *sql.Tx, _ time.Time) (*PlatformOrg, error) {
				return s.Platform().ExpireHostedOrg(tx, at, testCaller, orgID, 2, nil, nil, abandonAt)
			})
			if err != nil || o.Status != "deletion_scheduled" || o.DeleteAfter == nil || *o.DeleteAfter != abandonAt {
				t.Fatalf("abandonment failed: %+v (%v)", o, err)
			}
		})
	}
}

func isInputError(err error) bool {
	var in InputError
	return errors.As(err, &in)
}

func setupActivatedPasskeyOrg(t *testing.T, s *Store, ref string) (string, int64) {
	t.Helper()
	grant := strings.Repeat("a", 64)
	addr := ref + "@mail.example.test"
	org, err := lifecycle(s, "create-"+ref, func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		_, o, _, err := s.Platform().CreateOrg(tx, at, testCaller, NewOrg{
			Name: "Passkey " + ref, HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
			HolderEmail: addr, HolderName: "Test Holder", HolderMailboxAddress: addr,
			BillingRef: ref, Revision: 1, PasskeyGrantHash: crypto.HashSHA256(grant),
		}, ref)
		return o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	holder, err := s.HostedPasskeyHolder(grant)
	if err != nil || holder == nil {
		t.Fatalf("resolve holder: %v", err)
	}
	cred := &WebAuthnCredential{
		ID: "cred-" + ref, UserID: holder.ID, CredentialID: "cid-" + ref, PublicKeySPKI: "spki-" + ref, Name: "Passkey",
	}
	if err := s.Org(holder.Org()).ActivateHostedPasskey(grant, cred, nil, &AuditEvent{ID: "enrol-" + ref, ActorID: holder.ID, TargetID: holder.ID, TargetType: "user", Action: "mfa.passkey_enrol", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	checked, err := s.Platform().PlatformOrg(org.ID)
	if err != nil || checked.HostedHolderActivatedAt == nil {
		t.Fatalf("activated org: %+v (%v)", checked, err)
	}
	return org.ID, *checked.HostedHolderActivatedAt
}

func setupCompletedGuidedOrg(t *testing.T, s *Store, ref string) (string, int64) {
	t.Helper()
	now := rowTime()
	grant := strings.Repeat("c", 64)
	addr := ref + "@mail.example.test"
	org, err := lifecycle(s, "create-"+ref, func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		_, o, err := s.Platform().CreateGuidedOrg(tx, at, testCaller, NewGuidedOrg{
			NewOrg: NewOrg{
				Name: "Guided " + ref, HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
				HolderEmail: addr, HolderName: "Test Holder", HolderMailboxAddress: addr,
				BillingRef: ref, Revision: 1,
			}, OnboardingGrantHash: crypto.HashSHA256(grant), OnboardingDeadline: now.Add(20 * time.Minute).Unix(),
		}, ref)
		return o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	user := org.AccountHolderUserID
	var session string
	if err := s.UserWrite(user, func(tx *sql.Tx) error {
		var err error
		session, err = s.CompleteGuidedCredential(context.Background(), tx, user, crypto.HashSHA256(grant))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`UPDATE users SET guided_recovery_verified_at=? WHERE org_id=? AND id=?`, []any{now.Unix(), org.ID, user}},
		{`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES(?,?,?,?,0,'fixture',?,?)`, []any{"fac-" + ref, user, "fcid-" + ref, "fspki", now, now}},
		{`UPDATE users SET guided_factor_id=?,guided_factor_bit=4 WHERE org_id=? AND id=?`, []any{"fac-" + ref, org.ID, user}},
		{`INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'fixture')`, []any{org.ID, user}},
		{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'device','device',?,?,'')`, []any{org.ID, user, strings.Repeat("a", 80), strings.Repeat("a", 64)}},
		{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'recovery','recovery',?,'','')`, []any{org.ID, user, strings.Repeat("b", 80)}},
	} {
		if _, err := s.db.Exec(stmt.q, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.inTx(func(tx *sql.Tx) error {
		done, err := tryCompleteGuidedTx(tx, now, org.ID, user, crypto.HashSHA256(session))
		if err == nil && !done {
			t.Fatal("guided completion did not finish")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	checked, err := s.Platform().PlatformOrg(org.ID)
	if err != nil || checked.OnboardingCompletedAt == nil {
		t.Fatalf("completed guided org: %+v (%v)", checked, err)
	}
	return org.ID, *checked.OnboardingCompletedAt
}
