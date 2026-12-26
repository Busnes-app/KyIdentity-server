package store

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func changeSuiteTestEmail(org *OrgStore, u *User) error {
	stored, err := org.EditUser(u.ID, nil, func(next *User) (bool, error) {
		next.Email = u.Email
		return false, nil
	})
	if err == nil {
		*u = *stored
	}
	return err
}

func TestSuiteMailboxVerifiesOnlyAllocatedPrimary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, email, mailbox string
		verified             bool
	}{
		{"suite primary", "owned@suite.example", "owned@suite.example", true},
		{"typed suite address", "typed@suite.example", "", false},
		{"Unicode fold-equivalent primary", "ſam@suite.example", "sam@suite.example", false},
		{"Unicode lowercase-equivalent primary", "Kim@suite.example", "kim@suite.example", false},
		{"domain canonical primary", "sam@SUITE.EXAMPLE", "sam@suite.example", true},
		{"different local case", "SAM@SUITE.EXAMPLE", "sam@suite.example", false},
		{"external primary", "owner@external.example", "owned@suite.example", false},
		{"custom domain primary", "owner@customer.example", "owned@suite.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, org, u := mailboxFixture(t, "suite.example")
			u.Email = tc.email
			if err := changeSuiteTestEmail(org, u); err != nil {
				t.Fatal(err)
			}
			if tc.mailbox != "" {
				if _, _, err := org.SetMailboxAddress(u.ID, tc.mailbox, false, nil); err != nil {
					t.Fatal(err)
				}
			}
			got, err := org.GetUserByID(u.ID)
			if err != nil || (got.EmailVerifiedAt != nil) != tc.verified {
				t.Fatalf("verified=%v, want %v: %v", got.EmailVerifiedAt != nil, tc.verified, err)
			}
		})
	}
}

func TestSuiteMailboxVerificationFollowsBindingAndPrimary(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	u.Email = "owned@suite.example"
	if err := changeSuiteTestEmail(org, u); err != nil {
		t.Fatal(err)
	}
	got, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil)
	if err != nil || got.EmailVerifiedAt == nil {
		t.Fatal("allocation did not verify", err)
	}
	first := *got.EmailVerifiedAt
	if got, changed, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil || changed || !got.EmailVerifiedAt.Equal(first) {
		t.Fatal("retry changed verification", changed, err)
	}
	if _, _, err := org.SetMailboxAddress(u.ID, "moved@suite.example", true, nil); !errors.Is(err, ErrMailboxSignsIn) {
		t.Fatal("the mailbox that confirms the sign-in address moved", err)
	}
	if got, err = org.GetUserByID(u.ID); err != nil || got.MailboxAddress != u.Email || !got.EmailVerifiedAt.Equal(first) {
		t.Fatal("a refused move changed the account", err)
	}
	// An older writer still moves it.
	if _, err := s.db.Exec(`UPDATE users SET mailbox_address='moved@suite.example' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if got, err = org.GetUserByID(u.ID); err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("former allocation stayed verified", err)
	}
	// The old address is now merely typed; another identity can own its mailbox only
	// after the old primary also moves. No timestamp or domain match is inherited.
	got.Email = "new@external.example"
	if err := changeSuiteTestEmail(org, got); err != nil {
		t.Fatal(err)
	}
	// Written past the store, the move left no entry, so the address can still move.
	other := testOrgUser(t, org, "user")
	other.Email = u.Email
	if err := changeSuiteTestEmail(org, other); err != nil {
		t.Fatal(err)
	}
	other, err = org.GetUserByID(other.ID)
	if err != nil || other.EmailVerifiedAt != nil {
		t.Fatal("typed/reassigned primary inherited proof", err)
	}
	// Fresh allocation proves the new owner separately.
	other, _, err = org.SetMailboxAddress(other.ID, other.Email, false, nil)
	if err != nil || other.EmailVerifiedAt == nil || !other.EmailVerifiedAt.After(first) {
		t.Fatal("new allocation did not create fresh proof", err)
	}
	other.Email = "changed@external.example"
	if err := changeSuiteTestEmail(org, other); err != nil {
		t.Fatal(err)
	}
	other, err = org.GetUserByID(other.ID)
	if err != nil || other.EmailVerifiedAt != nil {
		t.Fatal("primary change kept verification", err)
	}
	// The allocation and its verification roll back if the audit cannot commit.
	audit := &AuditEvent{ID: uuid.NewString(), Action: "test.suite_rebind", Outcome: "success", TargetID: u.ID, TargetType: "user"}
	if err := s.RecordAuditEvent(audit); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email=?,email_verified_at=NULL WHERE org_id=? AND id=?`, "moved@suite.example", org.org, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.SetMailboxAddress(u.ID, "moved@suite.example", true, audit); err == nil {
		t.Fatal("duplicate audit accepted")
	}
	got, err = org.GetUserByID(u.ID)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("failed audited repair persisted proof", err)
	}
	repair := &AuditEvent{ID: uuid.NewString(), Action: "test.suite_rebind", Outcome: "success", CreatedAt: time.Now().UTC()}
	got, changed, err := org.SetMailboxAddress(u.ID, "moved@suite.example", true, repair)
	if err != nil || !changed || got.EmailVerifiedAt == nil {
		t.Fatal("audited same-mailbox repair failed", err)
	}
}

// These writes deliberately bypass every current store mutation, as a replica
// running the previous release would. The same test runs on both databases.
func TestSuiteMailboxVerificationOldWriter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, query string
		verified    bool
	}{
		{"primary changed", `UPDATE users SET email='changed@external.example' WHERE id=?`, false},
		{"Unicode folded primary", `UPDATE users SET email='ſam@suite.example' WHERE id=?`, false},
		{"binding moved", `UPDATE users SET mailbox_address='moved@suite.example' WHERE id=?`, false},
		{"binding removed", `UPDATE users SET mailbox_address=NULL WHERE id=?`, false},
		{"local case changed", `UPDATE users SET email='SAM@SUITE.EXAMPLE' WHERE id=?`, false},
		{"domain case only", `UPDATE users SET email='sam@SUITE.EXAMPLE' WHERE id=?`, true},
		{"unchanged binding", `UPDATE users SET mailbox_address=mailbox_address WHERE id=?`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, org, u := mailboxFixture(t, "suite.example")
			u.Email = "sam@suite.example"
			if err := changeSuiteTestEmail(org, u); err != nil {
				t.Fatal(err)
			}
			if got, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil || got.EmailVerifiedAt == nil {
				t.Fatal("allocation did not verify", err)
			}
			if _, err := s.db.Exec(tc.query, u.ID); err != nil {
				t.Fatal(err)
			}
			got, err := org.GetUserByID(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			if (got.EmailVerifiedAt != nil) != tc.verified {
				t.Fatalf("verified=%v, want %v", got.EmailVerifiedAt != nil, tc.verified)
			}
		})
	}
}

func TestSuiteMailboxPlatformReAddDoesNotRepairVerification(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	u.Email = "sam@suite.example"
	if err := changeSuiteTestEmail(org, u); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=NULL WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	// No audit and no overwrite, as with a members:write idempotent re-add.
	if err := s.inTx(func(tx *sql.Tx) error {
		status, _, inv, notice, err := s.Platform().AddMember(tx, rowTime(), testCaller, org.org, u.Email, "Sam", u.Email, "")
		if err == nil && (status != 200 || inv != nil || notice != nil) {
			t.Fatalf("re-add changed the member: %d", status)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	got, err := org.GetUserByID(u.ID)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("platform re-add repaired verification", err)
	}
	// Staff's audited overwrite remains the one repair authority.
	audit := &AuditEvent{ID: uuid.NewString(), Action: "admin.user_mailbox_address_changed", Outcome: "success", TargetID: u.ID, TargetType: "user"}
	got, changed, err := org.SetMailboxAddress(u.ID, u.Email, true, audit)
	if err != nil || !changed || got.EmailVerifiedAt == nil {
		t.Fatal("staff repair failed", err)
	}
}

// SQL cannot perform IDNA lookup mapping. Binding moves revoke conservatively
// even for a primary whose Unicode domain normalized to the old allocated one.
func TestSuiteMailboxOldWriterIDNABindingMove(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "xn--bcher-kva.example", "suite.example")
	u.Email = "sam@bücher.example"
	if err := changeSuiteTestEmail(org, u); err != nil {
		t.Fatal(err)
	}
	if got, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil || got.EmailVerifiedAt == nil {
		t.Fatal("IDNA allocation did not verify", err)
	}
	if _, err := s.db.Exec(`UPDATE users SET mailbox_address='moved@suite.example' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := org.GetUserByID(u.ID)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("old writer left IDNA primary verified", err)
	}
}

func TestSuiteMailboxExternalProofOnBindingChange(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	if _, _, err := org.SetMailboxAddress(u.ID, "sam@suite.example", false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=?,email_verified_source='email' WHERE id=?`, rowTime(), u.ID); err != nil {
		t.Fatal(err)
	}
	// An old writer rewriting the same profile must preserve independent proof.
	if _, err := s.db.Exec(`UPDATE users SET email=email,mailbox_address=mailbox_address WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := org.GetUserByID(u.ID)
	if err != nil || got.EmailVerifiedAt == nil {
		t.Fatal("unchanged external primary lost proof", err)
	}
	got, _, err = org.SetMailboxAddress(u.ID, "moved@suite.example", true, nil)
	if err != nil || got.EmailVerifiedAt == nil {
		t.Fatal("binding move lost independent email proof", err)
	}
	stored, err := org.GetUserByID(u.ID)
	if err != nil || stored.EmailVerifiedAt == nil {
		t.Fatal("stored proof differs from returned proof", err)
	}
}

func suiteVerificationSource(t *testing.T, s *Store, id string) string {
	t.Helper()
	var source string
	if err := s.db.QueryRow(`SELECT email_verified_source FROM users WHERE id=?`, id).Scan(&source); err != nil {
		t.Fatal(err)
	}
	return source
}

// Matching primary and mailbox alone cannot identify the proof's origin. An
// emailed reset replaces allocation provenance even when its timestamp existed.
// A person keeps the mailbox they sign in with, whatever confirmed the address.
func TestSuiteMailboxMailedProofKeepsTheBinding(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	u.Email = "sam@suite.example"
	if err := changeSuiteTestEmail(org, u); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil {
		t.Fatal(err)
	}
	if source := suiteVerificationSource(t, s, u.ID); source != "suite_allocation" {
		t.Fatalf("allocation source %q", source)
	}
	raw, err := org.IssueAccountToken(u.ID, "reset", "email", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	if source := suiteVerificationSource(t, s, u.ID); source != "email" {
		t.Fatalf("mailed proof source %q", source)
	}
	// Then the same mailbox written otherwise, which ends the proof.
	for _, email := range []string{"", "Sam@Suite.example", "sam+work@suite.example"} {
		if email != "" {
			if _, err := s.db.Exec(`UPDATE users SET email=? WHERE id=?`, email, u.ID); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := org.SetMailboxAddress(u.ID, "other@suite.example", true, nil); !errors.Is(err, ErrMailboxSignsIn) {
			t.Fatalf("%q: moved the mailbox its account signs in with: %v", email, err)
		}
		got, err := org.GetUserByID(u.ID)
		if err != nil || got.MailboxAddress != "sam@suite.example" {
			t.Fatal("a refused move changed the account", err)
		}
	}
}

func TestSuiteMailboxProofSourceRevocation(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"email", "installer", "suite_allocation"} {
		for _, write := range []string{"mailbox API", "mailbox old writer", "primary API", "primary old writer"} {
			t.Run(source+"/"+write, func(t *testing.T) {
				s, org, u := mailboxFixture(t, "suite.example")
				u.Email = "sam@suite.example"
				if err := changeSuiteTestEmail(org, u); err != nil {
					t.Fatal(err)
				}
				if _, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.Exec(`UPDATE users SET email_verified_source=? WHERE id=?`, source, u.ID); err != nil {
					t.Fatal(err)
				}
				switch write {
				case "mailbox API":
					_, _, err := org.SetMailboxAddress(u.ID, "other@suite.example", true, nil)
					if !errors.Is(err, ErrMailboxSignsIn) {
						t.Fatal(err)
					}
					return // nothing changed (TestSuiteMailboxVerificationFollowsBindingAndPrimary)
				case "mailbox old writer":
					if _, err := s.db.Exec(`UPDATE users SET mailbox_address='other@suite.example' WHERE id=?`, u.ID); err != nil {
						t.Fatal(err)
					}
				case "primary API":
					u.Email = "changed@external.example"
					if err := changeSuiteTestEmail(org, u); err != nil {
						t.Fatal(err)
					}
				case "primary old writer":
					if _, err := s.db.Exec(`UPDATE users SET email='changed@external.example' WHERE id=?`, u.ID); err != nil {
						t.Fatal(err)
					}
				}
				got, err := org.GetUserByID(u.ID)
				if err != nil {
					t.Fatal(err)
				}
				want := (write == "mailbox API" || write == "mailbox old writer") && source != "suite_allocation"
				if (got.EmailVerifiedAt != nil) != want {
					t.Fatalf("verified=%v, want %v", got.EmailVerifiedAt != nil, want)
				}
				wantSource := ""
				if want {
					wantSource = source
				}
				if actual := suiteVerificationSource(t, s, u.ID); actual != wantSource {
					t.Fatalf("source=%q want %q", actual, wantSource)
				}
			})
		}
	}
}

func TestSuiteMailboxOldWriterMailedProofSource(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	if _, _, err := org.SetMailboxAddress(u.ID, "sam@suite.example", false, nil); err != nil {
		t.Fatal(err)
	}
	// A pre-provenance replica redeems a mailed link without naming the new column.
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=? WHERE id=?`, rowTime(), u.ID); err != nil {
		t.Fatal(err)
	}
	if source := suiteVerificationSource(t, s, u.ID); source != "email" {
		t.Fatalf("old mailed writer source %q", source)
	}
	if _, err := s.db.Exec(`UPDATE users SET mailbox_address='other@suite.example' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := org.GetUserByID(u.ID)
	if err != nil || got.EmailVerifiedAt == nil {
		t.Fatal("old writer lost mailed proof", err)
	}
}

// Upgrade existing independent proof without granting any new timestamps, and
// keep provenance stable if an unversioned database replays the migration.
func TestEmailVerificationSourceUpgradeAndReplay(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = saved[:slices.IndexFunc(saved, func(m migration) bool { return m.name == "email_verification_source" })]
	path := filepath.Join(t.TempDir(), "before-source.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	proved := createTestUserNamed(t, s, "proved")
	unproved := createTestUserNamed(t, s, "unproved")
	when := rowTime()
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=? WHERE id=?`, when, proved.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	s, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	s.sealKey = bytes.Repeat([]byte{7}, 32)
	defer s.Close()
	check := func() {
		t.Helper()
		got, err := s.PrincipalByID(proved.ID)
		if err != nil || got.EmailVerifiedAt == nil || !got.EmailVerifiedAt.Equal(when) {
			t.Fatal("upgrade changed existing proof", err)
		}
		if source := suiteVerificationSource(t, s, proved.ID); source != "email" {
			t.Fatalf("legacy independent source %q", source)
		}
		got, err = s.PrincipalByID(unproved.ID)
		if err != nil || got.EmailVerifiedAt != nil || suiteVerificationSource(t, s, unproved.ID) != "" {
			t.Fatal("upgrade granted new proof", err)
		}
	}
	check()
	migrate := migrateEmailVerificationSource
	if s.postgres {
		migrate = migrateEmailVerificationSourcePostgres
	}
	for range 2 {
		if err := s.inTx(migrate); err != nil {
			t.Fatal(err)
		}
		check()
	}
	if _, _, err := s.SetSuiteEmailDomains([]string{"suite.example"}, nil); err != nil {
		t.Fatal(err)
	}
	org := testOrg(t, s, "customer")
	allocated := testOrgUser(t, org, "user")
	allocated.Email = "sam@suite.example"
	if err := changeSuiteTestEmail(org, allocated); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.SetMailboxAddress(allocated.ID, allocated.Email, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.inTx(migrate); err != nil {
		t.Fatal(err)
	}
	if source := suiteVerificationSource(t, s, allocated.ID); source != "suite_allocation" {
		t.Fatalf("replay changed allocation source %q", source)
	}
}
