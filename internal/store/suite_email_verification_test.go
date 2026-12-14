package store

import (
	"database/sql"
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
		{"ASCII canonical primary", "SAM@SUITE.EXAMPLE", "sam@suite.example", true},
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
	got, _, err = org.SetMailboxAddress(u.ID, "moved@suite.example", true, nil)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("former allocation stayed verified", err)
	}
	// The old address is now merely typed; another identity can own its mailbox only
	// after the old primary also moves. No timestamp or domain match is inherited.
	got.Email = "new@external.example"
	if err := changeSuiteTestEmail(org, got); err != nil {
		t.Fatal(err)
	}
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
		{"ASCII case only", `UPDATE users SET email='SAM@SUITE.EXAMPLE' WHERE id=?`, true},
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
		status, _, inv, notice, err := s.Platform().AddMember(tx, rowTime(), testCaller, org.org, u.Email, "Sam", u.Email)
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
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=? WHERE id=?`, rowTime(), u.ID); err != nil {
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
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("binding move retained mismatching proof", err)
	}
	stored, err := org.GetUserByID(u.ID)
	if err != nil || stored.EmailVerifiedAt != nil {
		t.Fatal("stored proof differs from returned proof", err)
	}
}
