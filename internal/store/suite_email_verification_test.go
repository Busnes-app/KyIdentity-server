package store

import (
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
	if _, _, err := org.SetMailboxAddress(u.ID, "moved@suite.example", false, audit); err == nil {
		t.Fatal("duplicate audit accepted")
	}
	got, err = org.GetUserByID(u.ID)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("failed audited repair persisted proof", err)
	}
	repair := &AuditEvent{ID: uuid.NewString(), Action: "test.suite_rebind", Outcome: "success", CreatedAt: time.Now().UTC()}
	got, changed, err := org.SetMailboxAddress(u.ID, "moved@suite.example", false, repair)
	if err != nil || !changed || got.EmailVerifiedAt == nil {
		t.Fatal("audited same-mailbox repair failed", err)
	}
}
