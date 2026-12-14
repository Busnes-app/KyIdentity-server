package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

func TestAccountTokenRecipientCanonicalization(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		" SAM+Tag@Example.TEST ": "sam+tag@example.test",
		"sam@bücher.example":     "sam@xn--bcher-kva.example",
		"ſam@example.test":       "ſam@example.test",
		"Kim@example.test":       "Kim@example.test",
	} {
		if got, err := canonicalAccountRecipient(raw); err != nil || got != want {
			t.Fatalf("canonical recipient %q: %q %v", raw, got, err)
		}
	}
	if accountTokenRecipientMatches("sam@example.test", "ſam@example.test") || accountTokenRecipientMatches("kim@example.test", "Kim@example.test") {
		t.Fatal("different Unicode local parts matched")
	}
}

func assertEmailTokenRefused(t *testing.T, s *Store, raw string) {
	t.Helper()
	if live, err := s.AccountTokenLive(raw, "reset"); err != nil || live {
		t.Fatalf("refused token live=%v: %v", live, err)
	}
	if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("refused token redeemed: %v", err)
	}
}

func TestEmailedAccountTokenRecipientBinding(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	u.Email = "sam@suite.example"
	if err := changeSuiteTestEmail(org, u); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil {
		t.Fatal(err)
	}
	// A token with a nonmatching recorded destination cannot grant email proof,
	// even if it is otherwise live. This tests the recipient check independently
	// of primary-change expiration.
	raw := uuid.NewString()
	if _, err := s.db.Exec(`INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,recipient,expires_at,created_at)
 VALUES(?,?,'reset',?,'email','other@suite.example',?,?)`, uuid.NewString(), u.ID, crypto.HashSHA256(raw), rowTime().Add(time.Hour), rowTime()); err != nil {
		t.Fatal(err)
	}
	assertEmailTokenRefused(t, s, raw)
	if source := suiteVerificationSource(t, s, u.ID); source != "suite_allocation" {
		t.Fatalf("refusal changed proof source %q", source)
	}
	// The normal transaction-bound recipient can redeem and supply independent proof.
	raw, recipient, err := org.IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil)
	if err != nil || recipient != "sam@suite.example" {
		t.Fatalf("issue %q: %v", recipient, err)
	}
	if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	if source := suiteVerificationSource(t, s, u.ID); source != "email" {
		t.Fatalf("matching recipient source %q", source)
	}
}

func TestEmailedAccountTokensEndOnAddressOrBindingChanges(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"primary API", "primary old writer", "mailbox API", "mailbox old writer", "mailbox removal"} {
		t.Run(change, func(t *testing.T) {
			s, org, u := mailboxFixture(t, "suite.example")
			u.Email = "sam@suite.example"
			if err := changeSuiteTestEmail(org, u); err != nil {
				t.Fatal(err)
			}
			if _, _, err := org.SetMailboxAddress(u.ID, u.Email, false, nil); err != nil {
				t.Fatal(err)
			}
			raw, _, err := org.IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "primary API":
				u.Email = "new@external.example"
				if err := changeSuiteTestEmail(org, u); err != nil {
					t.Fatal(err)
				}
			case "primary old writer":
				if _, err := s.db.Exec(`UPDATE users SET email='new@external.example' WHERE id=?`, u.ID); err != nil {
					t.Fatal(err)
				}
			case "mailbox API":
				if _, _, err := org.SetMailboxAddress(u.ID, "other@suite.example", true, nil); err != nil {
					t.Fatal(err)
				}
			case "mailbox old writer":
				if _, err := s.db.Exec(`UPDATE users SET mailbox_address='other@suite.example' WHERE id=?`, u.ID); err != nil {
					t.Fatal(err)
				}
			case "mailbox removal":
				if _, err := s.db.Exec(`UPDATE users SET mailbox_address=NULL WHERE id=?`, u.ID); err != nil {
					t.Fatal(err)
				}
			}
			assertEmailTokenRefused(t, s, raw)
			var expires time.Time
			if err := s.db.QueryRow(`SELECT expires_at FROM account_tokens WHERE token_hash=?`, crypto.HashSHA256(raw)).Scan(&expires); err != nil {
				t.Fatal(err)
			}
			if expires.After(time.Now().UTC()) {
				t.Fatal("old emailed token was not expired")
			}
			if change == "mailbox API" || change == "mailbox old writer" || change == "mailbox removal" {
				// Release the old primary and allocate its mailbox to another account.
				u.Email = "new@external.example"
				if err := changeSuiteTestEmail(org, u); err != nil {
					t.Fatal(err)
				}
				other := testOrgUser(t, org, "user")
				other.Email = "sam@suite.example"
				if err := changeSuiteTestEmail(org, other); err != nil {
					t.Fatal(err)
				}
				if _, _, err := org.SetMailboxAddress(other.ID, other.Email, false, nil); err != nil {
					t.Fatal(err)
				}
				assertEmailTokenRefused(t, s, raw)
			}
		})
	}
}

func TestVerifiedResetRefusesAChangedLookupAddress(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "suite.example")
	expected := u.Email
	u.Email = "changed@external.example"
	if err := changeSuiteTestEmail(org, u); err != nil {
		t.Fatal(err)
	}
	for _, verified := range []bool{false, true} {
		if verified {
			if _, err := s.db.Exec(`UPDATE users SET email_verified_at=? WHERE id=?`, rowTime(), u.ID); err != nil {
				t.Fatal(err)
			}
		}
		raw, recipient, err := org.IssueVerifiedResetTokenToEmail(u.ID, expected, time.Hour, nil)
		if err == nil || raw != "" || recipient != "" {
			t.Fatalf("stale lookup issued a token: %v", err)
		}
	}
	if n := count(t, s, `SELECT count(*) FROM account_tokens WHERE user_id=?`, u.ID); n != 0 {
		t.Fatalf("stale lookup left %d tokens", n)
	}
}

func TestAccountTokenRecipientCannotBeOmittedOrChanged(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	if _, err := s.db.Exec(`INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,expires_at,created_at)
 VALUES(?,?,'reset',?,'email',?,?)`, uuid.NewString(), u.ID, uuid.NewString(), rowTime().Add(time.Hour), rowTime()); err == nil {
		t.Fatal("pre-recipient issuer created an unbound emailed token")
	}
	raw, _, err := s.DefaultOrg().IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE account_tokens SET recipient='other@example.test' WHERE token_hash=?`, crypto.HashSHA256(raw)); err == nil {
		t.Fatal("token recipient changed")
	}
}

func TestAccountTokenRecipientUpgradeExpiresUnboundEmail(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = saved[:slices.IndexFunc(saved, func(m migration) bool { return m.name == "account_token_recipients" })]
	path := filepath.Join(t.TempDir(), "before-recipient.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	u := createTestUser(t, s)
	emailed, manual := uuid.NewString(), uuid.NewString()
	for delivery, raw := range map[string]string{"email": emailed, "manual": manual} {
		if _, err := s.db.Exec(`INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,expires_at,created_at) VALUES(?,?,'reset',?,?,?,?)`, uuid.NewString(), u.ID, crypto.HashSHA256(raw), delivery, rowTime().Add(time.Hour), rowTime()); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	s, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	assertEmailTokenRefused(t, s, emailed)
	if live, err := s.AccountTokenLive(manual, "reset"); err != nil || !live {
		t.Fatalf("manual token lost on upgrade: %v", err)
	}
}

// External primary addresses allow plus addressing. ASCII case-only edits keep
// their existing proof and links; suite allocation still uses its stricter grammar.
func TestPrimaryPlusAddressCaseEditPreservesProofAndLinks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	u.Email = "Sam+Tag@Example.TEST"
	if err := changeSuiteTestEmail(s.DefaultOrg(), u); err != nil {
		t.Fatal(err)
	}
	when := rowTime()
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=? WHERE id=?`, when, u.ID); err != nil {
		t.Fatal(err)
	}
	raw, recipient, err := s.DefaultOrg().IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil)
	if err != nil || recipient != "sam+tag@example.test" {
		t.Fatalf("issue: %q %v", recipient, err)
	}
	u.Email = "sam+tag@example.test"
	if err := changeSuiteTestEmail(s.DefaultOrg(), u); err != nil {
		t.Fatal(err)
	}
	got, err := s.PrincipalByID(u.ID)
	if err != nil || got.EmailVerifiedAt == nil || !got.EmailVerifiedAt.Equal(when) {
		t.Fatal("case-only plus edit cleared proof", err)
	}
	if source := suiteVerificationSource(t, s, u.ID); source != "email" {
		t.Fatalf("case edit changed source %q", source)
	}
	if live, err := s.AccountTokenLive(raw, "reset"); err != nil || !live {
		t.Fatalf("case-only plus edit expired link: %v", err)
	}
	if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal("case-only plus edit blocked reset", err)
	}
}
