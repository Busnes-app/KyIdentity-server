package store

import (
	"bytes"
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
		" SAM+Tag@Example.TEST ": "SAM+Tag@example.test",
		"sam@bücher.example":     "sam@xn--bcher-kva.example",
		"ſam@example.test":       "ſam@example.test",
		"Kim@example.test":       "Kim@example.test",
	} {
		if got, err := canonicalAccountRecipient(raw); err != nil || got != want {
			t.Fatalf("canonical recipient %q: %q %v", raw, got, err)
		}
	}
	if accountTokenRecipientMatches("sam@example.test", "Sam@example.test") {
		t.Fatal("different local-part case matched")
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
				if _, _, err := org.SetMailboxAddress(u.ID, "other@suite.example", true, nil); !errors.Is(err, ErrMailboxSignsIn) {
					t.Fatalf("moved the mailbox its account signs in with: %v", err)
				}
				// With another sign-in address it moves, and ends the link mailed there.
				u.Email = "new@external.example"
				if err := changeSuiteTestEmail(org, u); err != nil {
					t.Fatal(err)
				}
				assertEmailTokenRefused(t, s, raw)
				if raw, _, err = org.IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil); err != nil {
					t.Fatal(err)
				}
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
				if change == "mailbox API" { // recorded as left, so nobody else gets it
					if err := changeSuiteTestEmail(org, other); !errors.Is(err, ErrEmailInUse) {
						t.Fatalf("an address its account left was given out: %v", err)
					}
					// One left before schema version 63 has no entry, so it can still move. The
					// old link must not work for its new holder either.
					if _, err := s.db.Exec(`DELETE FROM retired_mailbox_addresses`); err != nil {
						t.Fatal(err)
					}
				}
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

// External plus addresses preserve local bytes while domain case is canonical.
func TestPrimaryPlusAddressDomainEditPreservesProofAndLinks(t *testing.T) {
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
	if err != nil || recipient != "Sam+Tag@example.test" {
		t.Fatalf("issue: %q %v", recipient, err)
	}
	u.Email = "Sam+Tag@example.test"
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

// Exercise both application writes and legacy SQL writers on both backends.
func TestLocalPartCaseChangeExpiresProofAndLinks(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"activation", "reset"} {
		for _, source := range []string{"", "email", "installer", "suite_allocation"} {
			for _, writer := range []string{"API", "old writer"} {
				t.Run(kind+"/"+source+"/"+writer, func(t *testing.T) {
					s, cleanup := setupTestStore(t)
					defer cleanup()
					u := createTestUser(t, s)
					u.Email = "Mixed+Tag@Example.TEST"
					if err := changeSuiteTestEmail(s.DefaultOrg(), u); err != nil {
						t.Fatal(err)
					}
					var verified any
					if source != "" {
						verified = rowTime()
					}
					if _, err := s.db.Exec(`UPDATE users SET pending=?,email_verified_at=?,email_verified_source=? WHERE id=?`, kind == "activation", verified, source, u.ID); err != nil {
						t.Fatal(err)
					}
					raw, recipient, err := s.DefaultOrg().IssueAccountTokenToEmail(u.ID, kind, time.Hour, nil)
					if err != nil || recipient != "Mixed+Tag@example.test" {
						t.Fatalf("issue %q: %v", recipient, err)
					}
					if writer == "API" {
						u.Email = "mixed+tag@example.test"
						if err := changeSuiteTestEmail(s.DefaultOrg(), u); err != nil {
							t.Fatal(err)
						}
					} else if _, err := s.db.Exec(`UPDATE users SET email='mixed+tag@example.test' WHERE id=?`, u.ID); err != nil {
						t.Fatal(err)
					}
					got, err := s.PrincipalByID(u.ID)
					if err != nil || got.EmailVerifiedAt != nil || suiteVerificationSource(t, s, u.ID) != "" {
						t.Fatal("local case edit retained proof", err)
					}
					var expires time.Time
					if err := s.db.QueryRow(`SELECT expires_at FROM account_tokens WHERE token_hash=?`, crypto.HashSHA256(raw)).Scan(&expires); err != nil {
						t.Fatal(err)
					}
					if expires.After(time.Now().UTC()) {
						t.Fatal("local case edit did not expire link")
					}
					if live, err := s.AccountTokenLive(raw, kind); err != nil || live {
						t.Fatalf("old link live=%v: %v", live, err)
					}
					if _, err := s.RedeemAccountToken(raw, kind, 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
						t.Fatalf("old link redeemed: %v", err)
					}
				})
			}
		}
	}
}

func TestAccountRecipientLocalCaseUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = saved[:slices.IndexFunc(saved, func(m migration) bool { return m.name == "account_recipient_local_case" })]
	path := filepath.Join(t.TempDir(), "before-local-case.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	s.sealKey = bytes.Repeat([]byte{7}, 32)
	// Today's user reads name user_authority (version 59); lend it to the older schema.
	if _, err := s.db.Exec(userAuthorityTableSQL); err != nil {
		t.Fatal(err)
	}
	takeBack := lendLogoutReason(t, s)
	// Address checks read retired_mailbox_addresses (version 63), and users have email_unsettled and email_named (66), and deleted_at and erase_after (70).
	if err := s.inTx(migrateRetiredAddresses); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `ALTER TABLE users ADD COLUMN email_unsettled BOOLEAN NOT NULL DEFAULT FALSE`, `ALTER TABLE users ADD COLUMN email_named TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN deleted_at BIGINT`, `ALTER TABLE users ADD COLUMN erase_after BIGINT`)
	u := createTestUser(t, s)
	if _, err := s.db.Exec(`UPDATE users SET email='Mixed+Tag@Example.TEST' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=?,email_verified_source='installer' WHERE id=?`, rowTime(), u.ID); err != nil {
		t.Fatal(err)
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
	// The earlier schema treated this as unchanged and retained allocation proof.
	if _, err := s.db.Exec(`UPDATE users SET email='Sam@suite.example' WHERE id=?`, allocated.ID); err != nil {
		t.Fatal(err)
	}
	emailed, manual := uuid.NewString(), uuid.NewString()
	for delivery, raw := range map[string]string{"email": emailed, "manual": manual} {
		if _, err := s.db.Exec(`INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,recipient,expires_at,created_at) VALUES(?,?,'reset',?,?,?,?,?)`, uuid.NewString(), u.ID, crypto.HashSHA256(raw), delivery, recipientForDelivery(delivery, "mixed+tag@example.test"), rowTime().Add(time.Hour), rowTime()); err != nil {
			t.Fatal(err)
		}
	}
	takeBack()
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
	assertEmailTokenRefused(t, s, emailed)
	if live, err := s.AccountTokenLive(manual, "reset"); err != nil || !live {
		t.Fatal("upgrade retired manual link", err)
	}
	got, err := s.PrincipalByID(u.ID)
	if err != nil || got.EmailVerifiedAt == nil || suiteVerificationSource(t, s, u.ID) != "installer" {
		t.Fatal("upgrade lost independent proof", err)
	}
	allocatedNow, err := s.PrincipalByID(allocated.ID)
	if err != nil || allocatedNow.EmailVerifiedAt != nil || suiteVerificationSource(t, s, allocated.ID) != "" {
		t.Fatal("upgrade kept mismatched allocation proof", err)
	}
	// Install the migrated triggers twice, as an unversioned replay would.
	migrate := migrateAccountRecipientLocalCase
	if s.postgres {
		migrate = migrateAccountRecipientLocalCasePostgres
	}
	for range 2 {
		if err := s.inTx(migrate); err != nil {
			t.Fatal(err)
		}
	}
	raw, recipient, err := s.DefaultOrg().IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil)
	if err != nil || recipient != "Mixed+Tag@example.test" {
		t.Fatalf("new issuer %q: %v", recipient, err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email='mixed+tag@example.test' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	assertEmailTokenRefused(t, s, raw)
	got, err = s.PrincipalByID(u.ID)
	if err != nil || got.EmailVerifiedAt != nil || suiteVerificationSource(t, s, u.ID) != "" {
		t.Fatal("migrated trigger kept proof", err)
	}
}

func TestEmailedRecipientLocalCaseMismatchRefused(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	u.Email = "Mixed+Tag@example.test"
	if err := changeSuiteTestEmail(s.DefaultOrg(), u); err != nil {
		t.Fatal(err)
	}
	raw := uuid.NewString()
	if _, err := s.db.Exec(`INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,recipient,expires_at,created_at) VALUES(?,?,'reset',?,'email','mixed+tag@example.test',?,?)`, uuid.NewString(), u.ID, crypto.HashSHA256(raw), rowTime().Add(time.Hour), rowTime()); err != nil {
		t.Fatal(err)
	}
	assertEmailTokenRefused(t, s, raw)
	got, err := s.PrincipalByID(u.ID)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Fatal("mismatched recipient supplied proof", err)
	}
}
