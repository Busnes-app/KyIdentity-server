package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func pendingUser(t *testing.T, s *Store) *User {
	t.Helper()
	u := &User{ID: uuid.NewString(), Username: "p" + uuid.NewString()[:8], DisplayName: "Pending", Email: uuid.NewString()[:8] + "@x.test", Role: "user", Status: "disabled", Pending: true}
	if err := s.DefaultOrg().CreateUserWithSyncEvents(u, nil); err != nil {
		t.Fatal(err)
	}
	return u
}

// An invited account cannot sign in until its single-use link sets a password; a newer
// link retires the old one, and a used, expired or mismatched link does nothing.
func TestPendingUserActivatesThroughASingleUseLink(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := pendingUser(t, s)
	first, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", 24*time.Hour, nil)
	if err != nil || first == "" {
		t.Fatalf("issue: %q %v", first, err)
	}
	second, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(first, "activation", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("superseded link redeemed: %v", err)
	}
	if _, err := s.RedeemAccountToken(second, "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link accepted as a reset: %v", err)
	}
	if _, err := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset link issued for a pending account: %v", err)
	}
	got, err := s.RedeemAccountToken(second, "activation", 1, 0, []byte("fixture-record"), nil)
	if err != nil || got == nil || got.ID != u.ID {
		t.Fatalf("redeem: %+v %v", got, err)
	}
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if stored.Pending || stored.Status != "active" || !stored.HasPassword || stored.CredentialVersion != 1 || stored.PasswordHash != "" || stored.EmailVerifiedAt != nil {
		t.Fatalf("after activation: %+v", stored)
	}
	if _, err := s.RedeemAccountToken(second, "activation", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("link replayed: %v", err)
	}
	if _, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link issued for an active account: %v", err)
	}
	expired, err := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", -time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(expired, "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired link redeemed: %v", err)
	}
	if _, err := s.RedeemAccountToken("not-a-token", "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown link redeemed: %v", err)
	}
}

// Only a link that reached the address proves the address.
func TestEmailDeliveredActivationVerifiesTheAddress(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := pendingUser(t, s)
	raw, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "email", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if stored.EmailVerifiedAt == nil {
		t.Fatal("email delivered activation did not verify the address")
	}
}

// Pending accounts are invisible to provisioning until they activate, then they gain
// access like any other active account.
func TestPendingUsersAreNotProvisionedUntilActivation(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := pendingUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "target", u.ID); len(got) != 0 {
		t.Fatalf("pending account provisioned: %+v", got)
	}
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "target", u.ID); len(got) != 1 || got[0].Type != "user.created" {
		t.Fatalf("activation did not provision: %+v", got)
	}
}

// A reset link replaces the password and ends every session and grant, and clears the
// lockout counter so the owner can sign in with the new password at once.
func TestResetLinkReplacesPasswordAndRevokesEverything(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	now := time.Now().UTC()
	sess := seedSession(t, s, u.ID, now.Add(time.Hour), now)
	jti, _, _ := seedGrants(t, s, u.ID, sess, "app")
	for range 3 {
		if _, err := s.RecordFailedLogin(u.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "email", 30*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if !stored.HasPassword || stored.PasswordHash != "" || stored.CredentialVersion == 0 || stored.Status != "active" {
		t.Fatalf("after reset: %+v", stored)
	}
	if left, _ := s.DefaultOrg().ListUserSessions(u.ID, time.Hour); len(left) != 0 {
		t.Fatal("session survived a password reset")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM issued_tokens WHERE jti=? AND revoked_at IS NULL`, jti); n != 0 {
		t.Fatal("token survived a password reset")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM login_failures WHERE user_id=?`, u.ID); n != 0 {
		t.Fatal("lockout counter survived a password reset")
	}
	u.Status = "disabled"
	if err := s.UpdateUserWithSyncEvents(u, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset link issued for a disabled account: %v", err)
	}
}

// Changing the password keeps the session that proved itself and ends everything else,
// including any reset link still in flight.
func TestChangePasswordKeepsTheCurrentSessionAndRevokesTheRest(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	now := time.Now().UTC()
	keep := seedSession(t, s, u.ID, now.Add(time.Hour), now)
	other := seedSession(t, s, u.ID, now.Add(time.Hour), now)
	jti, _, _ := seedGrants(t, s, u.ID, other, "app")
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil)

	if err := s.DefaultOrg().ChangePassword(u.ID, keep, 1, 0, []byte("changed"), nil); err != nil {
		t.Fatal(err)
	}
	left, _ := s.DefaultOrg().ListUserSessions(u.ID, time.Hour)
	if len(left) != 1 || left[0].ID != keep {
		t.Fatalf("sessions after change: %+v", left)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM issued_tokens WHERE jti=? AND revoked_at IS NULL`, jti); n != 0 {
		t.Fatal("token survived a password change")
	}
	if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset link survived a password change: %v", err)
	}
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if !stored.HasPassword || stored.CredentialVersion == 0 {
		t.Fatal("password not changed")
	}
	if err := s.DefaultOrg().ChangePassword(uuid.NewString(), keep, 1, 0, []byte("x"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
}

// A change from a session that a reset or revocation has since ended must not land: the
// request was authenticated before the owner recovered the account. Unused pairing tokens,
// minted with the old password, end with the change.
func TestChangePasswordNeedsTheLiveSessionAndEndsPairingTokens(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	now := time.Now().UTC()
	keep := seedSession(t, s, u.ID, now.Add(time.Hour), now)
	if err := s.CreateDevicePairingToken(&DevicePairingToken{ID: "pair", UserID: u.ID, TokenHash: "pair-hash", PINHash: "pin", ExpiresAt: now.Add(90 * time.Second)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().ChangePassword(u.ID, keep, 1, 0, []byte("changed"), nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM device_pairing_tokens WHERE id='pair' AND expires_at>?`, time.Now().UTC()); n != 0 {
		t.Fatal("pairing token survived a password change")
	}
	if err := s.DefaultOrg().RevokeUserAccess(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().ChangePassword(u.ID, keep, 1, 0, []byte("attacker"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("change from a revoked session: %v", err)
	}
	if stored, _ := s.DefaultOrg().GetUserByID(u.ID); stored.CredentialVersion != 1 {
		t.Fatalf("revoked session overwrote the password: version %d", stored.CredentialVersion)
	}
}

// A new address is unproven: verification and every outstanding link go with the old one.
func TestEmailChangeClearsVerificationAndOutstandingLinks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := pendingUser(t, s)
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "email", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	reset, _ := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "email", time.Hour, nil)
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	stored.Email = "new-" + stored.Email
	if err := s.UpdateUserWithSyncEvents(stored, false, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := s.DefaultOrg().GetUserByID(u.ID)
	if after.EmailVerifiedAt != nil {
		t.Fatal("verification survived an address change")
	}
	if _, err := s.RedeemAccountToken(reset, "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset link survived an address change: %v", err)
	}
	// An unrelated profile edit keeps both.
	again, _ := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "email", time.Hour, nil)
	after.DisplayName = "Renamed"
	if err := s.UpdateUserWithSyncEvents(after, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(again, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatalf("reset link lost on a profile edit: %v", err)
	}
}

func TestRedeemRollsBackWhenTheAuditRowCannotBeWritten(t *testing.T) {
	t.Parallel()
	s, _ := newStoreWithUser(t, "user")
	u := pendingUser(t, s)
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), poisonedAudit(t, s, "auth.account_activated", u.ID)); err == nil {
		t.Fatal("activation succeeded without its audit row")
	}
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if !stored.Pending || stored.PasswordHash != "" {
		t.Fatalf("activation applied despite rollback: %+v", stored)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatalf("link consumed despite rollback: %v", err)
	}
}

func TestExpiredAccountTokensArePruned(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := pendingUser(t, s)
	if _, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", -time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExpiredAccountTokens(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_tokens`); n != 0 {
		t.Fatalf("expired tokens left: %d", n)
	}
}

// A link is only as good as the state it was issued for: revoking access retires it, and
// a redeemed activation must still find the account pending.
func TestLinksDieWithAccessRevocationAndStateChanges(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := pendingUser(t, s)
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	// "Revoke everything" on an invited account cancels the invitation.
	if err := s.DefaultOrg().RevokeUserAccess(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("link survived access revocation: %v", err)
	}
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if stored.Status != "disabled" || !stored.Pending {
		t.Fatalf("revoked invitation changed state: %+v", stored)
	}

	// An administrator setting the password activates manually; the older link is dead.
	raw, _ = s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	stored.PasswordHash, stored.Pending, stored.Status = "admin-set", false, "active"
	if err := s.UpdateUserWithSyncEvents(stored, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link overwrote an admin-set password: %v", err)
	}
	if after, _ := s.DefaultOrg().GetUserByID(u.ID); after.PasswordHash != "admin-set" {
		t.Fatalf("password changed by a dead link: %+v", after)
	}

	// A reset link issued while active is refused once the account is disabled, even if
	// the token row itself is somehow still live.
	reset, _ := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil)
	if _, err := s.db.Exec(`UPDATE users SET status='disabled' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(reset, "reset", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset redeemed on a disabled account: %v", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_tokens WHERE user_id=? AND used_at IS NOT NULL`, u.ID); n != 0 {
		t.Fatal("a refused redemption consumed the token")
	}
}

// A link issued while the account was ordinary (a helpdesk delegate may issue one) must
// not survive the account becoming an administrator or a delegate.
func TestPromotionAndDelegationEndOutstandingLinks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	promoted := pendingUser(t, s)
	raw, err := s.DefaultOrg().IssueAccountToken(promoted.ID, "activation", "manual", 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().EditUser(promoted.ID, nil, func(next *User) (bool, error) { next.Role = "admin"; return true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link survived promotion: %v", err)
	}

	delegated := pendingUser(t, s)
	if raw, err = s.DefaultOrg().IssueAccountToken(delegated.ID, "activation", "manual", 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetDelegations(delegated.ID, Delegations{Helpdesk: true}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link survived a delegation: %v", err)
	}
}

func TestMailedAccountLinkUsesRecordedRecipient(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := pendingUser(t, s)
	org := s.DefaultOrg()
	const updatedEmail = "current@example.test"
	if _, err := org.EditUser(u.ID, nil, func(row *User) (bool, error) {
		row.Email = updatedEmail
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, to, err := org.IssueAccountTokenToEmail(u.ID, "activation", time.Hour, nil)
	if err != nil || to != updatedEmail || raw == "" {
		t.Fatalf("token issuance returned recipient %q: %v", to, err)
	}
}
