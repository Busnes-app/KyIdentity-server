package store

import (
	"errors"
	"testing"
	"time"
)

// The authority version (user_authority) moves on with every change of rights read live per request, on
// any writer (plain SQL here stands for an older replica), and nothing else moves it; a
// session or second-factor step proven against an older value starts nothing.
func TestAuthorityVersionFollowsEveryChangeOfRights(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	v := createTestUserNamed(t, s, "other")
	version := func(id string) int64 {
		t.Helper()
		got, err := s.DefaultOrg().GetUserByID(id)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		return got.AuthorityVersion
	}
	step := func(what string, q string, args ...any) {
		t.Helper()
		bu, bv := version(u.ID), version(v.ID)
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(what, err)
		}
		if version(u.ID) == bu {
			t.Fatalf("%s kept the authority", what)
		}
		if what != "holder moves" && version(v.ID) != bv {
			t.Fatalf("%s moved another account's authority", what)
		}
	}
	unchanged := func(what string, q string, args ...any) {
		t.Helper()
		bu := version(u.ID)
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(what, err)
		}
		if version(u.ID) != bu {
			t.Fatalf("%s moved the authority", what)
		}
	}
	stale := version(u.ID)
	step("promotion", `UPDATE users SET role='admin' WHERE id=?`, u.ID)
	unchanged("the same role", `UPDATE users SET role='admin' WHERE id=?`, u.ID)
	unchanged("a rename", `UPDATE users SET display_name='Renamed' WHERE id=?`, u.ID)
	step("a delegation", `INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,'auditor',?)`, u.ID, time.Now().UTC())
	step("a removed delegation", `DELETE FROM admin_delegations WHERE user_id=?`, u.ID)
	if err := SetAccountHolderForTest(s, u.Org(), u.ID); err != nil {
		t.Fatal(err)
	}
	bv := version(v.ID)
	step("holder moves", `UPDATE orgs SET account_holder_user_id=? WHERE id=?`, v.ID, DefaultOrgID)
	if version(v.ID) == bv {
		t.Fatal("the new holder kept its authority")
	}

	// The sign-in read the account at stale; the session and the step are refused.
	err := s.CreateSession(&Session{ID: "stale", UserID: u.ID, SessionTokenHash: "stale", ExpiresAt: time.Now().UTC().Add(time.Hour), ProvenAuthority: AuthorityStamp(stale)})
	if !errors.Is(err, ErrSignInAgain) {
		t.Fatalf("a session from a stale read: %v", err)
	}
	err = s.CreateMFAToken(&MFAToken{ID: "stale", UserID: u.ID, TokenHash: "stale", ExpiresAt: time.Now().UTC().Add(time.Minute), ProvenAuthority: AuthorityStamp(stale)})
	if !errors.Is(err, ErrSignInAgain) {
		t.Fatalf("a second-factor step from a stale read: %v", err)
	}
	current := AuthorityStamp(version(u.ID))
	if err := s.CreateSession(&Session{ID: "fresh", UserID: u.ID, SessionTokenHash: "fresh", ExpiresAt: time.Now().UTC().Add(time.Hour), ProvenAuthority: current}); err != nil {
		t.Fatalf("a session from a current read: %v", err)
	}
	if err := s.CreateMFAToken(&MFAToken{ID: "fresh", UserID: u.ID, TokenHash: "fresh", ExpiresAt: time.Now().UTC().Add(time.Minute), ProvenAuthority: current}); err != nil {
		t.Fatalf("a second-factor step from a current read: %v", err)
	}
}
