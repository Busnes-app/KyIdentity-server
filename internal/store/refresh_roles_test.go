package store

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// roleRefreshFixture is refreshFixture with a role that the person holds, and a second person with
// the app who is given and taken a role. It returns the app, the role and the second person.
func roleRefreshFixture(t *testing.T) (s *Store, u *User, appID string, role *AppRole, other string) {
	t.Helper()
	s, u, _ = refreshFixture(t, time.Hour, 24*time.Hour)
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='client'`).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	o := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(appID, "users", o.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	role, err := s.CreateAppRole(appID, "editor", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Assigned by hand: the person's sign-in is from after they got the role.
	mustExec(t, s, `INSERT INTO app_role_user_assignments(role_id,user_id) VALUES(?,?)`, role.ID, u.ID)
	return s, u, appID, role, o.ID
}

// A refresh says what is true in its own transaction: the change of the person's own role that
// commits first ends it, and one that commits second ends the new tokens too. A change of somebody
// else's role does neither.
func TestRefreshAndRoleChangeInBothOrders(t *testing.T) {
	t.Parallel()
	for _, own := range []bool{true, false} {
		for _, changeFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("own %v, change first %v", own, changeFirst), func(t *testing.T) {
				t.Parallel()
				s, u, appID, role, other := roleRefreshFixture(t)
				change := func() {
					t.Helper()
					who, assigned := u.ID, false
					if !own {
						who, assigned = other, true
					}
					if err := s.DefaultOrg().SetAppRoleAssignment(appID, role.ID, "users", who, assigned, nil); err != nil {
						t.Fatal(err)
					}
				}
				if changeFirst {
					change()
				}
				f, err := s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1"))
				if own && changeFirst {
					if !errors.Is(err, ErrRefreshInvalid) || count(t, s, `SELECT COUNT(*) FROM issued_tokens WHERE jti='at1'`) != 0 {
						t.Fatalf("refreshed after the role went: %+v %v", f, err)
					}
					return
				}
				if err != nil || !slices.Equal(f.Claims.Roles, []string{"editor"}) || f.User == nil || f.User.ID != u.ID {
					t.Fatalf("refresh = %+v %v", f, err)
				}
				if !changeFirst {
					change()
				}
				assertRevoked(t, s, "at1", own)
				if _, err := s.RotateRefreshToken("rt2", "client", "rt3", refreshAccess("at2")); own != errors.Is(err, ErrRefreshInvalid) || !own && err != nil {
					t.Fatalf("the next refresh: %v", err)
				}
			})
		}
	}
}

// The same at the same moment: whichever commits first, the person who lost the role has no live
// token left, and the other person's refresh always works.
func TestRefreshDuringARoleChange(t *testing.T) {
	t.Parallel()
	for _, own := range []bool{true, false} {
		for range 6 {
			t.Run(fmt.Sprintf("own %v", own), func(t *testing.T) {
				t.Parallel()
				s, u, appID, role, other := roleRefreshFixture(t)
				start := make(chan struct{})
				var wg sync.WaitGroup
				var changed, refreshed error
				var f *RefreshFamily
				wg.Go(func() {
					<-start
					who, assigned := u.ID, false
					if !own {
						who, assigned = other, true
					}
					changed = s.DefaultOrg().SetAppRoleAssignment(appID, role.ID, "users", who, assigned, nil)
				})
				wg.Go(func() {
					<-start
					f, refreshed = s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1"))
				})
				close(start)
				wg.Wait()
				if changed != nil {
					t.Fatal(changed)
				}
				if refreshed == nil && !slices.Equal(f.Claims.Roles, []string{"editor"}) {
					t.Fatalf("a live refresh without the role it was allowed for: %+v", f.Claims)
				}
				if !own {
					if refreshed != nil {
						t.Fatal(refreshed)
					}
					assertRevoked(t, s, "at1", false)
					return
				}
				if refreshed != nil && !errors.Is(refreshed, ErrRefreshInvalid) {
					t.Fatal(refreshed)
				}
				if n := count(t, s, `SELECT COUNT(*) FROM issued_tokens WHERE user_id=? AND revoked_at IS NULL`, u.ID); n != 0 {
					t.Fatalf("%d live tokens after the role went", n)
				}
				if _, err := s.RotateRefreshToken("rt2", "client", "rt3", refreshAccess("at2")); !errors.Is(err, ErrRefreshInvalid) {
					t.Fatalf("the next refresh: %v", err)
				}
			})
		}
	}
}

// A stricter sign-in rule still ends every refresh, and a code keeps the roles of its moment.
func TestRefreshKeepsTheSignInRule(t *testing.T) {
	t.Parallel()
	s, _, appID, _, _ := roleRefreshFixture(t)
	mustExec(t, s, `UPDATE app_registry SET auth_revision=auth_revision+1 WHERE id=?`, appID)
	if _, err := s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1")); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("refresh after the rule changed: %v", err)
	}
	s, u, appID, _, _ := roleRefreshFixture(t)
	mustExec(t, s, `UPDATE app_registry SET role_revision=role_revision+1 WHERE id=?`, appID)
	if err := s.RecordIssuedToken(&IssuedToken{AuthorizationCodeID: "code", JTI: "late", UserID: u.ID, ClientID: "client", SessionID: "session", ExpiresAt: time.Now().UTC().Add(time.Hour)}); !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("a code from before the roles changed: %v", err)
	}
	if _, err := s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1")); err != nil {
		t.Fatal(err)
	}
}
