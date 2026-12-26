package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

// appID is the registry ID of one of the fixture's apps.
func (f *reasonFixture) appID(client string) (id string) {
	f.t.Helper()
	f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id=?`, client).Scan(&id))
	return id
}

// resetByRecovery ends the member's sign-ins as a password reset through recovery does.
func (f *reasonFixture) resetByRecovery() error {
	return f.s.inTx(func(tx *sql.Tx) error {
		return revokeUserAccessTx(tx, f.member.ID, logoutPasswordReset, time.Now().UTC())
	})
}

// teamWithRole puts the member in a group that holds a role in "app", with a token for it.
func (f *reasonFixture) teamWithRole() (role *AppRole) {
	f.t.Helper()
	app := f.appID("app")
	f.ok(f.o.CreateGroup(&Group{ID: "team", Name: "Team"}, nil))
	role, err := f.s.CreateAppRole(app, "editor", "", nil)
	f.ok(err)
	f.ok(f.o.SetGroupMembership("team", f.member.ID, true, nil))
	f.ok(f.o.SetAppRoleAssignment(app, role.ID, "groups", "team", true, nil))
	tenancyExec(f.t, f.s, `DELETE FROM logout_deliveries`)
	f.session = f.signIn(f.member.ID)
	for _, client := range []string{"app", "other"} {
		f.ok(f.s.RecordIssuedToken(&IssuedToken{JTI: client + "-token", UserID: f.member.ID, ClientID: client, SessionID: f.session, ExpiresAt: time.Now().UTC().Add(time.Hour)}))
	}
	return role
}

// A membership that ends takes the role and the access it gave in one step: no server sees the
// role's logout before it says that the access is over.
func TestMembershipEndSaysWhetherTheAccessIsOver(t *testing.T) {
	t.Parallel()
	for name, open := range map[string]bool{"open to all": true, "through the group only": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			f.teamWithRole()
			if !open {
				for _, client := range []string{"app", "other"} { // "other" has no role
					f.ok(f.o.SetAppAssignment(f.appID(client), "groups", "team", true, nil))
					tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='`+client+`'`)
				}
			}
			now := time.Now().UTC()
			_, err := f.s.db.Exec(`UPDATE group_memberships SET expires_at=?`, now.Unix()-1)
			f.ok(err)
			f.ok(f.s.auditedTx(nil, func(tx *sql.Tx) error {
				ended, err := expireMembershipTx(tx, now, "team", f.member.ID)
				if err == nil && !ended {
					err = errors.New("nothing ended")
				}
				return err
			}))
			assertRevoked(t, f.s, "app-token", true)
			assertRevoked(t, f.s, "other-token", !open)
			told := f.deliver()
			if open {
				if reason, ok := told["app"]; !ok || reason != LogoutSignInAgain || len(told) != 1 {
					t.Fatalf("told %q", told)
				}
			} else if app, ok := told["app"]; !ok || app != LogoutAccessRevoked || told["other"] != LogoutAccessRevoked || len(told) != 2 {
				t.Fatalf("told %q", told)
			}
			f.runExpiries()
			if again := f.deliver(); len(again) != 0 {
				t.Fatalf("told again: %q", again)
			}
		})
	}
}

// Between an end date and the clean-up after it, no other change says "sign in again" to an app
// the person has no access to any more, not even about a login that app may have kept.
func TestNoSignInAgainOnceTheAccessIsOver(t *testing.T) {
	t.Parallel()
	const again, over = "queued:" + LogoutSignInAgain, "queued:" + LogoutAccessRevoked
	for end, tc := range map[string]struct {
		query      string
		app, other string
	}{
		"the account":    {`UPDATE users SET ends_at=unixepoch()-1 WHERE id='%s'`, over, over},
		"the assignment": {`UPDATE app_user_assignments SET expires_at=unixepoch()-1 WHERE user_id='%s'`, over, again},
	} {
		for change, do := range map[string]func(f *reasonFixture){
			"factors reset":  func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) },
			"rights changed": func(f *reasonFixture) { f.ok(f.o.SetDelegations(f.member.ID, Delegations{Auditor: true}, nil)) },
			"restored": func(f *reasonFixture) {
				_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
				f.ok(err)
			},
			"password reset": func(f *reasonFixture) { f.ok(f.resetByRecovery()) },
		} {
			for _, kept := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, kept %v", end, change, kept), func(t *testing.T) {
					t.Parallel()
					f := newRightsFixture(t)
					seedLogoutClient(t, f.s, "kydrive", "https://kydrive.example/bc") // has linked devices
					for _, app := range []string{"app", "kydrive"} {
						f.ok(f.o.SetAppAssignment(f.appID(app), "users", f.member.ID, true, nil))
					}
					tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id IN ('app','kydrive')`)
					f.want("app")
					if kept {
						f.offForEveryone()
						f.deliverUpdates()
						f.deliver()
					}
					tenancyExec(t, f.s, fmt.Sprintf(tc.query, f.member.ID))
					do(f)
					f.want("app", tc.app)
					f.want("other", tc.other)
					if change == "password reset" {
						f.want("kydrive", again) // a marker: a new password erases no phone or computer
					}
				})
			}
		}
	}
}

// Who was in the group until a moment ago still has what the role gave them. Taking the role away
// before the clean-up ends that too: nothing would find it afterwards.
func TestRoleTakenAwayJustAfterAMembershipEnded(t *testing.T) {
	t.Parallel()
	for name, take := range map[string]func(f *reasonFixture, role *AppRole) error{
		"role removed": func(f *reasonFixture, role *AppRole) error { return f.s.DeleteAppRole(role.AppID, role.ID, nil) },
		"taken from the group": func(f *reasonFixture, role *AppRole) error {
			return f.o.SetAppRoleAssignment(role.AppID, role.ID, "groups", "team", false, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			role := f.teamWithRole()
			tenancyExec(t, f.s, `UPDATE group_memberships SET expires_at=unixepoch()-1`)
			f.ok(take(f, role))
			assertRevoked(t, f.s, "app-token", true)
			f.want("app", "queued:"+LogoutSignInAgain)
			f.runExpiries()
			f.want("app", "queued:"+LogoutSignInAgain)
			f.want("other")
			assertRevoked(t, f.s, "other-token", false)
		})
	}
}

// A change of rights an older server made reaches a login an app kept whose session is gone, and
// leaves the one from after the change alone.
func TestRaisedAuthorityReachesAKeptLoginWithoutItsBrowser(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	old := f.session
	tenancyExec(t, f.s, `UPDATE users SET role='user' WHERE id='`+f.member.ID+`'`) // the trigger raises
	f.signIn(f.member.ID)
	for _, on := range []string{"FALSE", "TRUE"} {
		tenancyExec(t, f.s, `UPDATE app_registry SET enabled=`+on+` WHERE client_id='app'`)
		f.runExpiries()
	}
	f.want("app", "queued:"+LogoutOrgNotActive, "queued:"+LogoutOrgNotActive)
	purgeBrowserSessions(t, f.s, old)
	n, err := f.s.Platform().EndRaisedAuthority(time.Now().UTC())
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	for reason, where := range map[string]string{LogoutSignInAgain: "=", LogoutOrgNotActive: "<>"} {
		if n := countDeliveries(t, f.s, `client_id='app' AND reason=? AND session_id`+where+`?`, reason, old); n != 1 {
			t.Fatalf("%d logouts with %q", n, reason)
		}
	}
}

// The sid of a refreshed ID token is one a logout names: a role that goes after the rotation ends
// the login the token speaks of.
func TestRefreshNamesTheLoginALogoutEnds(t *testing.T) {
	t.Parallel()
	for _, workstation := range []bool{false, true} {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("workstation %v, known %v", workstation, known), func(t *testing.T) {
				t.Parallel()
				s, u, appID, role, _ := roleRefreshFixture(t)
				mustExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='https://app.example/bc' WHERE id='client'`)
				sid := ""
				if known {
					var err error
					if sid, err = s.EnsureClientSession("client", "session", u.ID); err != nil {
						t.Fatal(err)
					}
				}
				var f *RefreshFamily
				var err error
				if workstation {
					mustExec(t, s, `UPDATE sessions SET workstation_client_id='client' WHERE id='session'`)
					f, err = s.RotateWorkstationRefreshToken("rt1", "client", "rt2", refreshAccess("at1"), time.Now().UTC().Add(time.Hour))
				} else {
					f, err = s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1"))
				}
				if err != nil || f.SID == "" || known && f.SID != sid {
					t.Fatalf("%+v %v", f, err)
				}
				if err := s.DefaultOrg().SetAppRoleAssignment(appID, role.ID, "users", u.ID, false, nil); err != nil {
					t.Fatal(err)
				}
				if n := countDeliveries(t, s, `sid=? AND status='queued'`, f.SID); n != 1 {
					t.Fatalf("%d logouts name the login", n)
				}
			})
		}
	}
	t.Run("without openid", func(t *testing.T) {
		t.Parallel()
		s, _, _, _, _ := roleRefreshFixture(t)
		mustExec(t, s, `UPDATE refresh_families SET scope='offline_access'`)
		f, err := s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1"))
		if err != nil || f.SID != "" || count(t, s, `SELECT COUNT(*) FROM oidc_client_sessions`) != 0 {
			t.Fatalf("%+v %v", f, err)
		}
	})
}

// Many old deliveries go in several short transactions, each with its audit rows.
func TestOldLogoutsAreGivenUpInBatches(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	now := time.Now().UTC()
	old := now.Add(-logoutWaitLimit - time.Hour)
	const people = 2*logoutGiveUpBatch + 1
	f.ok(f.s.auditedTx(nil, func(tx *sql.Tx) error {
		for i := range 2 * people { // two logins each
			if _, err := tx.Exec(`INSERT INTO logout_deliveries (org_id,id,client_id,user_id,sid,status,next_attempt_at,created_at,updated_at) VALUES(?,?,'app',?,?,'queued',?,?,?)`,
				f.holder.orgID, fmt.Sprint("d", i), fmt.Sprintf("p%04d", i%people), fmt.Sprint("s", i), old, old, old); err != nil {
				return err
			}
		}
		return nil
	}))
	check := func(done int) {
		t.Helper()
		if left := countDeliveries(t, f.s, `TRUE`); left != 2*(people-done) {
			t.Fatalf("%d deliveries left after %d people", left, done)
		}
		if n := count(t, f.s, `SELECT COUNT(DISTINCT target_id) FROM audit_events WHERE action=? AND details_json LIKE '%"count":2%'`, logoutGivenUpAction); n != done {
			t.Fatalf("%d audit rows after %d people", n, done)
		}
	}
	if n, err := f.s.Platform().giveUpOldLogouts(now); err != nil || n != logoutGiveUpBatch {
		t.Fatal(n, err)
	}
	check(logoutGiveUpBatch)
	f.ok(f.s.Platform().GiveUpOldLogouts(now))
	check(people)
}

// Leases, waits and pauses go by the database's clock, whatever a server's own says.
func TestLogoutDeliveriesFollowTheDatabaseClock(t *testing.T) {
	requirePostgres(t)
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	ahead, behind := shiftedClock(t, f.s.path, "1 hour"), shiftedClock(t, f.s.path, "-1 hour")
	claim := func(s *Store) *LogoutDelivery {
		t.Helper()
		d, err := s.Platform().ClaimLogoutDelivery(time.Minute)
		f.ok(err)
		return d
	}
	if d := claim(behind); d != nil {
		t.Fatal("taken an hour before it is due by the database")
	}
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=CURRENT_TIMESTAMP + interval '30 minutes', claim_token='theirs'`)
	if d := claim(f.s); d != nil {
		t.Fatal("a live lease was taken")
	}
	d := claim(ahead)
	if d == nil {
		t.Fatal("a lease the database holds expired was not taken")
	}
	f.ok(ahead.Platform().FinishLogoutDelivery(d, &LogoutBusy{Err: errBusy}))
	if got, paused := f.row(d.ID); !near(paused, time.Hour+logoutPause) || !near(time.Until(got.NextAttemptAt), time.Hour+time.Minute) {
		t.Fatalf("paused for %s, next in %s", paused, time.Until(got.NextAttemptAt))
	}
}

// A new password ends every other sign-in and every token, linked devices and agent tokens
// included, but tells the apps that signing in again is enough. A revocation, or disabling the
// account, has the last word: before or after the apps were told, and also for the markers.
func TestNewPasswordKeepsThePhonesData(t *testing.T) {
	t.Parallel()
	for name, renew := range map[string]func(f *reasonFixture) error{
		"reset by an administrator's link": func(f *reasonFixture) error { return f.resetPassword(false) },
		"reset by a mailed link":           func(f *reasonFixture) error { return f.resetPassword(true) },
		"reset by recovery":                func(f *reasonFixture) error { return f.resetByRecovery() },
		"changed by the person":            func(f *reasonFixture) error { return f.changePassword() },
	} {
		for then, end := range map[string]func(f *reasonFixture) error{
			"":         nil,
			"revoked":  func(f *reasonFixture) error { return f.o.RevokeUserAccess(f.member.ID, nil) },
			"disabled": func(f *reasonFixture) error { f.disable(); return nil },
		} {
			for _, told := range []bool{false, true} {
				if end == nil && told {
					continue
				}
				t.Run(fmt.Sprintf("%s, then %q, told in between %v", name, then, told), func(t *testing.T) {
					t.Parallel()
					f := newRightsFixture(t)
					markers := []string{"kydrive", "kypost", "kymessages"}
					for _, app := range markers {
						seedLogoutClient(t, f.s, app, "https://"+app+".example/bc")
					}
					tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
					f.ok(f.s.RecordIssuedToken(&IssuedToken{JTI: "token", UserID: f.member.ID, ClientID: "app", SessionID: f.session, ExpiresAt: time.Now().UTC().Add(time.Hour)}))
					purged := f.signIn(f.member.ID)
					purgeBrowserSessions(t, f.s, purged) // only its kept links are left
					f.ok(renew(f))
					assertRevoked(t, f.s, "token", true)
					if n := count(t, f.s, `SELECT COUNT(*) FROM sessions WHERE id=?`, f.session); n != 0 {
						t.Fatal("still signed in")
					}
					if n := countDeliveries(t, f.s, `reason=? AND status='queued'`, LogoutSignInAgain); n != 2*2+len(markers) || n != countDeliveries(t, f.s, `TRUE`) {
						t.Fatalf("%d logouts ask to sign in again, want two logins at two apps and the markers", n)
					}
					if end == nil {
						return
					}
					if told {
						f.deliver()
					}
					f.ok(end(f))
					if n := countDeliveries(t, f.s, `reason<>? OR status<>'queued'`, LogoutAccessRevoked); n != 0 {
						t.Fatalf("%d logouts still have the weaker reason, or are not sent again", n)
					}
				})
			}
		}
	}
}

// A phone may keep its data after a new password or a reset of the factors. What takes the
// person's access away later still reaches every app that was told then, although no sign-in is
// left here: a login that had its browser session, one that had only its kept link, and the
// apps with linked devices and tokens. Weeks may lie in between.
func TestAccessTakenAwayAfterAResetReachesEveryApp(t *testing.T) {
	t.Parallel()
	markers := []string{"kydrive", "kypost", "kymessages"}
	for name, reset := range map[string]func(f *reasonFixture) error{
		"password reset":   func(f *reasonFixture) error { return f.resetPassword(false) },
		"password changed": func(f *reasonFixture) error { return f.changePassword() },
		"factors reset":    func(f *reasonFixture) error { return f.o.ResetUserMFA(f.member.ID, nil) },
	} {
		for then, end := range map[string]func(f *reasonFixture) error{
			"revoked":  func(f *reasonFixture) error { return f.o.RevokeUserAccess(f.member.ID, nil) },
			"disabled": func(f *reasonFixture) error { f.disable(); return nil },
			"deleted":  func(f *reasonFixture) error { return f.o.DeleteUserAtOnceForTest(f.member.ID, nil) },
		} {
			t.Run(name+", then "+then, func(t *testing.T) {
				t.Parallel()
				f := newRightsFixture(t)
				for _, app := range markers {
					seedLogoutClient(t, f.s, app, "https://"+app+".example/bc")
				}
				tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
				purgeBrowserSessions(t, f.s, f.signIn(f.member.ID)) // only its kept links are left
				f.ok(reset(f))
				for app, reason := range f.deliver() {
					if reason != LogoutSignInAgain {
						t.Fatalf("%s was told %q", app, reason)
					}
				}
				const kept = 80 * 24 * time.Hour
				if _, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?, updated_at=?`, time.Now().UTC().Add(-kept), time.Now().UTC().Add(-kept)); err != nil {
					t.Fatal(err)
				}
				f.ok(f.s.Platform().DeleteLogoutDeliveriesOlderThan(time.Now().UTC().Add(-7 * 24 * time.Hour)))
				if _, err := f.s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, f.member.ID); err != nil { // the browser a change keeps
					t.Fatal(err)
				}
				f.ok(end(f))
				for _, app := range []string{"app", "other"} {
					if n := countDeliveries(t, f.s, `client_id=? AND reason=? AND status='queued'`, app, LogoutAccessRevoked); n != 2 {
						t.Errorf("%s: %d logouts, want its two logins", app, n)
					}
				}
				told := f.deliver()
				for _, app := range append([]string{"app", "other"}, markers...) {
					if reason := told[app]; reason != LogoutAccessRevoked {
						t.Errorf("%s: told with reason %q", app, reason)
					}
				}
				if n := countDeliveries(t, f.s, `reason<>? OR status<>'delivered'`, LogoutAccessRevoked); n != 0 {
					t.Errorf("%d logouts were not told again", n)
				}
			})
		}
	}
}

// Whoever changes the password stays signed in in that browser. An app that kept its login for
// the installation's sake is told nothing new about it, only about the person's other logins.
func TestPasswordChangeLeavesItsOwnBrowserAlone(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	other := f.signIn(f.member.ID)
	for _, on := range []string{"FALSE", "TRUE"} {
		tenancyExec(t, f.s, `UPDATE app_registry SET enabled=`+on+` WHERE client_id='app'`)
		f.runExpiries()
	}
	f.deliverUpdates()
	f.deliver()
	tenancyExec(t, f.s, `UPDATE users SET password_hash='x' WHERE id='`+f.member.ID+`'`)
	f.ok(f.o.ChangePassword(f.member.ID, f.session, 1, 0, []byte("record"), nil))
	for session, want := range map[string]string{f.session: "delivered:" + LogoutOrgNotActive, other: "queued:" + LogoutSignInAgain} {
		if n := countDeliveries(t, f.s, `client_id='app' AND session_id=? AND status||':'||reason=?`, session, want); n != 1 {
			t.Errorf("%d logouts are %s, want one", n, want)
		}
	}
}
