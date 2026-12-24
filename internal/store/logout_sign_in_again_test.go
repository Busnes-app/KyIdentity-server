package store

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// holderChange makes the user the account holder of the fixture's organisation.
func (f *reasonFixture) holderChange(user string) {
	f.t.Helper()
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		o, _, err := p.PatchOrg(tx, now, testCaller, f.org.ID, OrgPatch{Revision: f.revision, AccountHolderUserID: &user})
		return o, err
	})
}

// newRightsFixture is an installation of its own with two apps and a second administrator, who
// is signed in to both apps.
func newRightsFixture(t *testing.T) *reasonFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	f := &reasonFixture{t: t, s: s, o: s.DefaultOrg()}
	for _, app := range []string{"app", "other"} {
		seedLogoutClient(t, s, app, "https://"+app+".example/bc")
	}
	tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id IN ('app','other')`)
	f.holder, f.member = testOrgUser(t, f.o, "admin"), testOrgUser(t, f.o, "admin")
	f.session = f.signIn(f.member.ID)
	return f
}

// setRole changes the member's role through one store: replicas share the database.
func (f *reasonFixture) setRole(s *Store, role string) error {
	_, err := s.DefaultOrg().EditUser(f.member.ID, nil, func(u *User) (bool, error) { u.Role = role; return true, nil })
	return err
}

// resetPassword uses a reset link that an administrator hands out, or one the person has mailed.
func (f *reasonFixture) resetPassword(mailed bool) error {
	raw, err := f.o.IssueAccountToken(f.member.ID, "reset", "manual", time.Hour, nil)
	if mailed {
		raw, _, err = f.o.IssueAccountTokenToEmail(f.member.ID, "reset", time.Hour, nil)
	}
	if err == nil {
		_, err = f.s.RedeemAccountToken(raw, "reset", 1, 0, []byte("record"), nil)
	}
	return err
}

// changePassword is by the person, in a browser that is signed in to no app and stays.
func (f *reasonFixture) changePassword() error {
	now := time.Now().UTC()
	tenancyExec(f.t, f.s, `UPDATE users SET password_hash='x' WHERE id='`+f.member.ID+`'`)
	return f.o.ChangePassword(f.member.ID, seedSession(f.t, f.s, f.member.ID, now.Add(time.Hour), now), 1, 0, []byte("record"), nil)
}

// enrollTOTP sets up an authenticator app in the browser session keep, after a step-up with a
// factor.
func (f *reasonFixture) enrollTOTP(keep string, audit *AuditEvent) error {
	return f.o.EnrollTOTP(newTOTPFor(f.member.ID), keep, stepUpFor(f.t, f.s, f.member.ID, keep, "totp"), audit)
}

func newTOTPFor(user string) *MFAMethod {
	return &MFAMethod{ID: uuid.NewString(), UserID: user, MethodType: "totp", EncryptedSecret: uuid.NewString()}
}

// stepUpFor is the hash of a live grant for "op" that proved factor ("" the password alone).
func stepUpFor(t *testing.T, s *Store, user, session, factor string) string {
	t.Helper()
	hash := uuid.NewString()
	if err := s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: user, SessionID: session, TokenHash: hash, Operation: "op", FactorMethod: factor, ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	return hash
}

// offForEveryone ends every login at "app" for the installation's sake, and turns it on again.
func (f *reasonFixture) offForEveryone() {
	f.t.Helper()
	for _, on := range []string{"FALSE", "TRUE"} {
		tenancyExec(f.t, f.s, `UPDATE app_registry SET enabled=`+on+` WHERE client_id='app'`)
		f.runExpiries()
	}
	f.want("app", "queued:"+LogoutOrgNotActive)
}

// rightsChanges end a login, but nobody meant to take anything from the person.
var rightsChanges = []struct {
	name string
	end  func(f *reasonFixture)
	all  bool // at both apps
}{
	{"demoted", func(f *reasonFixture) { f.ok(f.setRole(f.s, "user")) }, true},
	{"delegated", func(f *reasonFixture) { f.ok(f.o.SetDelegations(f.member.ID, Delegations{Auditor: true}, nil)) }, true},
	{"app role given", func(f *reasonFixture) {
		var id string
		f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='app'`).Scan(&id))
		role, err := f.s.CreateAppRole(id, "operator", "", nil)
		f.ok(err)
		f.ok(f.o.SetAppRoleAssignment(id, role.ID, "users", f.member.ID, true, nil))
	}, false},
	{"factors reset", func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) }, true},
	{"password reset by link", func(f *reasonFixture) { f.ok(f.resetPassword(false)) }, true},
	{"password changed", func(f *reasonFixture) { f.ok(f.changePassword()) }, true},
	{"authenticator app replaced", func(f *reasonFixture) {
		now := time.Now().UTC()
		other := seedSession(f.t, f.s, f.member.ID, now.Add(time.Hour), now)
		f.ok(f.enrollTOTP(other, nil))
		f.ok(f.enrollTOTP(other, nil))
	}, true},
	{"tighter session limits", func(f *reasonFixture) {
		_, err := f.s.db.Exec(`UPDATE sessions SET created_at=? WHERE id=?`, time.Now().UTC().Add(-2*time.Hour), f.session)
		f.ok(err)
		_, err = f.s.SetSessionLimits(SessionLimits{Absolute: 3600, Idle: 1800}, nil)
		f.ok(err)
	}, true},
}

// Changed rights and limits end the login, but tell the apps that signing in again is enough.
func TestChangedRightsAskToSignInAgain(t *testing.T) {
	t.Parallel()
	const again = "queued:" + LogoutSignInAgain
	for _, tc := range rightsChanges {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			tc.end(f)
			f.want("app", again)
			if tc.all {
				f.want("other", again)
			} else {
				f.want("other")
			}
		})
	}
	t.Run("too many kept logins", func(t *testing.T) {
		t.Parallel()
		f := newRightsFixture(t)
		purgeBrowserSessions(t, f.s, f.session)
		f.ok(f.s.Platform().trimAppSessionLinks(time.Now().UTC(), 0))
		f.want("app", again)
		f.want("other", again)
	})
}

// A login an app may have kept for the installation's sake is over once the person's rights
// change: the app is told again, once, whatever became of the first logout.
func TestChangedRightsReachALoginAnAppKept(t *testing.T) {
	t.Parallel()
	for _, tc := range rightsChanges {
		for name, before := range map[string]func(f *reasonFixture) *LogoutDelivery{
			"waiting":   func(*reasonFixture) *LogoutDelivery { return nil },
			"delivered": func(f *reasonFixture) *LogoutDelivery { f.deliver(); return nil },
			"refused": func(f *reasonFixture) *LogoutDelivery {
				tenancyExec(f.t, f.s, `UPDATE logout_deliveries SET attempts=9,last_error='503',next_attempt_at='2999-01-01 00:00:00+00:00'`)
				return nil
			},
			"in flight": func(f *reasonFixture) *LogoutDelivery {
				d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
				if err != nil || d == nil || d.Reason != LogoutOrgNotActive {
					f.t.Fatalf("claim: %+v %v", d, err)
				}
				return d
			},
		} {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				t.Parallel()
				f := newRightsFixture(t)
				f.offForEveryone()
				f.deliverUpdates()
				inFlight := before(f)
				tc.end(f)
				if inFlight != nil {
					f.ok(f.s.Platform().FinishLogoutDelivery(inFlight, nil))
				}
				f.want("app", "queued:"+LogoutSignInAgain)
				if n := countDeliveries(t, f.s, `client_id='app' AND attempts<=1 AND last_error='' AND session_id='`+f.session+`'`); n != 1 {
					t.Fatal("the logout does not start afresh, or no longer knows its login")
				}
				if reason, told := f.deliver()["app"]; !told || reason != LogoutSignInAgain {
					t.Fatalf("told %v with reason %q", told, reason)
				}
				if again := f.deliver(); len(again) != 0 {
					t.Fatalf("told again: %q", again)
				}
			})
		}
	}
}

// Whoever becomes or stops being the account holder is signed out, and nothing more.
func TestHolderChangeAsksBothToSignInAgain(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `UPDATE users SET status='active',pending=FALSE WHERE id='`+f.holder.ID+`'`)
	f.signIn(f.holder.ID)
	third := testOrgUser(t, f.o, "user")
	f.signIn(third.ID)
	f.holderChange(f.member.ID)
	for _, u := range []*User{f.holder, f.member} {
		if n := countDeliveries(t, f.s, `user_id='`+u.ID+`' AND reason='`+LogoutSignInAgain+`' AND status='queued'`); n != 2 {
			t.Fatalf("%d of 2 logouts", n)
		}
		if n := count(t, f.s, `SELECT COUNT(*) FROM sessions WHERE user_id=?`, u.ID); n != 0 {
			t.Fatalf("%d logins left", n)
		}
	}
	if n := countDeliveries(t, f.s, `reason<>'`+LogoutSignInAgain+`' OR user_id='`+third.ID+`'`); n != 0 {
		t.Fatalf("%d other logouts", n)
	}
}

// A revocation wins over a change of rights and an ordinary sign-out, whichever comes first, whichever
// server handles it, and whether or not the app was told in between.
func TestARevocationWins(t *testing.T) {
	t.Parallel()
	type step func(f *reasonFixture, s *Store) error
	changes := map[string]step{
		"demoted":       func(f *reasonFixture, s *Store) error { return f.setRole(s, "user") },
		"factors reset": func(f *reasonFixture, s *Store) error { return s.DefaultOrg().ResetUserMFA(f.member.ID, nil) },
		"signed out": func(f *reasonFixture, s *Store) error {
			if err := s.DefaultOrg().SignOut(f.member.ID, f.session, nil); !errors.Is(err, ErrNotFound) {
				return err
			}
			return nil // the revocation has ended the session
		},
	}
	for changed, demote := range changes {
		for name, revoke := range map[string]step{
			"revoked": func(f *reasonFixture, s *Store) error { return s.DefaultOrg().RevokeUserAccess(f.member.ID, nil) },
			"disabled": func(f *reasonFixture, s *Store) error {
				_, err := s.DefaultOrg().EditUser(f.member.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil })
				return err
			},
		} {
			run := func(what string, fn func(t *testing.T, f *reasonFixture, a, b *Store)) {
				t.Run(changed+", "+name+", "+what, func(t *testing.T) {
					t.Parallel()
					f := newRightsFixture(t)
					b, err := NewTest(f.s.path)
					f.ok(err)
					t.Cleanup(func() { _ = b.Close() })
					fn(t, f, f.s, b)
					// The last word an app hears is the revocation.
					for app, reason := range f.deliver() {
						if reason != LogoutAccessRevoked {
							t.Fatalf("%s told %q", app, reason)
						}
					}
					f.want("app", "delivered:"+LogoutAccessRevoked)
					f.want("other", "delivered:"+LogoutAccessRevoked)
				})
			}
			for order, steps := range map[string][]step{"rights first": {demote, revoke}, "revoked first": {revoke, demote}} {
				run(order, func(t *testing.T, f *reasonFixture, a, b *Store) {
					f.ok(steps[0](f, a))
					f.ok(steps[1](f, b))
					f.want("app", "queued:"+LogoutAccessRevoked)
					f.want("other", "queued:"+LogoutAccessRevoked)
				})
				run(order+", told in between", func(t *testing.T, f *reasonFixture, a, b *Store) {
					f.ok(steps[0](f, a))
					f.deliver()
					f.ok(steps[1](f, b))
					state := "queued:" + LogoutAccessRevoked
					if order == "revoked first" {
						state = "delivered:" + LogoutAccessRevoked // it said all there is
					}
					f.want("app", state)
					f.want("other", state)
				})
				run(order+", second while the first is told", func(t *testing.T, f *reasonFixture, a, b *Store) {
					f.ok(steps[0](f, a))
					d, err := b.Platform().ClaimLogoutDelivery(time.Minute)
					if err != nil || d == nil {
						t.Fatalf("claim: %+v %v", d, err)
					}
					f.ok(steps[1](f, a))
					f.ok(b.Platform().FinishLogoutDelivery(d, errors.New("503")))
					tenancyExec(t, f.s, `UPDATE logout_deliveries SET next_attempt_at='2020-01-01 00:00:00+00:00' WHERE last_error<>''`)
				})
			}
			run("at the same time", func(t *testing.T, f *reasonFixture, a, b *Store) {
				together(t, []*Store{a, b}, func(i int, s *Store) error { return []step{demote, revoke}[i](f, s) })
				f.want("app", "queued:"+LogoutAccessRevoked)
				f.want("other", "queued:"+LogoutAccessRevoked)
			})
		}
	}
}

// Changed rights add nothing to a logout that said the app was revoked, and do not repeat it.
func TestChangedRightsLeaveARevocationAlone(t *testing.T) {
	t.Parallel()
	for _, tc := range rightsChanges {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			f.ok(f.o.RevokeUserClientAccess(f.member.ID, "app", nil))
			f.deliver()
			tc.end(f)
			f.want("app", "delivered:"+LogoutAccessRevoked)
		})
	}
}

// A logout after a change of rights goes behind a sign-out, but not behind a stopped
// organisation's, which an app may ignore.
func TestLogoutsGoOutByHowMuchTheyEnd(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	f.ok(f.setRole(f.s, "user"))
	tenancyExec(t, f.s, `UPDATE oauth_clients SET backchannel_logout_uri='' WHERE id='other'`)
	for i, reason := range []string{LogoutOrgNotActive, LogoutSignInAgain, "", LogoutAccessRevoked} { // oldest first
		_, err := f.s.db.Exec(`INSERT INTO logout_deliveries (org_id,id,client_id,user_id,sid,reason,status,next_attempt_at,created_at,updated_at)
 SELECT org_id,?,client_id,'someone',?,?,'queued',next_attempt_at,?,updated_at FROM logout_deliveries WHERE client_id='app' AND user_id=?`,
			reason+"-row", reason+"-sid", reason, time.Now().UTC().Add(time.Duration(i-9)*time.Hour), f.member.ID)
		f.ok(err)
	}
	var got []string
	for {
		d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
		f.ok(err)
		if d == nil {
			break
		}
		got = append(got, d.Reason)
		f.ok(f.s.Platform().FinishLogoutDelivery(d, nil))
	}
	if want := []string{"", LogoutAccessRevoked, LogoutSignInAgain, LogoutSignInAgain, LogoutOrgNotActive}; !slices.Equal(got, want) {
		t.Fatalf("order %q, want %q", got, want)
	}
}

// A first authenticator app ends nothing. A replacement ends every other login, also one whose
// browser session is gone, sends no marker, and keeps the browser it was made in. If a part of
// it can't be saved, nothing is.
func TestReplacingAnAuthenticatorAppKeepsItsOwnBrowser(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	now := time.Now().UTC()
	keep := seedSession(t, f.s, f.member.ID, now.Add(time.Hour), now)
	kept, err := f.s.EnsureClientSession("app", keep, f.member.ID)
	f.ok(err)
	gone := f.signIn(f.member.ID)
	purgeBrowserSessions(t, f.s, gone)
	secret := func() (out string) {
		f.ok(f.s.db.QueryRow(`SELECT encrypted_secret FROM mfa_methods WHERE user_id=? AND method_type='totp'`, f.member.ID).Scan(&out))
		return out
	}
	sessions := func() (n int) { return count(t, f.s, `SELECT COUNT(*) FROM sessions WHERE user_id=?`, f.member.ID) }

	f.ok(f.enrollTOTP(keep, nil))
	f.want("app")
	f.want("other")
	if sessions() != 2 {
		t.Fatalf("%d sessions after a first authenticator app, want 2", sessions())
	}
	first := secret()

	taken := &AuditEvent{ID: uuid.NewString(), Action: "mfa.totp_enabled", Outcome: "success"}
	f.ok(f.s.RecordAuditEvent(taken))
	again := *taken
	if f.enrollTOTP(keep, &again) == nil || secret() != first || sessions() != 2 {
		t.Fatal("a part of a refused replacement was saved")
	}
	f.want("app")

	f.ok(f.enrollTOTP(keep, nil))
	f.want("app", "queued:"+LogoutSignInAgain, "queued:"+LogoutSignInAgain)
	f.want("other", "queued:"+LogoutSignInAgain, "queued:"+LogoutSignInAgain)
	if n := countDeliveries(t, f.s, `sid=?`, kept); n != 0 || sessions() != 1 || secret() == first {
		t.Fatalf("own login told %d times, %d sessions", n, sessions())
	}
	if got := markers(t, f.s, f.member.ID); len(got) != 0 {
		t.Fatalf("markers %v", got)
	}
}

// The full list of what each event tells the apps.
func TestEveryLogoutEventHasItsReason(t *testing.T) {
	t.Parallel()
	want := map[logoutEvent]string{
		logoutSignOut: LogoutSignInAgain, logoutActivation: LogoutSignInAgain, logoutAppPolicy: LogoutSignInAgain, logoutAppReset: LogoutSignInAgain,
		logoutPasswordChange: LogoutSignInAgain, logoutPasswordReset: LogoutSignInAgain,
		logoutRightsChanged: LogoutSignInAgain, logoutAppRole: LogoutSignInAgain,
		logoutMFAReset: LogoutSignInAgain, logoutTOTPReplaced: LogoutSignInAgain, logoutSessionLimits: LogoutSignInAgain, logoutLinkLimit: LogoutSignInAgain,
		logoutOrgNotActive: LogoutOrgNotActive, logoutAppAccessLost: LogoutOrgNotActive,
		logoutSessionRevoked: LogoutAccessRevoked, logoutOtherSessions: LogoutAccessRevoked, logoutAdminRevoke: LogoutAccessRevoked,
		logoutBrowserRemoved: LogoutAccessRevoked, logoutAppRevoked: LogoutAccessRevoked, logoutReplayedCode: LogoutAccessRevoked,
		logoutAccountDisabled: LogoutAccessRevoked, logoutAccountDeleted: LogoutAccessRevoked,
	}
	for e := logoutSignOut; e <= logoutLinkLimit; e++ {
		if e.reason() != want[e] {
			t.Errorf("event %d has the reason %q, want %q", e, e.reason(), want[e])
		}
	}
}

// Rights that change twice sign out once: the app is not told again of a login it has ended.
func TestRightsChangedTwiceTellTheAppOnce(t *testing.T) {
	t.Parallel()
	f := newRightsFixture(t)
	f.ok(f.setRole(f.s, "user"))
	f.want("app", "queued:"+LogoutSignInAgain)
	f.deliver()
	f.ok(f.o.SetDelegations(f.member.ID, Delegations{Auditor: true}, nil))
	f.want("app", "delivered:"+LogoutSignInAgain)
	if again := f.deliver(); len(again) != 0 {
		t.Fatalf("told again: %q", again)
	}
}

// The app may have kept a login longer than the browser session lasted.
func TestChangedRightsReachAKeptLoginWithoutItsBrowser(t *testing.T) {
	t.Parallel()
	for _, tc := range rightsChanges {
		if tc.name == "tighter session limits" { // they end browser sessions, and this one is gone
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			f.offForEveryone()
			f.deliverUpdates()
			f.deliver()
			purgeBrowserSessions(t, f.s, f.session)
			tc.end(f)
			f.want("app", "queued:"+LogoutSignInAgain)
		})
	}
}

// A changed role in an app asks its holders to sign in again. Nobody else is signed out, not
// even when the app gets its first role or loses its last: their tokens say the same as before.
func TestOnlyPeopleWhoseAppRolesChangeSignInAgain(t *testing.T) {
	t.Parallel()
	const again = "queued:" + LogoutSignInAgain
	type step func(f *reasonFixture, app string, role *AppRole)
	create := func(f *reasonFixture, app, name string) *AppRole {
		role, err := f.s.CreateAppRole(app, name, "", nil)
		f.ok(err)
		return role
	}
	assign := func(kind string, on bool) step {
		return func(f *reasonFixture, app string, role *AppRole) {
			who := map[string]string{"users": f.member.ID, "groups": "team"}[kind]
			f.ok(f.o.SetAppRoleAssignment(app, role.ID, kind, who, on, nil))
		}
	}
	join := func(on bool) step {
		return func(f *reasonFixture, _ string, _ *AppRole) {
			f.ok(f.o.SetGroupMembership("team", f.member.ID, on, nil))
		}
	}
	remove := func(f *reasonFixture, app string, role *AppRole) { f.ok(f.s.DeleteAppRole(app, role.ID, nil)) }
	for name, tc := range map[string]struct {
		before []step // what the member has when they sign in
		change step
		want   []string
	}{
		"first role defined":                {nil, func(f *reasonFixture, app string, _ *AppRole) { create(f, app, "first") }, nil},
		"last role removed, held":           {[]step{assign("users", true)}, remove, []string{again}},
		"last role removed, held by nobody": {[]step{func(*reasonFixture, string, *AppRole) {}}, remove, nil},
		"one of two roles removed": {[]step{assign("users", true), func(f *reasonFixture, app string, _ *AppRole) { create(f, app, "second") }},
			remove, []string{again}},
		"role renamed (removed and defined again)": {[]step{assign("users", true)}, func(f *reasonFixture, app string, role *AppRole) {
			remove(f, app, role)
			assign("users", true)(f, app, create(f, app, "renamed"))
		}, []string{again}},
		"given to the person":        {[]step{}, assign("users", true), []string{again}},
		"taken from the person":      {[]step{assign("users", true)}, assign("users", false), []string{again}},
		"given to their group":       {[]step{join(true)}, assign("groups", true), []string{again}},
		"taken from their group":     {[]step{join(true), assign("groups", true)}, assign("groups", false), []string{again}},
		"joined a group with a role": {[]step{assign("groups", true)}, join(true), []string{again}},
		"left a group with a role":   {[]step{join(true), assign("groups", true)}, join(false), []string{again}},
		"removed from their group":   {[]step{join(true), assign("groups", true)}, remove, []string{again}},
		"membership ended": {[]step{join(true), assign("groups", true)}, func(f *reasonFixture, _ string, _ *AppRole) {
			tenancyExec(f.t, f.s, `UPDATE group_memberships SET expires_at=unixepoch()-1`)
			f.runExpiries()
		}, []string{again}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRightsFixture(t)
			var app string
			f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='app'`).Scan(&app))
			f.ok(f.o.CreateGroup(&Group{ID: "team", Name: "Team"}, nil))
			var role *AppRole
			if tc.before != nil {
				role = create(f, app, "role")
			}
			for _, b := range tc.before {
				b(f, app, role)
			}
			tenancyExec(t, f.s, `DELETE FROM logout_deliveries`)
			tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions`) // the fixture's own login, and its kept link
			tenancyExec(t, f.s, `DELETE FROM app_session_links`)
			f.session = f.signIn(f.member.ID)
			theirs := f.signIn(f.holder.ID) // somebody without a role
			for user, session := range map[string]string{f.member.ID: f.session, f.holder.ID: theirs} {
				f.ok(f.s.RecordIssuedToken(&IssuedToken{JTI: user, UserID: user, ClientID: "app", SessionID: session, ExpiresAt: time.Now().UTC().Add(time.Hour)}))
			}
			tc.change(f, app, role)
			f.want("app", tc.want...)
			f.want("other")
			if n := countDeliveries(t, f.s, `user_id='`+f.holder.ID+`'`); n != 0 {
				t.Errorf("somebody without a role was signed out (%d logouts)", n)
			}
			for user, want := range map[string]bool{f.member.ID: tc.want != nil, f.holder.ID: false} {
				if revoked, err := f.s.IsTokenRevoked(user); err != nil || revoked != want {
					t.Errorf("token of the member=%v: revoked %v, want %v (%v)", user == f.member.ID, revoked, want, err)
				}
			}
		})
	}
}
