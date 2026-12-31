package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

// reasonFixture is an active customer org with two apps on, a holder and a member who is
// signed in to both apps.
type reasonFixture struct {
	t        *testing.T
	s        *Store
	org      *PlatformOrg
	o        *OrgStore
	holder   *User
	member   *User
	session  string
	revision int64
}

func newReasonFixture(t *testing.T) *reasonFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	platformTestTokenRow(t, s)
	f := &reasonFixture{t: t, s: s, revision: 1}
	for _, app := range []string{"app", "other"} {
		seedLogoutClient(t, s, app, "https://"+app+".example/bc")
	}
	tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id IN ('app','other')`)
	f.org, f.holder = platformOrg(t, s, "why")
	f.o = s.Org(f.holder.Org())
	f.setApps(map[string]bool{"app": true, "other": true})
	f.member = testOrgUser(t, f.o, "user")
	f.session = f.signIn(f.member.ID)
	return f
}

func (f *reasonFixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *reasonFixture) signIn(user string) string {
	f.t.Helper()
	now := time.Now().UTC()
	session := seedSession(f.t, f.s, user, now.Add(time.Hour), now)
	for _, app := range []string{"app", "other"} {
		_, err := f.s.EnsureClientSession(app, session, user)
		f.ok(err)
	}
	return session
}

func (f *reasonFixture) platform(fn func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error)) {
	f.t.Helper()
	f.revision++
	_, err := lifecycle(f.s, uuid.NewString(), func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) { return fn(f.s.Platform(), tx, now) })
	f.ok(err)
}

func (f *reasonFixture) setApps(on map[string]bool) {
	f.t.Helper()
	apps := map[string]OrgApp{}
	for app, enabled := range on {
		apps[app] = OrgApp{Enabled: &enabled}
	}
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		o, _, err := p.PatchOrg(tx, now, testCaller, f.org.ID, OrgPatch{Revision: f.revision, Apps: apps})
		return o, err
	})
}

func (f *reasonFixture) suspend() {
	f.t.Helper()
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.SuspendOrg(tx, now, testCaller, f.org.ID, "payment", f.revision)
	})
}

func (f *reasonFixture) resume() {
	f.t.Helper()
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ResumeOrg(tx, now, testCaller, f.org.ID, f.revision)
	})
}

func (f *reasonFixture) scheduleDeletion() {
	f.t.Helper()
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ScheduleDeletion(tx, now, testCaller, f.org.ID, 30, f.revision)
	})
}

func (f *reasonFixture) deleteOrg() {
	f.t.Helper()
	tenancyExec(f.t, f.s, `UPDATE orgs SET delete_after=1 WHERE id='`+f.org.ID+`'`)
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.DeleteOrg(tx, now, testCaller, f.org.ID)
	})
}

func (f *reasonFixture) disable() {
	f.t.Helper()
	_, err := f.o.EditUser(f.member.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil })
	f.ok(err)
}

func (f *reasonFixture) runExpiries() {
	f.t.Helper()
	_, err := f.s.Platform().RunDueExpiries(time.Now().UTC())
	f.ok(err)
}

// want checks the logouts of the member's logins and their markers: per app the reasons and states,
// oldest first. restore_logout_test.go checks those of the whole person.
func (f *reasonFixture) want(app string, want ...string) {
	f.t.Helper()
	rows, err := f.s.db.Query(`SELECT status||':'||reason FROM logout_deliveries WHERE user_id=? AND client_id=? AND sid<>'' ORDER BY created_at,id`, f.member.ID, app)
	f.ok(err)
	got, err := scanStrings(rows, err)
	f.ok(err)
	if len(got) != len(want) {
		f.t.Fatalf("%s: logouts %q, want %q", app, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			f.t.Fatalf("%s: logouts %q, want %q", app, got, want)
		}
	}
}

// appLogout is the member's newest logout for "app".
func (f *reasonFixture) appLogout() LogoutDelivery {
	f.t.Helper()
	all, err := f.o.ListLogoutDeliveries(f.member.ID, 0)
	f.ok(err)
	for _, d := range all {
		if d.ClientID == "app" {
			return d
		}
	}
	f.t.Fatal("no logout for the app")
	return LogoutDelivery{}
}

// deliver hands every due logout to the apps and returns the reasons they were given.
func (f *reasonFixture) deliver() map[string]string {
	f.t.Helper()
	told := map[string]string{}
	for {
		d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
		f.ok(err)
		if d == nil {
			return told
		}
		f.ok(f.s.Platform().FinishLogoutDelivery(d, nil))
		if d.UserID == f.member.ID && d.SID != "" {
			told[d.ClientID] = d.Reason
		}
	}
}

// Only the organisation's own end gives a logout its reason.
func TestLogoutReasonByCause(t *testing.T) {
	t.Parallel()
	const org, person, again = "queued:" + LogoutOrgNotActive, "queued:" + LogoutAccessRevoked, "queued:" + LogoutSignInAgain
	for _, tc := range []struct {
		name       string
		end        func(f *reasonFixture)
		app, other string // "" when that app is not told
	}{
		{"suspended", func(f *reasonFixture) { f.suspend() }, org, org},
		{"deletion scheduled", func(f *reasonFixture) { f.scheduleDeletion() }, org, org},
		{"the holder schedules the deletion", func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE users SET status='active',pending=FALSE WHERE id='`+f.holder.ID+`'`)
			out, err := erase(f.t, f.s, f.org.ID, f.holder.ID, "totp")
			f.ok(err)
			if out.DeleteAfter.IsZero() {
				f.t.Fatalf("not scheduled: %+v", out)
			}
		}, org, org},
		{"app turned off for the organisation", func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}) }, org, ""},
		{"app turned off for everyone", func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET enabled=FALSE WHERE client_id='app'`)
			f.runExpiries()
		}, org, ""},
		{"signed out", func(f *reasonFixture) { f.ok(f.o.SignOut(f.member.ID, f.session, nil)) }, again, again},
		{"one session ended", func(f *reasonFixture) { f.ok(f.o.RevokeSession(f.member.ID, f.session, nil)) }, person, person},
		{"signed out everywhere", func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) }, person, person},
		{"disabled", func(f *reasonFixture) { f.disable() }, person, person},
		{"removed", func(f *reasonFixture) { f.ok(f.o.DeleteUserAtOnceForTest(f.member.ID, nil)) }, person, person},
		{"factors reset", func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) }, again, again},
		{"one person loses the app", func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
			f.runExpiries()
		}, person, ""},
		{"one app's grants revoked", func(f *reasonFixture) { f.ok(f.o.RevokeUserClientAccess(f.member.ID, "app", nil)) }, person, ""},
		{"organisation deleted", func(f *reasonFixture) { f.scheduleDeletion(); f.deleteOrg() }, person, person},
		{"account holder changed", func(f *reasonFixture) { f.holderChange(f.member.ID) }, again, again},
		{"app off, and the person had lost it already", func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
			f.setApps(map[string]bool{"app": false})
		}, person, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tc.end(f)
			for app, want := range map[string]string{"app": tc.app, "other": tc.other} {
				if want == "" {
					f.want(app)
				} else {
					f.want(app, want)
				}
			}
		})
	}
}

// personEnds are the ways a person's own access ends after the organisation's has.
var personEnds = []struct {
	name  string
	end   func(f *reasonFixture)
	other string // what the untouched app still has
}{
	{"disabled", func(f *reasonFixture) { f.disable() }, LogoutAccessRevoked},
	{"removed", func(f *reasonFixture) { f.ok(f.o.DeleteUserAtOnceForTest(f.member.ID, nil)) }, LogoutAccessRevoked},
	{"signed out everywhere", func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) }, LogoutAccessRevoked},
	{"other sessions signed out", func(f *reasonFixture) { f.ok(f.o.RevokeOtherSessions(f.member.ID, uuid.NewString(), nil)) }, LogoutAccessRevoked},
	{"account ends", func(f *reasonFixture) {
		tenancyExec(f.t, f.s, `UPDATE users SET ends_at=1 WHERE id='`+f.member.ID+`'`)
		f.runExpiries()
	}, LogoutAccessRevoked},
	{"loses the app", func(f *reasonFixture) {
		tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
		f.runExpiries()
	}, LogoutOrgNotActive},
	{"one app's grants revoked", func(f *reasonFixture) { f.ok(f.o.RevokeUserClientAccess(f.member.ID, "app", nil)) }, LogoutOrgNotActive},
	{"organisation deleted", func(f *reasonFixture) { f.scheduleDeletion(); f.deleteOrg() }, LogoutAccessRevoked},
}

// A logout still waiting loses its reason when the person's own access ends too.
func TestLogoutReasonGoesWithThePersonsAccess(t *testing.T) {
	t.Parallel()
	for _, tc := range personEnds {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.suspend()
			f.want("app", "queued:"+LogoutOrgNotActive)
			tc.end(f)
			f.want("app", "queued:"+LogoutAccessRevoked)
			f.want("other", "queued:"+tc.other)
		})
	}
}

// An app that kept the login because of the reason is told again, once, without it.
func TestLogoutReasonIsWithdrawnAfterDelivery(t *testing.T) {
	t.Parallel()
	for _, tc := range personEnds {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.suspend()
			if told := f.deliver(); told["app"] != LogoutOrgNotActive || told["other"] != LogoutOrgNotActive {
				t.Fatalf("told %q", told)
			}
			f.ok(f.s.Platform().DeleteLogoutDeliveriesOlderThan(time.Now().UTC().Add(time.Hour)))
			tc.end(f)
			f.want("app", "queued:"+LogoutAccessRevoked)
			told := f.deliver()
			if reason, ok := told["app"]; !ok || reason != LogoutAccessRevoked {
				t.Fatalf("not told again: %q", told)
			}
			if _, ok := told["other"]; ok != (tc.other == LogoutAccessRevoked) {
				t.Fatalf("other app told: %v (%q)", ok, told)
			}
			if again := f.deliver(); len(again) != 0 {
				t.Fatalf("told a third time: %q", again)
			}
		})
	}
}

// Every other way a login ends for a cause of the person's own, or by a policy edit, also settles
// the reason of the earlier logout an app may have ignored. First while the login itself is
// still there, then with only its logout left.
func TestLogoutReasonGoesWithEverySignOut(t *testing.T) {
	t.Parallel()
	tx := func(f *reasonFixture, run func(tx *sql.Tx) error) {
		f.t.Helper()
		tx, err := f.o.beginWrite()
		f.ok(err)
		defer tx.Rollback()
		f.ok(run(tx))
		f.ok(tx.Commit())
	}
	for name, tc := range map[string]struct {
		end      func(f *reasonFixture, keep string)
		liveOnly bool // ends logins, not what is left of earlier ones
		reason   string
	}{
		"signs out":         {func(f *reasonFixture, _ string) { f.ok(f.o.SignOut(f.member.ID, f.session, nil)) }, true, LogoutSignInAgain},
		"one session ended": {func(f *reasonFixture, _ string) { f.ok(f.o.RevokeSession(f.member.ID, f.session, nil)) }, true, LogoutAccessRevoked},
		"password change": {func(f *reasonFixture, keep string) {
			tenancyExec(f.t, f.s, `UPDATE users SET password_hash='x' WHERE id='`+f.member.ID+`'`)
			f.ok(f.o.ChangePassword(f.member.ID, keep, 1, 0, []byte("record"), nil))
		}, false, LogoutSignInAgain},
		"lost browser removed": {func(f *reasonFixture, keep string) {
			p, device := KeyringSession{UserID: f.member.ID, SessionID: keep}, keyringTestWrapper("device")
			grant := func(op string) KeyringGrant {
				g := keyringTestGrant(f.t, f.s, p, op)
				tenancyExec(f.t, f.s, `UPDATE step_up_tokens SET factor_method='totp' WHERE token_hash='`+g.Hash+`'`)
				return g
			}
			f.ok(f.o.InitializeKeyring(p, uuid.NewString(), device, keyringTestWrapper("recovery"), grant("init"), nil))
			f.ok(f.o.RevokeKeyringWrapper(p, device.ID, true, grant("revoke"), nil))
		}, false, LogoutAccessRevoked},
		"sign-ins ended": {func(f *reasonFixture, _ string) {
			tx(f, func(tx *sql.Tx) error { return endSignInsTx(tx, f.member.ID, time.Now().UTC()) })
		}, false, LogoutSignInAgain},
		"history key reset": {func(f *reasonFixture, _ string) {
			// The reset is KyDrive's; here "app" stands in for it.
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='`+seenHeadsClient+`'`)
			tenancyExec(f.t, f.s, `UPDATE logout_deliveries SET client_id='`+seenHeadsClient+`' WHERE client_id='app'`)
			tx(f, func(tx *sql.Tx) error {
				return endUserClientTx(tx, []string{f.member.ID}, seenHeadsClient, logoutAppReset, time.Now().UTC())
			})
			tenancyExec(f.t, f.s, `UPDATE logout_deliveries SET client_id='app' WHERE client_id='`+seenHeadsClient+`'`)
		}, false, LogoutSignInAgain},
		"policy edit": {func(f *reasonFixture, _ string) {
			tx(f, func(tx *sql.Tx) error { return invalidateAppGrantsTx(tx, "app") })
		}, false, LogoutSignInAgain},
	} {
		for _, gone := range []bool{false, true} {
			if gone && tc.liveOnly {
				continue
			}
			t.Run(fmt.Sprintf("%s, login gone %v", name, gone), func(t *testing.T) {
				t.Parallel()
				f := newReasonFixture(t)
				if name == "history key reset" {
					seedLogoutClient(t, f.s, seenHeadsClient, "https://drive.example/bc")
				}
				f.setApps(map[string]bool{"app": false})
				f.want("app", "queued:"+LogoutOrgNotActive)
				if gone {
					tenancyExec(t, f.s, `DELETE FROM sessions WHERE id='`+f.session+`'`)
				}
				now := time.Now().UTC()
				tc.end(f, seedSession(t, f.s, f.member.ID, now.Add(time.Hour), now))
				f.want("app", "queued:"+tc.reason)
			})
		}
	}
}

// The repair finds a person whose own access ended by time, where only the logout is left.
func TestLogoutReasonIsFoundByTheRepair(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.suspend()
	tenancyExec(t, f.s, `UPDATE users SET status='disabled' WHERE id='`+f.member.ID+`'`)
	f.want("app", "queued:"+LogoutOrgNotActive)
	f.runExpiries()
	f.want("app", "queued:"+LogoutAccessRevoked)
}

// A logout that was given up, waits for a later attempt, or was on its last attempt when its
// worker stopped gets all its attempts again, at once, when the person's own access ends.
func TestLogoutReasonWithdrawnStartsTheAttemptsAgain(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]string{
		"given up": `status='failed',attempts=5`,
		"waiting":  `attempts=4,next_attempt_at='2999-01-01 00:00:00+00:00'`,
		"stopped":  `attempts=5,claim_token='gone',lease_until='2020-01-01 00:00:00+00:00'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.suspend()
			tenancyExec(t, f.s, `UPDATE logout_deliveries SET `+set+` WHERE client_id='app'`)
			f.disable()
			f.want("app", "queued:"+LogoutAccessRevoked)
			d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
			for ; err == nil && d != nil && d.ClientID != "app"; d, err = f.s.Platform().ClaimLogoutDelivery(time.Minute) {
			}
			if err != nil || d == nil || d.Reason != LogoutAccessRevoked || d.Attempts != 1 {
				t.Fatalf("claim: %+v %v", d, err)
			}
		})
	}
}

// The organisation coming back changes nothing about a logout already queued, and the login
// that replaces the old one is not touched by it.
func TestLogoutReasonStaysWhileOnlyTheOrgChanges(t *testing.T) {
	t.Parallel()
	const org = LogoutOrgNotActive
	f := newReasonFixture(t)
	f.suspend()
	f.suspend()
	f.want("app", "queued:"+org)
	f.scheduleDeletion()
	f.want("app", "queued:"+org)
	f.resume()
	f.runExpiries()
	f.want("app", "queued:"+org)
	f.deliver()
	// Signing out of a new login leaves the old one's row alone; the org is no longer the cause.
	next := f.signIn(f.member.ID)
	f.ok(f.o.RevokeSession(f.member.ID, next, nil))
	f.want("app", "delivered:"+org, "queued:"+LogoutAccessRevoked)
	// Keeping the current login still ends the one an app may have kept.
	keep := f.signIn(f.member.ID)
	f.ok(f.o.RevokeOtherSessions(f.member.ID, keep, nil))
	f.want("app", "queued:"+LogoutAccessRevoked, "queued:"+LogoutAccessRevoked)
}

// A login already told that the access is over keeps that when the organisation ends afterwards.
func TestARevokedLoginStaysRevoked(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.ok(f.o.RevokeUserClientAccess(f.member.ID, "app", nil))
	f.suspend()
	f.want("app", "queued:"+LogoutAccessRevoked)
	f.want("other", "queued:"+LogoutOrgNotActive)
}

// A logout from before LogoutAccessRevoked existed has no reason. Nothing weaker gives it one,
// and the repair doesn't send it again; only somebody's revocation does.
func TestAnEarlierLogoutWithoutAReason(t *testing.T) {
	t.Parallel()
	earlier := func(t *testing.T) *reasonFixture {
		f := newReasonFixture(t)
		f.ok(f.o.SignOut(f.member.ID, f.session, nil))
		f.deliver()
		tenancyExec(t, f.s, `UPDATE logout_deliveries SET reason='',session_id=''`)
		return f
	}
	for name, do := range map[string]func(f *reasonFixture){
		"organisation suspended": (*reasonFixture).suspend,
		"factors reset":          func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) },
		"password reset":         func(f *reasonFixture) { f.ok(f.resetByRecovery()) },
		"loses the app": func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
			f.runExpiries()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := earlier(t)
			do(f)
			f.want("app", "delivered:")
		})
	}
	for name, do := range map[string]func(f *reasonFixture){
		"disabled":              (*reasonFixture).disable,
		"signed out everywhere": func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := earlier(t)
			do(f)
			f.want("app", "queued:"+LogoutAccessRevoked)
		})
	}
}

// A revoked logout is done: the repair, which runs every minute, never finds it again.
func TestTheRepairLeavesARevokedLogoutAlone(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.disable()
	f.deliver()
	ids, err := scanStrings(f.s.db.Query(accessRepairSQL, time.Now().UTC()))
	f.ok(err)
	if len(ids) != 0 {
		t.Fatalf("the repair finds %v", ids)
	}
	f.runExpiries()
	f.want("app", "delivered:"+LogoutAccessRevoked)
}

// The same login queued twice: the second logout keeps the first one's stronger reason.
func TestLogoutQueuedTwiceStaysRevoked(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"", LogoutSignInAgain, LogoutAccessRevoked} {
		f := newReasonFixture(t)
		f.ok(f.s.inTx(func(tx *sql.Tx) error {
			return enqueueLogoutTx(tx, time.Now().UTC(), logoutSessionRevoked, `cs.user_id=?`, f.member.ID)
		}))
		tenancyExec(t, f.s, `UPDATE logout_deliveries SET reason='`+first+`'`)
		f.suspend()
		f.want("app", "queued:"+first, "queued:"+first)
	}
}

// The cause changes while a worker is telling the app: it goes out again with the new one,
// whatever the attempt's outcome and however many attempts were spent.
func TestLogoutReasonChangesInFlight(t *testing.T) {
	t.Parallel()
	for name, outcome := range map[string]error{"told": nil, "failed": errors.New("503")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `UPDATE oauth_clients SET backchannel_logout_uri='' WHERE id='other'`)
			f.suspend()
			tenancyExec(t, f.s, `UPDATE logout_deliveries SET attempts=4`)
			d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
			if err != nil || d == nil || d.Reason != LogoutOrgNotActive {
				t.Fatalf("claim: %+v %v", d, err)
			}
			f.disable()
			f.ok(f.s.Platform().FinishLogoutDelivery(d, outcome))
			f.want("app", "queued:"+LogoutAccessRevoked)
			if told := f.deliver(); len(told) != 1 || told["app"] != LogoutAccessRevoked {
				t.Fatalf("told %q", told)
			}
			f.want("app", "delivered:"+LogoutAccessRevoked)
		})
	}
}

// Delivered rows with a reason outlive the usual week: they are what tells the app later that
// the person's own access has ended.
func TestLogoutReasonOutlivesPruning(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.suspend()
	f.deliver()
	now := time.Now().UTC()
	f.ok(f.s.Platform().DeleteLogoutDeliveriesOlderThan(now.Add(logoutReasonKept - time.Hour)))
	f.want("app", "delivered:"+LogoutOrgNotActive)
	f.ok(f.s.Platform().DeleteLogoutDeliveriesOlderThan(now.Add(logoutReasonKept + time.Hour)))
	f.want("app")
}

// A restore's logouts carry their own reason, and lose it like any other when the person's
// own access ends.
func TestLogoutReasonOfARestore(t *testing.T) {
	t.Parallel()
	for name, delivered := range map[string]bool{"waiting": false, "delivered": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
			f.runExpiries()
			f.want("app", "queued:"+LogoutSignInAgain)
			if delivered {
				if told := f.deliver(); told["app"] != LogoutSignInAgain {
					t.Fatalf("told %q", told)
				}
			}
			f.disable()
			f.want("app", "queued:"+LogoutAccessRevoked)
			f.want("other", "queued:"+LogoutAccessRevoked)
		})
	}
}

// An app may have kept a login it was told of because of the organisation. A restore ends that
// one too, or it would go on when the organisation is active again. Doing it twice changes nothing.
func TestRestoreEndsTheLoginsAnAppKept(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]func(f *reasonFixture){
		"waiting":   func(f *reasonFixture) {},
		"delivered": func(f *reasonFixture) { f.deliver() },
		"given up": func(f *reasonFixture) {
			tenancyExec(t, f.s, `UPDATE logout_deliveries SET status='failed',attempts=5,last_error='x'`)
		},
		"in flight": func(f *reasonFixture) {
			for range 2 { // one for each app
				d, err := f.s.Platform().ClaimLogoutDelivery(time.Hour)
				f.ok(err)
				if d == nil {
					t.Fatal("nothing to claim")
				}
			}
		},
		"queued twice": func(f *reasonFixture) {
			tenancyExec(t, f.s, `INSERT INTO logout_deliveries (org_id,id,client_id,user_id,sid,reason,session_id,status,attempts,next_attempt_at,created_at,updated_at)
 SELECT org_id,'z'||id,client_id,user_id,sid,reason,session_id,status,attempts,next_attempt_at,created_at,updated_at FROM logout_deliveries`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.suspend()
			before(f)
			f.resume()
			f.signIn(f.member.ID) // a login that is still there
			report, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
			if report.LogoutsQueued != 4 {
				t.Fatalf("%d logouts queued, want 2 logins at 2 apps", report.LogoutsQueued)
			}
			for pass := range 2 {
				for _, app := range []string{"app", "other"} {
					f.want(app, "queued:"+LogoutSignInAgain, "queued:"+LogoutSignInAgain)
				}
				if n := countDeliveries(t, f.s, `sid<>'' AND attempts=0 AND last_error='' AND claim_token='' AND lease_until IS NULL`); n != 4 {
					t.Fatalf("pass %d: %d of 4 start afresh", pass, n)
				}
				if n := count(t, f.s, `SELECT COUNT(DISTINCT client_id||sid) FROM logout_deliveries WHERE sid<>''`); n != 4 {
					t.Fatalf("pass %d: %d different logouts", pass, n)
				}
				if n := countDeliveries(t, f.s, restoredLogoutSQL+` AND sid<>''`); n != 2 {
					t.Fatalf("pass %d: %d logouts say that the restore is their only cause, want the login that was still there", pass, n)
				}
				report, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
				f.ok(err)
				if report.LogoutsQueued != 0 {
					t.Fatalf("a repeat queued %d logouts more", report.LogoutsQueued)
				}
			}
			if told := f.deliver(); told["app"] != LogoutSignInAgain || told["other"] != LogoutSignInAgain {
				t.Fatalf("told %q", told)
			}
			_, err = f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
			f.want("app", "delivered:"+LogoutSignInAgain, "delivered:"+LogoutSignInAgain)
		})
	}
}

// A logout for good stays one: a restore neither repeats it nor weakens its reason.
func TestRestoreKeepsALogoutForGood(t *testing.T) {
	t.Parallel()
	for name, told := range map[string]bool{"waiting": false, "delivered": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.suspend()
			f.disable()
			state := "queued:"
			if told {
				f.deliver()
				state = "delivered:"
			}
			report, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
			f.want("app", state+LogoutAccessRevoked)
			f.want("other", state+LogoutAccessRevoked)
			if report.LogoutsQueued != 0 {
				t.Fatalf("%d logouts queued", report.LogoutsQueued)
			}
		})
	}
}

// Rows kept because of a reason hold opaque IDs only, and go with an erased person: told once
// more that the access is over, they are pruned after a week like any other.
func TestLogoutReasonRowsGoWithAnErasedPerson(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.suspend()
	f.deliver()
	f.resume()
	_, err := erase(t, f.s, f.org.ID, f.member.ID, "totp")
	f.ok(err)
	if n := countDeliveries(t, f.s, `user_id=? AND (reason<>? OR session_id<>'')`, f.member.ID, LogoutAccessRevoked); n != 0 {
		t.Fatalf("%d rows still name the login", n)
	}
	f.deliver()
	f.ok(f.s.Platform().DeleteLogoutDeliveriesOlderThan(time.Now().UTC().Add(time.Hour)))
	if n := countDeliveries(t, f.s, `user_id=?`, f.member.ID); n != 0 {
		t.Fatalf("%d rows outlive the erased person", n)
	}
}

// An app that is off when the person's own access ends, and may have kept the login because
// of the reason, is told once it is on again. Until then the logout waits and costs nothing.
func TestLogoutReasonWithdrawnWhileTheAppIsOff(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]string{"disabled": `enabled=FALSE`, "no receiver": `backchannel_logout_uri=''`} {
		for _, before := range []string{"queued", "delivered", "failed"} {
			t.Run(name+", "+before, func(t *testing.T) {
				t.Parallel()
				f := newReasonFixture(t)
				f.suspend()
				if before != "queued" {
					f.deliver()
				}
				tenancyExec(t, f.s, `UPDATE logout_deliveries SET status='`+before+`',attempts=4 WHERE client_id='app'`, `UPDATE oauth_clients SET `+off+` WHERE id='app'`)
				f.disable()
				f.want("app", "queued:"+LogoutAccessRevoked)
				for range 2 { // neither a repair nor a second end of access changes it
					if _, told := f.deliver()["app"]; told {
						t.Fatal("told while it is off")
					}
					f.runExpiries()
					f.disable()
				}
				if d := f.appLogout(); !d.Waiting || d.Attempts != 0 {
					t.Fatalf("waiting: %+v", d)
				}
				tenancyExec(t, f.s, `UPDATE oauth_clients SET enabled=TRUE,backchannel_logout_uri='https://app.example/bc' WHERE id='app'`)
				if d := f.appLogout(); d.Waiting {
					t.Fatalf("still waiting: %+v", d)
				}
				told := f.deliver()
				if reason, ok := told["app"]; !ok || reason != LogoutAccessRevoked || len(told) != 1 {
					t.Fatalf("told %q", told)
				}
				f.want("app", "delivered:"+LogoutAccessRevoked)
				tenancyExec(t, f.s, `UPDATE oauth_clients SET `+off+` WHERE id='app'`)
				if f.appLogout().Waiting {
					t.Fatal("a delivered logout waits")
				}
			})
		}
	}
}

// A login whose browser session is gone already ends with the same reasons as any other.
func TestLogoutReasonOfAKeptLink(t *testing.T) {
	t.Parallel()
	const org, over = "queued:" + LogoutOrgNotActive, "queued:" + LogoutAccessRevoked
	for name, tc := range map[string]struct {
		end        func(f *reasonFixture)
		app, other string
	}{
		"organisation suspended": {(*reasonFixture).suspend, org, org},
		"deletion scheduled":     {(*reasonFixture).scheduleDeletion, org, org},
		"app turned off":         {func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}) }, org, ""},
		"loses the app": {func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
			f.runExpiries()
		}, over, ""},
		"disabled":              {(*reasonFixture).disable, over, over},
		"signed out everywhere": {func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) }, over, over},
		"suspended, then others signed out": {func(f *reasonFixture) {
			f.suspend()
			f.deliver()
			f.ok(f.o.RevokeOtherSessions(f.member.ID, uuid.NewString(), nil))
		}, over, over},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `DELETE FROM sessions WHERE id='`+f.session+`'`)
			if n := count(t, f.s, `SELECT COUNT(*) FROM app_session_links`); n != 2 {
				t.Fatalf("%d kept links, want 2", n)
			}
			tc.end(f)
			for app, want := range map[string]string{"app": tc.app, "other": tc.other} {
				if want == "" {
					f.want(app)
				} else {
					f.want(app, want)
				}
			}
		})
	}
}

func TestPostgresLogoutReasonMigrationDoesNotHoldUpSignIns(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 62, "logout_deliveries")
}

// lendLogoutReason gives a schema from before version 62 what today's code reads from it.
// Call the result before the real upgrade.
func lendLogoutReason(t *testing.T, s *Store) (takeBack func()) {
	t.Helper()
	for _, c := range logoutReasonColumns {
		tenancyExec(t, s, `ALTER TABLE `+c[0]+` ADD COLUMN `+c[1]+` TEXT NOT NULL DEFAULT ''`)
	}
	stamp := "DATETIME"
	if s.postgres {
		stamp = "TIMESTAMPTZ"
	}
	// The state's writer also dates removals (version 87).
	tenancyExec(t, s, `CREATE VIEW own_app_access AS SELECT * FROM effective_app_access`,
		`ALTER TABLE sync_resource_state ADD COLUMN removed_at `+stamp, `ALTER TABLE account_sync_events ADD COLUMN replay BOOLEAN NOT NULL DEFAULT FALSE`)
	return func() {
		t.Helper()
		tenancyExec(t, s, `DROP VIEW own_app_access`, `ALTER TABLE sync_resource_state DROP COLUMN removed_at`, `ALTER TABLE account_sync_events DROP COLUMN replay`)
		for _, c := range logoutReasonColumns {
			tenancyExec(t, s, `ALTER TABLE `+c[0]+` DROP COLUMN `+c[1])
		}
	}
}

// While all that is due belongs to an app with a delivery under way, a poll doesn't touch the
// write lock: idle workers would keep the one that records the outcome waiting.
func TestNothingClaimableTakesNoWriteLock(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	second := f.signIn(f.member.ID)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	f.ok(f.o.RevokeSession(f.member.ID, second, nil))
	claim := func() (*LogoutDelivery, error) { return f.s.Platform().ClaimLogoutDelivery(time.Minute) }
	first, err := claim()
	f.ok(err)
	if first == nil {
		t.Fatal("nothing to claim")
	}
	tx, err := f.s.db.BeginTx(logoutScope, nil)
	f.ok(err)
	defer tx.Rollback()
	done := make(chan error, 1)
	go func() {
		d, err := claim()
		if err == nil && d != nil {
			err = errors.New("claimed a second delivery of the app")
		}
		done <- err
	}()
	select {
	case err := <-done:
		f.ok(err)
	case <-time.After(3 * time.Second):
		t.Fatal("the poll waits for the write lock")
	}
	f.ok(tx.Rollback())
	f.ok(f.s.Platform().FinishLogoutDelivery(first, nil))
	if next, err := claim(); err != nil || next == nil || next.ID == first.ID {
		t.Fatalf("after the first, the second is due: %+v, %v", next, err)
	}
}

// A lease that ran out is work again for the look before the write lock, also when nothing else
// is due: the delivery is claimed again, and after a few attempts it settles, app on or off.
func TestExpiredLeaseIsFoundWithoutTheWriteLock(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	claim := func() *LogoutDelivery {
		d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
		f.ok(err)
		return d
	}
	for attempt := 1; attempt <= logoutLeaseRetries; attempt++ {
		if d := claim(); d == nil || d.Attempts != attempt {
			t.Fatalf("attempt %d: %+v", attempt, d)
		}
		if d := claim(); d != nil {
			t.Fatalf("claimed again while attempt %d is under way: %+v", attempt, d)
		}
		_, err := f.s.db.Exec(`UPDATE logout_deliveries SET lease_until=?`, time.Now().UTC().Add(-time.Second))
		f.ok(err)
	}
	// It settles also while its app is off, when nothing can be claimed for it.
	tenancyExec(t, f.s, `UPDATE oauth_clients SET enabled=FALSE`)
	if d := claim(); d != nil {
		t.Fatalf("claimed at once after the last attempt: %+v", d)
	}
	var status, message string
	f.ok(f.s.db.QueryRow(`SELECT status,last_error FROM logout_deliveries WHERE lease_until IS NULL`).Scan(&status, &message))
	if status != "queued" || message == "" {
		t.Fatalf("a delivery whose lease ran out again and again is %q (%s), want settled", status, message)
	}
}

// What a marker says decides whether KyDrive's phones and computers erase what they keep. Ending
// one login or one app later never changes an earlier marker: that would reach every device.
func TestMarkersSayWhetherDevicesErase(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		end  func(f *reasonFixture)
		want []string
	}{
		"signed out everywhere":     {func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) }, []string{"queued:" + LogoutAccessRevoked}},
		"other sessions signed out": {func(f *reasonFixture) { f.ok(f.o.RevokeOtherSessions(f.member.ID, f.session, nil)) }, []string{"queued:" + LogoutAccessRevoked}},
		"disabled":                  {(*reasonFixture).disable, []string{"queued:" + LogoutAccessRevoked}},
		"password reset":            {func(f *reasonFixture) { f.ok(f.resetByRecovery()) }, []string{"queued:" + LogoutSignInAgain}},
		"signed out":                {func(f *reasonFixture) { f.ok(f.o.SignOut(f.member.ID, f.session, nil)) }, nil},
		"one session ended":         {func(f *reasonFixture) { f.ok(f.o.RevokeSession(f.member.ID, f.session, nil)) }, nil},
		"factors reset":             {func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) }, nil},
		"suspended":                 {(*reasonFixture).suspend, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			seedLogoutClient(t, f.s, "kydrive", "https://kydrive.example/bc")
			tc.end(f)
			f.want("kydrive", tc.want...)
		})
	}
	t.Run("after a password reset", func(t *testing.T) {
		t.Parallel()
		f := newReasonFixture(t)
		seedLogoutClient(t, f.s, "kydrive", "https://kydrive.example/bc")
		f.ok(f.resetByRecovery())
		f.deliver()
		f.ok(f.o.RevokeUserClientAccess(f.member.ID, "kydrive", nil))
		f.ok(f.o.RevokeSession(f.member.ID, f.signIn(f.member.ID), nil))
		tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='kydrive'`)
		f.runExpiries()
		f.want("kydrive", "delivered:"+LogoutSignInAgain)
		// So the repair, which runs every minute, must not find the person for it.
		ids, err := scanStrings(f.s.db.Query(accessRepairSQL, time.Now().UTC()))
		f.ok(err)
		if len(ids) != 0 {
			t.Fatalf("the repair finds %v", ids)
		}
	})
}
