package store

import (
	"testing"
	"time"
)

// deliverUpdates tells the apps every due account update, as the sync worker does.
func (f *reasonFixture) deliverUpdates() {
	f.t.Helper()
	evs, err := f.s.ClaimDueSyncEvents(50, time.Minute)
	f.ok(err)
	for _, ev := range evs {
		if ok, err := f.s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
			f.t.Fatalf("begin update: %v %v", ok, err)
		}
		f.ok(f.s.FinishSyncDelivery(ev, "delivered", "", 1, nil))
	}
}

// waits says whether the member's logout for "app" is held back, delivering whatever is not.
func (f *reasonFixture) waits() bool {
	f.t.Helper()
	_, told := f.deliver()["app"]
	return !told
}

// age sets how long ago the logouts were queued. A negative age keeps them waiting however
// slow the test is.
func (f *reasonFixture) age(d time.Duration) {
	f.t.Helper()
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?`, time.Now().UTC().Add(-d))
	f.ok(err)
}

// A logout caused by the organisation alone lets the account update of the same person at the
// same app go first, for ten seconds at most.
func TestLogoutWaitsForItsAccountUpdate(t *testing.T) {
	t.Parallel()
	off := map[string]func(f *reasonFixture){
		"off for the organisation": func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}) },
		"off for everyone":         func(f *reasonFixture) { f.appPolicy("all_active_users", false) },
	}
	for name, turnOff := range off {
		for what, release := range map[string]func(f *reasonFixture){
			"update delivered": (*reasonFixture).deliverUpdates,
			"time is up": func(f *reasonFixture) {
				f.age(time.Second)
				if !f.waits() {
					f.t.Fatal("gone before its time")
				}
				f.age(10 * time.Second)
			},
		} {
			for _, held := range []bool{false, true} {
				if held && what == "update delivered" {
					continue // a held connector delivers none
				}
				t.Run(name+", "+what+map[bool]string{true: ", connector held"}[held], func(t *testing.T) {
					t.Parallel()
					f := newReasonFixture(t)
					f.pair("suite_webhook")
					if held {
						tenancyExec(t, f.s, `UPDATE paired_systems SET provisioning_hold=TRUE`)
					}
					turnOff(f)
					f.age(-time.Hour)
					if !f.waits() {
						t.Fatal("the logout overtook the update")
					}
					if d := f.appLogout(); d.Status != "queued" || d.Attempts != 0 {
						t.Fatalf("waiting costs: %+v", d)
					}
					release(f)
					if f.waits() {
						t.Fatal("still waiting")
					}
					f.want("app", "delivered:"+LogoutOrgNotActive)
				})
			}
		}
	}
}

// Every other logout goes out at once, whatever the connector still has to deliver.
func TestOtherLogoutsDoNotWait(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		end    func(f *reasonFixture)
		reason string
	}{
		"disabled":                 {(*reasonFixture).disable, LogoutAccessRevoked},
		"removed":                  {func(f *reasonFixture) { f.ok(f.o.DeleteUserAtOnceForTest(f.member.ID, nil)) }, LogoutAccessRevoked},
		"signed out everywhere":    {func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) }, LogoutAccessRevoked},
		"assigned people only":     {func(f *reasonFixture) { f.appPolicy("assigned_only", true) }, LogoutAccessRevoked},
		"app off and disabled":     {func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}); f.disable() }, LogoutAccessRevoked},
		"a restore":                {func(f *reasonFixture) { _, err := f.s.ApplyRestoredState(time.Now().UTC(), nil); f.ok(err) }, LogoutSignInAgain},
		"suspended (no update)":    {(*reasonFixture).suspend, LogoutOrgNotActive},
		"app without a connector":  {func(f *reasonFixture) { f.unpair(); f.setApps(map[string]bool{"app": false}) }, LogoutOrgNotActive},
		"update delivered earlier": {func(f *reasonFixture) { f.offBeforeSignIn() }, LogoutOrgNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.pair("suite_webhook")
			tc.end(f)
			if reason, told := f.deliver()["app"]; !told || reason != tc.reason {
				t.Fatalf("told %v with reason %q, want %q", told, reason, tc.reason)
			}
		})
	}
}

func (f *reasonFixture) unpair() {
	f.t.Helper()
	tenancyExec(f.t, f.s, `UPDATE app_registry SET system_id=NULL WHERE client_id='app'`, `DELETE FROM paired_systems WHERE id='sys-app'`)
}

// offBeforeSignIn queues a logout with the reason after the app already knows the update.
func (f *reasonFixture) offBeforeSignIn() {
	f.t.Helper()
	f.setApps(map[string]bool{"app": false})
	f.deliverUpdates()
	f.suspend()
}

// A waiting logout holds up nobody else's logout to the same app.
func TestWaitingLogoutLetsOthersPass(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	f.setApps(map[string]bool{"app": false})
	f.age(-time.Hour)
	other := testOrgUser(t, f.o, "user")
	now := time.Now().UTC()
	_, err := f.s.db.Exec(`INSERT INTO logout_deliveries (org_id,id,client_id,user_id,sid,status,attempts,next_attempt_at,created_at,updated_at)
 VALUES (?,'later','app',?,'later-sid','queued',0,?,?,?)`, f.org.ID, other.ID, now, now.Add(2*time.Hour), now)
	f.ok(err)
	if !f.waits() {
		t.Fatal("the member's logout did not wait")
	}
	if n := countDeliveries(t, f.s, `id='later' AND status='delivered'`); n != 1 {
		t.Fatal("the other person's logout was held up")
	}
}
