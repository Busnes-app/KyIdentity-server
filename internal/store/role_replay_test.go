package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// roleFixture is replayFixture with "app" being KyNotes, and a role the member may have there.
func roleFixture(t *testing.T) (f *reasonFixture, assign func(on bool)) {
	t.Helper()
	f = replayFixture(t)
	for _, client := range []string{"kynotes", "kydrive"} {
		seedLogoutClient(t, f.s, client, "")
		tenancyExec(t, f.s, `DELETE FROM app_registry WHERE client_id='`+client+`'`)
	}
	tenancyExec(t, f.s, `UPDATE app_registry SET client_id='kynotes' WHERE system_id='sys-app'`)
	var app string
	f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE system_id='sys-app'`).Scan(&app))
	role, err := f.s.CreateAppRole(app, "kynotes.editor", "", nil)
	f.ok(err)
	assign = func(on bool) {
		t.Helper()
		f.ok(f.o.SetAppRoleAssignment(app, role.ID, "users", f.member.ID, on, nil))
		f.ok(f.s.ReconcileProvisioning())
	}
	return f, assign
}

// earlier moves everything the outbox holds that far into the past.
func (f *reasonFixture) earlier(by time.Duration) {
	f.t.Helper()
	rows, err := f.s.db.Query(`SELECT id,created_at FROM account_sync_events`)
	f.ok(err)
	at := map[string]time.Time{}
	for rows.Next() {
		var id string
		var created time.Time
		f.ok(rows.Scan(&id, &created))
		at[id] = created.Add(-by)
	}
	f.ok(errors.Join(rows.Err(), rows.Close()))
	for id, created := range at {
		_, err := f.s.db.Exec(`UPDATE account_sync_events SET created_at=? WHERE id=?`, created, id)
		f.ok(err)
	}
}

// memberTold says how often deliverAll told the app of the member.
func (f *reasonFixture) memberTold() (n int) {
	f.t.Helper()
	for _, user := range f.deliverAll() {
		if user == f.member.ID {
			n++
		}
	}
	return n
}

func (f *reasonFixture) systemStatus() (status string) {
	f.t.Helper()
	f.ok(f.s.db.QueryRow(`SELECT status FROM paired_systems WHERE id='sys-app'`).Scan(&status))
	return status
}

// lostRole gives the member a role and takes it away again, both confirmed, then lets by pass.
func lostRole(t *testing.T, by time.Duration) *reasonFixture {
	t.Helper()
	f, assign := roleFixture(t)
	assign(true)
	f.deliverAll()
	f.earlier(time.Hour)
	assign(false)
	if f.memberTold() != 1 {
		t.Fatal("the app did not hear of the role")
	}
	f.earlier(by)
	return f
}

// An app that keeps roles from account updates hears twice more, a day apart, of a role that was
// taken away; not at once, not after two days, and a repeat is no new change.
func TestLostRoleIsRepeatedTwice(t *testing.T) {
	t.Parallel()
	f := lostRole(t, 11*time.Hour)
	repeats := func(why string, want int) {
		t.Helper()
		run := f.replay()
		if told := f.memberTold(); told != want || run.Accounts != (ResyncCounts{Active: want}) {
			t.Fatalf("%s: told %d times, %+v; want %d", why, told, run, want)
		}
	}
	repeats("after 11 hours", 0)
	f.earlier(2 * time.Hour)
	before := count(t, f.s, `SELECT delivery_revision FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.member.ID)
	repeats("after 13 hours", 1)
	if n := count(t, f.s, `SELECT delivery_revision FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.member.ID); n <= before {
		t.Fatalf("version %d after %d", n, before)
	}
	var payload string
	f.ok(f.s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE system_id='sys-app' AND user_id=? AND replay`, f.member.ID).Scan(&payload))
	if !strings.Contains(payload, `"active":true`) || strings.Contains(payload, "kynotes.editor") {
		t.Fatalf("the repeat says %s", payload)
	}
	repeats("an hour later", 0)
	f.earlier(24 * time.Hour)
	repeats("after 37 hours", 1)
	f.earlier(24 * time.Hour)
	repeats("after 61 hours", 0)
}

// Only a role that was taken away is repeated, only to an app that needs it, and only for
// somebody who still has the app and nothing else on its way.
func TestWhichRoleChangesAreRepeated(t *testing.T) {
	t.Parallel()
	named := func(f *reasonFixture) bool {
		f.t.Helper()
		people, err := f.s.roleLosses("sys-app", time.Now().UTC(), 500)
		f.ok(err)
		return slices.Contains(people, f.member.ID)
	}
	f := lostRole(t, 13*time.Hour)
	if !named(f) {
		t.Fatal("not found")
	}
	tenancyExec(t, f.s, `UPDATE app_registry SET client_id='kydrive' WHERE system_id='sys-app'`)
	if named(f) {
		t.Error("an app that is told of the login instead")
	}
	tenancyExec(t, f.s, `UPDATE app_registry SET client_id='kynotes' WHERE system_id='sys-app'`)
	tenancyExec(t, f.s, `UPDATE paired_systems SET system_type='scim' WHERE id='sys-app'`)
	if named(f) {
		t.Error("a receiver that does not apply by version")
	}
	tenancyExec(t, f.s, `UPDATE paired_systems SET system_type='suite_webhook' WHERE id='sys-app'`)
	// Without the earlier update nobody can tell what this one took away.
	_, err := f.s.db.Exec(`DELETE FROM account_sync_events WHERE system_id='sys-app' AND user_id=? AND created_at<?`, f.member.ID, time.Now().UTC().Add(-13*time.Hour-30*time.Minute))
	f.ok(err)
	if !named(f) {
		t.Error("a possible loss was left out")
	}
	f.disable()
	if named(f) {
		t.Error("somebody who is out is the removals' work")
	}

	f, assign := roleFixture(t)
	assign(true)
	f.deliverAll()
	f.earlier(13 * time.Hour)
	tenancyExec(t, f.s, `UPDATE account_sync_events SET revision=1 WHERE revision<1`)
	if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='sys-app' AND user_id=? AND status='delivered'`, f.member.ID); n < 2 || named(f) {
		t.Errorf("a role that was added (%d updates)", n)
	}
}

// Somebody with an update on its way is left to that one.
func TestLostRoleWaitsForUnsentWork(t *testing.T) {
	t.Parallel()
	f, assign := roleFixture(t)
	assign(true)
	f.deliverAll()
	f.earlier(time.Hour)
	assign(false)
	f.deliverAll()
	f.earlier(13 * time.Hour)
	assign(true)
	if run := f.replay(); run.Accounts != (ResyncCounts{}) {
		t.Fatalf("%+v", run)
	}
}

// Removals come first in a run, and what is left of its limit goes to lost roles.
func TestLostRolesShareTheRunsLimit(t *testing.T) {
	t.Parallel()
	f := lostRole(t, 13*time.Hour)
	for i := range removalReplayMax {
		_, err := f.s.db.Exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision,removed_at) SELECT org_id,'sys-app',?,'user',FALSE,TRUE,1,? FROM users WHERE id=?`, fmt.Sprintf("gone-%03d", i), daysAgo(1), f.member.ID)
		f.ok(err)
	}
	if lost, err := f.s.roleLosses("sys-app", time.Now().UTC(), 1); err != nil || len(lost) != 1 {
		t.Fatal(lost, err)
	}
	if run := f.replay(); run.Accounts.Active != 0 || run.Accounts == (ResyncCounts{}) {
		t.Fatalf("%+v", run)
	}
}

// What the person has now goes out, also when it changed after the run looked.
func TestLostRoleGivesWayToWhatChangesNow(t *testing.T) {
	t.Parallel()
	f := lostRole(t, 13*time.Hour)
	var run RemovalReplay
	f.disable()
	f.ok(f.s.replayBatch("sys-app", []string{f.member.ID}, true, true, true, nil, time.Now().UTC(), &run))
	if run.Accounts != (ResyncCounts{}) {
		t.Fatalf("queued somebody who is out: %+v", run)
	}
	f = lostRole(t, 13*time.Hour)
	if run := f.replay(); run.Accounts.Active != 1 {
		t.Fatalf("%+v", run)
	}
	f.disable()
	if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE status='pending' AND replay`); n != 0 {
		t.Fatalf("%d repeats still wait", n)
	}
	if f.memberTold() != 1 {
		t.Fatal("not told of the end alone")
	}
}

// A repeat whose request hasn't begun gives way too, to a removal and to another change.
func TestLostRoleRepeatUnderWayGivesWay(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"disabled", "new role", "nothing"} {
		t.Run(strings.ReplaceAll(name, " ", "-"), func(t *testing.T) {
			t.Parallel()
			f, assign := roleFixture(t)
			assign(true)
			f.deliverAll()
			f.earlier(time.Hour)
			assign(false)
			f.deliverAll()
			f.earlier(13 * time.Hour)
			if run := f.replay(); run.Accounts.Active != 1 {
				t.Fatalf("%+v", run)
			}
			events, err := f.s.ClaimDueSyncEvents(50, time.Minute)
			f.ok(err)
			if len(events) != 1 {
				t.Fatalf("%d events", len(events))
			}
			if ok, err := f.s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
				t.Fatal(ok, err)
			}
			switch name {
			case "disabled":
				f.disable()
			case "new role":
				assign(true)
			}
			dropped, err := f.s.DropStaleRoleReplay(events[0])
			f.ok(err)
			if dropped != (name != "nothing") {
				t.Fatalf("dropped=%v", dropped)
			}
			if !dropped {
				f.ok(f.s.FinishSyncDelivery(events[0], "delivered", "", 1, nil))
				return
			}
			if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE replay`) + count(t, f.s, `SELECT COUNT(*) FROM sync_delivery_attempts`); n != 0 {
				t.Errorf("%d rows left", n)
			}
			if f.memberTold() != 1 {
				t.Error("not told of the change at once")
			}
		})
	}
}

// Whatever becomes of a repeat, the connector isn't failing, and the next run sends it again.
func TestLostRoleRepeatRaisesNoAlarm(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(f *reasonFixture, ev AccountSyncEvent) error{
		"refused": func(f *reasonFixture, ev AccountSyncEvent) error {
			return f.s.FinishSyncDeliveryAnswer(ev, "failed", "receiver answered 400", ev.Attempts+1, nil, DeliveryAnswer{HTTPStatus: 400})
		},
		"busy": func(f *reasonFixture, ev AccountSyncEvent) error {
			at := time.Now().UTC().Add(time.Minute)
			return f.s.FinishSyncDeliveryAnswer(ev, "pending", "receiver answered 503", ev.Attempts+1, &at, DeliveryAnswer{HTTPStatus: 503})
		},
		"no answer": func(f *reasonFixture, ev AccountSyncEvent) error {
			return f.s.MarkSyncDeliveryUncertain(ev)
		},
	} {
		t.Run(strings.ReplaceAll(name, " ", "-"), func(t *testing.T) {
			t.Parallel()
			f := lostRole(t, 13*time.Hour)
			if run := f.replay(); run.Accounts.Active != 1 {
				t.Fatalf("%+v", run)
			}
			events, err := f.s.ClaimDueSyncEvents(50, time.Minute)
			f.ok(err)
			if len(events) != 1 {
				t.Fatalf("%d events", len(events))
			}
			if ok, err := f.s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
				t.Fatal(ok, err)
			}
			f.ok(end(f, events[0]))
			if s := f.systemStatus(); s != "active" {
				t.Errorf("the connector is %s", s)
			}
			if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='sys-app' AND (replay OR status<>'delivered')`) + count(t, f.s, `SELECT COUNT(*) FROM sync_delivery_attempts`); n != 0 {
				t.Errorf("%d rows left", n)
			}
			if run := f.replay(); run.Accounts.Active != 1 {
				t.Errorf("the next run: %+v", run)
			}
		})
	}
}

// A run reads the updates it judges and the last one before them, however many the outbox keeps.
func TestLostRoleReadsFewUpdates(t *testing.T) {
	t.Parallel()
	f, assign := roleFixture(t)
	change := func(on bool) {
		t.Helper()
		assign(on)
		if f.memberTold() != 1 {
			t.Fatal("the app did not hear of the role")
		}
	}
	read := func() int {
		t.Helper()
		now := time.Now().UTC()
		updates, args := roleUpdatesSQL("sys-app", now, now.Add(-roleReplayUntil), now.Add(-roleReplayFrom))
		people, err := scanStrings(f.s.db.Query(`SELECT u.user_id `+updates, args...))
		f.ok(err)
		return len(people)
	}
	named := func() bool {
		t.Helper()
		people, err := f.s.roleLosses("sys-app", time.Now().UTC(), 500)
		f.ok(err)
		return slices.Contains(people, f.member.ID)
	}
	for range 5 {
		change(true)
		change(false)
	}
	change(true)
	f.earlier(40 * time.Hour) // 50 hours old in the end
	change(false)
	f.earlier(10 * time.Hour) // 13 hours old in the end
	change(true)
	change(false)
	f.earlier(3 * time.Hour)
	if n := read(); n != 2 || !named() {
		t.Fatalf("read %d updates, named %t", n, named())
	}

	// A role lost before the two days isn't found in the updates that follow.
	f, assign = roleFixture(t)
	change(true)
	change(false)
	f.earlier(50 * time.Hour)
	_, err := f.s.db.Exec(`UPDATE account_sync_events SET created_at=? WHERE rowid=(SELECT MAX(rowid) FROM account_sync_events WHERE system_id='sys-app' AND user_id=?)`, time.Now().UTC().Add(-49*time.Hour), f.member.ID)
	f.ok(err)
	assign(true)
	f.deliverAll()
	f.earlier(13 * time.Hour)
	if n := read(); n != 2 || named() {
		t.Fatalf("read %d updates, named %t", n, named())
	}
}
