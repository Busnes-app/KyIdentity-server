package store

import (
	"database/sql"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func replayFixture(t *testing.T) *reasonFixture {
	t.Helper()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	return f
}

// deliverAll answers everything that is queued, and returns whom sys-app was told of.
func (f *reasonFixture) deliverAll() []string {
	f.t.Helper()
	var told []string
	for range 200 {
		events, err := f.s.ClaimDueSyncEvents(50, time.Minute)
		f.ok(err)
		if len(events) == 0 {
			return told
		}
		for _, ev := range events {
			if ok, err := f.s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
				f.ok(err)
				continue
			}
			f.ok(f.s.FinishSyncDelivery(ev, "delivered", "", ev.Attempts+1, nil))
			if ev.SystemID == "sys-app" {
				told = append(told, ev.UserID)
			}
		}
	}
	f.t.Fatal("the queue does not drain")
	return nil
}

func (f *reasonFixture) replay() RemovalReplay {
	f.t.Helper()
	run, err := f.s.ReplayRemovals("sys-app", &AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "admin.system_resynced", TargetID: "sys-app", TargetType: "system", Outcome: "success", DetailsJSON: "{}", CreatedAt: time.Now().UTC()})
	f.ok(err)
	return run
}

// removedAt is since when sys-app's member has been removed; zero if it does not say.
func (f *reasonFixture) removedAt() time.Time {
	f.t.Helper()
	var at *time.Time
	f.ok(f.s.db.QueryRow(`SELECT removed_at FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.member.ID).Scan(&at))
	if at == nil {
		return time.Time{}
	}
	return at.UTC()
}

// closeAndTell takes the app from the organisation; its connector hears that everybody is out.
func (f *reasonFixture) closeAndTell() {
	f.t.Helper()
	f.setApps(map[string]bool{"app": false})
	f.ok(f.s.ReconcileProvisioning())
	f.deliverAll()
	if n := count(f.t, f.s, `SELECT COUNT(*) FROM sync_resource_state WHERE resource_id=? AND system_id='sys-app' AND (active OR reason<>'org_not_active') AND removed_at IS NULL`, f.member.ID); n != 0 {
		f.t.Fatal("not out for the organisation's sake")
	}
}

func (f *reasonFixture) set(column string, at any) {
	f.t.Helper()
	_, err := f.s.db.Exec(`UPDATE sync_resource_state SET `+column+`=? WHERE system_id='sys-app' AND resource_id=?`, at, f.member.ID)
	f.ok(err)
}

func daysAgo(n int) time.Time { return time.Now().UTC().AddDate(0, 0, -n).Truncate(time.Second) }

// The date is that of the person's own removal: what happens to the organisation
// neither starts, moves nor clears it, and only access of their own ends it.
func TestRemovalDateIsThePersonsOwn(t *testing.T) {
	f := replayFixture(t)
	closeOrg := f.closeAndTell
	reopen := func() { f.setApps(map[string]bool{"app": true}); f.ok(f.s.ReconcileProvisioning()); f.deliverAll() }
	if !f.removedAt().IsZero() {
		t.Fatal("an active person has a date")
	}
	closeOrg()
	if !f.removedAt().IsZero() {
		t.Fatal("an organisation without the app set the date")
	}
	// The organisation lost the app long ago; the person leaves now.
	f.set("offboarded_at", daysAgo(60))
	f.disable()
	f.ok(f.s.ReconcileProvisioning())
	if at := f.removedAt(); time.Since(at) > time.Minute {
		t.Fatalf("removed while the organisation is out: %v", at)
	}
	f.deliverAll()
	f.set("offboarded_at", daysAgo(1))
	if run := f.replay(); run.Accounts.Inactive != 1 {
		t.Fatalf("not repeated, though removed only now: %+v", run)
	}
	f.deliverAll()
	left := daysAgo(10)
	f.set("removed_at", left)
	reopen()
	closeOrg()
	f.ok(f.s.ReconcileProvisioning())
	reopen()
	if at := f.removedAt(); !at.Equal(left) {
		t.Fatalf("what the organisation did later moved the date to %v", at)
	}
	f.enable()
	f.deliverAll()
	if at := f.removedAt(); !at.IsZero() {
		t.Fatalf("active again, but removed since %v", at)
	}
	f.disable()
	if at := f.removedAt(); time.Since(at) > time.Minute {
		t.Fatalf("removed again: %v", at)
	}
}

// Nothing is sent to a switched-off connector, but who left meanwhile is recorded.
func TestRemovalDateWithoutAnUpdate(t *testing.T) {
	f := replayFixture(t)
	f.closeAndTell()
	tenancyExec(t, f.s, `UPDATE paired_systems SET status='disabled' WHERE id='sys-app'`)
	before := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='sys-app'`)
	f.disable()
	f.ok(f.s.ReconcileProvisioning())
	if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='sys-app'`); n != before {
		t.Fatalf("%d updates queued", n-before)
	}
	if at := f.removedAt(); at.IsZero() {
		t.Fatal("the removal was not recorded")
	}
}

// A deletion, and later the erasure, starts the 45 days again: the app has something new to do.
func TestRemovalDateStartsAgainAtDeletionAndErasure(t *testing.T) {
	f := replayFixture(t)
	f.disable()
	f.deliverAll()
	f.set("removed_at", daysAgo(60))
	f.ok(f.o.DeleteUserAtOnceForTest(f.member.ID, nil))
	if at := f.removedAt(); time.Since(at) > time.Minute {
		t.Fatalf("deleted now, but the date is %v", at)
	}
	f.deliverAll()
	f.set("removed_at", daysAgo(60))
	at := daysAgo(5)
	_, err := f.s.db.Exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE resource_id=?`, daysAgo(2), f.member.ID)
	f.ok(err)
	if n := count(t, f.s, `SELECT COUNT(*) FROM erased_subjects WHERE subject=?`, f.member.ID); n == 0 {
		_, err = f.s.db.Exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES(?,?,1000,?)`, f.member.ID, f.org.ID, at)
		f.ok(err)
	}
	if _, err := f.s.ResyncSystem("sys-app", nil); err != nil {
		t.Fatal(err)
	}
	if got := f.removedAt(); time.Since(got) > 6*24*time.Hour {
		t.Fatalf("erased, but the date is %v", got)
	}
}

func TestReplayRemovals(t *testing.T) {
	f := replayFixture(t)
	if run := f.replay(); run.Accounts != (ResyncCounts{}) || run.Skipped || run.Blocked != "" {
		t.Fatalf("nobody was removed: %+v", run)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE actor_id='kyidentity-cli'`); n != 0 {
		t.Fatal("a run that queued nothing was audited")
	}
	f.disable()
	f.deliverAll()
	member := []string{f.member.ID}
	for _, c := range []struct {
		what               string
		removed, confirmed any
		want               []string
	}{
		{"confirmed just now", daysAgo(1), time.Now().UTC(), nil},
		{"confirmed yesterday", daysAgo(2), daysAgo(1), member},
		{"removed 44 days ago", daysAgo(44), daysAgo(1), member},
		{"removed 46 days ago", daysAgo(46), daysAgo(1), nil},
		{"never confirmed, long ago", daysAgo(200), nil, member},
	} {
		f.set("removed_at", c.removed)
		f.set("offboarded_at", c.confirmed)
		version := count(t, f.s, `SELECT delivery_revision FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.member.ID)
		run := f.replay()
		if run.Accounts.Inactive != len(c.want) || run.Accounts.Active != 0 {
			t.Fatalf("%s: %+v", c.what, run)
		}
		if len(c.want) > 0 && c.confirmed != nil {
			if n := count(t, f.s, `SELECT COUNT(*) FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=? AND offboarded_at IS NOT NULL`, f.member.ID); n != 1 {
				t.Fatalf("%s: the confirmation is gone before the app answers again", c.what)
			}
		}
		if len(c.want) > 0 {
			if again := f.replay(); !again.Skipped || again.Accounts != (ResyncCounts{}) {
				t.Fatalf("%s: a second run while the first is out: %+v", c.what, again)
			}
		}
		if told := f.deliverAll(); !slices.Equal(told, c.want) {
			t.Fatalf("%s: told of %v, want %v", c.what, told, c.want)
		}
		if len(c.want) == 0 {
			continue
		}
		if v := count(t, f.s, `SELECT delivery_revision FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.member.ID); v <= version {
			t.Fatalf("%s: version %d after %d", c.what, v, version)
		}
		if run := f.replay(); run.Accounts != (ResyncCounts{}) {
			t.Fatalf("%s: repeated twice in a day: %+v", c.what, run)
		}
		if at := f.removedAt(); time.Since(at) < 23*time.Hour {
			t.Fatalf("%s: the repeat moved the date to %v", c.what, at)
		}
	}
}

// Another organisation's removals go out too, each in its own name; active people and those who
// only wait for their organisation stay out, also one who is active again between two batches.
func TestReplayNamesOnlyPeopleWithoutAccessOfTheirOwn(t *testing.T) {
	f := replayFixture(t)
	org2, _ := platformOrg(t, f.s, "second")
	two := f.s.Org(OrgID{org2.ID})
	tenancyExec(t, f.s, `UPDATE orgs SET max_seats=250`)
	on := true
	f.platform(func(p *PlatformStore, tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		o, _, err := p.PatchOrg(tx, now, testCaller, org2.ID, OrgPatch{Revision: org2.Revision + 1, Apps: map[string]OrgApp{"app": {Enabled: &on}}})
		return o, err
	})
	var others []*User
	for range removalReplayBatch + 5 {
		others = append(others, testOrgUser(t, two, "user"))
	}
	f.ok(f.s.ReconcileProvisioning())
	f.deliverAll()
	setStatus := func(o *OrgStore, id, status string) {
		t.Helper()
		_, err := o.EditUser(id, nil, func(u *User) (bool, error) { u.Status = status; return true, nil })
		f.ok(err)
	}
	for _, u := range others {
		setStatus(two, u.ID, "disabled")
	}
	f.disable()
	f.deliverAll()
	tenancyExec(t, f.s, `UPDATE sync_resource_state SET removed_at=offboarded_at WHERE offboarded_at IS NOT NULL`)
	_, err := f.s.db.Exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE offboarded_at IS NOT NULL`, daysAgo(2))
	f.ok(err)

	// Active again after the run has read whom to name, before that batch.
	back := others[0].ID
	setStatus(two, back, "active")
	var run RemovalReplay
	f.ok(f.s.replayBatch("sys-app", []string{back, others[1].ID}, false, true, false, nil, time.Now().UTC(), &run))
	if run.Accounts != (ResyncCounts{Inactive: 1}) {
		t.Fatalf("one of two is active again: %+v", run)
	}
	// Active again while the repeat waits: the app hears the activation, never the removal.
	setStatus(two, others[1].ID, "active")
	if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events WHERE status='pending' AND replay`); n != 0 {
		t.Fatalf("%d repeats wait for somebody who is active", n)
	}
	f.deliverAll()

	// Two servers at the same moment.
	var wg sync.WaitGroup
	runs, errs := make([]RemovalReplay, 2), make([]error, 2)
	for i := range runs {
		wg.Go(func() { runs[i], errs[i] = f.s.ReplayRemovals("sys-app", nil) })
	}
	wg.Wait()
	f.ok(errs[0])
	f.ok(errs[1])
	want := len(others) - 2 + 1
	if n := runs[0].Accounts.Inactive + runs[1].Accounts.Inactive; n != want {
		t.Errorf("two runs queued %d (%+v), want %d", n, runs, want)
	}
	told := f.deliverAll()
	slices.Sort(told)
	if n := len(told); n != want || len(slices.Compact(told)) != want {
		t.Errorf("told of %d people, want %d, each once", n, want)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM account_sync_events e JOIN users u ON u.id=e.user_id WHERE e.org_id<>u.org_id`); n != 0 {
		t.Errorf("%d updates name another organisation", n)
	}

	f.enable()
	f.deliverAll()
	f.closeAndTell()
	f.set("offboarded_at", daysAgo(3))
	if run := f.replay(); run.Accounts != (ResyncCounts{}) {
		t.Errorf("somebody whose organisation is without the app was named: %+v", run)
	}
	// Removed while the organisation is out, then taken back: nothing is sent for either, and
	// the date alone doesn't name them.
	f.disable()
	f.deliverAll()
	if f.removedAt().IsZero() {
		t.Fatal("the removal was not recorded")
	}
	f.enable()
	f.deliverAll()
	f.set("removed_at", daysAgo(3))
	f.set("offboarded_at", daysAgo(2))
	if run := f.replay(); run.Accounts != (ResyncCounts{}) {
		t.Errorf("somebody with access of their own again was named: %+v", run)
	}
	// The app hears again that they are out, now for the organisation's sake: the date stays,
	// and leaving once more is a new removal.
	_, err = f.s.ResyncSystem("sys-app", nil)
	f.ok(err)
	f.deliverAll()
	if at := f.removedAt(); at.IsZero() || time.Since(at) < 71*time.Hour {
		t.Errorf("not active for the app, but the date is %v", at)
	}
	f.disable()
	if at := f.removedAt(); time.Since(at) > time.Minute {
		t.Errorf("removed once more, but the date is %v", at)
	}
}

// Whatever changes now is claimed before any repeat, and few repeats are claimed at a time.
func TestReplaysWaitForWhatChangesNow(t *testing.T) {
	f := replayFixture(t)
	tenancyExec(t, f.s, `UPDATE orgs SET max_seats=250`)
	var left []string
	for range replaysPerClaim + 5 {
		left = append(left, testOrgUser(t, f.o, "user").ID)
	}
	f.ok(f.s.ReconcileProvisioning())
	f.deliverAll()
	for _, id := range left {
		_, err := f.o.EditUser(id, nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil })
		f.ok(err)
	}
	f.deliverAll()
	_, err := f.s.db.Exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE offboarded_at IS NOT NULL`, daysAgo(2))
	f.ok(err)
	if run := f.replay(); run.Accounts.Inactive != len(left) {
		t.Fatalf("%+v", run)
	}
	f.disable()
	events, err := f.s.ClaimDueSyncEvents(50, time.Minute)
	f.ok(err)
	repeats := 0
	for _, ev := range events {
		if ev.UserID != f.member.ID {
			repeats++
		} else if repeats > 0 {
			t.Error("a removal of now came after a repeat")
		}
	}
	if repeats != replaysPerClaim || len(events) == repeats {
		t.Fatalf("claimed %d repeats of %d updates", repeats, len(events))
	}
}

// The runbook has an operator run the full resync while the app is switched off.
func TestFullResyncReachesASwitchedOffApp(t *testing.T) {
	f := replayFixture(t)
	testOrgUser(t, f.o, "user")
	f.ok(f.s.ReconcileProvisioning())
	f.disable()
	f.deliverAll()
	f.appPolicy("all_active_users", false)
	f.ok(f.s.ReconcileProvisioning())
	f.deliverAll()
	want := count(t, f.s, `SELECT COUNT(*) FROM sync_resource_state WHERE system_id='sys-app' AND kind='user'`)
	if n := count(t, f.s, `SELECT COUNT(*) FROM sync_resource_state WHERE system_id='sys-app' AND kind='user' AND reason='`+LogoutOrgNotActive+`'`); n == 0 || n == want {
		t.Fatalf("%d of %d are out only because of the switch", n, want)
	}
	counts, err := f.s.ResyncSystem("sys-app", nil)
	f.ok(err)
	if counts.Active != 0 || counts.Inactive != want {
		t.Fatalf("%+v, want %d inactive", counts, want)
	}
	if told := f.deliverAll(); len(told) != want {
		t.Fatalf("told of %d, want %d", len(told), want)
	}
	if b, err := f.s.SyncBacklog("sys-app"); err != nil || b != (SyncBacklog{}) {
		t.Fatalf("%+v, %v", b, err)
	}
}

// An erasure a disabled connector was not told of goes out once it is enabled, however long ago
// the person had been removed.
func TestErasureWhileTheConnectorIsDisabled(t *testing.T) {
	t.Run("removed before", func(t *testing.T) { testErasureWhileDisabled(t, true) })
	t.Run("active until then", func(t *testing.T) { testErasureWhileDisabled(t, false) })
}

func testErasureWhileDisabled(t *testing.T, removed bool) {
	f := replayFixture(t)
	if removed {
		f.disable()
		f.deliverAll()
		f.set("removed_at", daysAgo(60))
		f.set("offboarded_at", daysAgo(60))
	}
	tenancyExec(t, f.s, `UPDATE paired_systems SET status='disabled' WHERE id='sys-app'`)
	tx, err := f.s.db.Begin()
	f.ok(err)
	defer tx.Rollback()
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id=?`, f.member.ID))
	f.ok(err)
	f.ok(f.s.eraseUsersTx(tx, f.org.ID, []*User{u}, nil, true, nil, time.Now().UTC()))
	f.ok(tx.Commit())
	if at := f.removedAt(); removed && time.Since(at) > time.Minute {
		t.Errorf("erased now, but the date is %v", at)
	}
	tenancyExec(t, f.s, `UPDATE paired_systems SET status='active' WHERE id='sys-app'`)
	f.ok(f.s.ReconcileProvisioning())
	if run := f.replay(); removed && run.Accounts != (ResyncCounts{Erased: 1}) {
		t.Fatalf("%+v", run)
	}
	if told := f.deliverAll(); !slices.Equal(told, []string{f.member.ID}) {
		t.Fatalf("told of %v", told)
	}
}

// A repeat the app keeps failing on does not stop the others, but no run finishes before it is
// answered, so the age of the last finished one grows.
func TestReplayUnansweredIsNotFinished(t *testing.T) {
	f := replayFixture(t)
	other := testOrgUser(t, f.o, "user")
	f.ok(f.s.ReconcileProvisioning())
	f.deliverAll()
	f.disable()
	f.deliverAll()
	f.set("offboarded_at", daysAgo(2))
	if run := f.replay(); run.Accounts.Inactive != 1 {
		t.Fatalf("%+v", run)
	}
	_, err := f.o.EditUser(other.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil })
	f.ok(err)
	_, err = f.s.db.Exec(`UPDATE account_sync_events SET attempts=?,next_attempt_at=? WHERE replay`, SyncAttemptBudget, time.Now().UTC().Add(time.Hour))
	f.ok(err)
	f.deliverAll()
	_, err = f.s.db.Exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE resource_id=? AND system_id='sys-app'`, daysAgo(2), other.ID)
	f.ok(err)
	finished := func() string {
		t.Helper()
		var at string
		f.ok(f.s.db.QueryRow(`SELECT value FROM system_settings WHERE key='removals_replayed:sys-app'`).Scan(&at))
		return at
	}
	tenancyExec(t, f.s, `UPDATE system_settings SET value='5' WHERE key='removals_replayed:sys-app'`)
	if run := f.replay(); run.Skipped || run.Accounts.Inactive != 1 || finished() != "5" {
		t.Fatalf("%+v, finished %s", run, finished())
	}
	f.deliverAll()
	if run := f.replay(); run.Skipped || run.Accounts != (ResyncCounts{}) || finished() != "5" {
		t.Fatalf("nothing new: %+v, finished %s", run, finished())
	}
	_, err = f.s.db.Exec(`UPDATE account_sync_events SET next_attempt_at=? WHERE replay AND status='pending'`, time.Now().UTC().Add(-time.Minute))
	f.ok(err)
	f.deliverAll()
	if run := f.replay(); run.Skipped || finished() == "5" {
		t.Fatalf("answered: %+v, finished %s", run, finished())
	}
}

// A run that could not finish leaves the time of the last one, so its age grows.
func TestReplayTimes(t *testing.T) {
	f := replayFixture(t)
	at := func() int64 {
		t.Helper()
		times, err := f.s.RemovalReplayTimes()
		f.ok(err)
		return times["sys-app"]
	}
	if at() != 0 {
		t.Fatal("a time without a run")
	}
	tenancyExec(t, f.s, `UPDATE paired_systems SET provisioning_hold=TRUE WHERE id='sys-app'`)
	if run := f.replay(); run.Blocked != "held" || at() == 0 {
		t.Fatalf("held: %+v, %d", run, at())
	}
	tenancyExec(t, f.s, `UPDATE system_settings SET value='5' WHERE key='removals_replayed:sys-app'`)
	if f.replay(); at() != 5 {
		t.Fatal("a blocked run counts as finished")
	}
	tenancyExec(t, f.s, `UPDATE paired_systems SET provisioning_hold=FALSE WHERE id='sys-app'`)
	if f.replay(); time.Since(time.Unix(at(), 0)) > time.Minute {
		t.Fatal("a finished run is not recorded")
	}
	tenancyExec(t, f.s, `UPDATE paired_systems SET status='disabled' WHERE id='sys-app'`)
	if at() != 0 {
		t.Fatal("a disabled connector is reported")
	}
}

// People removed before the upgrade get the app's confirmation as their date, or the upgrade's;
// those out only because of their organisation get none.
func TestRemovalReplayUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	i := slices.IndexFunc(migrations, func(m migration) bool { return m.name == "removal_replay" })
	migrations = saved[:i]
	path := t.TempDir() + "/previous.db"
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('app','app','suite_webhook','https://example.com/cb','x','active')`)
	mustExec(t, s, `INSERT INTO orgs(id,name,kind,status,home_region,created_at,updated_at) VALUES('home','n','customer','active','local',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`)
	for _, r := range []string{"'on',TRUE,'',NULL", "'org',FALSE,'org_not_active',NULL", "'told',FALSE,'access_ended','2026-01-02 03:04:05+00:00'", "'untold',FALSE,'',NULL"} {
		mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,kind,revision,resource_id,active,reason,offboarded_at) VALUES('home','app','user',1,`+r+`)`)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	if s, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for id, want := range map[string]time.Time{"on": {}, "org": {}, "told": time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "untold": time.Now()} {
		var at *time.Time
		if err := s.db.QueryRow(`SELECT removed_at FROM sync_resource_state WHERE resource_id=?`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		if (at == nil) != want.IsZero() || (at != nil && at.Sub(want).Abs() > time.Minute) {
			t.Errorf("%s: %v, want %v", id, at, want)
		}
	}
}
