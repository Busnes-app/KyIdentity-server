package store

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestDeliveryVersionsPreserveDesiredStateAndUncertainEvidence(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	first := deliverAll(t, s)
	if len(first) != 1 {
		t.Fatal(first)
	}
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	events, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	reset := events[0]
	if reset.Revision != first[0].Revision || reset.DeliveryRevision <= first[0].DeliveryRevision {
		t.Fatalf("desired/wire versions: first=%+v reset=%+v", first, reset)
	}
	if ok, err := s.BeginSyncDelivery(reset, time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := s.MarkSyncDeliveryUncertain(reset); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResyncSystem("target", nil); err != nil {
		t.Fatal(err)
	}
	// Neither a new desired profile, reconciliation nor claim may rewrite an uncertain reset.
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ClaimDueSyncEvents(50, time.Minute); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	var body, eventType string
	var revision, wire int
	if err := s.db.QueryRow(`SELECT payload_json,event_type,revision,delivery_revision FROM account_sync_events WHERE id=?`, reset.ID).Scan(&body, &eventType, &revision, &wire); err != nil {
		t.Fatal(err)
	}
	if body != reset.PayloadJSON || eventType != reset.EventType || revision != reset.Revision || wire != reset.DeliveryRevision {
		t.Fatal("uncertain evidence changed")
	}
	if err := s.ResumeSyncDelivery("target", reset.ClaimToken, false, nil); err == nil {
		t.Fatal("live fence resumed")
	}
	if _, err := s.db.Exec(`UPDATE sync_delivery_attempts SET recover_after=?`, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.ResumeSyncDelivery("target", reset.ClaimToken, false, nil); err != nil {
		t.Fatal(err)
	}
	resumed := deliverAll(t, s)
	if len(resumed) != 1 || resumed[0].ID != reset.ID || resumed[0].DeliveryRevision <= wire {
		t.Fatal("recovered reset did not get a new safe version", resumed)
	}
	later := deliverAll(t, s)
	if len(later) != 1 || later[0].DeliveryRevision <= resumed[0].DeliveryRevision {
		t.Fatal("new state did not follow reset", later)
	}
}

func TestLegacyDeliveryVersionMigration(t *testing.T) {
	t.Parallel()
	SkipOnPostgres(t, "exercises a SQLite legacy migration (pre-version schema, pragma_table_info or sqlite_master)")
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	// Simulate the exact pre-upgrade schema, with a failed reset sharing revision 1.
	for _, sql := range []string{`ALTER TABLE account_sync_events DROP COLUMN delivery_revision`, `ALTER TABLE sync_resource_state DROP COLUMN delivery_revision`, `UPDATE sync_resource_state SET revision=20`, `UPDATE account_sync_events SET status='failed',attempts=5 WHERE event_type='user.mfa_reset'`} {
		if _, err := s.db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrateProvisioning(); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateSyncDelivery(); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE account_sync_events SET next_attempt_at=NULL`); err != nil {
		t.Fatal(err)
	}
	got := deliverAll(t, s)
	if len(got) != 1 || got[0].EventType != "user.mfa_reset" || got[0].Revision != 1 || got[0].DeliveryRevision <= 20 {
		t.Fatal("legacy reset not safely sequenced", got)
	}
}

// A receiver refuses a version it has passed, so neither a new pairing, a restore nor a
// clock set back may send a lower one than before.
func TestDeliveryVersionsRiseAcrossANewPairing(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	last := 0
	for _, system := range []string{"first", "second"} {
		app := provisioningFixture(t, s, system)
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got := deliverAll(t, s)
			if len(got) != 1 || got[0].DeliveryRevision <= last {
				t.Fatalf("%s pairing: want one update above %d, got %+v", system, last, got)
			}
			last = got[0].DeliveryRevision
			if _, err := s.ResyncSystem(system, nil); err != nil {
				t.Fatal(err)
			}
		}
		if ok, err := s.DeletePairedSystem(system, nil); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
}

// Every kind of update a capsule can hold, each already numbered by its server: a removal,
// an MFA reset and an ordinary update.
func TestDeliveryVersionsRiseAfterARestore(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	removed, reset, renamed := createTestUser(t, s), createTestUser(t, s), createTestUser(t, s)
	for _, u := range []*User{removed, reset, renamed} {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	deliverAll(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", removed.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().ResetUserMFA(reset.ID, nil); err != nil {
		t.Fatal(err)
	}
	renamed.DisplayName = "Renamed"
	if err := s.UpdateUserWithSyncEvents(renamed, false, nil); err != nil {
		t.Fatal(err)
	}
	// Their server went on to send them, and newer updates after them.
	old := map[string]bool{}
	sent, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(sent) != 2 {
		t.Fatal(sent, err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET lease_until=NULL,next_attempt_at=? WHERE user_id=?`, time.Now().UTC().Add(time.Hour), removed.ID)
	later, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(later) != 1 {
		t.Fatal(later, err)
	}
	for _, ev := range append(sent, later...) {
		if ev.DeliveryRevision == 0 {
			t.Fatal("not numbered", ev)
		}
		old[ev.ID] = true
	}
	time.Sleep(5 * time.Millisecond)
	received := int(time.Now().UnixMilli())
	time.Sleep(5 * time.Millisecond)
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ResumeProvisioning("target", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE account_sync_events SET next_attempt_at=NULL`); err != nil {
		t.Fatal(err)
	}
	check := func(what string, want map[string]bool) map[string]AccountSyncEvent {
		t.Helper()
		got := map[string]AccountSyncEvent{}
		for _, ev := range append(deliverAll(t, s), deliverAll(t, s)...) { // removals go first
			if old[ev.ID] || ev.DeliveryRevision <= received || !want[ev.UserID] {
				t.Fatalf("%s: want a new event above %d, got %+v", what, received, ev)
			}
			got[ev.UserID] = ev
		}
		if len(got) != len(want) {
			t.Fatalf("%s: %+v", what, got)
		}
		return got
	}
	kept := check("kept by the restore", map[string]bool{removed.ID: true, reset.ID: true})
	if ev := kept[removed.ID]; !ev.Removal() {
		t.Fatal("not a removal", ev)
	}
	if ev := kept[reset.ID]; ev.EventType != "user.mfa_reset" {
		t.Fatal("not a reset", ev)
	}
	// The ordinary update is closed; a resync sends the state again.
	if _, err := s.ResyncSystem("target", nil); err != nil {
		t.Fatal(err)
	}
	after := check("resync", map[string]bool{removed.ID: true, reset.ID: true, renamed.ID: true})
	for id, ev := range kept {
		if after[id].DeliveryRevision <= ev.DeliveryRevision {
			t.Fatalf("resync did not follow the kept event: %+v then %+v", ev, after[id])
		}
	}
}

func TestDeliveryVersionsRiseWhenTheClockGoesBack(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	ahead := int(time.Now().Add(time.Hour).UnixMilli())
	if _, err := s.db.Exec(`UPDATE sync_resource_state SET delivery_revision=? WHERE system_id='target'`, ahead); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := s.ResyncSystem("target", nil); err != nil {
			t.Fatal(err)
		}
		if got := deliverAll(t, s); len(got) != 1 || got[0].DeliveryRevision != ahead+i {
			t.Fatalf("want version %d, got %+v", ahead+i, got)
		}
	}
}

// refuse has the app refuse whatever is due, for good.
func refuse(t *testing.T, s *Store, want int) {
	t.Helper()
	events, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != want {
		t.Fatal(events, err)
	}
	for _, ev := range events {
		if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := s.FinishSyncDeliveryAnswer(ev, "failed", "receiver answered HTTP 422", 1, nil, DeliveryAnswer{HTTPStatus: 422, Body: "refused"}); err != nil {
			t.Fatal(err)
		}
	}
}

// What the app refused before the backup is tried again after the restore.
func TestRestoreRetriesRefusedRemovalsAndResets(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	removed, reset := createTestUser(t, s), createTestUser(t, s)
	for _, u := range []*User{removed, reset} {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	deliverAll(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", removed.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().ResetUserMFA(reset.ID, nil); err != nil {
		t.Fatal(err)
	}
	refuse(t, s, 2)
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status='failed' AND (attempts<>0 OR last_http_status IS NOT NULL OR last_error_body<>'' OR refused_at IS NOT NULL)`); n != 0 {
		t.Fatalf("%d restored events still carry the old answer", n)
	}
	if err := s.ResumeProvisioning("target", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE account_sync_events SET next_attempt_at=NULL`); err != nil {
		t.Fatal(err)
	}
	got := map[string]AccountSyncEvent{}
	for _, ev := range deliverAll(t, s) {
		got[ev.UserID] = ev
	}
	if ev := got[removed.ID]; !ev.Removal() {
		t.Fatal("removal not sent", got)
	}
	if ev := got[reset.ID]; ev.EventType != "user.mfa_reset" {
		t.Fatal("reset not sent", got)
	}
}

// A server that still counts from 1 can number an update below what the app has. A resync
// sends it again above that, whether the app ignored it or refused it.
func TestResyncRepairsLowDeliveryVersions(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	ignored, erased, reset := createTestUser(t, s), createTestUser(t, s), createTestUser(t, s)
	for _, u := range []*User{ignored, erased, reset} {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	applied := 0
	for _, ev := range deliverAll(t, s) {
		applied = max(applied, ev.DeliveryRevision)
	}
	low := func() {
		t.Helper()
		mustExec(t, s, `UPDATE sync_resource_state SET delivery_revision=2`)
		mustExec(t, s, `UPDATE account_sync_events SET delivery_revision=2`)
	}
	if err := s.DefaultOrg().SetAppAssignment(app, "users", ignored.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if got := deliverAll(t, s); len(got) != 1 || !got[0].Removal() {
		t.Fatal(got)
	}
	if err := s.DefaultOrg().SetAppAssignment(app, "users", erased.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET event_type='user.erased' WHERE status='pending'`)
	if err := s.DefaultOrg().ResetUserMFA(reset.ID, nil); err != nil {
		t.Fatal(err)
	}
	refuse(t, s, 2)
	low()
	old := map[string]bool{}
	ids, err := scanStrings(s.db.Query(`SELECT id FROM account_sync_events`))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		old[id] = true
	}
	if _, err := s.ResyncSystem("target", nil); err != nil {
		t.Fatal(err)
	}
	sent := map[string][]AccountSyncEvent{}
	for range 3 { // removals, what waits for them, and what waits behind a reset
		for _, ev := range deliverAll(t, s) {
			if old[ev.ID] || ev.DeliveryRevision <= applied {
				t.Fatalf("want a new event above %d, got %+v", applied, ev)
			}
			sent[ev.UserID] = append(sent[ev.UserID], ev)
		}
	}
	if got := sent[ignored.ID]; len(got) != 1 || !got[0].Removal() {
		t.Fatal("ignored removal not repeated", got)
	}
	if got := sent[erased.ID]; len(got) != 2 || got[0].EventType != "user.erased" || !got[1].Removal() {
		t.Fatal("refused erasure not repeated first", got)
	}
	if got := sent[reset.ID]; len(got) != 2 || got[0].EventType != "user.mfa_reset" || got[1].Removal() {
		t.Fatal("refused reset not repeated first", got)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 0 {
		t.Fatalf("%d updates left", n)
	}
}

// A resync while a deletion, an erasure or a reset is on its way. Refused, the repeat goes out with
// a new version. Delivered, that of a reset does not: the app applies it once. That of a deletion
// does, as the app may have been restored meanwhile.
func TestResyncRepeatsWhatIsOnItsWay(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{"user.mfa_reset", "user.deleted", "user.erased"} {
		for _, outcome := range []string{"delivered", "refused", "retried", "retried after a resync", "held"} {
			if outcome == "held" && eventType != "user.mfa_reset" {
				continue
			}
			t.Run(eventType+" "+outcome, func(t *testing.T) {
				t.Parallel()
				s, cleanup := setupTestStore(t)
				defer cleanup()
				app := provisioningFixture(t, s, "target")
				u := createTestUser(t, s)
				if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
					t.Fatal(err)
				}
				deliverAll(t, s)
				queue := func() {
					t.Helper()
					if eventType == "user.mfa_reset" {
						if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
							t.Fatal(err)
						}
						return
					}
					if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil); err != nil {
						t.Fatal(err)
					}
					mustExec(t, s, `UPDATE account_sync_events SET event_type=? WHERE status='pending'`, eventType)
				}
				queue()
				events, err := s.ClaimDueSyncEvents(50, time.Minute)
				if err != nil || len(events) != 1 {
					t.Fatal(events, err)
				}
				first := events[0]
				if ok, err := s.BeginSyncDelivery(first, time.Minute); err != nil || !ok {
					t.Fatal(ok, err)
				}
				waiting := func(want int) {
					t.Helper()
					if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE event_type=? AND status='pending' AND id<>?`, eventType, first.ID); n != want {
						t.Fatalf("%d repeats wait, want %d", n, want)
					}
				}
				for range 2 {
					if _, err := s.ResyncSystem("target", nil); err != nil {
						t.Fatal(err)
					}
					waiting(1)
				}
				if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events e JOIN sync_delivery_attempts a ON a.event_id=e.id AND a.token=e.claim_token WHERE e.id=? AND e.delivery_revision=?`, first.ID, first.DeliveryRevision); n != 1 {
					t.Fatal("the attempt under way changed")
				}
				finish := func(status string, ans DeliveryAnswer) {
					t.Helper()
					message := ""
					if status != "delivered" {
						message = "answer"
					}
					if err := s.FinishSyncDeliveryAnswer(first, status, message, 1, nil, ans); err != nil {
						t.Fatal(err)
					}
				}
				sent, want := 0, 1
				if eventType != "user.mfa_reset" && (outcome == "delivered" || outcome == "retried") {
					want = 2
				}
				switch outcome {
				case "delivered":
					finish("delivered", DeliveryAnswer{HTTPStatus: 200})
					waiting(want - 1)
					sent++
				case "refused":
					finish("pending", DeliveryAnswer{HTTPStatus: 422, Body: "stale"})
					waiting(1)
				case "retried":
					finish("pending", DeliveryAnswer{HTTPStatus: 503})
				case "retried after a resync": // the event itself is new now
					finish("pending", DeliveryAnswer{HTTPStatus: 503})
					if _, err := s.ResyncSystem("target", nil); err != nil {
						t.Fatal(err)
					}
					waiting(1)
				case "held":
					if err := s.MarkSyncDeliveryUncertain(first); err != nil {
						t.Fatal(err)
					}
					mustExec(t, s, `UPDATE sync_delivery_attempts SET recover_after=?`, time.Now().UTC().Add(-time.Second))
					if err := s.ResumeSyncDelivery("target", first.ClaimToken, false, nil); err != nil {
						t.Fatal(err)
					}
					waiting(0)
				}
				last := first.DeliveryRevision
				var after []AccountSyncEvent
				for range 3 {
					after = append(after, deliverAll(t, s)...)
				}
				for _, ev := range after {
					if outcome == "retried" && ev.ID == first.ID {
						sent++
						continue
					}
					if ev.DeliveryRevision <= last || outcome != "held" && ev.ID == first.ID {
						t.Fatalf("want a new event above %d, got %+v", last, ev)
					}
					last = ev.DeliveryRevision
					if ev.EventType == eventType {
						sent++
					}
				}
				if sent != want || len(after) == 0 || after[len(after)-1].EventType != "user.updated" {
					t.Fatalf("applied %d times, want %d, then sent %+v", sent, want, after)
				}
				if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 0 {
					t.Fatalf("%d updates left", n)
				}
			})
		}
	}
}

// A resync and the start of an attempt overlap on two servers, in either order, each stopped
// halfway: they take turns on the writer lock, and the reset goes out once.
func TestPostgresResyncAndAttemptTakeTurns(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	for _, resyncFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("resync first %v", resyncFirst), func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			other := replicasOf(t, s, 2)[1]
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			events, err := s.ClaimDueSyncEvents(50, time.Minute)
			if err != nil || len(events) != 1 {
				t.Fatal(events, err)
			}
			first := events[0]

			// Without the writer lock, stop the first of the two at the row it writes: the
			// resync after it looked for an attempt, the attempt before it is on record.
			block, err := s.atomicDB().Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer block.Rollback()
			var pid int
			if err := block.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			stop := `UPDATE account_sync_events SET updated_at=updated_at WHERE id=?`
			if !resyncFirst {
				stop = `INSERT INTO sync_delivery_attempts(org_id,system_id,user_id,token,event_id,event_type,started_at,recover_after)
 SELECT org_id,system_id,user_id,'block',id,event_type,created_at,created_at FROM account_sync_events WHERE id=?`
			}
			if _, err := block.Exec(stop, first.ID); err != nil {
				t.Fatal(err)
			}
			var begun bool
			done := make(chan error, 2)
			resync := func() { _, err := s.ResyncSystem("target", nil); done <- err }
			begin := func() {
				ok, err := other.BeginSyncDelivery(first, time.Minute)
				begun = ok
				done <- err
			}
			steps := []func(){resync, begin}
			if !resyncFirst {
				steps = []func(){begin, resync}
			}
			for _, step := range steps {
				go step()
				for deadline := time.Now().Add(4 * time.Second); ; time.Sleep(5 * time.Millisecond) {
					next := 0
					if err := s.atomicDB().QueryRow(`SELECT COALESCE(MIN(pid),0) FROM pg_stat_activity WHERE ?=ANY(pg_blocking_pids(pid))`, pid).Scan(&next); err != nil {
						t.Fatal(err)
					}
					if next != 0 {
						pid = next
						break
					}
					if len(done) > 0 || time.Now().After(deadline) {
						t.Fatal("the two did not take turns")
					}
				}
			}
			if err := block.Rollback(); err != nil {
				t.Fatal(err)
			}
			for range steps {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}

			if begun == resyncFirst {
				t.Fatalf("attempt started: %v", begun)
			}
			sent := 0
			if begun {
				if err := other.FinishSyncDelivery(first, "delivered", "", 1, nil); err != nil {
					t.Fatal(err)
				}
				sent++
			}
			for range 3 {
				for _, ev := range deliverAll(t, s) {
					if ev.EventType == "user.mfa_reset" {
						sent++
					}
				}
			}
			if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); sent != 1 || n != 0 {
				t.Fatalf("the reset went out %d times, %d updates left", sent, n)
			}
		})
	}
}

// An outcome that finds no event is an error: the attempt stays for an operator.
func TestFinishFailsWithoutItsEvent(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"delivered", "pending", "failed"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			events, err := s.ClaimDueSyncEvents(50, time.Minute)
			if err != nil || len(events) != 1 {
				t.Fatal(events, err)
			}
			if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
				t.Fatal(ok, err)
			}
			mustExec(t, s, `UPDATE account_sync_events SET id='renewed'`)
			if err := s.FinishSyncDelivery(events[0], status, "", 1, nil); err == nil {
				t.Fatal("an outcome without its event succeeded")
			}
			if n := count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts a JOIN paired_systems p ON p.id=a.system_id WHERE a.token=? AND p.last_synced_at IS NULL`, events[0].ClaimToken); n != 1 {
				t.Fatal("the attempt was released")
			}
		})
	}
}

// A reset asked for while another is on its way is no repeat of it: it still goes out, after
// the first one, and in place of it when that one was refused.
func TestNewResetFollowsTheOneOnItsWay(t *testing.T) {
	t.Parallel()
	for _, refused := range []bool{false, true} {
		for _, newFirst := range []bool{false, true} {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			reset := func() {
				t.Helper()
				if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
					t.Fatal(err)
				}
			}
			reset()
			events, err := s.ClaimDueSyncEvents(50, time.Minute)
			if err != nil || len(events) != 1 {
				t.Fatal(events, err)
			}
			if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if newFirst {
				reset()
			}
			if _, err := s.ResyncSystem("target", nil); err != nil {
				t.Fatal(err)
			}
			if !newFirst {
				reset()
			}
			// The same time, as after a clock was set back, does not make it a repeat.
			mustExec(t, s, `UPDATE account_sync_events SET created_at=(SELECT created_at FROM account_sync_events WHERE id=?) WHERE event_type='user.mfa_reset'`, events[0].ID)
			// A removal moves waiting resets behind itself; the repeat is still known as one.
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil); err != nil {
				t.Fatal(err)
			}
			want := 1
			if refused {
				err = s.FinishSyncDeliveryAnswer(events[0], "pending", "answer", 1, nil, DeliveryAnswer{HTTPStatus: 422, Body: "stale"})
				if !newFirst {
					want = 2 // the repeat of the first, then the new one
				}
			} else {
				err = s.FinishSyncDeliveryAnswer(events[0], "delivered", "", 1, nil, DeliveryAnswer{HTTPStatus: 200})
			}
			if err != nil {
				t.Fatal(err)
			}
			resets := 0
			for range 4 {
				for _, ev := range deliverAll(t, s) {
					if ev.EventType == "user.mfa_reset" {
						resets++
					}
				}
			}
			if resets != want {
				t.Errorf("refused %v, new one first %v: %d resets sent after it, want %d", refused, newFirst, resets, want)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 0 {
				t.Errorf("%d updates left", n)
			}
		}
	}
}

// refusals returns what the administrator's list shows as refused for the connector.
func refusals(t *testing.T, s *Store) (out []FailingSyncEvent) {
	t.Helper()
	events, err := s.ListFailingSyncEvents("target")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.RefusedAt != nil {
			out = append(out, ev)
		}
	}
	return out
}

// A refusal stays on the administrator's list while the event that makes up for it is on its
// way, behind the refused attempt or on hold, and goes when that one is delivered.
func TestRefusalStaysUntilSomethingNewerIsDelivered(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{"user.mfa_reset", "user.erased"} {
		for _, waits := range []bool{false, true} { // a newer one waits, or a resync renews it
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			mustExec(t, s, `UPDATE account_sync_events SET event_type=? WHERE status='pending'`, eventType)
			events, err := s.ClaimDueSyncEvents(50, time.Minute)
			if err != nil || len(events) != 1 {
				t.Fatal(events, err)
			}
			begin := func(ev AccountSyncEvent) {
				t.Helper()
				if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
					t.Fatal(ok, err)
				}
			}
			finish := func(ev AccountSyncEvent, status int, body string) {
				t.Helper()
				outcome, message := "pending", "answer"
				if status == 200 {
					outcome, message = "delivered", ""
				}
				if err := s.FinishSyncDeliveryAnswer(ev, outcome, message, ev.Attempts+1, nil, DeliveryAnswer{HTTPStatus: status, Body: body}); err != nil {
					t.Fatal(err)
				}
			}
			listed := func(step string) {
				t.Helper()
				if got := refusals(t, s); len(got) != 1 || got[0].EventType != eventType || got[0].HTTPStatus != 422 || got[0].ErrorBody != "stale" {
					t.Fatalf("%s, newer one waits %v, %s: refusals %+v", eventType, waits, step, got)
				}
				if tasks, err := s.ListRefusedRemovals(); err != nil || len(tasks) != map[string]int{"user.erased": 1}[eventType] {
					t.Fatalf("%s, %s: tasks %+v, %v", eventType, step, tasks, err)
				}
				if sys, err := s.GetPairedSystemByID("target"); err != nil || sys.Status != "failing" {
					t.Fatalf("%s, %s: connector %+v, %v", eventType, step, sys, err)
				}
			}
			begin(events[0])
			if waits {
				if _, err := s.ResyncSystem("target", nil); err != nil {
					t.Fatal(err)
				}
			}
			finish(events[0], 422, "stale")
			listed("refused")
			mustExec(t, s, `UPDATE paired_systems SET provisioning_hold=TRUE WHERE id='target'`)
			if _, err := s.ResyncSystem("target", nil); err != nil {
				t.Fatal(err)
			}
			listed("resync on hold")
			if got, err := s.ClaimDueSyncEvents(50, time.Minute); err != nil || len(got) != 0 {
				t.Fatal("claimed on hold", got, err)
			}
			// A removal moves a waiting reset behind itself.
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil); err != nil {
				t.Fatal(err)
			}
			listed("removal queued")
			mustExec(t, s, `UPDATE paired_systems SET provisioning_hold=FALSE WHERE id='target'`)
			delivered := false
			for i := 0; !delivered; i++ {
				got, err := s.ClaimDueSyncEvents(50, time.Minute)
				if err != nil || len(got) != 1 || i > 2 {
					t.Fatal(got, err)
				}
				begin(got[0])
				if got[0].EventType == eventType {
					finish(got[0], 503, "busy")
					listed("tried again")
					if got, err = s.ClaimDueSyncEvents(50, time.Minute); err != nil || len(got) != 1 {
						t.Fatal(got, err)
					}
					begin(got[0])
					delivered = true
				}
				finish(got[0], 200, "")
			}
			if got := refusals(t, s); len(got) != 0 {
				t.Fatalf("%s: refusals left after delivery: %+v", eventType, got)
			}
			deliverAll(t, s)
			if sys, err := s.GetPairedSystemByID("target"); err != nil || sys.Status != "active" {
				t.Fatal("connector still failing", sys, err)
			}
		}
	}
}

// Taking the app away moves an undelivered reset behind the removal. What the app answered to
// the reset stays with it: a refusal until the reset is delivered, also when it was given up.
func TestResetKeepsItsAnswerWhenAccessEnds(t *testing.T) {
	t.Parallel()
	for name, status := range map[string]int{"refused": 422, "busy": 503} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			events, err := s.ClaimDueSyncEvents(50, time.Minute)
			if err != nil || len(events) != 1 {
				t.Fatal(events, err)
			}
			if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
				t.Fatal(ok, err)
			}
			next := time.Now().UTC().Add(time.Hour)
			if err := s.FinishSyncDeliveryAnswer(events[0], "pending", "answer", 5, &next, DeliveryAnswer{HTTPStatus: status, Body: name}); err != nil {
				t.Fatal(err)
			}
			listed := func() FailingSyncEvent {
				t.Helper()
				got, err := s.ListFailingSyncEvents("target")
				if err != nil || len(got) != 1 {
					t.Fatalf("listed %+v, %v", got, err)
				}
				return got[0]
			}
			before := listed()
			if (before.RefusedAt != nil) != (status == 422) || (before.Status == "failed") != (status == 422) || before.HTTPStatus != status {
				t.Fatalf("before: %+v", before)
			}
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil); err != nil {
				t.Fatal(err)
			}
			for _, step := range []string{"removal queued", "removal delivered"} {
				if after := listed(); !reflect.DeepEqual(after, before) {
					t.Fatalf("%s: %+v, want %+v", step, after, before)
				}
				if status == 422 {
					if sys, err := s.GetPairedSystemByID("target"); err != nil || sys.Status != "failing" {
						t.Fatalf("%s: connector %+v, %v", step, sys, err)
					}
				}
				if step == "removal queued" {
					if got := deliverAll(t, s); len(got) != 1 || !got[0].Removal() || got[0].EventType == "user.mfa_reset" {
						t.Fatalf("want the removal only, got %+v", got)
					}
				}
			}
			if _, err := s.ResyncSystem("target", nil); err != nil {
				t.Fatal(err)
			}
			resets := 0
			for range 2 { // one event per person at a time
				for _, ev := range deliverAll(t, s) {
					if ev.EventType == "user.mfa_reset" {
						resets++
					}
				}
			}
			if resets != 1 {
				t.Fatalf("%d resets sent, want 1", resets)
			}
			if got, err := s.ListFailingSyncEvents("target"); err != nil || len(got) != 0 {
				t.Fatalf("left after delivery: %+v, %v", got, err)
			}
			if sys, err := s.GetPairedSystemByID("target"); err != nil || sys.Status != "active" {
				t.Fatalf("connector %+v, %v", sys, err)
			}
		})
	}
}

// A restored attempt is no longer under way: its event goes out again, and only once.
func TestRestoreSendsAnEventAndItsRepeatOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	events, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := s.ResyncSystem("target", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ResumeProvisioning("target", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET next_attempt_at=NULL`)
	resets := 0
	for range 4 {
		for _, ev := range deliverAll(t, s) {
			if ev.EventType == "user.mfa_reset" {
				resets++
			}
		}
	}
	if resets != 1 {
		t.Fatalf("%d resets sent, want 1", resets)
	}
}

// Somebody is disabled after a restore. The app has applied updates that the backup does not hold,
// or knows the person while the backup does not; it must take the removal for a newer one.
func TestRemovalAfterARestoreIsNewer(t *testing.T) {
	t.Parallel()
	for name, missing := range map[string]bool{"row from the backup": false, "row missing in the backup": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			var rev, del int
			if err := s.db.QueryRow(`SELECT revision,delivery_revision FROM sync_resource_state WHERE resource_id=?`, u.ID).Scan(&rev, &del); err != nil {
				t.Fatal(err)
			}
			seen := 0
			for range 5 {
				time.Sleep(2 * time.Millisecond)
				if _, err := s.ResyncSystem("target", nil); err != nil {
					t.Fatal(err)
				}
				for _, ev := range deliverAll(t, s) {
					seen = ev.DeliveryRevision
				}
			}
			for round := 1; round <= 2; round++ { // and a second restore
				time.Sleep(2 * time.Millisecond)
				if _, err := s.db.Exec(`DELETE FROM account_sync_events`); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.Exec(`UPDATE sync_resource_state SET revision=?,delivery_revision=?,active=TRUE,offboarded_at=NULL WHERE resource_id=?`, rev, del, u.ID); err != nil {
					t.Fatal(err)
				}
				if missing {
					if _, err := s.db.Exec(`DELETE FROM sync_resource_state WHERE resource_id=?`, u.ID); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := s.db.Exec(`UPDATE users SET status='active' WHERE id=?`, u.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
					t.Fatal(err)
				}
				if err := s.ResumeProvisioning("target", nil); err != nil {
					t.Fatal(err)
				}
				if missing {
					if err := s.ReconcileProvisioning(); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil }); err != nil {
					t.Fatal(err)
				}
				got := deliverAll(t, s)
				if len(got) == 0 {
					t.Fatal("nothing sent")
				}
				last := got[len(got)-1]
				if !last.Removal() || last.DeliveryRevision <= seen {
					t.Fatalf("restore %d: the app has seen %d and would ignore %+v", round, seen, last)
				}
				seen = last.DeliveryRevision
			}
		})
	}
}
