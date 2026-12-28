package store

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// busyFixture has the connectors named, and queues events by hand.
func busyFixture(t *testing.T, systems ...string) *Store {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	for _, id := range systems {
		provisioningFixture(t, s, id)
	}
	return s
}

func queueEvent(t *testing.T, s *Store, id, system, user, kind, payload string) {
	t.Helper()
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: id, UserID: user, SystemID: system, EventType: kind, Status: "pending", PayloadJSON: payload}); err != nil {
		t.Fatal(err)
	}
}

func claimIDs(t *testing.T, s *Store) ([]string, map[string]AccountSyncEvent) {
	t.Helper()
	got, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ids, byID := []string{}, map[string]AccountSyncEvent{}
	for _, ev := range got {
		ids, byID[ev.ID] = append(ids, ev.ID), ev
	}
	slices.Sort(ids)
	return ids, byID
}

// answer finishes a claimed event as the engine does: a refusal spends an attempt and waits an hour.
func answer(t *testing.T, s *Store, ev AccountSyncEvent, httpStatus int, retryAfter time.Duration) {
	t.Helper()
	begin(t, s, ev)
	finish(t, s, ev, httpStatus, retryAfter)
}

func begin(t *testing.T, s *Store, ev AccountSyncEvent) {
	t.Helper()
	if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
		t.Fatal("begin", ok, err)
	}
}

func finish(t *testing.T, s *Store, ev AccountSyncEvent, httpStatus int, retryAfter time.Duration) {
	t.Helper()
	status, message, next := "delivered", "", (*time.Time)(nil)
	if httpStatus != http.StatusOK {
		at := time.Now().UTC().Add(time.Hour)
		status, message, next = "pending", fmt.Sprintf("HTTP %d", httpStatus), &at
	}
	if err := s.FinishSyncDeliveryAnswer(ev, status, message, ev.Attempts+1, next, DeliveryAnswer{HTTPStatus: httpStatus, RetryAfter: retryAfter}); err != nil {
		t.Fatal(err)
	}
}

func eventRow(t *testing.T, s *Store, id string) (attempts int, busy bool, wait time.Duration) {
	t.Helper()
	var since, next *time.Time
	if err := s.db.QueryRow(`SELECT attempts,busy_since,next_attempt_at FROM account_sync_events WHERE id=?`, id).Scan(&attempts, &since, &next); err != nil {
		t.Fatal(err)
	}
	if next != nil {
		wait = time.Until(*next)
	}
	return attempts, since != nil, wait
}

func systemStatus(t *testing.T, s *Store, id string) (status string) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT status FROM paired_systems WHERE id=?`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestBusyAnswerSpendsNoAttempt(t *testing.T) {
	s := busyFixture(t, "app")
	queueEvent(t, s, "ev", "app", "u", "user.created", `{"active":true}`)
	for range SyncAttemptBudget + 2 {
		mustExec(t, s, `UPDATE paired_systems SET busy_until=NULL`)
		allDue(t, s)
		answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 0)
	}
	attempts, busy, wait := eventRow(t, s, "ev")
	if attempts != 0 || !busy || wait <= 0 || wait > busyHoldDefault || systemStatus(t, s, "app") != "active" {
		t.Fatal(attempts, busy, wait, systemStatus(t, s, "app"))
	}
	// Any other refusal counts, and ends the waiting.
	mustExec(t, s, `UPDATE paired_systems SET busy_until=NULL`)
	allDue(t, s)
	answer(t, s, claimOne(t, s), http.StatusTooManyRequests, 0)
	if attempts, busy, _ = eventRow(t, s, "ev"); attempts != 1 || busy || systemStatus(t, s, "app") != "failing" {
		t.Fatal(attempts, busy, systemStatus(t, s, "app"))
	}
}

func TestBusyWaitFollowsTheApp(t *testing.T) {
	s := busyFixture(t, "app")
	for i, tc := range []struct{ asked, hold, wait time.Duration }{
		{0, busyHoldDefault, busyHoldDefault},
		{time.Second, busyHoldMin, busyHoldMin},
		{20 * time.Second, 20 * time.Second, 20 * time.Second},
		{10 * time.Minute, busyHoldMax, 10 * time.Minute},
		{3 * time.Hour, busyHoldMax, busyLimit},
	} {
		id := fmt.Sprint("ev", i)
		mustExec(t, s, `UPDATE paired_systems SET busy_until=NULL`)
		queueEvent(t, s, id, "app", id, "user.updated", `{"active":true}`)
		answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, tc.asked)
		var until time.Time
		if err := s.db.QueryRow(`SELECT busy_until FROM paired_systems WHERE id='app'`).Scan(&until); err != nil {
			t.Fatal(err)
		}
		_, _, wait := eventRow(t, s, id)
		if d := tc.wait - wait; d < 0 || d > 3*time.Second {
			t.Error(tc, "event waits", wait)
		}
		if d := tc.hold - time.Until(until); d < 0 || d > 3*time.Second {
			t.Error(tc, "connector waits", time.Until(until))
		}
	}
}

// After busyLimit a 503 counts like every other failure, up to the budget.
func TestBusyWaitHasALimit(t *testing.T) {
	s := busyFixture(t, "app")
	queueEvent(t, s, "ev", "app", "u", "user.updated", `{"active":true}`)
	answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 0)
	mustExec(t, s, `UPDATE account_sync_events SET busy_since=?`, time.Now().UTC().Add(-busySilence-time.Second))
	if got, err := s.ListFailingSyncEvents("app"); err != nil || len(got) != 1 {
		t.Fatal("a long wait is not listed", got, err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET busy_since=?`, time.Now().UTC().Add(-busyLimit-time.Second))
	mustExec(t, s, `UPDATE paired_systems SET busy_until=NULL`)
	allDue(t, s)
	answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 0)
	if attempts, busy, _ := eventRow(t, s, "ev"); attempts != 1 || !busy || systemStatus(t, s, "app") != "failing" {
		t.Fatal(attempts, busy, systemStatus(t, s, "app"))
	}
}

// The last wait ends at busyLimit, however long the app asks for.
func TestBusyWaitEndsAtTheLimit(t *testing.T) {
	s := busyFixture(t, "app")
	queueEvent(t, s, "ev", "app", "u", "user.updated", `{"active":true}`)
	answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 0)
	mustExec(t, s, `UPDATE account_sync_events SET busy_since=?`, time.Now().UTC().Add(-busyLimit+2*time.Minute))
	mustExec(t, s, `UPDATE paired_systems SET busy_until=NULL`)
	allDue(t, s)
	answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, busyLimit-time.Minute)
	if attempts, busy, wait := eventRow(t, s, "ev"); attempts != 0 || !busy || wait > 2*time.Minute || wait < 2*time.Minute-3*time.Second {
		t.Fatal(attempts, busy, wait)
	}
}

// A removal queued while an update is being sent goes out as soon as the app has answered: the
// update gives way, however long the app asks for.
func TestAnsweredUpdateGivesWayToARemoval(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		for _, kind := range []string{"user", "group"} {
			t.Run(fmt.Sprint(status, kind), func(t *testing.T) {
				s := busyFixture(t, "app")
				mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision,provisioned) VALUES(?,?,?,?,TRUE,1,TRUE)`, DefaultOrgID, "app", "x", kind)
				if err := s.DefaultOrg().CreateUser(&User{ID: "x", Username: "x", Email: "x@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}); err != nil {
					t.Fatal(err) // An event of somebody deleted is dropped anyway (forgetProfileTx).
				}
				queueEvent(t, s, "ev", "app", "x", kind+".updated", `{"active":true}`)
				ev := claimOne(t, s)
				begin(t, s, ev)
				queueState(t, s, kind, false)
				if ids, _ := claimIDs(t, s); len(ids) != 0 {
					t.Fatal("overtook an attempt under way", ids)
				}
				finish(t, s, ev, status, busyLimit)
				if got := claimOne(t, s); got.ID == "ev" || !got.Removal() {
					t.Fatalf("%+v", got)
				}
				if n := countRows(t, s, `SELECT COUNT(*) FROM account_sync_events`); n != 1 {
					t.Fatal("the update stayed", n)
				}
			})
		}
	}
}

// An update that an MFA reset queued meanwhile waits behind is sent again soon.
func TestAnsweredUpdateDoesNotHoldAResetForLong(t *testing.T) {
	s := busyFixture(t, "app")
	queueEvent(t, s, "ev", "app", "u", "user.updated", `{"active":true}`)
	ev := claimOne(t, s)
	begin(t, s, ev)
	queueEvent(t, s, "reset", "app", "u", "user.mfa_reset", `{"active":true}`)
	for attempt := 1; attempt < SyncAttemptBudget; attempt++ {
		finish(t, s, ev, http.StatusServiceUnavailable, busyLimit)
		if attempts, _, wait := eventRow(t, s, "ev"); attempts != attempt || wait > busyHoldMax {
			t.Fatal(attempts, wait)
		}
		allDue(t, s)
		ev = claimOne(t, s)
		begin(t, s, ev)
	}
	finish(t, s, ev, http.StatusServiceUnavailable, busyLimit)
	if got := claimOne(t, s); got.ID != "reset" {
		t.Fatal(got.ID)
	}
}

func queueState(t *testing.T, s *Store, kind string, active bool) {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := queueDesiredStateTx(tx, desiredState{systemID: "app", resourceID: "x", kind: kind, active: active, payload: []byte(fmt.Sprintf(`{"active":%t}`, active))}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestBusyAppGetsOneAtATime(t *testing.T) {
	s := busyFixture(t, "app", "other")
	for _, sys := range []string{"app", "other"} {
		for i := range 3 {
			queueEvent(t, s, fmt.Sprint(sys, i), sys, fmt.Sprint("u", i), "user.updated", `{"active":true}`)
		}
	}
	hold := func(d time.Duration) {
		mustExec(t, s, `UPDATE paired_systems SET busy_until=? WHERE id='app'`, time.Now().UTC().Add(d))
	}
	hold(time.Minute)
	if ids, _ := claimIDs(t, s); !slices.Equal(ids, []string{"other0", "other1", "other2"}) {
		t.Fatal("during the hold", ids)
	}
	hold(-time.Second)
	ids, evs := claimIDs(t, s)
	if !slices.Equal(ids, []string{"app0"}) {
		t.Fatal("after the hold", ids)
	}
	claimNone(t, s) // app0 is under way
	answer(t, s, evs["app0"], http.StatusOK, 0)
	if ids, _ = claimIDs(t, s); !slices.Equal(ids, []string{"app1"}) {
		t.Fatal("the next one", ids)
	}
	mustExec(t, s, `UPDATE account_sync_events SET lease_until=NULL,claim_token='' WHERE id='app1'`)
	hold(-busySlowFor - time.Second)
	if ids, _ = claimIDs(t, s); !slices.Equal(ids, []string{"app1", "app2"}) {
		t.Fatal("back to normal", ids)
	}
}

// An update whose payload doesn't say whether the person is active is an update like any other: it
// waits, and it still gets its turn.
func TestBusyAppTakesAnUpdateWithoutActive(t *testing.T) {
	for _, payload := range []string{`{}`, `{"active":null}`} {
		s := busyFixture(t, "app")
		queueEvent(t, s, "ev", "app", "u", "user.updated", payload)
		answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 0)
		if attempts, busy, _ := eventRow(t, s, "ev"); attempts != 0 || !busy {
			t.Fatal(payload, attempts, busy)
		}
		allDue(t, s)
		claimNone(t, s)
		mustExec(t, s, `UPDATE paired_systems SET busy_until=?`, time.Now().UTC().Add(-time.Second))
		if ev := claimOne(t, s); ev.ID != "ev" {
			t.Fatal(payload, ev.ID)
		}
	}
}

func TestBusyAppStillGetsRemovalsAndResets(t *testing.T) {
	s := busyFixture(t, "app")
	mustExec(t, s, `UPDATE paired_systems SET busy_until=?`, time.Now().UTC().Add(time.Minute))
	// The reset of e waits behind this one, so it goes too.
	queueEvent(t, s, "before", "app", "e", "user.updated", `{"active":true}`)
	queueEvent(t, s, "behind", "app", "e", "user.mfa_reset", `{"active":true}`)
	queueEvent(t, s, "update", "app", "a", "user.updated", `{"active":true}`)
	queueEvent(t, s, "inactive", "app", "b", "user.updated", `{"active":false}`)
	queueEvent(t, s, "deleted", "app", "c", "user.deleted", `{}`)
	queueEvent(t, s, "group", "app", "g", "group.deleted", `{}`)
	queueEvent(t, s, "reset", "app", "d", "user.mfa_reset", `{"active":true}`)
	ids, evs := claimIDs(t, s)
	if !slices.Equal(ids, []string{"before", "deleted", "group", "inactive", "reset"}) {
		t.Fatal(ids)
	}
	for _, id := range ids {
		if released, err := s.ReleaseIfBusy(evs[id]); err != nil || released {
			t.Error(id, "was held back", err)
		}
		answer(t, s, evs[id], http.StatusServiceUnavailable, 0)
		if id == "reset" { // of a person with no account here: sent again under a new ID
			if err := s.db.QueryRow(`SELECT id FROM account_sync_events WHERE user_id='d'`).Scan(&id); err != nil {
				t.Fatal(err)
			}
		}
		if attempts, busy, _ := eventRow(t, s, id); attempts != 1 || busy {
			t.Error(id, "did not keep its own schedule", attempts, busy)
		}
	}
}

func TestResetFreesTheEventInFront(t *testing.T) {
	s, _, u := resendFixture(t, "suite_webhook")
	rename(t, s, u, "New name")
	answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 10*time.Minute)
	claimNone(t, s)
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if ev := claimOne(t, s); ev.EventType != "user.updated" {
		t.Fatal(ev.EventType)
	}
}

func TestReleaseIfBusy(t *testing.T) {
	s := busyFixture(t, "app")
	queueEvent(t, s, "ev", "app", "u", "user.updated", `{"active":true}`)
	ev := claimOne(t, s)
	if released, err := s.ReleaseIfBusy(ev); err != nil || released {
		t.Fatal("released with no busy app", released, err)
	}
	mustExec(t, s, `UPDATE paired_systems SET busy_until=?`, time.Now().UTC().Add(time.Minute))
	stale := ev
	stale.ClaimToken = "another"
	if released, err := s.ReleaseIfBusy(stale); err != nil || released {
		t.Fatal("released another's claim", released, err)
	}
	if released, err := s.ReleaseIfBusy(ev); err != nil || !released {
		t.Fatal(released, err)
	}
	mustExec(t, s, `UPDATE paired_systems SET busy_until=NULL`)
	if again := claimOne(t, s); again.Attempts != 0 {
		t.Fatal("spent an attempt", again.Attempts)
	}
}

// outageRig follows the mails about one connector on a clock of its own.
type outageRig struct {
	t        *testing.T
	s        *Store
	now      time.Time
	subjects []string
}

func newOutageRig(t *testing.T) *outageRig {
	t.Helper()
	s := busyFixture(t, "app")
	admin := alertAdmin(t, s, "root")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	return &outageRig{t: t, s: s, now: time.Now().UTC().Truncate(time.Second)}
}

// staffAdmin is who platform alerts are mailed to.
func (r *outageRig) staffAdmin() {
	r.t.Helper()
	staff, err := r.s.EnsureStaffOrg()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.s.Org(staff).CreateUser(&User{ID: "staff-root", Username: "staff-root", Email: "staff-root@test.invalid", PasswordHash: "x", Role: "admin", Status: "active"}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *outageRig) status(status string) {
	mustExec(r.t, r.s, `UPDATE paired_systems SET status=? WHERE id='app'`, status)
}

// pass lets d go by, evaluating and mailing every 30 seconds.
func (r *outageRig) pass(d time.Duration) {
	r.t.Helper()
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(30 * time.Second)
		if err := r.s.EvaluateAlerts(r.now); err != nil {
			r.t.Fatal(err)
		}
		if _, err := r.s.DeliverAlerts(context.Background(), r.now, func(_, subject, _ string) error {
			r.subjects = append(r.subjects, subject)
			return nil
		}); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *outageRig) mails(opened, resolved int) {
	r.t.Helper()
	got := 0
	for _, s := range r.subjects {
		if strings.Contains(s, "alert resolved: ") {
			got++
		}
	}
	if got != resolved || len(r.subjects)-got != opened {
		r.t.Fatalf("want %d opened and %d resolved, got %q", opened, resolved, r.subjects)
	}
}

func TestOneOutageIsOnePairOfMails(t *testing.T) {
	r := newOutageRig(t)
	for range 20 { // half an hour of refusals between deliveries
		r.status("failing")
		r.pass(time.Minute)
		r.status("active")
		r.pass(30 * time.Second)
	}
	r.mails(1, 0)
	r.pass(outageClearAfter - time.Minute)
	r.mails(1, 0)
	r.pass(time.Minute)
	r.mails(1, 1)
	r.pass(time.Hour)
	r.mails(1, 1)
	r.status("failing")
	r.pass(outageOpensAfter + time.Minute)
	r.mails(2, 1)
}

func TestShortFailureIsNotMailed(t *testing.T) {
	r := newOutageRig(t)
	r.status("failing")
	r.pass(outageOpensAfter - time.Minute)
	r.status("active")
	r.pass(time.Hour)
	r.mails(0, 0)
	if n := countRows(t, r.s, `SELECT COUNT(*) FROM alerts`); n != 0 {
		t.Fatal(n, "alerts")
	}
}

func TestRealOutageIsMailedWithinFiveMinutes(t *testing.T) {
	r := newOutageRig(t)
	r.status("failing")
	r.pass(5 * time.Minute)
	r.mails(1, 0)
}

func TestOnlyBusyAnswersAreAnOutage(t *testing.T) {
	r := newOutageRig(t)
	queueEvent(t, r.s, "ev", "app", "u", "user.updated", `{"active":true}`)
	answer(t, r.s, claimOne(t, r.s), http.StatusServiceUnavailable, 0)
	r.pass(busySilence + outageOpensAfter + time.Minute)
	r.mails(1, 0)
}

// Each change replaces the update that waits. It takes over the waiting time, so an app that
// accepts nothing is reported and the attempts count from busyLimit on.
func TestChangesDoNotRenewTheBusyWait(t *testing.T) {
	for _, kind := range []string{"user", "group"} {
		t.Run(kind, func(t *testing.T) {
			r := newOutageRig(t)
			mustExec(t, r.s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision,provisioned) VALUES(?,?,?,?,TRUE,1,TRUE)`, DefaultOrgID, "app", "x", kind)
			change := func(active bool) { t.Helper(); queueState(t, r.s, kind, active) }
			refuse := func() {
				t.Helper()
				mustExec(t, r.s, `UPDATE paired_systems SET busy_until=NULL`)
				answer(t, r.s, claimOne(t, r.s), http.StatusServiceUnavailable, 0)
			}
			since := func() (at time.Time) {
				t.Helper()
				if err := r.s.db.QueryRow(`SELECT busy_since FROM account_sync_events`).Scan(&at); err != nil {
					t.Fatal(err)
				}
				return at
			}
			change(true)
			refuse()
			for waited := time.Minute; waited <= 5*time.Minute; waited += time.Minute {
				first := r.now.Add(-waited)
				mustExec(t, r.s, `UPDATE account_sync_events SET busy_since=?`, first)
				change(true)
				refuse()
				if at := since(); !at.Equal(first) {
					t.Fatal("the change renewed the wait", waited, at, first)
				}
			}
			r.pass(outageOpensAfter + time.Minute)
			r.mails(1, 0)
			mustExec(t, r.s, `UPDATE account_sync_events SET busy_since=?`, r.now.Add(-busyLimit-time.Hour))
			change(true)
			refuse()
			if n := countRows(t, r.s, `SELECT COUNT(*) FROM account_sync_events WHERE attempts=1`); n != 1 {
				t.Fatal("the attempt after the limit does not count")
			}
			// A removal has its own schedule.
			change(false)
			if n := countRows(t, r.s, `SELECT COUNT(*) FROM account_sync_events WHERE busy_since IS NOT NULL`); n != 0 {
				t.Fatal("the removal took the waiting time over")
			}
		})
	}
}

// A busy app that still takes deliveries is no outage before busyLimit.
func TestBusyButDeliveringIsNoOutage(t *testing.T) {
	r := newOutageRig(t)
	queueEvent(t, r.s, "ev", "app", "u", "user.updated", `{"active":true}`)
	answer(t, r.s, claimOne(t, r.s), http.StatusServiceUnavailable, 0)
	mustExec(t, r.s, `UPDATE paired_systems SET last_synced_at=?`, time.Now().UTC().Add(time.Second))
	r.pass(busyLimit - 5*time.Minute)
	r.mails(0, 0)
	r.pass(5*time.Minute + outageOpensAfter + time.Minute)
	r.mails(1, 0)
}

func TestDisabledOrDeletedConnectorEndsItsOutage(t *testing.T) {
	for name, end := range map[string]func(*outageRig){
		"disabled": func(r *outageRig) { r.status("disabled") },
		"deleted": func(r *outageRig) {
			if _, err := r.s.DeletePairedSystem("app", nil); err != nil {
				r.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOutageRig(t)
			r.status("failing")
			r.pass(5 * time.Minute)
			end(r)
			r.pass(30 * time.Second)
			r.mails(1, 1)
		})
	}
}

// An outage already mailed before the upgrade is not mailed again.
func TestOutageGoesOnAcrossTheUpgrade(t *testing.T) {
	r := newOutageRig(t)
	r.status("failing")
	r.pass(5 * time.Minute)
	mustExec(t, r.s, `UPDATE paired_systems SET failing_since=NULL,failing_seen=NULL`)
	r.pass(5 * time.Minute)
	r.mails(1, 0)
	r.status("active")
	r.pass(outageClearAfter + time.Minute)
	r.mails(1, 1)
}

func TestAlertMailsPerRuleAndHour(t *testing.T) {
	r := newOutageRig(t)
	for i := range alertMailsPerHour + 5 {
		provisioningFixture(t, r.s, fmt.Sprint("more", i))
	}
	mustExec(t, r.s, `UPDATE paired_systems SET status='failing'`)
	r.pass(10 * time.Minute)
	r.mails(alertMailsPerHour, 0)
	if n := len(openAlerts(t, r.s)); n != alertMailsPerHour+6 {
		t.Fatal(n, "alerts on the page")
	}
	// Another rule has a limit of its own.
	auditedAt(t, r.s, r.now, "", "admin.scim_token_issued", "root", "conn", "scim_connector", "success", `{}`)
	r.pass(time.Minute)
	r.mails(alertMailsPerHour+1, 0)
	mustExec(t, r.s, `UPDATE paired_systems SET status='active'`)
	r.pass(10 * time.Minute)
	r.mails(alertMailsPerHour+1, alertMailsPerHour)
	// An hour later there is room again.
	r.pass(time.Hour)
	r.status("failing")
	r.pass(5 * time.Minute)
	r.mails(alertMailsPerHour+2, alertMailsPerHour)
}

func TestApprovedResetsAreAlwaysMailed(t *testing.T) {
	r := newOutageRig(t)
	r.staffAdmin()
	n := alertMailsPerHour + 3
	for i := range n {
		auditedAt(t, r.s, r.now, "", "admin.user_mfa_reset", "root", fmt.Sprint("u", i), "user", "success", `{"requested_by":"someone"}`)
	}
	r.pass(time.Minute)
	if got := countRows(t, r.s, `SELECT COUNT(DISTINCT d.alert_id) FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE a.rule='mfa_reset_approved'`); got != n {
		t.Fatal(got, "of", n)
	}
}

func TestRefusedErasureOrderIsMailedOnce(t *testing.T) {
	r := newOutageRig(t)
	r.staffAdmin()
	refuse := func() {
		r.t.Helper()
		auditedAt(t, r.s, r.now, "", "suite.purge_order", "kypost", "org-1", "org", "denied", `{"reason":"not_deleted"}`)
		r.pass(30 * time.Second)
	}
	acknowledge := func() {
		mustExec(t, r.s, `UPDATE alerts SET status='acknowledged',acknowledged_at=? WHERE rule='purge_refused'`, r.now)
	}
	mails := func() int {
		return countRows(t, r.s, `SELECT COUNT(*) FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE a.rule='purge_refused'`)
	}
	refuse()
	first := mails()
	if first == 0 {
		t.Fatal("the first refusal is not mailed")
	}
	for range 4 {
		acknowledge()
		r.now = r.now.Add(5 * time.Hour)
		refuse()
	}
	if got := mails(); got != first {
		t.Fatal("a repeat is mailed", got, first)
	}
	if countRows(t, r.s, `SELECT COUNT(*) FROM alerts WHERE rule='purge_refused' AND status='open'`) != 1 {
		t.Fatal("the repeat does not reopen the alert")
	}
	acknowledge()
	r.now = r.now.Add(purgeRefusedQuiet)
	refuse()
	if got := mails(); got != 2*first {
		t.Fatal("a new refusal after a quiet week is not mailed", got, first)
	}
}

func TestAlertMailNamesTheProduct(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for hosted, name := range map[bool]string{true: "Krotri Account", false: "KyIdentity"} {
		product := config.ProductName(hosted)
		opened, body := alertMail(product, "opened", "T", "S", "warning", "open", 1, at, at)
		resolved, _ := alertMail(product, "resolved", "T", "S", "warning", "resolved", 1, at, at)
		if opened != name+" alert: T" || resolved != name+" alert resolved: T" || !strings.Contains(body, "the "+name+" console") || strings.Contains(opened+resolved+body, "KySignOn") {
			t.Errorf("%q %q %q", opened, resolved, body)
		}
	}
}

// A database with work in its queue gets the columns, and its events are delivered as before.
func TestBusyColumnsUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	i := slices.IndexFunc(migrations, func(m migration) bool { return m.name == "busy_receivers" })
	migrations = saved[:i]
	path := t.TempDir() + "/previous.db"
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('app','app','scim','https://example.com/scim','x','failing')`)
	queueEvent(t, s, "ev", "app", "u", "user.updated", `{"active":true}`)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	if s, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, c := range busyColumns {
		if n := countRows(t, s, `SELECT COUNT(*) FROM `+c[0]+` WHERE `+c[1]+` IS NOT NULL`); n != 0 {
			t.Error(c, n)
		}
	}
	answer(t, s, claimOne(t, s), http.StatusServiceUnavailable, 0)
	if attempts, busy, _ := eventRow(t, s, "ev"); attempts != 0 || !busy {
		t.Fatal(attempts, busy)
	}
}
