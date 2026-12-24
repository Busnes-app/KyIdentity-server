package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// resendFixture has one person with access to the connector "target" of the given type, whose
// create is delivered.
func resendFixture(t *testing.T, systemType string) (*Store, string, *User) {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	app := provisioningFixture(t, s, "target")
	mustExec(t, s, `UPDATE paired_systems SET system_type=? WHERE id='target'`, systemType)
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if got := deliverAll(t, s); len(got) != 1 {
		t.Fatal(got)
	}
	return s, app, u
}

// unanswered begins the one event that is due and leaves it without an answer.
func unanswered(t *testing.T, s *Store) AccountSyncEvent {
	t.Helper()
	ev := claimOne(t, s)
	if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
		t.Fatal("begin", ok, err)
	}
	if err := s.MarkSyncDeliveryUncertain(ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

func claimOne(t *testing.T, s *Store) AccountSyncEvent {
	t.Helper()
	got, err := s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil || len(got) != 1 {
		t.Fatalf("claimed %+v %v", got, err)
	}
	return got[0]
}

func claimNone(t *testing.T, s *Store) {
	t.Helper()
	if got, err := s.ClaimDueSyncEvents(50, time.Minute); err != nil || len(got) != 0 {
		t.Fatalf("claimed %+v %v", got, err)
	}
}

// attemptsOver puts every attempt past its recovery time; allDue ends every pause as well.
func attemptsOver(t *testing.T, s *Store) {
	t.Helper()
	mustExec(t, s, `UPDATE sync_delivery_attempts SET recover_after=?`, time.Now().UTC().Add(-time.Second))
}

func allDue(t *testing.T, s *Store) {
	t.Helper()
	attemptsOver(t, s)
	mustExec(t, s, `UPDATE account_sync_events SET next_attempt_at=? WHERE next_attempt_at IS NOT NULL`, time.Now().UTC().Add(-time.Second))
}

func rename(t *testing.T, s *Store, u *User, name string) {
	t.Helper()
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(next *User) (bool, error) { next.DisplayName = name; return true, nil }); err != nil {
		t.Fatal(err)
	}
}

func userStatus(t *testing.T, s *Store, u *User, status string) {
	t.Helper()
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(next *User) (bool, error) { next.Status = status; return true, nil }); err != nil {
		t.Fatal(err)
	}
}

// Exactly these connectors are sent an unanswered update again. Any other one holds it, a type
// nobody has listed included. A new one belongs here only once its receiver has passed the tests in
// docs/PROVISIONING.md, Sent again without an answer.
func TestOnlyReceiversThatApplyByVersionAreSentAgain(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	apps := []string{"kydrive", "kypost", "kymessage", "kymessages", "kynotes", "kycalendar", "kyvault", "other"}
	for _, c := range apps {
		seedLogoutClient(t, s, c, "")
		mustExec(t, s, `DELETE FROM app_registry WHERE client_id=?`, c)
	}
	types := append(strings.Split(strings.Trim(strings.ReplaceAll(deliverableTypes, "'", ""), "()"), ","), "custom", "new_type")
	for _, multi := range []bool{false, true} {
		if multi {
			mustExec(t, s, `INSERT INTO system_settings(key,value,updated_at) VALUES('tenancy_mode','multi',CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value='multi'`)
		}
		for _, kind := range types {
			for _, client := range append([]string{""}, apps...) {
				id := fmt.Sprintf("%s-%s-%v", kind, client, multi)
				provisioningFixture(t, s, id)
				mustExec(t, s, `UPDATE paired_systems SET system_type=? WHERE id=?`, kind, id)
				if client != "" {
					mustExec(t, s, `UPDATE app_registry SET client_id=? WHERE system_id=?`, client, id)
				}
				want := kind == "kypost" || kind == "kynotes"
				if kind == "suite_webhook" {
					switch client {
					case "kydrive", "kypost", "kymessage", "kymessages", "kynotes":
						want = true
					case "kycalendar":
						want = multi
					}
				}
				if got := count(t, s, `SELECT COUNT(*) FROM paired_systems p WHERE p.id=? AND `+appliesByVersionSQL("p.id"), id) == 1; got != want {
					t.Errorf("type %s, app %q, hosted %v: sent again %v, want %v", kind, client, multi, got, want)
				}
				mustExec(t, s, `DELETE FROM paired_systems WHERE id=?`, id)
				mustExec(t, s, `DELETE FROM app_registry WHERE client_id=?`, client)
			}
		}
	}
}

// An unanswered update goes out again by itself, unchanged and with a growing pause, and is
// given up after the attempt budget like one that was refused for now.
func TestUnansweredUpdateIsSentAgain(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "kynotes")
	rename(t, s, u, "New Name")
	first := unanswered(t, s)
	claimNone(t, s) // its write may still be under way
	var id, state string
	if err := s.db.QueryRow(recoveryOpenSQL, time.Now().UTC(), "target", "target").Scan(&id, &state); err != nil || id != u.ID || state != "unknown" {
		t.Fatalf("the recovery page shows %q as %q %v, want unknown", id, state, err)
	}
	for attempt := 1; ; attempt++ {
		if b, err := s.SyncBacklog("target"); err != nil || b.Failed != 0 || b.Pending != 1 {
			t.Fatalf("attempt %d: backlog %+v %v", attempt, b, err)
		}
		attemptsOver(t, s)
		if b, err := s.SyncBacklog("target"); err != nil || b.Failed != 0 {
			t.Fatalf("attempt %d: backlog %+v %v", attempt, b, err)
		}
		claimNone(t, s) // released, and now it pauses
		evs, err := s.ListFailingSyncEvents("target")
		if err != nil {
			t.Fatal(err)
		}
		if attempt == SyncAttemptBudget {
			if len(evs) != 1 || evs[0].Status != "failed" || evs[0].Attempts != SyncAttemptBudget {
				t.Fatalf("not given up: %+v", evs)
			}
			break
		}
		var next time.Time
		if err := s.db.QueryRow(`SELECT next_attempt_at FROM account_sync_events WHERE id=? AND status='pending' AND attempts=?`, first.ID, attempt).Scan(&next); err != nil {
			t.Fatal(attempt, err)
		}
		if wait := time.Until(next); wait > RetryDelay(attempt-1) || wait < RetryDelay(attempt-1)-10*time.Second {
			t.Fatalf("attempt %d waits %s", attempt, wait)
		}
		allDue(t, s)
		again := unanswered(t, s)
		if again.ID != first.ID || again.DeliveryRevision != first.DeliveryRevision || again.PayloadJSON != first.PayloadJSON || again.EventType != first.EventType {
			t.Fatalf("sent again as %+v, first %+v", again, first)
		}
	}
	// Like any other given-up update, it comes back with the next repair pass.
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	allDue(t, s)
	if again := claimOne(t, s); again.ID != first.ID || again.PayloadJSON != first.PayloadJSON {
		t.Fatalf("revived as %+v", again)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='system.sync_holds_released'`); n != 0 {
		t.Fatalf("%d audit rows for ordinary repeats", n)
	}
}

// Where the receiver does not compare versions, nothing is sent again without an operator.
func TestUnansweredUpdateStaysHeldElsewhere(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"scim", "suite_webhook", "active_directory", "kypasswords", "kybookmarks"} {
		s, _, u := resendFixture(t, kind)
		rename(t, s, u, "New Name")
		unanswered(t, s)
		userStatus(t, s, u, "disabled")
		allDue(t, s)
		claimNone(t, s)
		if b, err := s.SyncBacklog("target"); err != nil || b.Failed != 2 {
			t.Fatalf("%s: backlog %+v %v", kind, b, err)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE last_error=?`, uncertainOutcome); n != 1 {
			t.Fatalf("%s: %d held", kind, n)
		}
	}
}

// Something newer takes the place of an unanswered create or update, so nothing old is sent
// after it: a removal, a deletion, or a later profile.
func TestNewerStateReplacesAnUnansweredUpdate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*testing.T, *Store, string, *User) error
		want   string
		active bool
	}{
		"access removed": {func(t *testing.T, s *Store, app string, u *User) error {
			return s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil)
		}, "user.updated", false},
		"disabled": {func(t *testing.T, s *Store, _ string, u *User) error { userStatus(t, s, u, "disabled"); return nil }, "user.updated", false},
		"deleted": {func(t *testing.T, s *Store, _ string, u *User) error {
			return s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil)
		}, "user.deleted", false},
		"renamed": {func(t *testing.T, s *Store, _ string, u *User) error { rename(t, s, u, "Newest"); return nil }, "user.updated", true},
	} {
		t.Run(name, func(t *testing.T) {
			s, app, u := resendFixture(t, "kynotes")
			rename(t, s, u, "New Name")
			old := unanswered(t, s)
			if err := tc.change(t, s, app, u); err != nil {
				t.Fatal(err)
			}
			claimNone(t, s)
			attemptsOver(t, s)
			got := claimOne(t, s) // at once: a newer update does not wait for the pause
			var body struct {
				Active bool `json:"active"`
			}
			if err := json.Unmarshal([]byte(got.PayloadJSON), &body); err != nil {
				t.Fatal(err)
			}
			if got.EventType != tc.want || body.Active != tc.active || got.ID == old.ID || got.DeliveryRevision <= old.DeliveryRevision {
				t.Fatalf("sent %+v after %+v", got, old)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE id=?`, old.ID) + count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts`); n != 0 {
				t.Fatal("the old update is still there")
			}
		})
	}
}

// A create that was lost and lands after the removal: the removal has the higher version, and
// the create is never sent again.
func TestUnansweredCreateGivesWayToTheRemoval(t *testing.T) {
	t.Parallel()
	s, app, _ := resendFixture(t, "kypost")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	create := unanswered(t, s)
	userStatus(t, s, u, "disabled")
	attemptsOver(t, s)
	removal := claimOne(t, s)
	if create.EventType != "user.created" || !removal.Removal() || removal.DeliveryRevision <= create.DeliveryRevision {
		t.Fatalf("create %+v, removal %+v", create, removal)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE user_id=?`, u.ID); n != 1 {
		t.Fatalf("%d updates left", n)
	}
}

// An unanswered reset is sent again unchanged, whatever happened to the roles meanwhile, and
// past the attempt budget. Once a removal waits, it follows the removal as a new event with a
// new version, and its repeat is gone.
func TestUnansweredResetIsSentAgainOrFollowsTheRemoval(t *testing.T) {
	t.Parallel()
	for _, answered := range []bool{false, true} {
		s, app, u := resendFixture(t, "kynotes")
		if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		first := unanswered(t, s)
		role, err := s.CreateAppRole(app, "app.editor", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DefaultOrg().SetAppRoleAssignment(app, role.ID, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		for range SyncAttemptBudget + 1 {
			attemptsOver(t, s)
			claimNone(t, s)
			allDue(t, s)
			again := unanswered(t, s)
			if again.ID != first.ID || again.DeliveryRevision != first.DeliveryRevision || again.PayloadJSON != first.PayloadJSON {
				t.Fatalf("sent again as %+v, first %+v", again, first)
			}
		}
		if answered { // the last answer says "try later": the first one may still have landed
			attemptsOver(t, s)
			claimNone(t, s)
			allDue(t, s)
			ev := claimOne(t, s)
			if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if err := s.ResyncSystem("target", nil); err != nil { // a repeat waits behind it
				t.Fatal(err)
			}
			next := time.Now().UTC()
			if err := s.FinishSyncDeliveryAnswer(ev, "pending", "HTTP 503", ev.Attempts+1, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
				t.Fatal(err)
			}
		} else if err := s.ResyncSystem("target", nil); err != nil {
			t.Fatal(err)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE event_type='user.mfa_reset' AND status='pending'`); n != 2 {
			t.Fatalf("answered %v: %d resets wait, want the first and its repeat", answered, n)
		}
		userStatus(t, s, u, "disabled")
		allDue(t, s)
		removal := claimOne(t, s)
		if !removal.Removal() {
			t.Fatalf("answered %v: %+v went ahead of the removal", answered, removal)
		}
		if ok, err := s.BeginSyncDelivery(removal, time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := s.FinishSyncDelivery(removal, "delivered", "", 1, nil); err != nil {
			t.Fatal(err)
		}
		reset := claimOne(t, s)
		if reset.EventType != "user.mfa_reset" || reset.ID == first.ID || reset.ID == repeatID(first.ID) || reset.DeliveryRevision <= removal.DeliveryRevision ||
			!strings.Contains(reset.PayloadJSON, `"active":false`) {
			t.Fatalf("answered %v: the reset followed as %+v", answered, reset)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 1 {
			t.Fatalf("answered %v: %d updates left, want the reset only", answered, n)
		}
	}
}

// A hold that an earlier version left, or an attempt whose process stopped, is released with an
// audit row that names it; one of a connector that holds stays.
func TestHoldsFromBeforeAreReleasedWithAnAuditRow(t *testing.T) {
	t.Parallel()
	for _, message := range []string{uncertainOutcome, ""} {
		s, _, u := resendFixture(t, "kynotes")
		rename(t, s, u, "New Name")
		ev := unanswered(t, s)
		mustExec(t, s, `UPDATE account_sync_events SET last_error=? WHERE id=?`, message, ev.ID)
		app := provisioningFixture(t, s, "directory")
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		held := unanswered(t, s)
		attemptsOver(t, s)
		claimNone(t, s)
		var details string
		if err := s.db.QueryRow(`SELECT details_json FROM audit_events WHERE action='system.sync_holds_released'`).Scan(&details); err != nil {
			t.Fatal(err)
		}
		if want := `{"attemptTokens":{"target":["` + ev.ClaimToken + `"]}}`; details != want {
			t.Fatalf("audit %s, want %s", details, want)
		}
		if left, err := s.ListSyncDeliveryAttempts("directory"); err != nil || len(left) != 1 || left[0].Token != held.ClaimToken {
			t.Fatalf("the other connector's hold: %+v %v", left, err)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE id=? AND status='pending' AND attempts=1`, ev.ID); n != 1 {
			t.Fatal("the held update is not queued again")
		}
	}
}

// The audit row and the release commit together.
func TestHoldsStayWhenTheirAuditCannotBeWritten(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "kynotes")
	rename(t, s, u, "New Name")
	ev := unanswered(t, s)
	mustExec(t, s, `UPDATE account_sync_events SET last_error=? WHERE id=?`, uncertainOutcome, ev.ID)
	attemptsOver(t, s)
	mustExec(t, s, `CREATE TRIGGER reject_release_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit failed'); END`)
	if _, err := s.ClaimDueSyncEvents(50, time.Minute); err == nil {
		t.Fatal("released without its audit row")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts WHERE token=?`, ev.ClaimToken); n != 1 {
		t.Fatal("the hold is gone")
	}
}

// An app that refuses resets for good gets everything that comes after one, also what already
// waited when this version started. A reset that is only given up for now still goes first.
func TestRefusedResetDoesNotHoldLaterUpdates(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "suite_webhook")
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	reset := claimOne(t, s)
	if ok, err := s.BeginSyncDelivery(reset, time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := s.FinishSyncDeliveryAnswer(reset, "pending", "HTTP 400", 1, nil, DeliveryAnswer{HTTPStatus: 400}); err != nil {
		t.Fatal(err)
	}
	// The outbox an earlier version leaves: the refused reset, and "active" waiting behind it.
	userStatus(t, s, u, "disabled")
	if got := deliverAll(t, s); len(got) != 1 || !got[0].Removal() {
		t.Fatalf("the removal: %+v", got)
	}
	userStatus(t, s, u, "active")
	mustExec(t, s, `UPDATE account_sync_events SET refused_at=NULL WHERE event_type='user.mfa_reset'`)
	claimNone(t, s)
	mustExec(t, s, `UPDATE account_sync_events SET refused_at=? WHERE event_type='user.mfa_reset'`, time.Now().UTC())
	if got := deliverAll(t, s); len(got) != 1 || got[0].EventType != "user.updated" || got[0].Removal() {
		t.Fatalf("after the refused reset: %+v", got)
	}
	if evs := refusals(t, s); len(evs) != 1 || evs[0].EventType != "user.mfa_reset" {
		t.Fatalf("the refusal is no longer listed: %+v", evs)
	}
}

// The alert of a connector that holds updates says how many, and follows the number without
// another mail.
func TestOutageAlertCountsHeldUpdates(t *testing.T) {
	t.Parallel()
	s, app, first := resendFixture(t, "scim")
	second := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", second.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	reader := createTestUser(t, s)
	mustExec(t, s, `UPDATE users SET role='admin' WHERE id=?`, reader.ID)
	mustExec(t, s, `INSERT INTO system_settings(key,value,updated_at) VALUES('alert_settings',?,CURRENT_TIMESTAMP)`, `{"recipients":["`+reader.ID+`"]}`)
	for i, u := range []*User{first, second} {
		rename(t, s, u, "New Name")
		unanswered(t, s)
		attemptsOver(t, s)
		if err := s.EvaluateAlerts(time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		alerts, _, err := s.DefaultOrg().ListAlerts("all", 10, 0)
		if err != nil || len(alerts) != 1 {
			t.Fatalf("%+v %v", alerts, err)
		}
		if want := fmt.Sprintf("resumes them: %d accounts", i+1); !strings.Contains(alerts[0].Summary, want) {
			t.Fatalf("alert %q, want %q", alerts[0].Summary, want)
		}
	}
	mustExec(t, s, `UPDATE paired_systems SET system_type='kynotes'`)
	if err := s.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE summary LIKE '%resumes them%'`); n != 0 {
		t.Fatal("an update that is sent again by itself is called held")
	}
}
