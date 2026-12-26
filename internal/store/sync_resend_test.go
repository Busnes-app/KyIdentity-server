package store

import (
	"cmp"
	"database/sql"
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
			return s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil)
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
			if _, err := s.ResyncSystem("target", nil); err != nil { // a repeat waits behind it
				t.Fatal(err)
			}
			next := time.Now().UTC()
			if err := s.FinishSyncDeliveryAnswer(ev, "pending", "HTTP 503", ev.Attempts+1, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
				t.Fatal(err)
			}
		} else if _, err := s.ResyncSystem("target", nil); err != nil {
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
		rows, _, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Action: "system.sync_holds_released", Limit: 10})
		if err != nil || len(rows) != 1 || rows[0].ActorID != "system" || rows[0].ActorUsername != "system" {
			t.Fatalf("audit %+v %v", rows, err)
		}
		want := `{"releasedAttempts":{"target":["` + ev.ClaimToken + `"]}}`
		if got := rows[0].DetailsJSON; got != want || RedactAuditDetails(got) != want {
			t.Fatalf("audit %s, exported as %s, want %s", got, RedactAuditDetails(got), want)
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

// modelReceiver is what an app knows of one person after the updates it got.
type modelReceiver struct {
	byVersion            bool // applies only what is newer than the last it applied
	version              int
	active, role, erased bool
	name                 string
	resets               int
}

func (r *modelReceiver) apply(t *testing.T, events ...AccountSyncEvent) {
	t.Helper()
	for _, ev := range events {
		if r.byVersion && ev.DeliveryRevision <= r.version {
			continue
		}
		var body struct {
			Active      bool              `json:"active"`
			DisplayName string            `json:"displayName"`
			Roles       []json.RawMessage `json:"roles"`
		}
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &body); err != nil {
			t.Fatal(err)
		}
		r.version, r.active, r.role, r.name = ev.DeliveryRevision, body.Active, len(body.Roles) > 0, body.DisplayName
		if ev.EventType == "user.mfa_reset" {
			r.resets++
		}
		r.erased = r.erased || ev.EventType == "user.deleted"
	}
}

// checkReset checks what a reset says about the person.
func checkReset(t *testing.T, ev AccountSyncEvent, active, role bool, name, reason string) {
	t.Helper()
	var body struct {
		Active      bool              `json:"active"`
		DisplayName string            `json:"displayName"`
		Roles       []json.RawMessage `json:"roles"`
		Reason      string            `json:"ky_reason"`
	}
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &body); err != nil {
		t.Fatal(err)
	}
	if body.Active != active || len(body.Roles) > 0 != role || body.DisplayName != name || body.Reason != reason {
		t.Fatalf("the reset says %s, want active %v, role %v, name %q, reason %q", ev.PayloadJSON, active, role, name, reason)
	}
}

// eventTime is when an update says that it happened, 0 for one that doesn't.
func eventTime(t *testing.T, ev AccountSyncEvent) int64 {
	t.Helper()
	var body struct {
		At int64 `json:"ky_event_at"`
	}
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &body); err != nil {
		t.Fatal(err)
	}
	return body.At
}

// refuseOne answers the one event that is due with a refusal for good.
func refuseOne(t *testing.T, s *Store, eventType string) AccountSyncEvent {
	t.Helper()
	ev := claimOne(t, s)
	if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok || ev.EventType != eventType {
		t.Fatal(ev.EventType, ok, err)
	}
	if err := s.FinishSyncDeliveryAnswer(ev, "pending", "HTTP 400", 1, nil, DeliveryAnswer{HTTPStatus: 400}); err != nil {
		t.Fatal(err)
	}
	return ev
}

// A refused reset no longer holds back what comes after it. Sent again later, by Retry or a
// resync, it still takes effect, and it says nothing that has stopped being true since.
func TestRefusedResetSentAgainLaterSaysWhatIsTrueNow(t *testing.T) {
	t.Parallel()
	for _, byVersion := range []bool{true, false} {
		for name, tc := range map[string]struct {
			change       func(t *testing.T, s *Store, app, role string, u *User)
			active, role bool
			name, reason string
		}{
			"disabled": {func(t *testing.T, s *Store, _, _ string, u *User) { userStatus(t, s, u, "disabled") }, false, true, "", UpdateAccessEnded},
			"access removed": {func(t *testing.T, s *Store, app, _ string, u *User) {
				if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil); err != nil {
					t.Fatal(err)
				}
			}, false, true, "", UpdateAccessEnded},
			"role taken away": {func(t *testing.T, s *Store, app, role string, u *User) {
				if err := s.DefaultOrg().SetAppRoleAssignment(app, role, "users", u.ID, false, nil); err != nil {
					t.Fatal(err)
				}
			}, true, false, "", ""},
			"renamed": {func(t *testing.T, s *Store, _, _ string, u *User) { rename(t, s, u, "New Name") }, true, true, "New Name", ""},
			"disabled and enabled": {func(t *testing.T, s *Store, _, _ string, u *User) {
				userStatus(t, s, u, "disabled")
				deliverAll(t, s)
				userStatus(t, s, u, "active")
			}, true, true, "", ""},
		} {
			for again, send := range map[string]func(s *Store, u *User) error{
				"retry":  func(s *Store, u *User) error { return s.RetryProvisioning("target", u.ID, nil) },
				"resync": func(s *Store, _ *User) error { _, err := s.ResyncSystem("target", nil); return err },
			} {
				t.Run(fmt.Sprintf("%s, %s, by version %v", name, again, byVersion), func(t *testing.T) {
					t.Parallel()
					kind := "suite_webhook"
					if byVersion {
						kind = "kynotes"
					}
					s, app, u := resendFixture(t, kind)
					role, err := s.CreateAppRole(app, "app.editor", "", nil)
					if err != nil {
						t.Fatal(err)
					}
					if err := s.DefaultOrg().SetAppRoleAssignment(app, role.ID, "users", u.ID, true, nil); err != nil {
						t.Fatal(err)
					}
					r := modelReceiver{byVersion: byVersion}
					r.apply(t, deliverAll(t, s)...)
					if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
						t.Fatal(err)
					}
					first := refuseOne(t, s, "user.mfa_reset")
					tc.change(t, s, app, role.ID, u)
					for range 3 {
						r.apply(t, deliverAll(t, s)...)
					}
					if err := send(s, u); err != nil {
						t.Fatal(err)
					}
					for range 3 {
						events := deliverAll(t, s)
						for _, ev := range events {
							if ev.ID == first.ID || !tc.active && !strings.Contains(ev.PayloadJSON, `"active":false`) {
								t.Fatalf("sent %+v", ev)
							}
							if ev.EventType == "user.mfa_reset" {
								checkReset(t, ev, tc.active, tc.role, cmp.Or(tc.name, u.DisplayName), tc.reason)
							}
						}
						r.apply(t, events...)
					}
					if r.resets != 1 || r.active != tc.active || tc.active && r.role != tc.role || tc.name != "" && r.name != tc.name {
						t.Fatalf("the app ends with %+v", r)
					}
					if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 0 {
						t.Fatalf("%d left", n)
					}
				})
			}
		}
	}
}

// After a restore nothing need follow such a reset, so it speaks for itself: somebody enabled
// again before the backup stays enabled.
func TestRefusedResetAfterARestoreSaysWhatIsTrueNow(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"active", "disabled"} {
		s, _, u := resendFixture(t, "kynotes")
		if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		refuseOne(t, s, "user.mfa_reset")
		for _, next := range []string{"disabled", "active", status} {
			userStatus(t, s, u, next)
			deliverAll(t, s)
		}
		rename(t, s, u, "New Name")
		deliverAll(t, s)
		if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
			t.Fatal(err)
		}
		if err := s.ResumeProvisioning("target", nil); err != nil {
			t.Fatal(err)
		}
		if err := s.ReconcileProvisioning(); err != nil {
			t.Fatal(err)
		}
		allDue(t, s)
		got := deliverAll(t, s)
		if len(got) != 1 || got[0].EventType != "user.mfa_reset" || got[0].Attempts != 0 ||
			strings.Contains(got[0].PayloadJSON, `"active":true`) != (status == "active") || !strings.Contains(got[0].PayloadJSON, "New Name") {
			t.Fatalf("%s: sent %+v", status, got)
		}
	}
}

// A deletion and a reset keep their event and version while nothing newer has one, and become new
// events once a number was given out after theirs: the evidence of a recovery reserves one.
func TestAnOvertakenEventIsSentAsANewOne(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{"user.deleted", "user.mfa_reset"} {
		for _, refused := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, refused %v", eventType, refused), func(t *testing.T) {
				t.Parallel()
				s, app, u := resendFixture(t, "kypost")
				if eventType == "user.deleted" {
					if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
						t.Fatal(err)
					}
				} else if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
					t.Fatal(err)
				}
				// Whatever happens to the event on its way, it keeps the time it was about.
				happened := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
				mustExec(t, s, `UPDATE account_sync_events SET created_at=? WHERE event_type=?`, happened, eventType)
				checkTime := func(ev AccountSyncEvent) {
					t.Helper()
					if at := eventTime(t, ev); at != happened.Unix() {
						t.Fatalf("%s says it happened at %d, want %d", ev.EventType, at, happened.Unix())
					}
				}
				later := func(ev AccountSyncEvent) {
					t.Helper()
					if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
						t.Fatal(ok, err)
					}
					next := time.Now().UTC().Add(-time.Second)
					if err := s.FinishSyncDeliveryAnswer(ev, "pending", "HTTP 503", ev.Attempts+1, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
						t.Fatal(err)
					}
				}
				var first AccountSyncEvent
				if refused {
					first = refuseOne(t, s, eventType)
				} else {
					first = claimOne(t, s)
					checkTime(first)
					later(first)
					again := claimOne(t, s)
					checkTime(again)
					if again.ID != first.ID || again.DeliveryRevision != first.DeliveryRevision || again.EventType != eventType {
						t.Fatalf("sent again as %+v, first %+v", again, first)
					}
					later(again)
				}
				number := evidenceNumber(t, s, app, u)
				if eventType == "user.mfa_reset" { // as if the update had gone out already
					mustExec(t, s, `UPDATE users SET display_name='New Name' WHERE id=?`, u.ID)
				}
				if refused {
					if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
						t.Fatal(err)
					}
				}
				got := claimOne(t, s)
				if got.EventType != eventType || got.ID == first.ID || int64(got.DeliveryRevision) <= number {
					t.Fatalf("sent %+v after number %d", got, number)
				}
				checkTime(got)
				if eventType == "user.mfa_reset" {
					checkReset(t, got, true, false, "New Name", "")
				}
			})
		}
	}
}

// An update keeps its event and version all the same: what passed it says as much.
func TestAnOvertakenUpdateStaysTheSame(t *testing.T) {
	t.Parallel()
	s, app, u := resendFixture(t, "kypost")
	rename(t, s, u, "New Name")
	first := claimOne(t, s)
	answerOne(t, s, first, 503)
	evidenceNumber(t, s, app, u)
	if again := claimOne(t, s); again.ID != first.ID || again.DeliveryRevision != first.DeliveryRevision {
		t.Fatalf("sent again as %+v, first %+v", again, first)
	}
}

// evidenceNumber is the version that recovery evidence reserves for the person.
func evidenceNumber(t *testing.T, s *Store, app string, u *User) (number int64) {
	t.Helper()
	if err := s.inTx(func(tx *sql.Tx) error {
		people, err := recoveryPeopleTx(tx, &PairedSystem{ID: "target"}, app, false, []string{u.ID}, time.Now().UTC())
		if err == nil {
			number = *people[0].Revision
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return number
}

// A resync puts a repeat behind an unanswered reset. If the reset itself goes out as a new event,
// that is the repeat, and the app is told once.
func TestAnOvertakenEventIsItsOwnRepeat(t *testing.T) {
	t.Parallel()
	s, app, u := resendFixture(t, "kypost")
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	first := unanswered(t, s)
	if _, err := s.ResyncSystem("target", nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE event_type='user.mfa_reset'`); n != 2 {
		t.Fatalf("%d resets, want the unanswered one and its repeat", n)
	}
	number := evidenceNumber(t, s, app, u)
	resets := 0
	for range 5 {
		allDue(t, s)
		for _, ev := range deliverAll(t, s) {
			if ev.EventType != "user.mfa_reset" {
				continue
			}
			if resets++; ev.ID == first.ID || int64(ev.DeliveryRevision) <= number {
				t.Errorf("sent %+v after number %d", ev, number)
			}
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 0 {
		t.Errorf("%d events still wait", n)
	}
	if resets != 1 {
		t.Errorf("%d resets sent, want 1", resets)
	}
}

// A reset that is on its way while recovery evidence is signed has a number below it. The restored
// app takes it for old and says so with a success, so the repeat still has to reach it, once.
func TestResetOnItsWayDuringTheEvidenceIsSentAgain(t *testing.T) {
	t.Parallel()
	for _, evidence := range []bool{true, false} {
		s, app, u := resendFixture(t, "kypost")
		if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		first := claimOne(t, s)
		if ok, err := s.BeginSyncDelivery(first, time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		var number int64
		want := 0
		if evidence {
			number, want = evidenceNumber(t, s, app, u), 1
		}
		if _, err := s.ResyncSystem("target", nil); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishSyncDelivery(first, "delivered", "", 1, nil); err != nil {
			t.Fatal(err)
		}
		resets := 0
		for range 4 {
			allDue(t, s)
			for _, ev := range deliverAll(t, s) {
				if int64(ev.DeliveryRevision) <= number {
					t.Errorf("sent %s %d after evidence %d", ev.EventType, ev.DeliveryRevision, number)
				}
				if ev.EventType == "user.mfa_reset" {
					resets++
				}
			}
		}
		if resets != want {
			t.Errorf("evidence signed %v: %d resets followed, want %d", evidence, resets, want)
		}
	}
}

// Resumed by an operator, a reset stays the same event for an app that applies by version: it
// refuses a known ID with another version. Any other app gets a new version, as before.
func TestResumedResetKeepsItsVersionWhereItCounts(t *testing.T) {
	t.Parallel()
	for kind, same := range map[string]bool{"kynotes": true, "suite_webhook": false} {
		s, _, u := resendFixture(t, kind)
		if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		first := unanswered(t, s)
		attemptsOver(t, s)
		if err := s.ResumeSyncDelivery("target", first.ClaimToken, false, nil); err != nil {
			t.Fatal(err)
		}
		if again := claimOne(t, s); again.ID != first.ID || (again.DeliveryRevision == first.DeliveryRevision) != same {
			t.Fatalf("%s: resumed as %+v, first %+v", kind, again, first)
		}
	}
}

// A resend carries today's roles, except where the app would refuse a known version with other
// content.
func TestResendRefreshesRolesWhereVersionsDoNotCount(t *testing.T) {
	t.Parallel()
	for kind, refreshed := range map[string]bool{"suite_webhook": true, "kynotes": false} {
		s, app, u := resendFixture(t, kind)
		role, err := s.CreateAppRole(app, "app.editor", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DefaultOrg().SetAppRoleAssignment(app, role.ID, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		ev := claimOne(t, s)
		if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok || !strings.Contains(ev.PayloadJSON, "app.editor") {
			t.Fatal(ev.PayloadJSON, ok, err)
		}
		next := time.Now().UTC().Add(-time.Second)
		if err := s.FinishSyncDeliveryAnswer(ev, "pending", "HTTP 503", 1, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `DELETE FROM app_role_user_assignments`) // as an expiry does before its pass has run
		if again := claimOne(t, s); again.ID != ev.ID || strings.Contains(again.PayloadJSON, "app.editor") == refreshed {
			t.Fatalf("%s: sent again as %+v", kind, again)
		}
	}
}

// A connector that gets nothing now keeps its attempts until it is delivered to again, and so
// does an update of a group.
func TestPausedConnectorKeepsItsAttempts(t *testing.T) {
	t.Parallel()
	for name, column := range map[string][3]string{
		"disabled": {"status", "'disabled'", "'active'"},
		"held":     {"provisioning_hold", "TRUE", "FALSE"},
	} {
		s, _, u := resendFixture(t, "kynotes")
		rename(t, s, u, "New Name")
		ev := unanswered(t, s)
		mustExec(t, s, `UPDATE paired_systems SET `+column[0]+`=`+column[1])
		attemptsOver(t, s)
		left := func() int {
			return count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts a WHERE a.token=?`, ev.ClaimToken)
		}
		due := func() int {
			return count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts a WHERE `+releasableByVersionSQL(), time.Now().UTC())
		}
		claimNone(t, s)
		if left() != 1 || due() != 0 {
			t.Fatalf("%s: %d attempts left, %d to release", name, left(), due())
		}
		mustExec(t, s, `UPDATE paired_systems SET `+column[0]+`=`+column[2])
		mustExec(t, s, `UPDATE sync_delivery_attempts SET event_type='group.updated'`)
		if claimNone(t, s); left() != 1 || due() != 0 {
			t.Fatalf("%s: a group's attempt is released", name)
		}
		mustExec(t, s, `UPDATE sync_delivery_attempts SET event_type=?`, ev.EventType)
		if n := due(); n != 1 {
			t.Fatalf("%s: %d to release", name, n)
		}
		if claimNone(t, s); left() != 0 {
			t.Fatalf("%s: the attempt stays", name)
		}
	}
}

// An unanswered update gives way only to something newer that will be sent.
func TestUnansweredUpdateStaysWhenTheNewerOneFailed(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "kynotes")
	rename(t, s, u, "New Name")
	ev := unanswered(t, s)
	rename(t, s, u, "Newest")
	mustExec(t, s, `UPDATE account_sync_events SET status='failed',refused_at=? WHERE status='pending' AND id<>?`, time.Now().UTC(), ev.ID)
	attemptsOver(t, s)
	claimNone(t, s)
	allDue(t, s)
	if again := claimOne(t, s); again.ID != ev.ID {
		t.Fatalf("sent %+v", again)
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
	if n := count(t, s, `SELECT COUNT(*) FROM alert_deliveries`); n != 1 {
		t.Fatalf("%d mails about one alert", n)
	}
	mustExec(t, s, `UPDATE paired_systems SET system_type='kynotes'`)
	if err := s.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE summary LIKE '%resumes them%'`); n != 0 {
		t.Fatal("an update that is sent again by itself is called held")
	}
}

// answerOne begins ev and records the app's HTTP answer; anything but 200 leaves it waiting or refused.
func answerOne(t *testing.T, s *Store, ev AccountSyncEvent, status int) {
	t.Helper()
	if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
		t.Fatal(ev.EventType, ok, err)
	}
	finishOne(t, s, ev, status)
}

func finishOne(t *testing.T, s *Store, ev AccountSyncEvent, status int) {
	t.Helper()
	outcome, message, next := "pending", fmt.Sprintf("HTTP %d", status), time.Now().UTC().Add(-time.Second)
	if status == 200 {
		outcome, message = "delivered", ""
	}
	if err := s.FinishSyncDeliveryAnswer(ev, outcome, message, ev.Attempts+1, &next, DeliveryAnswer{HTTPStatus: status}); err != nil {
		t.Fatal(err)
	}
}

// A reset is on its way when the person is disabled, deleted or erased, so the removal is queued
// behind it. However the attempt ends and whatever sends the reset again, the removal goes first and
// no version falls behind one already sent. Of somebody deleted, the reset carries only the ID, and
// nothing that is stored once the attempt is over says more.
func TestRemovalGoesAheadOfAResetSentAgain(t *testing.T) {
	t.Parallel()
	erase := func(t *testing.T, s *Store, org string, u *User) {
		if err := s.inTx(func(tx *sql.Tx) error {
			if err := s.offboardErasedTx(tx, org, []string{u.ID}, time.Now().UTC()); err != nil {
				return err
			}
			_, err := tx.Exec(`DELETE FROM users WHERE id=?`, u.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	removals := map[string]func(t *testing.T, s *Store, u *User){
		"disabled": func(t *testing.T, s *Store, u *User) { userStatus(t, s, u, "disabled") },
		"deleted": func(t *testing.T, s *Store, u *User) {
			if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
				t.Fatal(err)
			}
		},
		"erased":              func(t *testing.T, s *Store, u *User) { erasureOrg(t, s, "home", nil); erase(t, s, "home", u) },
		"erased, self-hosted": func(t *testing.T, s *Store, u *User) { erase(t, s, DefaultOrgID, u) },
	}
	none := func(*testing.T, *Store, string, *User) {}
	retry := func(t *testing.T, s *Store, _ string, u *User) {
		if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	resync := func(t *testing.T, s *Store, _ string, _ *User) {
		if _, err := s.ResyncSystem("target", nil); err != nil {
			t.Fatal(err)
		}
	}
	restore := func(t *testing.T, s *Store, _ string, _ *User) {
		if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
			t.Fatal(err)
		}
		if err := s.ResumeProvisioning("target", nil); err != nil {
			t.Fatal(err)
		}
		if err := s.ReconcileProvisioning(); err != nil {
			t.Fatal(err)
		}
	}
	for name, removal := range removals {
		for way, tc := range map[string]struct {
			status  int                                               // the app's answer to the reset, 0: none
			waiting bool                                              // the removal was tried before the reset is sent again
			during  func(t *testing.T, s *Store, app string, u *User) // while the reset is on its way
			again   func(t *testing.T, s *Store, app string, u *User)
		}{
			"refused, retry":           {400, true, none, retry},
			"refused, resync":          {400, true, none, resync},
			"refused, restore":         {400, true, none, restore},
			"later":                    {503, false, none, none},
			"later, overtaken":         {503, false, none, func(t *testing.T, s *Store, app string, u *User) { evidenceNumber(t, s, app, u) }},
			"later, resync during":     {503, false, resync, none},
			"refused, resync during":   {400, false, resync, none},
			"no answer":                {0, false, none, none},
			"no answer, resync during": {0, false, resync, none},
			"no answer, operator": {0, false, none, func(t *testing.T, s *Store, _ string, _ *User) {
				attemptsOver(t, s)
				if _, err := s.ResumeSyncDeliveries("target", &AuditEvent{ID: "resumed", Action: "admin.sync_deliveries_resumed", ActorID: "a", ActorUsername: "a", TargetType: "system", Outcome: "success", DetailsJSON: `{}`}); err != nil {
					t.Fatal(err)
				}
			}},
			"restored during": {0, false, none, restore},
			"left behind by an old Retry": {400, true, none, func(t *testing.T, s *Store, _ string, _ *User) {
				mustExec(t, s, `UPDATE account_sync_events SET status='pending',refused_at=NULL WHERE event_type='user.mfa_reset'`)
			}},
		} {
			for _, kind := range []string{"kypost", "suite_webhook"} {
				if kind == "suite_webhook" && way != "no answer, operator" && tc.status == 0 && !strings.HasPrefix(way, "restored") {
					continue // it holds
				}
				t.Run(name+", "+way+", "+kind, func(t *testing.T) {
					t.Parallel()
					s, app, u := resendFixture(t, kind)
					if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
						t.Fatal(err)
					}
					reset := claimOne(t, s)
					if ok, err := s.BeginSyncDelivery(reset, time.Minute); err != nil || !ok {
						t.Fatal(ok, err)
					}
					removal(t, s, u)
					tc.during(t, s, app, u)
					last := reset.DeliveryRevision
					if tc.status != 0 {
						finishOne(t, s, reset, tc.status)
					} else if err := s.MarkSyncDeliveryUncertain(reset); err != nil {
						t.Fatal(err)
					}
					if tc.waiting {
						first := claimOne(t, s)
						if !first.Removal() {
							t.Fatalf("sent %+v", first)
						}
						answerOne(t, s, first, 503)
					}
					tc.again(t, s, app, u)
					if !strings.HasPrefix(way, "no answer") {
						checkForgotten(t, s, u, name)
					}
					var sent []AccountSyncEvent
					for range 8 {
						allDue(t, s)
						for _, ev := range deliverAll(t, s) {
							if ev.DeliveryRevision <= last && !tc.waiting || len(sent) > 0 && ev.DeliveryRevision <= sent[len(sent)-1].DeliveryRevision {
								t.Errorf("version %d of %s after %d", ev.DeliveryRevision, ev.EventType, last)
							}
							sent = append(sent, ev)
						}
						checkForgotten(t, s, u, name)
					}
					if len(sent) < 2 || !sent[0].Removal() {
						t.Fatalf("sent %+v", sent)
					}
					resets := 0
					for _, ev := range sent {
						if ev.EventType == "user.mfa_reset" {
							resets++
						}
						if strings.Contains(ev.PayloadJSON, `"active":true`) {
							t.Errorf("sent %+v", ev)
						}
						// A deletion as older servers sent it names the person; an erasure never does.
						if name != "disabled" && namesUser(ev.PayloadJSON, u) != (name == "deleted" && ev.EventType == "user.deleted") {
							t.Errorf("sent of somebody deleted: %+v", ev)
						}
					}
					if resets != 1 {
						t.Errorf("%d resets sent, want 1", resets)
					}
					if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered'`); n != 0 {
						t.Errorf("%d events still wait", n)
					}
				})
			}
		}
	}
}

// A reset is on its way when the person is disabled or deleted, and the app says "later". The reset
// waits its half hour behind the removal, which is due at once.
func TestRemovalDoesNotWaitForAResetPutOff(t *testing.T) {
	t.Parallel()
	removals := map[string]func(t *testing.T, s *Store, u *User){
		"none":     func(*testing.T, *Store, *User) {},
		"disabled": func(t *testing.T, s *Store, u *User) { userStatus(t, s, u, "disabled") },
		"deleted": func(t *testing.T, s *Store, u *User) {
			if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, removal := range removals {
		for _, kind := range []string{"kypost", "suite_webhook"} {
			t.Run(name+", "+kind, func(t *testing.T) {
				t.Parallel()
				s, _, u := resendFixture(t, kind)
				if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
					t.Fatal(err)
				}
				reset := claimOne(t, s)
				if ok, err := s.BeginSyncDelivery(reset, time.Minute); err != nil || !ok {
					t.Fatal(ok, err)
				}
				removal(t, s, u)
				next := time.Now().UTC().Add(30 * time.Minute)
				if err := s.FinishSyncDeliveryAnswer(reset, "pending", "HTTP 503", 9, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
					t.Fatal(err)
				}
				if name == "none" {
					claimNone(t, s)
					return
				}
				first := claimOne(t, s)
				if !first.Removal() || first.DeliveryRevision <= reset.DeliveryRevision {
					t.Fatalf("sent %+v after version %d", first, reset.DeliveryRevision)
				}
				answerOne(t, s, first, 200)
				if again := claimOne(t, s); again.EventType != "user.mfa_reset" || again.ID == reset.ID || again.DeliveryRevision <= first.DeliveryRevision {
					t.Fatalf("sent %+v after version %d", again, first.DeliveryRevision)
				}
			})
		}
	}
}

// A connector that is disabled, or held after a restore, is sent nothing, so a removal without an
// answer keeps its attempt until the connector is sent to again.
func TestUnansweredRemovalWaitsWithItsConnector(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ stop, start string }{
		"disabled": {`status='disabled'`, `status='active'`},
		"held":     {`provisioning_hold=TRUE`, `provisioning_hold=FALSE`},
	} {
		for _, kind := range []string{"kypost", "scim"} {
			t.Run(name+", "+kind, func(t *testing.T) {
				t.Parallel()
				s, _, u := resendFixture(t, kind)
				userStatus(t, s, u, "disabled")
				removal := unanswered(t, s)
				attemptsOver(t, s)
				mustExec(t, s, `UPDATE paired_systems SET `+tc.stop+` WHERE id='target'`)
				claimNone(t, s)
				if n := count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts`); n != 1 {
					t.Fatalf("%d attempts left, want 1", n)
				}
				// The claim for another connector's work releases its own attempts only.
				tx, err := s.db.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if err := s.releaseFencesForRemovalsTx(tx, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if n := count(t, s, `SELECT COUNT(*) FROM sync_delivery_attempts`); n != 1 {
					t.Fatal("the attempt was released")
				}
				mustExec(t, s, `UPDATE paired_systems SET `+tc.start+` WHERE id='target'`)
				if again := claimOne(t, s); again.ID != removal.ID {
					t.Fatalf("sent %+v", again)
				}
			})
		}
	}
}

const resumed = -1 // no answer, and an operator resumes

func namesUser(payload string, u *User) bool {
	return strings.Contains(payload, u.Username) || strings.Contains(payload, u.Email) || strings.Contains(payload, u.DisplayName)
}

// checkForgotten checks that no stored event names a deleted person, but for a deletion still to be
// sent and an attempt under way.
func checkForgotten(t *testing.T, s *Store, u *User, removal string) {
	t.Helper()
	if removal == "disabled" {
		return
	}
	stored, err := scanStrings(s.db.Query(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND (event_type<>'user.deleted' OR status='delivered')
 AND created_at>=(SELECT MIN(created_at) FROM account_sync_events WHERE event_type='user.mfa_reset')
 AND id NOT IN (SELECT event_id FROM sync_delivery_attempts)`, u.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range stored {
		if namesUser(payload, u) {
			t.Errorf("stored: %s", payload)
		}
	}
}

// A reset that waits, refused or never sent, follows the deletion with the ID only.
func TestWaitingResetOfADeletedPersonIsForgotten(t *testing.T) {
	t.Parallel()
	for _, refused := range []bool{true, false} {
		s, _, u := resendFixture(t, "kypost")
		if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		if refused {
			refuseOne(t, s, "user.mfa_reset")
		}
		if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		checkForgotten(t, s, u, "deleted")
	}
}

// A connector that is off when the person is deleted gets no deletion. What was on its way there says
// no more than the ID either once it is sent again.
func TestResetOfADeletedPersonIsForgottenWhereNoDeletionFollows(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "kypost")
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	first := unanswered(t, s)
	mustExec(t, s, `UPDATE paired_systems SET status='disabled'`)
	if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE paired_systems SET status='active'`)
	attemptsOver(t, s)
	claimNone(t, s)
	checkForgotten(t, s, u, "deleted")
	allDue(t, s)
	if ev := claimOne(t, s); ev.EventType != "user.mfa_reset" || ev.ID == first.ID || namesUser(ev.PayloadJSON, u) || !strings.Contains(ev.PayloadJSON, `"active":false`) {
		t.Fatalf("sent %+v", ev)
	}
}

// One pass sends to receivers of both kinds: only the one that doesn't compare versions gets the roles
// of today with a repeat.
func TestOnePassRefreshesRolesPerConnector(t *testing.T) {
	t.Parallel()
	s, app, u := resendFixture(t, "kynotes")
	other := provisioningFixture(t, s, "other")
	mustExec(t, s, `UPDATE paired_systems SET system_type='suite_webhook' WHERE id='other'`)
	if err := s.DefaultOrg().SetAppAssignment(other, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{app, other} {
		role, err := s.CreateAppRole(id, "app.editor", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DefaultOrg().SetAppRoleAssignment(id, role.ID, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	claim := func() []AccountSyncEvent {
		t.Helper()
		got, err := s.ClaimDueSyncEvents(50, time.Minute)
		if err != nil || len(got) != 2 {
			t.Fatalf("claimed %+v %v", got, err)
		}
		return got
	}
	for _, ev := range claim() {
		answerOne(t, s, ev, 503)
	}
	mustExec(t, s, `DELETE FROM app_role_user_assignments`)
	for _, ev := range claim() {
		if strings.Contains(ev.PayloadJSON, "app.editor") != (ev.SystemID == "target") {
			t.Errorf("sent again: %+v", ev)
		}
	}
}

// The same for an update that was on its way: superseded, it isn't sent again, and delivered, it
// keeps no profile.
func TestUpdateOfADeletedPersonIsForgotten(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"New Name", "disabled"} {
		for _, status := range []int{200, 400, 503, 0, resumed} {
			t.Run(fmt.Sprintf("%s, %d", change, status), func(t *testing.T) {
				t.Parallel()
				s, _, u := resendFixture(t, "kypost")
				if change == "disabled" {
					userStatus(t, s, u, change)
				} else {
					rename(t, s, u, change)
					u.DisplayName = change
				}
				update := claimOne(t, s)
				if ok, err := s.BeginSyncDelivery(update, time.Minute); err != nil || !ok {
					t.Fatal(ok, err)
				}
				if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
					t.Fatal(err)
				}
				if status > 0 {
					finishOne(t, s, update, status)
				} else if err := s.MarkSyncDeliveryUncertain(update); err != nil {
					t.Fatal(err)
				}
				if status == resumed {
					attemptsOver(t, s)
					if err := s.ResumeSyncDelivery("target", update.ClaimToken, false, nil); err != nil {
						t.Fatal(err)
					}
				}
				allDue(t, s)
				if got := deliverAll(t, s); len(got) != 1 || got[0].EventType != "user.deleted" {
					t.Fatalf("sent %+v", got)
				}
				if err := s.ReconcileProvisioning(); err != nil {
					t.Fatal(err)
				}
				mustExec(t, s, `DELETE FROM account_sync_events WHERE event_type='user.created'`) // from before the deletion
				for _, payload := range func() []string {
					stored, err := scanStrings(s.db.Query(`SELECT payload_json FROM account_sync_events`))
					if err != nil {
						t.Fatal(err)
					}
					return stored
				}() {
					if namesUser(payload, u) {
						t.Errorf("stored: %s", payload)
					}
				}
			})
		}
	}
}

// A reset that waits for the person's lock ends the sign-in made meanwhile too, so its event
// says a time that isn't before that sign-in: an app keeps only what is newer.
func TestEventTimeIsReadUnderThePersonsLock(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "kynotes")
	deliverAll(t, s)
	tx, err := s.beginUserWrite(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	done := make(chan error, 1)
	go func() { done <- s.DefaultOrg().ResetUserMFA(u.ID, nil) }()
	// The event's time has whole seconds. A slow scheduler can only make this pass
	// vacuously, never fail correct code.
	time.Sleep(1100 * time.Millisecond)
	signedIn := time.Now().Unix()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	events := deliverAll(t, s)
	if len(events) != 1 || events[0].EventType != "user.mfa_reset" || eventTime(t, events[0]) < signedIn {
		t.Fatalf("a sign-in at %d, then %+v", signedIn, events)
	}
}
