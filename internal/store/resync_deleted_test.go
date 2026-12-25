package store

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// webhookSystem pairs a suite app and returns its app record.
func webhookSystem(t *testing.T, s *Store, id, kind string) (app string) {
	t.Helper()
	if err := s.CreatePairedSystem(&PairedSystem{ID: id, Name: id, SystemType: kind, CallbackURL: "https://app.example/sync", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE system_id=?`, id).Scan(&app); err != nil {
		t.Fatal(err)
	}
	return app
}

func resync(t *testing.T, s *Store, system string) {
	t.Helper()
	if _, err := s.ResyncSystem(system, nil); err != nil {
		t.Fatal(err)
	}
}

func eventTypes(t *testing.T, s *Store, system, user string) (types []string) {
	t.Helper()
	for _, q := range pendingFor(t, s, system, user) {
		if q.Active {
			types = append(types, "active "+q.Type)
			continue
		}
		types = append(types, q.Type)
	}
	return types
}

// An app gives a username back only at a deletion, so a resync, a retry and the ordinary pass
// say "deleted" of somebody whose account is gone, once, and of nobody else: an app may delete
// their files for it. Connectors that only ever disable keep getting the inactive update.
func TestOnlySomebodyWithoutAnAccountIsSentAsDeleted(t *testing.T) {
	t.Parallel()
	for kind, gone := range map[string]string{"suite_webhook": "user.deleted", "kypost": "user.deleted", "scim": "user.updated", "active_directory": "user.updated"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := webhookSystem(t, s, "target", kind)
			people := map[string]*User{}
			for _, name := range []string{"kept", "disabled", "ended", "unassigned", "invited", "deleted"} {
				people[name] = createTestUser(t, s)
				if err := s.DefaultOrg().SetAppAssignment(app, "users", people[name].ID, true, nil); err != nil {
					t.Fatal(err)
				}
			}
			deliverAll(t, s)
			people["disabled"].Status = "disabled"
			if err := s.UpdateUserWithSyncEvents(people["disabled"], true, nil); err != nil {
				t.Fatal(err)
			}
			mustExec(t, s, `UPDATE users SET ends_at=1 WHERE id=?`, people["ended"].ID)
			mustExec(t, s, `UPDATE users SET status='disabled',pending=TRUE WHERE id=?`, people["invited"].ID)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", people["unassigned"].ID, false, nil); err != nil {
				t.Fatal(err)
			}
			if err := s.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			if err := s.DefaultOrg().DeleteUserWithSyncEvents(people["deleted"].ID, nil); err != nil {
				t.Fatal(err)
			}
			first := deliverAll(t, s)
			var before int
			for _, ev := range first {
				if ev.UserID == people["deleted"].ID {
					before = ev.DeliveryRevision
				}
			}
			check := func(when string) {
				t.Helper()
				for name, u := range people {
					want := []string{"user.updated"}
					switch name {
					case "kept":
						want = []string{"active user.updated"}
					case "deleted":
						want = []string{gone}
					}
					if got := eventTypes(t, s, "target", u.ID); !slices.Equal(got, want) {
						t.Errorf("%s, %s: %v, want %v", when, name, got, want)
					}
				}
			}
			resync(t, s, "target")
			check("a resync")
			resync(t, s, "target")
			check("a second resync")
			for _, u := range people {
				if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
					t.Fatal(err)
				}
			}
			check("a retry")
			if err := s.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			check("the ordinary pass")
			// Newer than the deletion the app applied before, or a restored app would ignore it.
			for _, ev := range deliverAll(t, s) {
				if ev.UserID == people["deleted"].ID && ev.DeliveryRevision <= before {
					t.Errorf("sent again with version %d, the first had %d", ev.DeliveryRevision, before)
				}
			}
			if n := count(t, s, `SELECT COUNT(*) FROM sync_resource_state WHERE resource_id=? AND NOT active AND offboarded_at IS NOT NULL`, people["deleted"].ID); n != 1 {
				t.Error("the deletion is not acknowledged")
			}
			// Everybody loses the app with its link; nobody loses their account.
			mustExec(t, s, `DELETE FROM app_user_assignments WHERE app_id=?`, app)
			resync(t, s, "target")
			if got := eventTypes(t, s, "target", people["kept"].ID); !slices.Equal(got, []string{"user.updated"}) {
				t.Errorf("after the app's link changed: %v", got)
			}
		})
	}
}

// A deletion that waits already is not doubled, one that the app refused keeps its refusal, and
// one that is being sent gets one repeat behind it.
func TestResyncDoesNotDoubleAWaitingDeletion(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"waiting", "refused", "under way", "under way, retried"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := webhookSystem(t, s, "target", "suite_webhook")
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			if err := s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			want := []string{"user.deleted"}
			switch state {
			case "refused":
				refuseOne(t, s, "user.deleted")
			case "under way", "under way, retried":
				if ok, err := s.BeginSyncDelivery(claimOne(t, s), time.Minute); err != nil || !ok {
					t.Fatal(ok, err)
				}
				want = append(want, "user.deleted")
			}
			for range 3 {
				if state != "under way, retried" {
					resync(t, s, "target")
				} else if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
					t.Fatal(err)
				}
			}
			if got := eventTypes(t, s, "target", u.ID); !slices.Equal(got, want) {
				t.Fatalf("%v, want %v", got, want)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE refused_at IS NOT NULL`); (n == 1) != (state == "refused") {
				t.Errorf("%d refusals on record", n)
			}
		})
	}
}

// Who used Delete everything, or left with a deleted organisation, goes out as erased again,
// under their own organisation; a member somebody deleted as deleted. While an organisation
// is only scheduled for deletion, its members are not gone.
func TestResyncKeepsErasuresAndTheirOrg(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	mustExec(t, s, `INSERT INTO system_settings(key,value,updated_at) VALUES('tenancy_mode','multi',CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value='multi'`)
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "left": "active", "off": "disabled"})
	erasureOrg(t, s, "solo", nil)
	erasureOrg(t, s, "later", map[string]string{"kid": "active"})
	post := webhookSystem(t, s, "post", "kypost")
	webhookSystem(t, s, "scim", "scim")
	if err := EnableOrgAppForTest(s, OrgID{"later"}, post, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := s.Org(OrgID{"later"}).SetAppAssignment(post, "users", "later-kid", true, nil); err != nil {
		t.Fatal(err)
	}
	if got := deliverAll(t, s); len(got) != 1 || got[0].UserID != "later-kid" {
		t.Fatal("the member's account", got)
	}
	if _, err := erase(t, s, "home", "home-kid", "totp"); err != nil {
		t.Fatal(err)
	}
	if out, err := erase(t, s, "solo", "solo-holder", "totp"); err != nil || !out.Deleted {
		t.Fatal(out, err)
	}
	if out, err := erase(t, s, "later", "later-holder", "totp"); err != nil || out.Deleted {
		t.Fatal(out, err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if err := s.Org(OrgID{"home"}).DeleteUserWithSyncEvents("home-left", nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	for range 2 {
		resync(t, s, "post")
		resync(t, s, "scim")
	}
	for _, c := range []struct{ system, user, want string }{
		{"post", "home-kid", "user.erased"}, {"post", "home-left", "user.deleted"},
		{"post", "solo-holder", "user.erased"}, {"post", "later-kid", "active user.updated"},
		{"scim", "home-kid", "user.updated"}, {"scim", "home-left", "user.updated"},
	} {
		if got := eventTypes(t, s, c.system, c.user); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s, %s: %v, want %s", c.system, c.user, got, c.want)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status='pending' AND user_id NOT LIKE org_id || '-%'`); n != 0 {
		t.Errorf("%d events under another organisation", n)
	}
}

// A KyIdentity restored from an older backup doesn't know who was created after it. The apps
// do, so a resync must not name them: that would delete a living person's files.
func TestResyncAfterAnOlderBackupNamesNobodyItDoesNotKnow(t *testing.T) {
	t.Parallel()
	SkipOnPostgres(t, "restores a SQLite copy; the queries are the same")
	dir := t.TempDir()
	live, err := NewTest(filepath.Join(dir, "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	app := webhookSystem(t, live, "target", "suite_webhook")
	assigned := func(s *Store) *User {
		t.Helper()
		u := createTestUser(t, s)
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		return u
	}
	deletedBefore, deletedSince := assigned(live), assigned(live)
	deliverAll(t, live)
	if err := live.DefaultOrg().DeleteUserWithSyncEvents(deletedBefore.ID, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, live)
	copied := filepath.Join(dir, "backup.db")
	if err := live.SnapshotTo(copied); err != nil {
		t.Fatal(err)
	}
	since := assigned(live)
	if err := live.DefaultOrg().DeleteUserWithSyncEvents(deletedSince.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got := deliverAll(t, live); !slices.ContainsFunc(got, func(ev AccountSyncEvent) bool { return ev.UserID == since.ID }) {
		t.Fatal("the app doesn't know the new person")
	}

	restored, err := NewTest(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err := restored.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if err := restored.ResumeProvisioning("target", nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		resync(t, restored, "target")
		if err := restored.ReconcileProvisioning(); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		u    *User
		want []string
	}{
		{"created after the backup", since, nil},
		{"deleted after the backup", deletedSince, []string{"active user.updated"}},
		{"deleted before the backup", deletedBefore, []string{"user.deleted"}},
	} {
		if got := eventTypes(t, restored, "target", c.u.ID); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// After a restore KyPost takes nothing at or below the number in the signed evidence, whatever
// it says. So what a resync sends of somebody deleted has to be above it: also when it goes out
// much later, when the clock went back, and when an earlier deletion was waiting or on its way.
func TestResyncOfADeletionGoesAboveTheEvidence(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{"user.deleted", "user.erased"} {
		for _, before := range []string{"delivered", "never sent", "to be sent again", "refused", "under way, then taken", "under way, then unanswered"} {
			for _, clockBack := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, clock back %v", eventType, before, clockBack), func(t *testing.T) {
					t.Parallel()
					s, cleanup := setupTestStore(t)
					defer cleanup()
					mustExec(t, s, `INSERT INTO system_settings(key,value,updated_at) VALUES('tenancy_mode','multi',CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value='multi'`)
					erasureOrg(t, s, "home", map[string]string{"kid": "active"})
					app := webhookSystem(t, s, "target", "kypost")
					if err := EnableOrgAppForTest(s, OrgID{"home"}, app, "{}"); err != nil {
						t.Fatal(err)
					}
					if err := s.Org(OrgID{"home"}).SetAppAssignment(app, "users", "home-kid", true, nil); err != nil {
						t.Fatal(err)
					}
					deliverAll(t, s)
					if clockBack {
						mustExec(t, s, `UPDATE sync_resource_state SET delivery_revision=?`, time.Now().Add(time.Hour).UnixMilli())
					}
					if eventType == "user.erased" {
						if _, err := erase(t, s, "home", "home-kid", "totp"); err != nil {
							t.Fatal(err)
						}
					} else if err := s.Org(OrgID{"home"}).DeleteUserWithSyncEvents("home-kid", nil); err != nil {
						t.Fatal(err)
					}
					var first AccountSyncEvent
					switch before {
					case "delivered":
						if got := deliverAll(t, s); len(got) != 1 || got[0].EventType != eventType {
							t.Fatal(got)
						}
					case "refused":
						refuseOne(t, s, eventType)
					case "to be sent again":
						first = claimOne(t, s)
						if ok, err := s.BeginSyncDelivery(first, time.Minute); err != nil || !ok {
							t.Fatal(ok, err)
						}
						next := time.Now().UTC().Add(time.Hour)
						if err := s.FinishSyncDeliveryAnswer(first, "pending", "HTTP 503", 1, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
							t.Fatal(err)
						}
					case "under way, then taken", "under way, then unanswered":
						first = claimOne(t, s)
						if ok, err := s.BeginSyncDelivery(first, time.Minute); err != nil || !ok {
							t.Fatal(ok, err)
						}
					}
					evidenceNumber(t, s, app, &User{ID: "home-kid"})
					number := evidenceNumber(t, s, app, &User{ID: "home-kid"})
					resync(t, s, "target")
					switch before {
					case "under way, then taken": // the app only says it is past that number
						if err := s.FinishSyncDelivery(first, "delivered", "", 1, nil); err != nil {
							t.Fatal(err)
						}
					case "under way, then unanswered":
						if err := s.MarkSyncDeliveryUncertain(first); err != nil {
							t.Fatal(err)
						}
					}
					sent := 0
					for range 4 {
						allDue(t, s)
						for _, ev := range deliverAll(t, s) {
							if sent++; ev.UserID != "home-kid" || ev.EventType != eventType || int64(ev.DeliveryRevision) <= number {
								t.Errorf("sent %s %d after evidence %d", ev.EventType, ev.DeliveryRevision, number)
							}
						}
					}
					if sent != 1 {
						t.Errorf("sent %d times, want once", sent)
					}
				})
			}
		}
	}
}

// An app that is restored while a deletion is on its way answers it, but forgets it again. So the
// deletion goes out once more; it changes nothing twice. A second reset would, so it doesn't.
func TestARepeatOfADeletionIsSentAfterTheFirstAnswer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		eventType string
		sent      int
	}{{"user.deleted", 1}, {"user.mfa_reset", 0}} {
		t.Run(c.eventType, func(t *testing.T) {
			t.Parallel()
			s, _, u := resendFixture(t, "suite_webhook")
			change := s.DefaultOrg().DeleteUserWithSyncEvents
			if c.eventType == "user.mfa_reset" {
				change = s.DefaultOrg().ResetUserMFA
			}
			if err := change(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			first := claimOne(t, s)
			if ok, err := s.BeginSyncDelivery(first, time.Minute); err != nil || !ok || first.EventType != c.eventType {
				t.Fatal(first.EventType, ok, err)
			}
			resync(t, s, "target")
			if err := s.FinishSyncDelivery(first, "delivered", "", 1, nil); err != nil {
				t.Fatal(err)
			}
			sent := 0
			for range 3 {
				allDue(t, s)
				for _, ev := range deliverAll(t, s) {
					if ev.EventType != c.eventType {
						continue
					}
					if sent++; ev.ID == first.ID || ev.DeliveryRevision <= first.DeliveryRevision {
						t.Errorf("sent %s with version %d after %d", ev.ID, ev.DeliveryRevision, first.DeliveryRevision)
					}
				}
			}
			if sent != c.sent {
				t.Errorf("sent again %d times, want %d", sent, c.sent)
			}
		})
	}
}

// A connector of a type nobody knows never hears of an erasure or, by a resync, of a deletion: it
// may become generic SCIM later, which only ever disables.
func TestAnUnknownConnectorTypeHearsNoErasure(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	mustExec(t, s, `INSERT INTO system_settings(key,value,updated_at) VALUES('tenancy_mode','multi',CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value='multi'`)
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	webhookSystem(t, s, "old", "custom")
	webhookSystem(t, s, "post", "kypost")
	if _, err := erase(t, s, "home", "home-kid", "totp"); err != nil {
		t.Fatal(err)
	}
	for system, want := range map[string]string{"old": "user.deleted", "post": "user.erased"} {
		if got := eventTypes(t, s, system, "home-kid"); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v, want %s", system, got, want)
		}
	}
	mustExec(t, s, `DELETE FROM account_sync_events`)
	resync(t, s, "old")
	if got := eventTypes(t, s, "old", "home-kid"); !slices.Equal(got, []string{"user.updated"}) {
		t.Errorf("resync: %v", got)
	}
}

// Retry makes a deletion that waits for its next attempt due at once. One whose attempt is under
// way stays as it is.
func TestRetryTakesAWaitingDeletion(t *testing.T) {
	t.Parallel()
	for _, underWay := range []bool{false, true} {
		s, _, u := resendFixture(t, "suite_webhook")
		if err := s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil); err != nil {
			t.Fatal(err)
		}
		first := claimOne(t, s)
		if ok, err := s.BeginSyncDelivery(first, time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if !underWay {
			next := time.Now().UTC().Add(30 * time.Minute)
			if err := s.FinishSyncDeliveryAnswer(first, "pending", "HTTP 503", 7, &next, DeliveryAnswer{HTTPStatus: 503}); err != nil {
				t.Fatal(err)
			}
			mustExec(t, s, `UPDATE account_sync_events SET refused_at=updated_at WHERE id='`+first.ID+`'`)
			claimNone(t, s)
		}
		if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
			t.Fatal(err)
		}
		if underWay {
			if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events e JOIN sync_delivery_attempts a ON a.event_id=e.id WHERE e.claim_token<>'' AND e.id='`+first.ID+`'`); n != 1 {
				t.Error("Retry took the attempt that is under way")
			}
			continue
		}
		if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status='pending' AND (attempts<>0 OR refused_at IS NOT NULL OR last_error<>'')`); n != 0 {
			t.Error("the attempts or the refusal are still counted")
		}
		if again := claimOne(t, s); again.EventType != "user.deleted" || again.DeliveryRevision <= first.DeliveryRevision {
			t.Errorf("sent %+v", again)
		}
	}
}

// Retry on the failed reset of somebody deleted since queues the deletion too: the app may have
// lost it.
func TestRetryOfAResetTellsTheDeletionToo(t *testing.T) {
	t.Parallel()
	s, _, u := resendFixture(t, "suite_webhook")
	if err := s.DefaultOrg().ResetUserMFA(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	refuseOne(t, s, "user.mfa_reset")
	if err := s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	mustExec(t, s, `UPDATE account_sync_events SET status='failed' WHERE event_type='user.mfa_reset'`)
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE event_type='user.mfa_reset' AND status='failed'`); n != 1 {
		t.Fatalf("%d failed resets", n)
	}
	if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE event_type='user.deleted' AND status='pending'`); n != 1 {
		t.Errorf("%d deletions wait, want 1", n)
	}
}

// A resync says how many people it names as what, and touches no other connector.
func TestResyncCountsPeopleAndKeepsToItsConnector(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	webhook, scim, other := webhookSystem(t, s, "webhook", "kynotes"), webhookSystem(t, s, "scim", "scim"), webhookSystem(t, s, "other", "kypost")
	var users []*User
	for range 4 {
		u := createTestUser(t, s)
		users = append(users, u)
		for _, app := range []string{webhook, scim, other} {
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	deliverAll(t, s)
	userStatus(t, s, users[1], "disabled")
	for _, u := range users[2:] {
		if err := s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, s, `INSERT INTO erased_subjects(subject,org_id,revision,erased_at) SELECT '`+users[3].ID+`',id,1,CURRENT_TIMESTAMP FROM orgs LIMIT 1`)
	deliverAll(t, s)
	mustExec(t, s, `UPDATE sync_resource_state SET active=FALSE WHERE resource_id='`+users[0].ID+`'`) // a change no pass has seen yet
	for system, want := range map[string]ResyncCounts{"webhook": {1, 1, 1, 1}, "scim": {1, 3, 0, 0}} {
		if got, err := s.ResyncSystem(system, nil); err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", system, got, err, want)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='other' AND status='pending'`); n != 0 {
		t.Errorf("%d events of another connector", n)
	}
}
