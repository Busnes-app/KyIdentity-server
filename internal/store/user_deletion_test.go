package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// trustErasureClock stands for a pass a moment ago: the first one only looks at the clock.
func trustErasureClock(t *testing.T, s *Store) {
	t.Helper()
	if err := s.auditedTx(nil, func(tx *sql.Tx) error {
		return setSetting(tx, erasureClockSetting, fmt.Sprint(time.Now().Unix(), " 0"))
	}); err != nil {
		t.Fatal(err)
	}
}

// erasurePass runs one pass of the erasures that are due.
func erasurePass(t *testing.T, s *Store) int {
	t.Helper()
	trustErasureClock(t, s)
	n, err := onceUnlocked(func() (int, error) { return s.Platform().eraseDueUsers(context.Background(), true) })
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// endErasureWait lets the wait of every deleted account end, and erases them.
func endErasureWait(t *testing.T, s *Store) {
	t.Helper()
	mustExec(t, s, `UPDATE users SET erase_after=1 WHERE erase_after IS NOT NULL`)
	if n := erasurePass(t, s); n == 0 {
		t.Fatal("nothing was due")
	}
}

func deleteUser(t *testing.T, s *Store, u *User) time.Time {
	t.Helper()
	return deleteUserIn(t, s.DefaultOrg(), u)
}

func deleteUserIn(t *testing.T, o *OrgStore, u *User) time.Time {
	t.Helper()
	at, err := o.DeleteUser(u.ID, &AuditEvent{ID: uuid.NewString(), ActorID: "the-admin", Action: "admin.user_deleted", TargetID: u.ID, TargetType: "user", Outcome: "success"})
	if err != nil || at == nil {
		t.Fatal(at, err)
	}
	return *at
}

// An administrator's deletion closes the account and keeps it; giving it back returns what it
// had, and the wait's end erases it. The apps hear of an end of access, and of the erasure only
// when nobody can give the account back any more: they treat that one as final.
func TestDeletedAccountWaitsForItsErasure(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"given back", "the wait ends", "erased now", "hosted, given back", "hosted, the wait ends", "hosted, erased now"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			end, hosted := strings.CutPrefix(name, "hosted, ")
			s, cleanup := setupTestStore(t)
			defer cleanup()
			o := s.DefaultOrg()
			if hosted {
				erasureOrg(t, s, "home", nil)
				o = s.Org(OrgID{"home"})
			}
			apps := map[string]string{} // system -> what it hears at an erasure
			create := func(id string) (*User, error) {
				u := &User{ID: id, Username: "leaver", DisplayName: "Leaver", Email: "leaver@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}
				return u, o.CreateUser(u)
			}
			u, err := create(uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			for system, kind := range map[string]string{"post": "kypost", "hr": "scim", "ad": "active_directory"} {
				app := webhookSystem(t, s, system, kind)
				if hosted {
					mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) VALUES('home',?,TRUE)`, app)
				}
				if err := o.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
					t.Fatal(err)
				}
				apps[system] = "user.deleted" // it disables the account there
			}
			if hosted {
				apps["post"] = "user.erased" // a self-hosted app knows only a deletion
			}
			group := &Group{ID: uuid.NewString(), Name: "staff"}
			if err := o.CreateGroup(group, nil); err != nil {
				t.Fatal(err)
			}
			if err := o.SetGroupMembership(group.ID, u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			session, _ := erasureGrant(t, s, u.ID, "totp")
			seedLogoutClient(t, s, "app", "https://app.example/bc")
			if _, err := s.EnsureClientSession("app", session, u.ID); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			hears := func(when string, want map[string]string) {
				t.Helper()
				for system := range apps {
					w := []string(nil)
					if want != nil {
						w = []string{want[system]}
					}
					if got := eventTypes(t, s, system, u.ID); !slices.Equal(got, w) {
						t.Errorf("%s: %s hears %v, want %v", when, system, got, w)
					}
				}
			}
			closed := map[string]string{"post": "user.updated", "hr": "user.updated", "ad": "user.updated"}

			until := deleteUserIn(t, o, u)
			if left := time.Until(until); left < userErasureDelay-time.Minute || left > userErasureDelay+time.Minute {
				t.Errorf("erased in %v", left)
			}
			hears("deleted", closed)
			if n := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='post' AND user_id=? AND payload_json LIKE '%"ky_reason":"access_ended"%'`, u.ID); n != 1 {
				t.Error("the app isn't told why access ended")
			}
			if n := count(t, s, `SELECT COUNT(*) FROM sessions WHERE user_id=?`, u.ID); n != 0 {
				t.Errorf("%d sessions", n)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM logout_deliveries WHERE user_id=? AND status='queued' AND reason=?`, u.ID, LogoutAccessRevoked); n != 1 {
				t.Errorf("%d logouts", n)
			}
			if _, err := o.DeleteUser(u.ID, nil); !errors.Is(err, ErrUserDeleted) {
				t.Errorf("deleted twice: %v", err)
			}
			deliverAll(t, s)
			if err := s.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			hears("the ordinary pass", nil)
			if n := erasurePass(t, s); n != 0 {
				t.Fatalf("%d erased before the date", n)
			}
			for system := range apps {
				if err := s.RetryProvisioning(system, u.ID, nil); err != nil {
					t.Fatal(err)
				}
			}
			hears("a retry", closed)
			for system := range apps {
				resync(t, s, system)
			}
			hears("a resync", closed)
			deliverAll(t, s)

			switch end {
			case "given back":
				got, err := o.RestoreUser(u.ID, nil)
				if err != nil || got.Status != "active" || got.EraseAfter != nil || got.DeletedAt != nil {
					t.Fatalf("%+v %v", got, err)
				}
				hears("given back", map[string]string{"post": "active user.updated", "hr": "active user.updated", "ad": "active user.updated"})
				if n := count(t, s, `SELECT COUNT(*) FROM group_memberships WHERE user_id=?`, u.ID); n != 1 {
					t.Error("the group is gone")
				}
				if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id=? AND password_hash='x' AND deleted_at IS NULL AND deleted_by IS NULL AND deleted_status IS NULL`, u.ID); n != 1 {
					t.Error("the account isn't as it was")
				}
				if _, err := o.RestoreUser(u.ID, nil); !errors.Is(err, ErrUserNotDeleted) {
					t.Errorf("given back twice: %v", err)
				}
				if err := o.EraseDeletedUser(u.ID, u.Username, nil); !errors.Is(err, ErrUserNotDeleted) {
					t.Errorf("a live account erased: %v", err)
				}
				endless := erasurePass(t, s)
				if endless != 0 {
					t.Errorf("%d erased", endless)
				}
				return
			case "the wait ends":
				endErasureWait(t, s)
			case "erased now":
				for _, typed := range []string{"", " ", "leave", u.ID, u.DisplayName + "x"} {
					if err := o.EraseDeletedUser(u.ID, typed, nil); !errors.Is(err, ErrEraseConfirm) {
						t.Errorf("%q: %v", typed, err)
					}
				}
				if err := o.EraseDeletedUser(u.ID, " Leaver ", &AuditEvent{ID: uuid.NewString(), ActorID: "the-admin", Action: "account.erased", TargetID: u.ID, TargetType: "user", Outcome: "success"}); err != nil {
					t.Fatal(err)
				}
			}
			hears("erased", apps)
			if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id=?`, u.ID) + count(t, s, `SELECT COUNT(*) FROM group_memberships WHERE user_id=?`, u.ID); n != 0 {
				t.Errorf("%d rows left", n)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM erased_subjects WHERE subject=?`, u.ID); (n == 1) != hosted {
				t.Errorf("listed as erased %d times", n)
			}
			deliverAll(t, s)
			resync(t, s, "post")
			if got := eventTypes(t, s, "post", u.ID); !slices.Equal(got, []string{apps["post"]}) {
				t.Errorf("a resync after the erasure: %v", got)
			}
			by := `actor_id='the-admin'`
			if end == "the wait ends" {
				by = `actor_id='system' AND details_json LIKE '%"deletedBy":"the-admin"%'`
			}
			if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='account.erased' AND target_id=? AND `+by, u.ID); n != 1 {
				t.Errorf("%d audit rows of the erasure", n)
			}
			if _, err := o.RestoreUser(u.ID, nil); !errors.Is(err, ErrNotFound) {
				t.Errorf("given back after the erasure: %v", err)
			}
			if _, err := create(uuid.NewString()); err != nil { // the name is free again
				t.Fatal(err)
			}
		})
	}
}

// What an administrator did, or did to the account, stays in the audit log; the rest of what
// names the person goes with the account. Their own "Delete everything" keeps nothing.
func TestErasureKeepsWhatAdministratorsDid(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "own": "active", "other": "active"})
	for _, who := range []string{"kid", "own"} {
		for i, row := range []struct{ actor, action, target, details string }{
			{"home-" + who, "auth.login", "home-" + who, `{}`},
			{"home-other", "group.shared", "g", `{"members":["home-` + who + `"]}`},
			{"home-other", "group.shared", "g", `{"name":"home-` + who + `"}`}, // no person's key
			{"staff-1", "admin.user_updated", "home-" + who, `{"userId":"home-` + who + `"}`},
			{"home-" + who, "admin.group_created", "g", `{}`},
		} {
			mustExec(t, s, `INSERT INTO audit_events(id,org_id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at) VALUES(?,'home',?,'',?,?,'','','','success',?,?)`,
				fmt.Sprint(who, "-", i), row.actor, row.action, row.target, row.details, rowTime())
		}
	}
	if _, err := s.Org(OrgID{"home"}).DeleteUser("home-kid", nil); err != nil {
		t.Fatal(err)
	}
	endErasureWait(t, s)
	if _, err := erase(t, s, "home", "home-own", "totp"); err != nil {
		t.Fatal(err)
	}
	left, err := scanStrings(s.db.Query(`SELECT id FROM audit_events WHERE id LIKE 'kid-%' OR id LIKE 'own-%' ORDER BY id`))
	if want := []string{"kid-2", "kid-3", "kid-4", "own-2"}; err != nil || !slices.Equal(left, want) {
		t.Errorf("left: %v (%v), want %v", left, err, want)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id='home' AND action='account.erased' AND actor_id='system' AND target_id='home-kid' AND details_json LIKE '%"deletedAt"%'`); n != 1 {
		t.Errorf("%d rows of the erasure", n)
	}
	// Billing hears that a member left once, when they left.
	for _, who := range []string{"home-kid", "home-own"} {
		if n := count(t, s, `SELECT COUNT(*) FROM platform_events WHERE type='org.member_changed' AND payload_json LIKE '%"'||?||'"%' AND payload_json LIKE '%"removed"%'`, who); n != 1 {
			t.Errorf("%s: %d events", who, n)
		}
	}
}

// Every key that names a person is searched for.
func TestPersonKeysAreSearched(t *testing.T) {
	t.Parallel()
	for key := range personKeys {
		if !slices.ContainsFunc(personKeyPrefixes, func(p string) bool { return strings.HasPrefix(`"`+key+`"`, p) }) {
			t.Errorf("auditNaming never reads rows that name somebody under %q", key)
		}
	}
}

// The search for one person and the search for many find the same rows.
func TestAuditNamingFindsTheSameForOneAndForMany(t *testing.T) {
	t.Parallel()
	s, _ := setupTestStore(t) // the rows are of the kind earlier releases wrote, with names
	defer s.Close()
	erasureOrg(t, s, "home", nil)
	u := &User{ID: "home-1", Username: `a_b%"c&d`, Email: "One_1@example.test"}
	other := &User{ID: "home-2", Username: "axb", Email: "two@example.test"}
	want := []string{}
	for i, row := range []struct {
		details map[string]any
		named   bool
	}{
		{map[string]any{"userId": u.ID}, true},
		{map[string]any{"change": map[string]any{"username": u.Username}}, true},
		{map[string]any{"emails": []string{"x", u.Email}}, true},
		{map[string]any{"email": "one_1@example.test"}, false}, // another spelling is another person's
		{map[string]any{"username": `axb%"c&d`}, false},
		{map[string]any{"groupId": u.ID}, false},
		{map[string]any{"userId": "home-10"}, false},
	} {
		details, err := json.Marshal(row.details)
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprint("n-", i)
		mustExec(t, s, `INSERT INTO audit_events(id,org_id,action,ip_address,user_agent,outcome,details_json,created_at) VALUES(?,'home','t.named','','','success',?,?)`, id, string(details), rowTime())
		if row.named {
			want = append(want, id)
		}
	}
	for _, users := range [][]*User{{u}, {u, other}} {
		found, err := auditNaming(context.Background(), s.db, "home", users, time.Time{})
		if got := slices.Sorted(slices.Values(found[u.ID])); err != nil || !slices.Equal(got, want) {
			t.Errorf("for %d: %v (%v), want %v", len(users), got, err, want)
		}
	}
}

// A deletion of somebody who never activated their account has nothing to give back.
func TestDeletingAnInvitationErasesAtOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"new": "pending"})
	if at, err := s.Org(OrgID{"home"}).DeleteUser("home-new", nil); err != nil || at != nil {
		t.Fatal(at, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id='home-new'`); n != 0 {
		t.Error("the invitation is still there")
	}
}

// The seat is free from the deletion on, and giving the account back needs one again.
func TestDeletedAccountHoldsNoSeat(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	mustExec(t, s, `UPDATE orgs SET max_seats=2 WHERE id='home'`)
	o := s.Org(OrgID{"home"})
	next := &User{ID: "home-next", Username: "next", DisplayName: "Next", Email: "next@test.invalid", Role: "user", Status: "active"}
	if err := o.CreateUser(next); !errors.Is(err, ErrSeatLimit) {
		t.Fatalf("the org isn't full: %v", err)
	}
	if _, err := o.DeleteUser("home-kid", nil); err != nil {
		t.Fatal(err)
	}
	if err := o.CreateUser(next); err != nil {
		t.Fatalf("the seat isn't free: %v", err)
	}
	if _, err := o.RestoreUser("home-kid", nil); !errors.Is(err, ErrSeatLimit) {
		t.Fatalf("given back without a seat: %v", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id='home-kid' AND erase_after IS NOT NULL AND status='disabled'`); n != 1 {
		t.Error("the refusal changed the account")
	}
	mustExec(t, s, `UPDATE orgs SET max_seats=3 WHERE id='home'`)
	if _, err := o.RestoreUser("home-kid", nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM platform_events WHERE type='org.member_changed' AND payload_json LIKE '%"home-kid"%' AND payload_json LIKE '%"restored"%'`); n != 1 {
		t.Errorf("billing heard of it %d times", n)
	}
	// The name stays taken meanwhile, in every org.
	if _, err := o.DeleteUser("home-kid", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().CreateUser(&User{ID: "x", Username: "home-kid", DisplayName: "X", Email: "x@test.invalid", Role: "user", Status: "active"}); !isUniqueViolation(err) {
		t.Errorf("the name of a deleted account: %v", err)
	}
	if held, err := s.DefaultOrg().DeletedAccountHolds("home-kid", ""); err != nil || held {
		t.Errorf("another org is told of it: %v %v", held, err)
	}
	if held, err := o.DeletedAccountHolds("other", "home-kid@test.invalid"); err != nil || !held {
		t.Errorf("its own org isn't: %v %v", held, err)
	}
}

// Nobody can give an account of a suspended org back, so nothing is erased meanwhile, and at
// least a week is left when the org is active again. An org that is deleted takes everybody.
func TestErasureWaitsForTheOrg(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"suspended", "deletion_scheduled"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			erasureOrg(t, s, "home", map[string]string{"soon": "active", "late": "active"})
			o := s.Org(OrgID{"home"})
			for _, id := range []string{"home-soon", "home-late"} {
				if _, err := o.DeleteUser(id, nil); err != nil {
					t.Fatal(err)
				}
			}
			mustExec(t, s, `INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES('long-gone','home',1)`)
			mustExec(t, s, `UPDATE users SET erase_after=1 WHERE id='home-soon'`)
			mustExec(t, s, `UPDATE orgs SET status=?,delete_after=? WHERE id='home'`, status, time.Now().Add(time.Hour).Unix())
			if n := erasurePass(t, s); n != 0 {
				t.Fatalf("%d erased", n)
			}
			// The org may stop being active between the pass's look and its write.
			if n, err := s.Platform().eraseDueIn(context.Background(), "home", 10, true); n != 0 || err != nil {
				t.Fatalf("%d erased, %v", n, err)
			}
			if _, err := o.RestoreUser("home-soon", nil); !errors.Is(err, ErrOrgNotActive) {
				t.Errorf("given back in an org that isn't active: %v", err)
			}
			if err := o.EraseDeletedUser("home-soon", "home-soon", nil); !errors.Is(err, ErrOrgNotActive) {
				t.Errorf("erased by hand: %v", err)
			}
			mustExec(t, s, `UPDATE orgs SET status='active',delete_after=NULL WHERE id='home'`)
			if n := erasurePass(t, s); n != 0 {
				t.Fatalf("%d erased as soon as the org was back", n)
			}
			week, month := userErasureFloor.Seconds(), userErasureDelay.Seconds()
			for q, want := range map[string]float64{
				`SELECT erase_after-unixepoch() FROM users WHERE id='home-soon'`:                  week,
				`SELECT erase_after-unixepoch() FROM users WHERE id='home-late'`:                  month,
				`SELECT erase_after-unixepoch() FROM earlier_deletions WHERE subject='long-gone'`: week,
				`SELECT COUNT(*) FROM users WHERE id='home-holder' AND erase_after IS NULL`:       1,
			} {
				if got := float64(count(t, s, q)); got > want || got < want-120 && want > 1 || want == 1 && got != 1 {
					t.Errorf("%s = %v, want %v", q, got, want)
				}
			}
			mustExec(t, s, `UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id='home'`)
			if err := s.inTx(func(tx *sql.Tx) error {
				_, err := s.Platform().DeleteOrg(tx, rowTime(), testCaller, "home")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM erased_subjects WHERE org_id='home' AND subject IN ('home-holder','home-soon','home-late','long-gone')`); n != 4 {
				t.Errorf("%d of 4 people listed as erased with the org", n)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM earlier_deletions`) + count(t, s, `SELECT COUNT(*) FROM users WHERE org_id='home'`); n != 0 {
				t.Errorf("%d rows left", n)
			}
		})
	}
}

// A directory neither brings a deleted account back nor starts a deletion, and an account given
// back follows what the directory says by then.
func TestDirectoryAndADeletedAccount(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	o := s.DefaultOrg()
	status := func(id string) (st string) {
		if err := s.db.QueryRow(`SELECT status FROM users WHERE id=?`, id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	owned := func(c *SCIMConnector, name string) *User {
		u := &User{Username: name, DisplayName: name, Email: name + "@test.invalid", SourceConnectorID: c.ID, ExternalID: name, SourceActive: true}
		if err := s.CreateUpstreamUser(u, nil); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `UPDATE users SET pending=FALSE,status='active' WHERE id=?`, u.ID)
		return u
	}
	says := func(c *SCIMConnector, u *User, active bool) {
		t.Helper()
		if _, err := s.UpdateUpstreamUser(c.ID, u.ID, nil, func(u *User) error { u.SourceActive = active; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	c, err := o.CreateSCIMConnector("first", nil)
	if err != nil {
		t.Fatal(err)
	}
	u := owned(c, "one")
	says(c, u, false)
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE erase_after IS NOT NULL`); n != 0 {
		t.Error("leaving the directory started an erasure")
	}
	says(c, u, true)
	deleteUser(t, s, u)
	says(c, u, true)
	if got := status(u.ID); got != "disabled" {
		t.Errorf("the directory brought it back: %s", got)
	}
	guard := createTestUser(t, s)
	mustExec(t, s, `UPDATE users SET role='admin' WHERE id=?`, guard.ID)
	if changed, err := s.DisableUserByName(u.Username, guard.Username, disableAudit()); err != nil || changed {
		t.Errorf("the command line changed it: %v %v", changed, err)
	}
	says(c, u, false)
	if got, err := o.RestoreUser(u.ID, nil); err != nil || got.Status != "disabled" {
		t.Errorf("given back although the directory says no: %+v %v", got, err)
	}
	says(c, u, true)
	if got := status(u.ID); got != "active" {
		t.Errorf("after the directory says yes: %s", got)
	}

	// The directory goes while an account waits.
	for _, disable := range []bool{false, true} {
		c, err := o.CreateSCIMConnector(fmt.Sprint("leaves ", disable), nil)
		if err != nil {
			t.Fatal(err)
		}
		here, gone := owned(c, fmt.Sprint("here", disable)), owned(c, fmt.Sprint("gone", disable))
		says(c, gone, false)
		deleteUser(t, s, here)
		deleteUser(t, s, gone)
		if _, err := o.DeleteSCIMConnector(c.ID, disable, nil); err != nil {
			t.Fatal(err)
		}
		want := map[*User]string{here: "active", gone: "disabled"}
		if disable {
			want[here] = "disabled"
		}
		for u, w := range want {
			if got := status(u.ID); got != "disabled" {
				t.Errorf("%s: %s when its directory left", u.Username, got)
			}
			if got, err := o.RestoreUser(u.ID, nil); err != nil || got.Status != w {
				t.Errorf("%s given back: %+v %v, want %s", u.Username, got, err, w)
			}
		}
	}
}

// The names an account was deleted with stay its own until the erasure, whatever its directory
// says meanwhile: the erasure looks for them. The directory's next update after a restore counts.
func TestDirectoryRenamesNoDeletedAccount(t *testing.T) {
	t.Parallel()
	s, _ := setupTestStore(t) // the row about the old names is of the kind earlier releases wrote
	defer s.Close()
	o := s.DefaultOrg()
	c, err := o.CreateSCIMConnector("renames", nil)
	if err != nil {
		t.Fatal(err)
	}
	taken := createTestUser(t, s)
	read := func(id string) *User {
		t.Helper()
		u, err := o.GetUserByID(id)
		if err != nil || u == nil {
			t.Fatal(u, err)
		}
		return u
	}
	made := func(name string) *User {
		t.Helper()
		u := &User{Username: name, DisplayName: "Name of " + name, Email: name + "@test.invalid", SourceConnectorID: c.ID, ExternalID: name, SourceActive: true}
		if err := s.CreateUpstreamUser(u, nil); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP WHERE id=?`, u.ID)
		return u
	}
	rename := func(email string, active bool) func(*User) error {
		return func(u *User) error {
			u.NameEmail(email)
			u.Username, u.DisplayName, u.SourceActive = "new-"+u.ExternalID, "New", active
			return nil
		}
	}
	same := func(when string, u *User, active bool) {
		t.Helper()
		if got := read(u.ID); got.Username != u.Username || got.DisplayName != u.DisplayName || got.Email != u.Email || got.EmailUnsettled || got.EmailNamed != "" || got.EmailVerifiedAt == nil || got.Status != "disabled" || got.SourceActive != active {
			t.Errorf("%s: %+v", when, got)
		}
	}
	for _, active := range []bool{false, true} {
		u := made(fmt.Sprint("waits-", active))
		mustExec(t, s, `INSERT INTO audit_events(id,org_id,action,ip_address,user_agent,outcome,details_json,created_at) VALUES(?,?,'t.named','','','success',?,?)`, u.ID+"-row", DefaultOrgID, `{"username":"`+u.Username+`","email":"`+u.Email+`"}`, rowTime())
		deleteUser(t, s, u)
		for _, email := range []string{"new-" + u.Email, taken.Email} {
			audit := &AuditEvent{ID: uuid.NewString(), Action: "scim.user_updated", TargetID: u.ID, Outcome: "success", DetailsJSON: `{}`}
			if _, err := s.UpdateUpstreamUser(c.ID, u.ID, audit, rename(email, active)); err != nil {
				t.Fatal(err)
			}
			for _, kept := range []string{"usernameKept", "displayNameKept", "emailKept"} {
				if !strings.Contains(audit.DetailsJSON, `"`+kept+`":true`) {
					t.Errorf("%s missing: %s", kept, audit.DetailsJSON)
				}
			}
			same(email, u, active)
		}
		// A request that can't be applied says nothing about the email either.
		bad := errors.New("bad request")
		if _, err := s.UpdateUpstreamUser(c.ID, u.ID, nil, func(u *User) error { u.NameEmail("third@test.invalid"); return bad }); !errors.Is(err, bad) {
			t.Errorf("a bad request: %v", err)
		}
		same("a bad request", u, active)

		want := map[bool]string{false: "disabled", true: "active"}[active]
		if got, err := o.RestoreUser(u.ID, nil); err != nil || got.Status != want || got.Email != u.Email {
			t.Errorf("given back: %+v %v, want %s", got, err, want)
		}
		if got, err := s.UpdateUpstreamUser(c.ID, u.ID, nil, rename("late-"+u.Email, true)); err != nil || got.Status != "active" || got.Username != "new-"+u.ExternalID || got.DisplayName != "New" || got.Email != "late-"+u.Email {
			t.Errorf("the next update: %+v %v", got, err)
		}

		// Again, up to the end this time.
		gone := made(fmt.Sprint("goes-", active))
		mustExec(t, s, `UPDATE audit_events SET details_json=? WHERE id=?`, `{"username":"`+gone.Username+`","email":"`+gone.Email+`"}`, u.ID+"-row")
		deleteUser(t, s, gone)
		if _, err := s.UpdateUpstreamUser(c.ID, gone.ID, nil, rename("new-"+gone.Email, active)); err != nil {
			t.Fatal(err)
		}
		endErasureWait(t, s)
		if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%`+gone.Username+`%'`); n != 0 {
			t.Errorf("%d audit entries still name the erased account", n)
		}
	}
}

// People earlier releases deleted on a hosted server: their data goes after the same wait. A
// self-hosted server's apps know nothing they could still erase for them.
func TestEarlierDeletions(t *testing.T) {
	t.Parallel()
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprint("hosted ", hosted), func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			erasureOrg(t, s, "home", nil)
			o := s.DefaultOrg()
			if hosted {
				o = s.Org(OrgID{"home"})
			}
			app := webhookSystem(t, s, "post", "kypost")
			mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) VALUES('home',?,TRUE)`, app)
			people := map[string]string{}
			for _, name := range []string{"gone", "erased", "here"} {
				u := &User{ID: uuid.NewString(), Username: name, DisplayName: name, Email: name + "@test.invalid", Role: "user", Status: "active"}
				if err := o.CreateUser(u); err != nil {
					t.Fatal(err)
				}
				people[name] = u.ID
				if err := o.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
					t.Fatal(err)
				}
			}
			deliverAll(t, s)
			for _, name := range []string{"gone", "erased"} {
				if err := o.DeleteUserAtOnceForTest(people[name], nil); err != nil {
					t.Fatal(err)
				}
			}
			deliverAll(t, s)
			mustExec(t, s, `INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES(?,'home',9000,?)`, people["erased"], rowTime())
			newTestOrg(t, s, "ended", "deleted")
			mustExec(t, s, `INSERT INTO sync_resource_state(system_id,resource_id,kind,active,provisioned,revision,org_id) VALUES('post','with-the-org','user',FALSE,TRUE,1,'ended')`)
			if err := s.auditedTx(nil, fillEarlierDeletions); err != nil {
				t.Fatal(err)
			}
			want := 0
			if hosted {
				want = 1
			}
			if n := count(t, s, `SELECT COUNT(*) FROM earlier_deletions WHERE subject=? AND erase_after-unixepoch()>?`, people["gone"], int64(userErasureDelay.Seconds())-120); n != want || count(t, s, `SELECT COUNT(*) FROM earlier_deletions`) != want {
				t.Fatal("the wrong people are recorded")
			}
			if n := erasurePass(t, s); n != 0 {
				t.Fatalf("%d erased at the update", n)
			}
			mustExec(t, s, `UPDATE earlier_deletions SET erase_after=1`)
			trustErasureClock(t, s)
			if n, err := s.Platform().eraseDueUsers(context.Background(), false); n != 0 || err != nil {
				t.Fatalf("%d erased before the operator allowed it, %v", n, err)
			}
			if n, err := s.Platform().EarlierDeletions(); n != want || err != nil {
				t.Fatalf("%d still wait, %v", n, err)
			}
			if n := erasurePass(t, s); n != want || count(t, s, `SELECT COUNT(*) FROM earlier_deletions`) != 0 {
				t.Errorf("%d erased", n)
			}
			if got := eventTypes(t, s, "post", people["here"]); len(got) != 0 {
				t.Errorf("the app hears %v of somebody who is here", got)
			}
			if !hosted {
				return
			}
			if got := eventTypes(t, s, "post", people["gone"]); !slices.Equal(got, []string{"user.erased"}) {
				t.Errorf("the app hears %v", got)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='account.erased' AND target_id=? AND actor_id='system'`, people["gone"]); n != 1 {
				t.Errorf("%d audit rows", n)
			}
		})
	}
}

// A clock that jumped erases nobody for a day; a server that was off for a while only waits.
func TestErasureClock(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := int64(count(t, s, `SELECT unixepoch()`))
	const hour, day = int64(3600), int64(86400)
	for name, c := range map[string]struct {
		last, hold int64
		ok         bool
	}{
		"a pass an hour ago":       {now - hour, 0, true},
		"held until later":         {now - hour, now + hour, false},
		"held until now":           {now - hour, now - 1, true},
		"more than a day ago":      {now - day - 60, 0, false},
		"a little ahead":           {now + hour - 60, 0, true},
		"the clock went back":      {now + hour + 60, 0, false},
		"nothing recorded before":  {0, 0, false},
		"held, and jumped further": {now - 2*day, now - day, false},
	} {
		if err := s.auditedTx(nil, func(tx *sql.Tx) error { return setSetting(tx, erasureClockSetting, fmt.Sprint(c.last, " ", c.hold)) }); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Platform().erasureClock(); err != nil || ok != c.ok {
			t.Errorf("%s: %v %v, want %v", name, ok, err, c.ok)
		}
	}
	u := createTestUser(t, s)
	deleteUser(t, s, u)
	mustExec(t, s, `UPDATE users SET erase_after=1 WHERE id=?`, u.ID)
	mustExec(t, s, `DELETE FROM system_settings WHERE key=?`, erasureClockSetting)
	if n, err := s.Platform().EraseDueUsers(context.Background(), true); n != 0 || err != nil {
		t.Errorf("%d erased by a clock nobody has seen before, %v", n, err)
	}
	mustExec(t, s, `DELETE FROM system_settings WHERE key=?`, erasureClockSetting)
	for i := range 2 { // the hold it starts is kept
		if ok, err := s.Platform().erasureClock(); err != nil || ok {
			t.Errorf("first passes, %d: %v %v", i, ok, err)
		}
	}
}

// One replica runs a pass; the next hour's is another one's to take. A failed pass gives the
// turn back.
func TestErasurePassRunsOnceAnHour(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", nil)
	o := s.Org(OrgID{"home"})
	u := &User{ID: uuid.NewString(), Username: "leaver", DisplayName: "Leaver", Email: "leaver@test.invalid", Role: "user", Status: "active"}
	if err := o.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	deleteUserIn(t, o, u)
	mustExec(t, s, `UPDATE users SET erase_after=1 WHERE id=?`, u.ID)
	trustErasureClock(t, s)
	mustExec(t, s, `ALTER TABLE erased_subjects RENAME TO away`)
	if n, err := s.Platform().EraseDueUsers(context.Background(), true); err == nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
	mustExec(t, s, `ALTER TABLE away RENAME TO erased_subjects`)
	if n, err := s.Platform().EraseDueUsers(context.Background(), true); err != nil || n != 1 {
		t.Fatalf("after a failure: %d %v", n, err)
	}
	deleteUser(t, s, createTestUser(t, s))
	mustExec(t, s, `UPDATE users SET erase_after=1 WHERE erase_after IS NOT NULL`)
	if n, err := s.Platform().EraseDueUsers(context.Background(), true); err != nil || n != 0 {
		t.Fatalf("a second pass in the same hour: %d %v", n, err)
	}
}

// A restored server leaves a week before it erases anybody, and starts no wait again.
func TestRestoreLeavesTimeBeforeAnErasure(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	soon, late := createTestUser(t, s), createTestUser(t, s)
	deleteUser(t, s, soon)
	deleteUser(t, s, late)
	mustExec(t, s, `UPDATE users SET erase_after=1 WHERE id=?`, soon.ID)
	mustExec(t, s, `UPDATE users SET erase_after=unixepoch()+20*86400 WHERE id=?`, late.ID)
	mustExec(t, s, `INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES('long-gone',?,1)`, DefaultOrgID)
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if n := erasurePass(t, s); n != 0 {
		t.Fatalf("%d erased", n)
	}
	for q, days := range map[string]int{
		`SELECT erase_after-unixepoch() FROM users WHERE id='` + soon.ID + `'`:            7,
		`SELECT erase_after-unixepoch() FROM users WHERE id='` + late.ID + `'`:            20,
		`SELECT erase_after-unixepoch() FROM earlier_deletions WHERE subject='long-gone'`: 7,
	} {
		if got := count(t, s, q); got > days*86400 || got < days*86400-120 {
			t.Errorf("%s = %d, want %d days", q, got, days)
		}
	}
}

// Giving back and erasing at the same moment end in one of the two, never in between.
func TestRestoreAndErasureAtTheSameMoment(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := webhookSystem(t, s, "post", "kypost")
	for range 8 {
		u := createTestUser(t, s)
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		for len(deliverAll(t, s)) > 0 { // a deletion before this one goes first
		}
		deleteUser(t, s, u)
		deliverAll(t, s)
		mustExec(t, s, `UPDATE users SET erase_after=1 WHERE id=?`, u.ID)
		trustErasureClock(t, s)
		restored := make(chan error, 1)
		go func() {
			_, err := onceUnlocked(func() (*User, error) { return s.DefaultOrg().RestoreUser(u.ID, nil) })
			restored <- err
		}()
		if _, err := onceUnlocked(func() (int, error) { return s.Platform().eraseDueUsers(context.Background(), true) }); err != nil {
			t.Fatal(err)
		}
		err, here := <-restored, count(t, s, `SELECT COUNT(*) FROM users WHERE id=? AND status='active' AND erase_after IS NULL`, u.ID)
		gone, got := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='account.erased' AND target_id=?`, u.ID), eventTypes(t, s, "post", u.ID)
		switch {
		case err == nil && here == 1 && gone == 0 && slices.Equal(got, []string{"active user.updated"}):
		case errors.Is(err, ErrNotFound) && here == 0 && gone == 1 && slices.Equal(got, []string{"user.deleted"}):
		default:
			t.Fatalf("restore %v, account %d, erased %d, the app hears %v", err, here, gone, got)
		}
	}
}

// Nothing reopens a deleted account but giving it back, and nothing about it can be changed.
func TestDeletedAccountCannotBeChanged(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	o, u := s.DefaultOrg(), createTestUser(t, s)
	deleteUser(t, s, u)
	for name, err := range map[string]error{
		"an edit": func() error {
			_, err := o.EditUser(u.ID, nil, func(u *User) (bool, error) { u.Status = "active"; return false, nil })
			return err
		}(),
		"a two-step reset":            o.ResetUserMFA(u.ID, nil),
		"a delegation":                o.SetDelegations(u.ID, Delegations{Helpdesk: true}, nil),
		"a request to reset two-step": func() error { _, err := o.RequestMFAReset(u.ID, "staff", nil); return err }(),
		"a mailbox address": func() error {
			if _, _, err := s.SetSuiteEmailDomains([]string{"example.com"}, disableAudit()); err != nil {
				return err
			}
			_, _, err := o.SetMailboxAddress(u.ID, "leaver@example.com", true, nil)
			return err
		}(),
	} {
		if !errors.Is(err, ErrUserDeleted) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, kind := range []string{"reset", "activation"} {
		if _, err := s.db.Exec(`UPDATE users SET status='active' WHERE id=?`, u.ID); err == nil || !strings.Contains(err.Error(), msgUserDeleted) {
			t.Errorf("%s: another way in the database: %v", kind, err)
		}
	}
	refused(t, s, msgUserDeleted, `UPDATE users SET pending=TRUE WHERE id='`+u.ID+`'`)
	users, err := o.ListUsers()
	if err != nil || slices.ContainsFunc(users, func(x User) bool { return x.ID == u.ID }) {
		t.Errorf("listed among the accounts (%v)", err)
	}
	deleted, err := o.DeletedUsers()
	if err != nil || len(deleted) != 1 || deleted[0].ID != u.ID || deleted[0].Username != u.Username || deleted[0].EraseAfter.Sub(deleted[0].DeletedAt) != userErasureDelay {
		t.Errorf("%+v %v", deleted, err)
	}
}

// The last administrator can't be deleted, and one who waits for the erasure is no cover.
func TestDeletedAdministratorIsNoCover(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	admins := []*User{alertAdmin(t, s, "first"), alertAdmin(t, s, "second")}
	deleteUser(t, s, admins[0])
	if _, err := s.DefaultOrg().DeleteUser(admins[1].ID, nil); !errors.Is(err, ErrLastActiveAdmin) {
		t.Fatalf("the last administrator: %v", err)
	}
	if u, err := s.DefaultOrg().RestoreUser(admins[0].ID, nil); err != nil || u.Role != "admin" || u.Status != "active" {
		t.Fatalf("%+v %v", u, err)
	}
	deleteUser(t, s, admins[1])
}

// A thousand people deleted on one day are erased in one pass, in batches.
func TestManyErasuresOnOneDay(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	webhookSystem(t, s, "post", "kypost")
	erasureOrg(t, s, "home", nil)
	const people = erasuresPerPass + 20
	mustExec(t, s, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
 INSERT INTO users(id,username,display_name,email,password_hash,role,status,org_id,deleted_at,erase_after,deleted_status)
 SELECT 'p'||i,'p'||i,'P','p'||i||'@test.invalid','','user','disabled',?,1,i,'active' FROM n`, people, "home")
	mustExec(t, s, `INSERT INTO sync_resource_state(system_id,resource_id,kind,active,provisioned,revision,org_id) SELECT 'post',id,'user',FALSE,TRUE,1,org_id FROM users WHERE id LIKE 'p%'`)
	mustExec(t, s, `INSERT INTO audit_events(id,org_id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 SELECT 'a-'||id,org_id,'x','','group.shared','g','','','','success','{"userId":"'||id||'"}',? FROM users WHERE id LIKE 'p%'`, rowTime())
	started := time.Now()
	if n := erasurePass(t, s); n != erasuresPerPass {
		t.Fatalf("%d erased", n)
	}
	t.Logf("%d erasures in %v", erasuresPerPass, time.Since(started))
	if n := erasurePass(t, s); n != people-erasuresPerPass {
		t.Fatalf("%d erased by the next pass", n)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM users WHERE id LIKE 'p%'`:                           0,
		`SELECT COUNT(*) FROM audit_events WHERE id LIKE 'a-%'`:                   0,
		`SELECT COUNT(*) FROM audit_events WHERE action='account.erased'`:         people,
		`SELECT COUNT(DISTINCT revision) FROM erased_subjects`:                    people,
		`SELECT COUNT(*) FROM account_sync_events WHERE event_type='user.erased'`: people,
	} {
		if got := count(t, s, q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
}

// Somebody who becomes due while a pass runs waits for the next one, whose search covers them.
func TestErasureLeavesWhoTheSearchMissed(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if s.postgres {
		t.Skip("the trigger that makes them due is SQLite syntax; the pass is the same code on both")
	}
	erasureOrg(t, s, "home", nil)
	mustExec(t, s, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
 INSERT INTO users(id,username,display_name,email,password_hash,role,status,org_id,deleted_at,erase_after,deleted_status)
 SELECT 'p'||i,'p'||i,'P','p'||i||'@test.invalid','','user','disabled','home',1,CASE WHEN i=1 THEN 4000000000 ELSE i END,'active' FROM n`, erasureBatch+1)
	mustExec(t, s, `INSERT INTO audit_events(id,org_id,action,ip_address,user_agent,outcome,details_json,created_at) VALUES('late','home','group.shared','','','success','{"userId":"p1"}',?)`, rowTime().Add(-time.Hour))
	mustExec(t, s, `CREATE TRIGGER late AFTER DELETE ON users WHEN OLD.id='p2' BEGIN UPDATE users SET erase_after=1 WHERE id='p1'; END`)
	for i, want := range []int{erasureBatch, 1} {
		if n := erasurePass(t, s); n != want {
			t.Fatalf("pass %d erased %d, want %d", i, n, want)
		}
		if users, rows := count(t, s, `SELECT COUNT(*) FROM users WHERE id='p1'`), count(t, s, `SELECT COUNT(*) FROM audit_events WHERE id='late'`); users != rows {
			t.Errorf("pass %d: %d accounts and %d audit rows that name them", i, users, rows)
		}
	}
}

// Orgs erase side by side, and each erased person still gets a revision of their own: an app
// that read up to one must never miss a lower one.
func TestErasuresOfTwoOrgsAtOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const people = 12
	users := map[string][]*User{}
	for _, org := range []string{"one", "two"} {
		erasureOrg(t, s, org, nil)
		for i := range people {
			u := &User{ID: uuid.NewString(), Username: fmt.Sprint(org, i), DisplayName: "P", Email: fmt.Sprint(org, i, "@test.invalid"), Role: "user", Status: "active"}
			if err := s.Org(OrgID{org}).CreateUser(u); err != nil {
				t.Fatal(err)
			}
			deleteUserIn(t, s.Org(OrgID{org}), u)
			users[org] = append(users[org], u)
		}
	}
	errs := make(chan error, 2)
	for org, theirs := range users {
		go func() {
			var err error
			for _, u := range theirs {
				if _, err = onceUnlocked(func() (bool, error) {
					return true, s.Org(OrgID{org}).EraseDeletedUser(u.ID, u.Username, erasureAudit(u.ID, nil))
				}); err != nil {
					break
				}
			}
			errs <- err
		}()
	}
	for range users {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := count(t, s, `SELECT COUNT(DISTINCT revision) FROM erased_subjects`); n != 2*people || count(t, s, `SELECT MAX(revision) FROM erased_subjects`) != n {
		t.Errorf("%d revisions", n)
	}
}

// An account that was disabled before its deletion comes back disabled, and one without an
// email isn't erased by an empty confirmation.
func TestDeletedAccountThatWasDisabled(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	mustExec(t, s, `UPDATE users SET status='disabled',email='' WHERE id=?`, u.ID)
	deleteUser(t, s, u)
	if err := s.DefaultOrg().EraseDeletedUser(u.ID, " ", nil); !errors.Is(err, ErrEraseConfirm) {
		t.Errorf("an empty confirmation: %v", err)
	}
	if got, err := s.DefaultOrg().RestoreUser(u.ID, nil); err != nil || got.Status != "disabled" {
		t.Errorf("%+v %v", got, err)
	}
}
