package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// A change for many people leaves what the same change leaves when it is made for one after
// the other: queue rows, their order and versions, reasons, resets, logouts and grants.
func TestAListLeavesWhatOnePersonAtATimeLeaves(t *testing.T) {
	t.Parallel()
	type change func(f *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error
	revoke := func(event logoutEvent) change {
		return func(_ *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			return revokeUsersAccessTx(tx, ids, event, now)
		}
	}
	endApp := func(event logoutEvent) change {
		return func(_ *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			return endUserClientTx(tx, ids, "app", event, now)
		}
	}
	queue := func(active bool) change {
		return func(_ *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			return queueUserStatesTx(tx, "sys-app", ids, active, now)
		}
	}
	offboard := func(deleted bool) change {
		return func(_ *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			theirs, list := inListSQL(`id`, ids)
			users, err := scanUsers(tx.Query(`SELECT `+userColumns+` FROM users WHERE `+theirs, list))
			if err != nil {
				return err
			}
			return offboardUsersTx(tx, users, deleted, now)
		}
	}
	// A group whose members need two-step sign-in, with a role in the app.
	strict := map[string]func(f *bulkFixture){"joins and leaves a two-step group": func(f *bulkFixture) {
		f.administrator()
		f.ok(f.o.CreateGroup(&Group{ID: "strict", Name: "Strict"}, nil))
		f.ok(f.o.SetAppRoleAssignment(f.app, f.role, "groups", "strict", true, nil))
		mustExec(t, f.s, `UPDATE enrollment_policies SET required=TRUE WHERE group_id='strict'`)
	}}
	for name, do := range map[string]change{
		"joins and leaves a two-step group": func(f *bulkFixture, tx *sql.Tx, ids []string, _ time.Time) error {
			for _, member := range []bool{true, false} {
				if _, _, err := applyGroupMembersTx(tx, f.org.ID, "strict", ids, member, nil, "admin-session"); err != nil {
					return err
				}
			}
			return nil
		},
		"two-step rule changed": func(_ *bulkFixture, tx *sql.Tx, ids []string, _ time.Time) error {
			return invalidateUserEnrollmentTx(tx, ids...)
		},
		"app role changed": endApp(logoutAppRole),
		"active":           queue(true),
		"inactive":         queue(false),
		"roles": func(f *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			return resendRolesTx(tx, AppRecord{ID: f.app, SystemID: "sys-app"}, ids, now)
		},
		"revoked sessions":        revoke(logoutAdminRevoke),
		"organisation not active": revoke(logoutOrgNotActive),
		"changed rights":          revoke(logoutRightsChanged),
		"one app revoked":         endApp(logoutAppRevoked),
		"one app lost":            endApp(logoutAppAccessLost),
		"disabled":                offboard(false),
		"deleted":                 offboard(true),
		"erased": func(f *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			return f.s.offboardErasedTx(tx, f.org.ID, ids, now)
		},
		// Of those whose account is gone, some were erased. The second time, the deletions of the
		// first wait already.
		"gone": func(f *bulkFixture, tx *sql.Tx, ids []string, now time.Time) error {
			for i, kind := range bulkKinds {
				if i%3 == 2 || !slices.Contains(ids, f.people[kind]) {
					continue
				}
				if _, err := tx.Exec(`DELETE FROM users WHERE id=?`, f.people[kind]); err != nil {
					return err
				}
				if i%2 == 0 {
					if _, err := tx.Exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES(?,?,?,?)`, f.people[kind], f.org.ID, i+1, now); err != nil {
						return err
					}
				}
			}
			for range 2 {
				if err := queueUserStatesTx(tx, "sys-app", ids, false, now); err != nil {
					return err
				}
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := func(size int) (changed, after []string) {
				f := newBulkFixture(t, 0)
				if set := strict[name]; set != nil {
					set(f)
				}
				before := f.dump()
				tx, err := f.s.db.Begin()
				f.ok(err)
				defer tx.Rollback()
				for ids := range slices.Chunk(f.ids(), size) {
					f.ok(do(f, tx, ids, time.Now().UTC()))
				}
				f.ok(tx.Commit())
				after = f.dump()
				return differ(before, after), after
			}
			_, one := run(1)
			for _, size := range []int{5, 1000} {
				changed, list := run(size)
				if len(changed) == 0 {
					t.Fatal("the change does nothing")
				}
				if d := differ(one, list); len(d) > 0 {
					t.Errorf("%d at a time (-one by one, +list):\n%s", size, strings.Join(d, "\n"))
				}
			}
		})
	}
}

// Each action that reaches many people takes the same number of statements for any number of
// them: hosted, a statement costs a round trip, and all of them wait for the write lock.
func TestPostgresBulkActionsTakeTheSameStatementsForAnyNumber(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("counts what PostgreSQL gets")
	}
	const more = 12 // with the others within one pass of the worker (32)
	// Repairing a generic SCIM or Active Directory target still takes each person on their own:
	// it observes, links and holds the account before it queues anything. The suite's apps have
	// no such connector, so only self-hosted installs do this.
	// One of a removal's statements notes since when the person has had no access, and one of a
	// closed account's asks whether a restore put it back.
	perPerson := map[string]int{"repair a target that lost everybody": 11, "repair a target that has everybody active": 23}
	for _, a := range bulkActions() {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			count := func(plain int) int {
				f := newBulkFixture(t, plain)
				if a.before != nil {
					a.before(f)
				}
				dsn, err := PostgresURLForTest(f.s.path)
				f.ok(err)
				base, err := pgdialect.NewConnector(dsn, false)
				f.ok(err)
				counter := &statementCounter{Connector: base}
				db := f.s.db
				f.s.db = sql.OpenDB(counter)
				defer func() { _ = f.s.db.Close(); f.s.db = db }()
				a.do(f)
				return counter.n
			}
			few, many := count(0), count(more)
			t.Logf("%d statements for %d people, %d for %d", few, len(bulkKinds), many, len(bulkKinds)+more)
			if want := few + more*perPerson[a.name]; many != want {
				t.Errorf("%d statements for %d more people, want %d", many-few, more, want-few)
			}
		})
	}
}

// One person's change beside a change for everybody loses nothing: whichever comes later has
// the higher version, and the last update says what holds in the end.
func TestPostgresOnePersonChangesBesideEverybody(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("SQLite has one writer")
	}
	f := newBulkFixture(t, 8)
	person := f.people["held"]
	var wg sync.WaitGroup
	failed := make(chan error, 2)
	beside := func(steps ...func(round int) error) {
		wg.Go(func() {
			for i := range 12 {
				for _, step := range steps {
					if err := step(i); err != nil {
						failed <- err
						return
					}
				}
			}
		})
	}
	role := func(on bool) func(int) error {
		return func(int) error {
			return f.o.SetAppRoleAssignment(f.app, f.role, "groups", "team", on, bulkAudit())
		}
	}
	edit := func(status string) func(int) error {
		return func(round int) error {
			_, err := f.o.EditUser(person, nil, func(u *User) (bool, error) {
				u.Status, u.DisplayName = status, "Round "+strconv.Itoa(round)
				return status != "active", nil
			})
			return err
		}
	}
	beside(role(false), func(int) error {
		_, err := f.s.ResyncSystem("sys-app", bulkAudit())
		return err
	}, role(true))
	beside(edit("disabled"), edit("active"))
	wg.Wait()
	close(failed)
	for err := range failed {
		t.Fatal(err)
	}
	for kind, id := range f.people {
		var active, wanted bool
		var state, revision int
		var reason, payload string
		f.ok(f.s.db.QueryRow(`SELECT st.active,st.revision,st.reason,EXISTS(SELECT 1 FROM effective_app_access e WHERE e.user_id=st.resource_id AND e.app_id=?)
 FROM sync_resource_state st WHERE st.system_id='sys-app' AND st.resource_id=?`, f.app, id).Scan(&active, &state, &reason, &wanted))
		f.ok(f.s.db.QueryRow(`SELECT revision,payload_json FROM account_sync_events WHERE system_id='sys-app' AND user_id=? AND event_type IN ('user.created','user.updated') ORDER BY rowid DESC LIMIT 1`, id).Scan(&revision, &payload))
		if active != wanted || revision != state {
			t.Errorf("%s: active %v, want %v; the last update has version %d, the state %d", kind, active, wanted, revision, state)
		}
		tx, err := f.s.db.Begin()
		f.ok(err)
		u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id=?`, id))
		f.ok(err)
		want, err := scimUserPayloadTx(tx, u, active, "sys-app")
		f.ok(err)
		f.ok(tx.Rollback())
		if !active {
			want, err = withReason(want, reason)
			f.ok(err)
		}
		var a, b map[string]any
		f.ok(json.Unmarshal([]byte(payload), &a))
		f.ok(json.Unmarshal(want, &b))
		if !active { // a change of roles isn't sent for somebody inactive
			delete(a, "roles")
			delete(b, "roles")
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: the last update says\n%s, want\n%s", kind, payload, want)
		}
	}
	var doubled int
	f.ok(f.s.db.QueryRow(`SELECT COUNT(*) FROM (SELECT 1 AS one FROM account_sync_events WHERE event_type<>'user.mfa_reset' AND status<>'delivered' GROUP BY system_id,user_id,revision HAVING COUNT(*)>1) d`).Scan(&doubled))
	if doubled > 0 {
		t.Errorf("%d versions were given twice", doubled)
	}
}

// People erased together are numbered in the order of their IDs, without a gap. A list that names
// somebody twice counts once, and one for the queue is refused.
func TestErasedPeopleAreNumberedInOrder(t *testing.T) {
	t.Parallel()
	f := newBulkFixture(t, 4)
	mustExec(t, f.s, `INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES('earlier',?,41,?)`, f.org.ID, time.Now().UTC())
	ids := f.ids()
	tx, err := f.s.db.Begin()
	f.ok(err)
	defer tx.Rollback()
	state := desiredState{systemID: "sys-app", resourceID: ids[0], kind: "user", payload: scimInactivePayload(ids[0])}
	if err := queueDesiredStatesTx(tx, []desiredState{state, {systemID: "sys-app", resourceID: ids[1], kind: "user", payload: scimInactivePayload(ids[1])}, state}, time.Now().UTC()); err == nil {
		t.Error("two states for one person were queued")
	}
	backwards := slices.Clone(ids)
	slices.Reverse(backwards)
	f.ok(f.s.offboardErasedTx(tx, f.org.ID, backwards, time.Now().UTC()))
	f.ok(f.s.tombstoneTx(tx, f.org.ID, []string{"twice", ids[0], "twice"}, time.Now().UTC()))
	got, err := scanStrings(tx.Query(`SELECT revision||' '||subject FROM erased_subjects ORDER BY revision`))
	f.ok(err)
	want := []string{"41 earlier"}
	for i, id := range append(ids, "twice") {
		want = append(want, fmt.Sprint(42+i, " ", id))
	}
	if !slices.Equal(got, want) {
		t.Errorf("erased %s, want %s", f.plain(strings.Join(got, ", ")), f.plain(strings.Join(want, ", ")))
	}
}

// More people than one batch each get their own update and version, whatever order they come in.
func TestUpdatesPastOneBatch(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("scim") // a signed webhook hears of people without an account that they are gone
	n := 2*desiredStateBatch + 1
	states := make([]desiredState, 0, 2*n)
	for i := range n {
		for _, system := range []string{"sys-other", "sys-app"} {
			id := fmt.Sprintf("gone-%05d", n-i)
			states = append(states, desiredState{systemID: system, resourceID: id, kind: "user", payload: scimInactivePayload(id)})
		}
	}
	for round := 1; round <= 2; round++ {
		tx, err := f.s.db.Begin()
		f.ok(err)
		f.ok(queueDesiredStatesTx(tx, states, time.Now().UTC()))
		f.ok(tx.Commit())
		var events, own, wrong int
		f.ok(f.s.db.QueryRow(`SELECT COUNT(*),COUNT(DISTINCT system_id||user_id),COALESCE(SUM(CASE WHEN revision<>? OR event_type<>'user.updated' OR payload_json NOT LIKE '%'||user_id||'%' THEN 1 ELSE 0 END),0)
 FROM account_sync_events WHERE user_id LIKE 'gone-%'`, round).Scan(&events, &own, &wrong))
		if events != 2*n || own != 2*n || wrong != 0 {
			t.Fatalf("round %d: %d updates for %d, %d of them wrong, want %d", round, events, own, wrong, 2*n)
		}
	}
}

// One list may hold people of several organisations, and each update names its own one's. Resets
// that wait behind the removal keep their order.
func TestUpdatesOfSeveralOrganisations(t *testing.T) {
	t.Parallel()
	f := newBulkFixture(t, 0)
	people := []string{f.people["two resets"], f.people["held"], f.member.ID}
	for range 4 {
		people = append(people, testOrgUser(t, f.s.DefaultOrg(), "user").ID)
	}
	tx, err := f.s.db.Begin()
	f.ok(err)
	f.ok(queueUserStatesTx(tx, "sys-app", people, false, time.Now().UTC()))
	f.ok(tx.Commit())
	for _, id := range people {
		var own int
		f.ok(f.s.db.QueryRow(`SELECT COUNT(*) FROM users u JOIN sync_resource_state st ON st.resource_id=u.id AND st.org_id=u.org_id JOIN account_sync_events e ON e.user_id=u.id AND e.org_id=u.org_id AND e.system_id=st.system_id AND e.revision=st.revision
 WHERE u.id=? AND st.system_id='sys-app' AND e.event_type='user.updated' AND e.status='pending'`, id).Scan(&own))
		if own != 1 {
			t.Errorf("%s: %d updates with the person's organisation, want 1", f.plain(id), own)
		}
	}
	queue, err := scanStrings(f.s.db.Query(`SELECT event_type||' '||attempts||' '||COALESCE(last_http_status,0) FROM account_sync_events WHERE user_id=? AND system_id='sys-app' AND status='pending' ORDER BY rowid`, people[0]))
	f.ok(err)
	if want := []string{"user.updated 0 0", "user.mfa_reset 0 0", "user.mfa_reset 3 500"}; !slices.Equal(queue, want) {
		t.Errorf("queue %q, want %q", queue, want)
	}
}

// A group that no attempt ever sent is forgotten, but one whose first attempt is under way may
// exist downstream, so its deletion is sent.
func TestGroupOnItsWayIsDeleted(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	now := time.Now().UTC()
	var states []desiredState
	for _, id := range []string{"never", "underway"} {
		f.ok(f.o.CreateGroup(&Group{ID: id, Name: id}, nil))
		mustExec(t, f.s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,'sys-app',?,'group',TRUE,FALSE,1)`, f.org.ID, id)
		states = append(states, desiredState{systemID: "sys-app", resourceID: id, kind: "group", payload: []byte(`{}`)})
	}
	mustExec(t, f.s, `INSERT INTO sync_delivery_attempts(org_id,system_id,user_id,token,event_id,event_type,started_at,recover_after) VALUES(?,'sys-app','underway','token','event','group.updated',?,?)`, f.org.ID, now, now.Add(time.Hour))
	tx, err := f.s.db.Begin()
	f.ok(err)
	f.ok(queueDesiredStatesTx(tx, states, now))
	f.ok(tx.Commit())
	got, err := scanStrings(f.s.db.Query(`SELECT st.resource_id||' '||COALESCE(e.event_type,'') FROM sync_resource_state st LEFT JOIN account_sync_events e ON e.system_id=st.system_id AND e.user_id=st.resource_id WHERE st.kind='group' ORDER BY 1`))
	f.ok(err)
	if want := []string{"underway group.deleted"}; !slices.Equal(got, want) {
		t.Errorf("groups %q, want %q", got, want)
	}
}

// Only whoever a list changes is affected: a member who stays one keeps their logins, and roles
// aren't sent for somebody whose access has gone.
func TestAListLeavesTheUnchangedAlone(t *testing.T) {
	t.Parallel()
	f := newBulkFixture(t, 0)
	member, joins, lost := f.people["held"], f.people["no role"], f.people["mapped only"]
	mustExec(t, f.s, `DELETE FROM account_sync_events`)
	in := func(do func(tx *sql.Tx) error) {
		t.Helper()
		tx, err := f.s.db.Begin()
		f.ok(err)
		f.ok(do(tx))
		f.ok(tx.Commit())
	}
	queued := func(want ...string) {
		t.Helper()
		got, err := scanStrings(f.s.db.Query(`SELECT user_id FROM account_sync_events WHERE system_id='sys-app' AND status='pending' ORDER BY user_id`))
		f.ok(err)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("updates for %s, want %s", f.plain(strings.Join(got, " ")), f.plain(strings.Join(want, " ")))
		}
	}
	in(func(tx *sql.Tx) error {
		_, _, err := applyGroupMembersTx(tx, f.org.ID, "team", []string{member, joins}, true, nil, "")
		return err
	})
	queued(joins)
	logins := func(id string) int {
		return count(t, f.s, `SELECT COUNT(*) FROM oidc_client_sessions WHERE client_id='app' AND user_id=?`, id)
	}
	if logins(member) != 2 || logins(joins) != 0 { // the member's browser and workstation
		t.Errorf("logins left: %d of the member, %d of the new one", logins(member), logins(joins))
	}
	mustExec(t, f.s, `DELETE FROM account_sync_events`)
	mustExec(t, f.s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,'sys-app',?,'user',TRUE,TRUE,1)`, f.org.ID, lost)
	mustExec(t, f.s, `UPDATE users SET ends_at=1700000000 WHERE id=?`, lost)
	in(func(tx *sql.Tx) error {
		return resendRolesTx(tx, AppRecord{ID: f.app, SystemID: "sys-app"}, []string{member, lost}, time.Now().UTC())
	})
	queued(member)
}

// Once its directory is gone, an account past its end date stays disabled, and one that is still
// pending keeps its link only if nobody had shut it out.
func TestDisconnectKeepsAccountsShut(t *testing.T) {
	t.Parallel()
	f := newBulkFixture(t, 2)
	source := f.directory("ended", "held", "plain 0", "plain 1")
	mustExec(t, f.s, `UPDATE users SET pending=TRUE,status='disabled' WHERE id IN (?,?)`, f.people["plain 0"], f.people["plain 1"])
	mustExec(t, f.s, `UPDATE users SET locally_disabled=TRUE WHERE id=?`, f.people["plain 0"])
	_, err := f.o.DeleteSCIMConnector(source, false, nil)
	f.ok(err)
	for kind, want := range map[string]string{"ended": "disabled", "held": "active"} {
		var status string
		f.ok(f.s.db.QueryRow(`SELECT status FROM users WHERE id=? AND source_connector_id IS NULL`, f.people[kind]).Scan(&status))
		if status != want {
			t.Errorf("%s: %s, want %s", kind, status, want)
		}
	}
	for kind, want := range map[string]int{"plain 0": 0, "plain 1": 1} {
		if n := count(t, f.s, `SELECT COUNT(*) FROM account_tokens WHERE user_id=? AND expires_at>?`, f.people[kind], time.Now().UTC()); n != want {
			t.Errorf("%s: %d live links, want %d", kind, n, want)
		}
	}
}

// The target's own ID for somebody proves it holds them, even if no update was ever confirmed.
func TestDisablingRecordsWhomATargetHolds(t *testing.T) {
	t.Parallel()
	f := newBulkFixture(t, 2)
	mapped, ghost := f.people["plain 0"], f.people["plain 1"]
	mustExec(t, f.s, `DELETE FROM account_sync_events`)
	mustExec(t, f.s, `DELETE FROM scim_user_links WHERE local_id IN (?,?)`, mapped, ghost)
	mustExec(t, f.s, `UPDATE sync_resource_state SET provisioned=FALSE WHERE resource_id IN (?,?)`, mapped, ghost)
	mustExec(t, f.s, `INSERT INTO scim_user_links(org_id,system_id,local_id,remote_id,kind) VALUES(?,'sys-app',?,'theirs','user')`, f.org.ID, mapped)
	tx, err := f.s.db.Begin()
	f.ok(err)
	theirs, list := inListSQL(`id`, []string{mapped, ghost})
	users, err := scanUsers(tx.Query(`SELECT `+userColumns+` FROM users WHERE `+theirs, list))
	f.ok(err)
	f.ok(offboardUsersTx(tx, users, false, time.Now().UTC()))
	f.ok(tx.Commit())
	for id, want := range map[string]int{mapped: 1, ghost: 0} {
		if n := count(t, f.s, `SELECT COUNT(*) FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=? AND provisioned AND NOT active`, id); n != want {
			t.Errorf("%s: %d held, want %d", f.plain(id), n, want)
		}
	}
}

// Disconnecting with "disable" sends each removal once, already with its cause.
func TestDisconnectNamesTheCauseAtOnce(t *testing.T) {
	t.Parallel()
	f := newBulkFixture(t, 1)
	source := f.directory("plain 0")
	state := func() (revision int, reason string) {
		f.ok(f.s.db.QueryRow(`SELECT revision,reason FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.people["plain 0"]).Scan(&revision, &reason))
		return revision, reason
	}
	before, _ := state()
	mustExec(t, f.s, `UPDATE users SET updated_at=? WHERE id=?`, time.Now().UTC().Add(-time.Hour), f.people["plain 0"])
	_, err := f.o.DeleteSCIMConnector(source, true, nil)
	f.ok(err)
	var payload string
	var changed time.Time
	f.ok(f.s.db.QueryRow(`SELECT e.payload_json,u.updated_at FROM account_sync_events e JOIN users u ON u.id=e.user_id WHERE e.system_id='sys-app' AND e.user_id=? AND e.status='pending'`, f.people["plain 0"]).Scan(&payload, &changed))
	var body struct {
		Meta struct{ LastModified time.Time }
	}
	f.ok(json.Unmarshal([]byte(payload), &body))
	if !body.Meta.LastModified.Equal(changed) {
		t.Errorf("the update is from %v, the account from %v", body.Meta.LastModified, changed)
	}
	if revision, reason := state(); revision != before+1 || reason != UpdateAccessEnded {
		t.Errorf("number %d and cause %q, want %d and %q", revision, reason, before+1, UpdateAccessEnded)
	}
}
