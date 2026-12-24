package store

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// orderFixture queues events for apps "one" and "two" by hand, in the order given.
type orderFixture struct {
	*testing.T
	s   *Store
	n   int
	org string // of what is queued next
}

func newOrderFixture(t *testing.T) *orderFixture {
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	for _, id := range []string{"one", "two"} {
		webhookSystem(t, s, id, "suite_webhook")
	}
	mustExec(t, s, `DELETE FROM account_sync_events`)
	return &orderFixture{T: t, s: s, org: DefaultOrgID}
}

func (f *orderFixture) queue(system, user, eventType string, active bool) (id string) {
	f.Helper()
	f.n++
	id = fmt.Sprintf("%s-%s-%d", user, eventType, f.n)
	now := time.Now().UTC()
	mustExec(f.T, f.s, `INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,attempts,status,created_at,updated_at,revision) VALUES(?,?,?,?,?,?,0,'pending',?,?,1)`,
		f.org, id, user, system, eventType, fmt.Sprintf(`{"active":%t}`, active), now, now)
	return id
}

func (f *orderFixture) claim() (users []string, events []AccountSyncEvent) {
	f.Helper()
	events, err := f.s.ClaimDueSyncEvents(50, time.Minute)
	if err != nil {
		f.Fatal(err)
	}
	for _, ev := range events {
		users = append(users, ev.UserID)
	}
	return users, events
}

func (f *orderFixture) want(when string, users ...string) []AccountSyncEvent {
	f.Helper()
	got, events := f.claim()
	if !slices.Equal(got, users) {
		f.Fatalf("%s: claimed %v, want %v", when, got, users)
	}
	return events
}

func (f *orderFixture) begin(ev AccountSyncEvent) {
	f.Helper()
	if ok, err := f.s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
		f.Fatal("begin", ok, err)
	}
}

func (f *orderFixture) finish(ev AccountSyncEvent, status string) {
	f.Helper()
	var next *time.Time
	if status == "pending" {
		at := time.Now().UTC().Add(time.Hour)
		next = &at
	}
	if err := f.s.FinishSyncDelivery(ev, status, "", ev.Attempts+1, next); err != nil {
		f.Fatal(err)
	}
}

// What takes access away goes first. An update queued after a removal waits until that removal was
// tried once, at the same app and in the same organisation only.
func TestUpdatesWaitForEarlierRemovals(t *testing.T) {
	t.Parallel()
	for _, removal := range []string{"user.deleted", "user.erased", "user.updated"} {
		for _, answer := range []string{"delivered", "pending", "failed"} {
			t.Run(removal+" "+answer, func(t *testing.T) {
				t.Parallel()
				f := newOrderFixture(t)
				f.queue("one", "early", "user.created", true)
				f.queue("one", "gone", removal, false)
				f.queue("one", "new", "user.created", true)
				f.queue("one", "changed", "user.updated", true)
				f.queue("one", "group", "group.updated", true)
				f.queue("one", "reset", "user.mfa_reset", false)
				f.queue("one", "left", "user.deleted", false)
				f.queue("two", "elsewhere", "user.created", true)
				org, err := CreateOrgForTest(f.s, "customer")
				if err != nil {
					t.Fatal(err)
				}
				f.org = org.String()
				f.queue("one", "customer", "user.created", true)
				first := f.want("first", "early", "gone", "reset", "left", "elsewhere", "customer")
				f.want("while the removals are claimed")
				f.begin(first[1])
				f.begin(first[3])
				f.finish(first[3], "delivered")
				mustExec(t, f.s, `UPDATE account_sync_events SET lease_until=NULL WHERE user_id='gone'`)
				f.want("while a removal is under way")
				f.finish(first[1], answer)
				f.want("after the answer", "new", "changed", "group")
			})
		}
	}
}

// A removal that can't be sent yet, because something else of its own person is under way or
// queued before it, holds nobody else.
func TestAHeldRemovalHoldsNobodyElse(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]func(f *orderFixture){
		"under way": func(f *orderFixture) { f.begin(f.want("the change", "gone")[0]) },
		"queued before": func(f *orderFixture) {
			mustExec(f.T, f.s, `UPDATE account_sync_events SET next_attempt_at=? WHERE user_id='gone'`, time.Now().UTC().Add(time.Hour))
		},
		"without its event": func(f *orderFixture) { // an attempt kept for an administrator
			f.begin(f.want("the change", "gone")[0])
			mustExec(f.T, f.s, `DELETE FROM account_sync_events`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOrderFixture(t)
			f.queue("one", "gone", "user.updated", true)
			before(f)
			f.queue("one", "gone", "user.deleted", false)
			f.queue("one", "new", "user.created", true)
			f.want("then", "new")
		})
	}
}

// After the first answer a removal's next tries hold nobody, except while one is under way.
func TestARetriedRemovalHoldsOthersOnlyMeanwhile(t *testing.T) {
	t.Parallel()
	f := newOrderFixture(t)
	due := func(user string, attempts int, next any) {
		t.Helper()
		mustExec(t, f.s, `UPDATE account_sync_events SET attempts=?,next_attempt_at=? WHERE user_id=?`, attempts, next, user)
	}
	f.queue("one", "tried", "user.deleted", false)
	due("tried", 1, nil)
	f.queue("one", "first", "user.created", true)
	got := f.want("a second try is due", "tried", "first")
	f.queue("one", "second", "user.created", true)
	f.want("the second try is claimed")
	f.begin(got[0])
	f.want("the second try is under way")
	f.finish(got[0], "pending")
	f.want("after it", "second")
	f.queue("one", "later", "user.deleted", false)
	due("later", 0, time.Now().UTC().Add(time.Hour))
	f.queue("one", "third", "user.created", true)
	f.want("a removal that isn't due", "third")
}

// Only an undelivered removal at the same app and in the same organisation may free a name.
func TestWhoseRemovalMayFreeAName(t *testing.T) {
	t.Parallel()
	f := newOrderFixture(t)
	org, err := CreateOrgForTest(f.s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	check := func(when string, want bool) {
		t.Helper()
		if got, err := f.s.NameMayBeFreed(AccountSyncEvent{OrgID: DefaultOrgID, SystemID: "one", UserID: "new"}); err != nil || got != want {
			t.Errorf("%s: %v, %v", when, got, err)
		}
	}
	f.queue("one", "changed", "user.updated", true)
	f.queue("one", "group", "group.deleted", false)
	f.queue("two", "gone", "user.deleted", false)
	f.org = org.String()
	f.queue("one", "gone", "user.deleted", false)
	check("removals elsewhere", false)
	f.org = DefaultOrgID
	id := f.queue("one", "left", "user.deleted", false)
	for status, want := range map[string]bool{"pending": true, "failed": true, "delivered": false} {
		mustExec(t, f.s, `UPDATE account_sync_events SET status=? WHERE id=?`, status, id)
		check(status, want)
	}
}

// The queue goes oldest first anyway, so many removals, of a deleted group for example, hold somebody
// new for one round more at most, also when the app refuses them all for now.
func TestManyRemovalsHoldNewPeopleOneRoundMore(t *testing.T) {
	t.Parallel()
	for _, answer := range []string{"delivered", "pending"} {
		t.Run(answer, func(t *testing.T) {
			t.Parallel()
			f := newOrderFixture(t)
			const removals = 60 // one full claim and a part of the next
			for i := range removals {
				f.queue("one", fmt.Sprintf("gone%d", i), "user.updated", false)
			}
			f.queue("one", "new", "user.created", true)
			for _, want := range []int{50, removals - 50} {
				users, events := f.claim()
				if len(users) != want || slices.Contains(users, "new") {
					t.Fatalf("claimed %v, want %d removals", users, want)
				}
				for _, ev := range events {
					f.begin(ev)
					f.finish(ev, answer)
				}
			}
			f.want("the round after", "new")
		})
	}
}

// Whether a removal waits is read once per claim, so a claim among many stays quick.
func TestClaimAmongManyRemovalsIsQuick(t *testing.T) {
	f := newOrderFixture(t)
	const n = 5000
	now := time.Now().UTC()
	mustExec(t, f.s, `WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<?)
 INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,attempts,status,created_at,updated_at,revision)
 SELECT ?,'e'||n,'u'||n,'one',CASE WHEN n<=? THEN 'user.deleted' ELSE 'user.created' END,CASE WHEN n<=? THEN '{"active":false}' ELSE '{"active":true}' END,0,'pending',?,?,1 FROM c`, 2*n, DefaultOrgID, n, n, now, now)
	start := time.Now()
	users, _ := f.claim()
	took := time.Since(start)
	if len(users) != 50 || !slices.Equal(users[:2], []string{"u1", "u2"}) {
		t.Fatalf("claimed %d, first %v", len(users), users[:min(2, len(users))])
	}
	t.Logf("%d updates behind %d removals: %v", n, n, took)
	if took > 10*time.Second {
		t.Errorf("a claim took %v", took)
	}
}
