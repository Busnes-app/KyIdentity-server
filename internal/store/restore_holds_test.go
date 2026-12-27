package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

type holdsFixture struct {
	*testing.T
	s          *Store
	generation string
}

func newHoldsFixture(t *testing.T) *holdsFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	return &holdsFixture{T: t, s: s}
}

func (f *holdsFixture) org(set string) string {
	f.Helper()
	org, err := CreateOrgForTest(f.s, customerKind)
	if err != nil {
		f.Fatal(err)
	}
	if set != "" {
		set += ","
	}
	mustExec(f.T, f.s, `UPDATE orgs SET `+set+`storage_bytes=1073741824 WHERE id=?`, org.id)
	return org.id
}

// hold restores the store with the organisations it has.
func (f *holdsFixture) hold(at time.Time) {
	f.Helper()
	if _, err := f.s.ApplyRestoredState(at, nil); err != nil {
		f.Fatal(err)
	}
	var err error
	if f.generation, err = f.s.Platform().OrgRestoreGeneration(); err != nil || f.generation == "" {
		f.Fatal(f.generation, err)
	}
}

func (f *holdsFixture) read(org string) *PlatformOrg {
	f.Helper()
	o, err := f.s.Platform().PlatformOrg(org)
	if err != nil {
		f.Fatal(err)
	}
	return o
}

func (f *holdsFixture) settle(org string, r RestoreSettlement) (*PlatformOrg, error) {
	f.Helper()
	if r.RestoreGeneration == "" {
		r.RestoreGeneration = f.generation
	}
	if r.OrgRevision == 0 {
		r.OrgRevision = f.read(org).OrgRevision
	}
	return f.s.Platform().SettleRestore(OrgID{id: org}, r, &AuditEvent{ID: uuid.NewString(), ActorID: "staff"})
}

func (f *holdsFixture) refused(org string, r RestoreSettlement, want error) {
	f.Helper()
	before := *f.read(org)
	_, err := f.settle(org, r)
	var stale *StaleRevisionError
	if want == nil && !errors.As(err, &stale) || want != nil && !errors.Is(err, want) {
		f.Fatalf("%+v: %v, want %v", r, err, want)
	}
	after := f.read(org)
	if after.OrgRevision != before.OrgRevision || after.Revision != before.Revision || after.RestoreHold != before.RestoreHold || after.Status != before.Status {
		f.Fatalf("%+v changed %+v to %+v", r, before, after)
	}
}

func (f *holdsFixture) want(o *PlatformOrg, status, reason string) {
	f.Helper()
	if o.Status != status || o.StatusReason != reason || o.RestoreHold != "" {
		f.Fatalf("%s/%s, hold %q; want %s/%s without one", o.Status, o.StatusReason, o.RestoreHold, status, reason)
	}
}

// Every organisation that isn't deleted is held, whatever billing had made of it, and each
// becomes what staff decide.
func TestSettleRestore(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	far := time.Now().Add(60 * 24 * time.Hour).Unix()
	open, closed, unpaid, abuse, due, late := f.org(""), f.org(""), f.org(`status='suspended',status_reason='payment'`), f.org(`status='suspended',status_reason='abuse'`),
		f.org(`status='deletion_scheduled',delete_after=1700000000,hosted_expiry_at=1700000000`), f.org(`status='deletion_scheduled'`)
	operator := f.org(`status='suspended',status_reason='operator'`)
	mustExec(t, f.s, `UPDATE orgs SET delete_after=? WHERE id=?`, far, late)
	f.hold(time.Now())
	for _, org := range []string{open, closed, unpaid, abuse, operator, due, late} {
		if o := f.read(org); o.RestoreHold != f.generation || o.Status == "active" {
			t.Fatalf("%+v", o)
		}
	}
	if o := f.read(unpaid); o.StatusReason != "payment" {
		t.Fatal("the hold replaced billing's own reason", o.StatusReason)
	}
	holds, err := f.s.Platform().RestoreHolds()
	if err != nil || holds.Held != 7 || len(holds.Orgs) != 7 || holds.RestoreGeneration != f.generation {
		t.Fatal(holds, err)
	}

	f.refused(open, RestoreSettlement{RestoreGeneration: "older", Status: "active"}, ErrRestoreReconciliation)
	f.refused(open, RestoreSettlement{OrgRevision: f.read(open).OrgRevision - 1, Status: "active"}, nil)
	f.refused(open, RestoreSettlement{Status: "deletion_scheduled"}, ErrOrgState)
	f.refused(abuse, RestoreSettlement{Status: "active"}, ErrOrgState)
	f.refused(due, RestoreSettlement{Status: "suspended", StatusReason: "abuse"}, ErrOrgState)
	for _, r := range []RestoreSettlement{{Status: "suspended"}, {Status: "suspended", StatusReason: "restore_reconciliation"}, {Status: "active", StatusReason: "payment"},
		{Status: "deletion_scheduled", StatusReason: "payment"}, {Status: "deleted"}, {}} {
		var input InputError
		if _, err := f.settle(open, r); !errors.As(err, &input) {
			t.Fatalf("%+v: %v", r, err)
		}
	}

	before := f.read(open)
	yes := RestoreSettlement{OrgRevision: before.OrgRevision, Status: "active"}
	o, err := f.settle(open, yes)
	if err != nil {
		t.Fatal(err)
	}
	f.want(o, "active", "")
	if o.Revision != before.Revision {
		t.Fatal("billing's number changed", o.Revision)
	}
	// Staff press twice: the same answer, and nothing is written.
	again, err := f.settle(open, yes)
	if err != nil || again.OrgRevision != o.OrgRevision || again.Status != "active" {
		t.Fatal(again, err)
	}
	for _, r := range []RestoreSettlement{{Status: "suspended", StatusReason: "payment"}, {Status: "active", RestoreGeneration: "older"}} {
		f.refused(open, r, ErrOrgState)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND actor_id='staff' AND action='platform.resumed'`, open); n != 1 {
		t.Fatal("audit rows", n)
	}

	if o, err = f.settle(closed, RestoreSettlement{Status: "suspended", StatusReason: "payment"}); err != nil {
		t.Fatal(err)
	}
	f.want(o, "suspended", "payment")
	if o, err = f.settle(unpaid, RestoreSettlement{Status: "suspended", StatusReason: "operator"}); err != nil {
		t.Fatal(err)
	}
	f.want(o, "suspended", "operator")
	// A payment suspension never replaces one for abuse, and the repeat knows that.
	for range 2 {
		if o, err = f.settle(abuse, RestoreSettlement{Status: "suspended", StatusReason: "payment"}); err != nil {
			t.Fatal(err)
		}
		f.want(o, "suspended", "abuse")
	}
	// Nor one an operator closed: that would open its export.
	if o, err = f.settle(operator, RestoreSettlement{Status: "suspended", StatusReason: "payment"}); err != nil {
		t.Fatal(err)
	}
	f.want(o, "suspended", "operator")

	// A date that has passed leaves seven days from the call; a later one stays.
	soon := time.Now().Add(restoreHoldGrace - time.Minute).Unix()
	if o, err = f.settle(due, RestoreSettlement{Status: "deletion_scheduled"}); err != nil {
		t.Fatal(err)
	}
	f.want(o, "deletion_scheduled", "")
	if *o.DeleteAfter < soon || *o.DeleteAfter > soon+120 || count(t, f.s, `SELECT COUNT(*) FROM orgs WHERE id=? AND hosted_expiry_at=delete_after`, due) != 1 {
		t.Fatal(*o.DeleteAfter, soon)
	}
	if o, err = f.settle(late, RestoreSettlement{Status: "deletion_scheduled"}); err != nil || *o.DeleteAfter != far {
		t.Fatal(o, err)
	}
	// Billing hears of each opening and closing, and nothing of a deletion it knows.
	for org, want := range map[string]string{open: "org.resumed", closed: "org.suspended", unpaid: "org.suspended", abuse: "org.suspended", due: "", late: ""} {
		if n := count(t, f.s, `SELECT COUNT(*) FROM platform_events WHERE org_id=? AND type<>'org.restore_reconciliation_required' AND type<>?`, org, want); n != 0 {
			t.Fatal(want, "and other events", n)
		}
		if n := count(t, f.s, `SELECT COUNT(*) FROM platform_events WHERE org_id=? AND type=?`, org, want); (n == 1) != (want != "") {
			t.Fatal(want, n)
		}
	}
	if holds, err = f.s.Platform().RestoreHolds(); err != nil || holds.Held != 0 || len(holds.Orgs) != 0 {
		t.Fatal(holds, err)
	}

	// A second restore holds all of them again, for itself.
	first := f.generation
	f.hold(time.Now().Add(time.Second))
	f.refused(open, RestoreSettlement{RestoreGeneration: first, Status: "active"}, ErrRestoreReconciliation)
	if o = f.read(due); o.RestoreHold != f.generation || o.Status != "deletion_scheduled" {
		t.Fatalf("%+v", o)
	}
}

// Staff open what only the restore closes, and what billing had closed in the backup: billing
// may have opened it since and doesn't say so twice. Nothing else opens.
func TestStaffOpenWhatBillingHadClosed(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	far := time.Now().Add(60 * 24 * time.Hour).Unix()
	cases := map[string]bool{
		``: true, `status='suspended',status_reason='payment'`: true,
		`status='deletion_scheduled',delete_after=1700000000,hosted_expiry_at=1700000000`:       true,
		fmt.Sprintf(`status='deletion_scheduled',status_reason='payment',delete_after=%d`, far): true,
		fmt.Sprintf(`status='deletion_scheduled',status_reason='abuse',delete_after=%d`, far):   false,
		`status='suspended',status_reason='abuse'`:                                              false,
		`status='suspended',status_reason='operator'`:                                           false,
	}
	orgs := map[string]string{}
	for set := range cases {
		orgs[set] = f.org(set)
	}
	f.hold(time.Now())
	for set, opens := range cases {
		org := orgs[set]
		facts, err := f.s.Platform().HeldFacts(OrgID{id: org})
		if err != nil || facts.CanOpen != opens {
			t.Fatal(set, facts, err)
		}
		if !opens {
			f.refused(org, RestoreSettlement{Status: "active"}, ErrOrgState)
			continue
		}
		o, err := f.settle(org, RestoreSettlement{Status: "active"})
		if err != nil {
			t.Fatal(set, err)
		}
		f.want(o, "active", "")
		if o.DeleteAfter != nil || count(t, f.s, `SELECT COUNT(*) FROM orgs WHERE id=? AND hosted_expiry_at IS NOT NULL`, org) != 0 {
			t.Fatal(set, "still due for deletion")
		}
		if n := count(t, f.s, `SELECT COUNT(*) FROM platform_events WHERE org_id=? AND type='org.resumed'`, org); n != 1 {
			t.Fatal(set, "events", n)
		}
	}
}

// Two decisions at once: the first one counts, the other changes nothing.
func TestSettleRestoreTwoAtOnce(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	org := f.org("")
	f.hold(time.Now())
	errs := make(chan error)
	revision := f.read(org).OrgRevision
	for _, r := range []RestoreSettlement{{Status: "active"}, {Status: "suspended", StatusReason: "payment"}} {
		r.OrgRevision = revision
		go func() { _, err := f.settle(org, r); errs <- err }()
	}
	a, b := <-errs, <-errs
	if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrOrgState) {
		t.Fatal(a, b)
	}
}

// An organisation whose account holder had confirmed its deletion can only go on being
// deleted, with the new date.
func TestSettleRestoreOfAnErasedOrg(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	mustExec(t, f.s, `UPDATE users SET status='active',pending=FALSE WHERE id=?`, f.holder.ID)
	if _, err := erase(t, f.s, f.org.ID, f.holder.ID, "totp"); err != nil {
		t.Fatal(err)
	}
	f.ok(f.s.SetSetting(TenancySetting, "multi"))
	h := &holdsFixture{T: t, s: f.s}
	h.hold(time.Now())
	// The date can't be moved while the hold stands, and the sweeps leave the organisation alone.
	if _, err := f.s.db.Exec(`UPDATE orgs SET delete_after=delete_after+1 WHERE id=?`, f.org.ID); err == nil {
		t.Fatal("a confirmed deletion got another date")
	}
	mustExec(t, f.s, `UPDATE orgs SET restore_hold='',delete_after=delete_after+86400 WHERE id=?`, f.org.ID)
	mustExec(t, f.s, `UPDATE orgs SET restore_hold=? WHERE id=?`, h.generation, f.org.ID)
	h.refused(f.org.ID, RestoreSettlement{Status: "active"}, ErrOrgState)
	h.refused(f.org.ID, RestoreSettlement{Status: "suspended", StatusReason: "operator"}, ErrOrgState)
	o, err := h.settle(f.org.ID, RestoreSettlement{Status: "deletion_scheduled"})
	f.ok(err)
	h.want(o, "deletion_scheduled", "")
}

// Nothing in a held organisation comes due: no deletion, no mail about one, no end of an
// account, a membership or an assignment. The apps hear that the organisation is closed and
// nothing that makes them delete. What passed meanwhile counts from the end of the hold.
func TestNothingComesDueWhileHeld(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("kydrive")
	tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id IN ('app','other')`)
	ended, grouped := testOrgUser(t, f.o, "user"), testOrgUser(t, f.o, "user")
	soon := time.Now().Add(time.Hour).Unix()
	var appID string
	f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='app'`).Scan(&appID))
	for _, u := range []*User{f.member, ended} {
		mustExec(t, f.s, `INSERT INTO app_user_assignments(app_id,user_id,expires_at) VALUES(?,?,?)`, appID, u.ID, soon)
	}
	mustExec(t, f.s, `INSERT INTO directory_groups(id,org_id,name,description,created_at,updated_at) VALUES('g-held',?,'Held','',?,?)`, f.org.ID, time.Now().UTC(), time.Now().UTC())
	mustExec(t, f.s, `INSERT INTO group_memberships(group_id,user_id,org_id,expires_at) VALUES('g-held',?,?,?)`, grouped.ID, f.org.ID, soon)
	mustExec(t, f.s, `INSERT INTO app_group_assignments(app_id,group_id) VALUES(?,'g-held')`, appID)
	mustExec(t, f.s, `UPDATE users SET ends_at=? WHERE id=?`, soon, ended.ID)
	f.runExpiries()
	f.ok(f.s.SetSetting(TenancySetting, "multi"))
	h := &holdsFixture{T: t, s: f.s}
	h.hold(time.Now())
	mustExec(t, f.s, `UPDATE paired_systems SET provisioning_hold=FALSE`)

	// Two hours later every date has passed.
	mustExec(t, f.s, `UPDATE app_user_assignments SET expires_at=1`)
	mustExec(t, f.s, `UPDATE group_memberships SET expires_at=1`)
	mustExec(t, f.s, `UPDATE users SET ends_at=1 WHERE id=?`, ended.ID)
	f.runExpiries()
	f.runExpiries()
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM app_user_assignments`:                                                                    2,
		`SELECT COUNT(*) FROM group_memberships`:                                                                       1,
		`SELECT COUNT(*) FROM users WHERE ends_at=1 AND status='active'`:                                               1,
		`SELECT COUNT(*) FROM sync_resource_state WHERE kind='user' AND NOT active AND reason='org_not_active'`:        3,
		`SELECT COUNT(*) FROM sync_resource_state WHERE system_id='sys-app' AND kind='user' AND reason='access_ended'`: 0,
		`SELECT COUNT(*) FROM logout_deliveries WHERE client_id='app' AND reason IN ('','access_revoked')`:             0,
		`SELECT COUNT(*) FROM account_sync_events WHERE event_type IN ('user.deleted','user.erased')`:                  0,
	} {
		if n := count(t, f.s, q); n != want {
			t.Fatalf("%s: %d, want %d", q, n, want)
		}
	}

	o, err := h.settle(f.org.ID, RestoreSettlement{Status: "active"})
	f.ok(err)
	h.want(o, "active", "")
	f.runExpiries()
	week := time.Now().Add(restoreHoldGrace - time.Minute).Unix()
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM app_user_assignments WHERE expires_at>?`:                   2,
		`SELECT COUNT(*) FROM group_memberships WHERE expires_at>?`:                      1,
		`SELECT COUNT(*) FROM users WHERE ends_at>? AND status='active'`:                 1,
		`SELECT COUNT(*) FROM sync_resource_state WHERE kind='user' AND active AND ?<>0`: 3,
	} {
		if n := count(t, f.s, q, week); n != want {
			t.Fatalf("%s: %d, want %d", q, n, want)
		}
	}
}

func TestHeldErasureWaits(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	mustExec(t, f.s, `UPDATE users SET status='active',pending=FALSE WHERE id=?`, f.holder.ID)
	if _, err := erase(t, f.s, f.org.ID, f.holder.ID, "totp"); err != nil {
		t.Fatal(err)
	}
	f.ok(f.s.SetSetting(TenancySetting, "multi"))
	h := &holdsFixture{T: t, s: f.s}
	h.hold(time.Now())
	mails := func(at time.Time) int {
		n, err := f.s.Platform().SendEraseNotices(context.Background(), at, func(EraseNotice) error { return nil })
		f.ok(err)
		return n
	}
	if n := mails(time.Now()); n != 0 {
		t.Fatal("a held organisation's members were mailed", n)
	}
	// Its date passes, which only a test without the trigger can bring about.
	drop := `DROP TRIGGER orgs_erasure_held`
	if f.s.postgres {
		drop += ` ON orgs`
	}
	mustExec(t, f.s, drop)
	mustExec(t, f.s, `UPDATE orgs SET delete_after=? WHERE id=?`, time.Now().Add(-time.Hour).Unix(), f.org.ID)
	if n, err := f.s.Platform().FinishDueErasures(); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := f.s.Platform().EndDueExports(); err != nil || n != 0 {
		t.Fatal("the apps were told about a held organisation's date", n, err)
	}
	if _, err := h.settle(f.org.ID, RestoreSettlement{Status: "deletion_scheduled"}); err != nil {
		t.Fatal(err)
	}
	if n, err := f.s.Platform().FinishDueErasures(); err != nil || n != 0 {
		t.Fatal("deleted in the moment the hold ended", n, err)
	}
	// The date may be a new one, so everybody who can export hears it: not the holder, who asked.
	if n := mails(time.Now()); n != 1 {
		t.Fatal("notices after the hold", n)
	}
}

// The database itself keeps a held organisation closed.
func TestAHeldOrgIsNeverActive(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	org := f.org("")
	f.hold(time.Now())
	if _, err := f.s.db.Exec(`UPDATE orgs SET status='active',status_reason='' WHERE id=?`, org); err == nil {
		t.Fatal("a held organisation became active")
	}
}

// The last successful sign-in of anybody in the organisation, and of nobody else.
func TestLastSignIn(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	last := func() *time.Time {
		facts, err := f.s.Platform().HeldFacts(OrgID{id: f.org.ID})
		f.ok(err)
		return facts.LastSignIn
	}
	if at := last(); at != nil {
		t.Fatal(at)
	}
	day := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	for i, e := range []struct{ actor, action, outcome string }{
		{f.member.ID, "auth.login", "success"}, {f.holder.ID, "auth.login", "success"}, {f.member.ID, "auth.login", "success"},
		{f.member.ID, "auth.login", "failure"}, {f.member.ID, "auth.logout", "success"}, {"somebody-else", "auth.login", "success"},
	} {
		mustExec(t, f.s, `INSERT INTO audit_events(id,actor_id,actor_username,target_id,target_type,ip_address,user_agent,action,outcome,created_at) VALUES(?,?,'','','','','',?,?,?)`, uuid.NewString(), e.actor, e.action, e.outcome, day.AddDate(0, 0, i))
	}
	if at := last(); at == nil || !at.Equal(day.AddDate(0, 0, 2)) {
		t.Fatal(at)
	}
}

// What an earlier release suspended after a restore is held from the upgrade on.
func TestHoldEarlierRestore(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	held, unpaid, open := f.org(`status='suspended',status_reason='restore_reconciliation'`), f.org(`status='suspended',status_reason='payment'`), f.org("")
	if err := f.s.inTx(holdEarlierRestoreTx); err != nil || f.read(held).RestoreHold != "" {
		t.Fatal("held without a restore", err)
	}
	if err := f.s.SetSetting(RestoreGenerationSetting, "before"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.inTx(holdEarlierRestoreTx); err != nil {
		t.Fatal(err)
	}
	if f.read(held).RestoreHold != "before" || f.read(unpaid).RestoreHold != "before" || f.read(open).RestoreHold != "" {
		t.Fatal(f.read(held).RestoreHold, f.read(unpaid).RestoreHold, f.read(open).RestoreHold)
	}
}
