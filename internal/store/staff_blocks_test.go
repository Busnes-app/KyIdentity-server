package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func (f *holdsFixture) block(org string) (*PlatformOrg, error) {
	f.Helper()
	return f.s.Platform().BlockOrg(OrgID{id: org}, OrgBlock{OrgRevision: f.read(org).OrgRevision, Category: "spam", Note: "Many reports"}, &AuditEvent{ID: uuid.NewString(), ActorID: "staff", Action: "staff.org_blocked"})
}

func (f *holdsFixture) lift(org, status string) (*PlatformOrg, error) {
	f.Helper()
	return f.s.Platform().LiftOrgBlock(OrgID{id: org}, OrgBlockLift{OrgRevision: f.read(org).OrgRevision, Status: status}, &AuditEvent{ID: uuid.NewString(), ActorID: "staff", Action: "staff.org_block_lifted"})
}

func (f *holdsFixture) exports(org string) bool {
	f.Helper()
	return count(f.T, f.s, `SELECT COUNT(*) FROM orgs o WHERE o.id=? AND `+orgExportSQL("o"), org) == 1
}

type sentEvent struct {
	Type, Status string
	Revision     int64
}

func (f *holdsFixture) lastEvent(org string) (e sentEvent) {
	f.Helper()
	var payload string
	if err := f.s.db.QueryRow(`SELECT payload_json FROM platform_events WHERE org_id=? ORDER BY created_at DESC LIMIT 1`, org).Scan(&payload); err != nil {
		f.Fatal(err)
	}
	if err := json.Unmarshal([]byte(payload), &e); err != nil {
		f.Fatal(err)
	}
	return e
}

// A block closes whatever is open or merely unpaid, and lifting it leads back: a scheduled
// deletion keeps its date throughout, and its export opens again until that has passed.
func TestStaffBlockAndLift(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	future := time.Now().Add(30 * 24 * time.Hour).Unix()
	due := func(at int64, more string) string {
		return fmt.Sprintf(`status='deletion_scheduled',delete_after=%d%s`, at, more)
	}
	for _, c := range []struct {
		name, set, blocked, lift, status, reason string
		exports                                  bool
		events                                   string
	}{
		{"active", ``, "suspended", "active", "active", "", false, "org.suspended org.resumed"},
		{"unpaid", `status='suspended',status_reason='payment'`, "suspended", "suspended", "suspended", "payment", true, "org.suspended org.suspended"},
		{"due for deletion", due(future, ""), "deletion_scheduled", "deletion_scheduled", "deletion_scheduled", "", true, "org.suspended org.suspended"},
		{"due and unpaid", due(future, ",status_reason='payment'"), "deletion_scheduled", "deletion_scheduled", "deletion_scheduled", "", true, "org.suspended org.suspended"},
		{"a trial's end", fmt.Sprintf(due(future, ",hosted_expiry_at=%d"), future), "deletion_scheduled", "deletion_scheduled", "deletion_scheduled", "", true, "org.suspended org.suspended"},
	} {
		org := f.org(c.set)
		before := f.read(org)
		o, err := f.block(org)
		if err != nil || o.Status != c.blocked || o.StatusReason != "abuse" || o.OrgRevision <= before.OrgRevision || o.Revision != before.Revision || f.exports(org) {
			t.Fatalf("%s: blocked %+v %v", c.name, o, err)
		}
		if _, err := f.block(org); !errors.Is(err, ErrOrgState) { // a second click
			t.Fatalf("%s: blocked twice: %v", c.name, err)
		}
		for _, wrong := range map[bool][]string{true: {"active", "suspended"}, false: {"deletion_scheduled"}}[c.blocked == "deletion_scheduled"] {
			if _, err := f.lift(org, wrong); !errors.Is(err, ErrOrgState) {
				t.Fatalf("%s: lifted to %s: %v", c.name, wrong, err)
			}
		}
		if o, err = f.lift(org, c.lift); err != nil || o.Status != c.status || o.StatusReason != c.reason || o.Revision != before.Revision || o.Plan != before.Plan || f.exports(org) != c.exports {
			t.Fatalf("%s: lifted %+v %v", c.name, o, err)
		}
		if (o.DeleteAfter == nil) != (before.DeleteAfter == nil) || o.DeleteAfter != nil && *o.DeleteAfter != *before.DeleteAfter {
			t.Fatalf("%s: the deletion date is %v, was %v", c.name, o.DeleteAfter, before.DeleteAfter)
		}
		if trial := strings.Contains(c.set, "hosted_expiry_at"); trial != (count(t, f.s, `SELECT COUNT(*) FROM orgs WHERE id=? AND hosted_expiry_at=delete_after`, org) == 1) {
			t.Fatalf("%s: the trial's end is lost", c.name)
		}
		// The platform acts on what it reads then: an organisation that stays closed for an
		// open payment or waits for its deletion may have been paid during the block.
		if last := f.lastEvent(org); last.Revision != o.OrgRevision || last.Status != o.Status || last.Type != c.events[strings.LastIndex(c.events, " ")+1:] {
			t.Fatalf("%s: event %+v, record %+v", c.name, last, o)
		}
		if _, err := f.lift(org, c.lift); !errors.Is(err, ErrOrgState) {
			t.Fatalf("%s: lifted twice: %v", c.name, err)
		}
		events, err := scanStrings(f.s.db.Query(`SELECT type FROM platform_events WHERE org_id=? ORDER BY created_at`, org))
		if err != nil || strings.Join(events, " ") != c.events {
			t.Fatalf("%s: events %v %v, want %s", c.name, events, err, c.events)
		}
	}
}

func TestStaffBlockRefusals(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	p := f.s.Platform()
	unchanged := func(org string, want error, act func() error) {
		t.Helper()
		before := f.read(org)
		err := act()
		var stale *StaleRevisionError
		var input InputError
		if want == nil && !errors.As(err, &stale) && !errors.As(err, &input) || want != nil && !errors.Is(err, want) {
			t.Fatalf("%v, want %v", err, want)
		}
		if after := f.read(org); after.OrgRevision != before.OrgRevision || after.StatusReason != before.StatusReason || after.Status != before.Status {
			t.Fatalf("changed %+v to %+v", before, after)
		}
	}
	// The date has passed: nothing is left to open. A block still counts there.
	late := f.org(`status='deletion_scheduled',delete_after=1700000000`)
	if o, err := f.block(late); err != nil || o.StatusReason != "abuse" || *o.DeleteAfter != 1700000000 {
		t.Fatal(o, err)
	}
	unchanged(late, ErrOrgState, func() error { _, err := f.lift(late, "deletion_scheduled"); return err })

	open := f.org("")
	for _, b := range []OrgBlock{{Category: "spam"}, {Category: "spam", Note: "  "}, {Note: "x"}, {Category: "rude", Note: "x"},
		{Category: "spam", Note: "two\nlines"}, {Category: "spam", Note: strings.Repeat("ä", 201)}} {
		b.OrgRevision = f.read(open).OrgRevision
		unchanged(open, nil, func() error { _, err := p.BlockOrg(OrgID{id: open}, b, &AuditEvent{ActorID: "staff"}); return err })
	}
	unchanged(open, nil, func() error {
		_, err := p.BlockOrg(OrgID{id: open}, OrgBlock{OrgRevision: f.read(open).OrgRevision - 1, Category: "spam", Note: "x"}, &AuditEvent{ActorID: "staff"})
		return err
	})
	for _, set := range []string{``, `status='suspended',status_reason='payment'`, `status='deletion_scheduled',delete_after=4000000000`, `status='suspended',status_reason='` + restoreOrgReason + `'`} {
		org := f.org(set)
		for _, status := range []string{"active", "suspended", "deletion_scheduled"} {
			unchanged(org, ErrOrgState, func() error { _, err := f.lift(org, status); return err })
		}
	}
	unchanged(open, nil, func() error { _, err := f.lift(open, "deleted"); return err })
	// Staff's own organisation is no customer.
	staff, err := CreateOrgForTest(f.s, "staff")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.BlockOrg(staff, OrgBlock{Category: "spam", Note: "x"}, &AuditEvent{ActorID: "staff"}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// What a restore holds is settled first.
	f.hold(time.Now())
	for _, org := range []string{open, late} {
		unchanged(org, ErrRestoreReconciliation, func() error { _, err := f.block(org); return err })
		unchanged(org, ErrRestoreReconciliation, func() error { _, err := f.lift(org, "active"); return err })
	}
}

// The note is staff's alone and goes with the organisation; the activity log has the category.
func TestStaffBlockNote(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	org := f.org("")
	if b, err := f.s.Platform().StaffBlock(OrgID{id: org}); err != nil || b != nil {
		t.Fatal(b, err)
	}
	if _, err := f.block(org); err != nil {
		t.Fatal(err)
	}
	if b, err := f.s.Platform().StaffBlock(OrgID{id: org}); err != nil || b.Category != "spam" || b.Note != "Many reports" || time.Since(time.Unix(b.At, 0)).Abs() > time.Minute {
		t.Fatal(b, err)
	}
	var details string
	if err := f.s.db.QueryRow(`SELECT details_json FROM audit_events WHERE org_id=? AND action='staff.org_blocked' AND actor_id='staff'`, org).Scan(&details); err != nil || !strings.Contains(details, `"category":"spam"`) {
		t.Fatal(details, err)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%Many reports%'`) + count(t, f.s, `SELECT COUNT(*) FROM platform_events WHERE payload_json LIKE '%Many reports%'`); n != 0 {
		t.Fatal("the note left the organisation's row", n)
	}
	// The account holder exports again once the block is gone, and sees that there was one.
	const holder = "block-holder"
	newOrgUser(t, f.s, holder, org, "active", false)
	mustExec(t, f.s, `UPDATE orgs SET status='deletion_scheduled',status_reason='',delete_after=4000000000,account_holder_user_id=? WHERE id=?`, holder, org)
	for name, export := range map[string]func() (map[string]any, error){
		"holder": func() (map[string]any, error) {
			return f.s.Org(OrgID{id: org}).ExportOrg(t.Context(), holder, &AuditEvent{ActorID: holder, Action: "account.org_exported"})
		},
		"staff": func() (map[string]any, error) {
			return f.s.Org(OrgID{id: org}).ExportOrgForStaff(t.Context(), &AuditEvent{ActorID: "staff", Action: "staff.org_exported"})
		},
	} {
		data, err := export()
		if err != nil {
			t.Fatal(name, err)
		}
		raw, _ := json.Marshal(data)
		if !strings.Contains(string(raw), "staff.org_blocked") || strings.Contains(string(raw), "spam") != (name == "staff") || strings.Contains(string(raw), "Many reports") {
			t.Fatal(name, string(raw))
		}
	}
	mustExec(t, f.s, `UPDATE orgs SET status='deletion_scheduled',delete_after=1700000000 WHERE id=?`, org)
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := f.s.Platform().DeleteOrg(tx, time.Now(), testCaller, org); err != nil {
		t.Fatal(err)
	}
	var category, note string
	var at sql.NullInt64
	if err := tx.QueryRow(`SELECT block_category,block_note,blocked_at FROM orgs WHERE id=?`, org).Scan(&category, &note, &at); err != nil || category+note != "" || at.Valid {
		t.Fatal(category, note, at, err)
	}
}

// Nobody could export during the block, so billing's deletion leaves at least a week after it.
// The date of an account holder's own Delete everything is theirs.
func TestLiftedBlockLeavesTimeToExport(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	erasureOrg(t, f.s, "asked", map[string]string{"kid": "active"})
	if _, err := erase(t, f.s, "asked", "asked-holder", "totp"); err != nil {
		t.Fatal(err)
	}
	week := time.Now().Add(blockLiftGrace).Unix()
	soon, later := time.Now().Add(time.Hour).Unix(), week+int64(time.Hour/time.Second)
	for _, c := range []struct {
		name, org string
		date      int64
		moves     bool
	}{
		{"soon", f.org(fmt.Sprintf(`status='deletion_scheduled',delete_after=%d`, soon)), soon, true},
		{"a trial's end soon", f.org(fmt.Sprintf(`status='deletion_scheduled',delete_after=%d,hosted_expiry_at=%d`, soon, soon)), soon, true},
		{"later", f.org(fmt.Sprintf(`status='deletion_scheduled',delete_after=%d`, later)), later, false},
		{"asked by the holder", "asked", *f.read("asked").DeleteAfter, false},
	} {
		trial := count(t, f.s, `SELECT COUNT(*) FROM orgs WHERE id=? AND hosted_expiry_at=delete_after`, c.org)
		blocked, err := f.block(c.org)
		if err != nil || *blocked.DeleteAfter != c.date {
			t.Fatalf("%s: blocked %+v %v", c.name, blocked, err)
		}
		o, err := f.lift(c.org, "deletion_scheduled")
		if err != nil || o.OrgRevision <= blocked.OrgRevision {
			t.Fatalf("%s: %+v %v", c.name, o, err)
		}
		if got := *o.DeleteAfter; c.moves && (got < week || got > week+60) || !c.moves && got != c.date {
			t.Errorf("%s: the deletion date is %d, was %d", c.name, got, c.date)
		}
		if n := count(t, f.s, `SELECT COUNT(*) FROM orgs WHERE id=? AND hosted_expiry_at=delete_after`, c.org); n != trial {
			t.Errorf("%s: the trial's end doesn't follow the date", c.name)
		}
		if last := f.lastEvent(c.org); last.Type != "org.suspended" || last.Revision != o.OrgRevision || last.Status != "deletion_scheduled" {
			t.Errorf("%s: event %+v", c.name, last)
		}
	}
}

// While staff block an organisation the platform goes on with its plan: what it writes sets the
// date and never the reason, so only staff open the organisation again.
func TestPlatformWritesDuringAStaffBlock(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	platformTestTokenRow(t, f.s)
	if _, _, err := f.s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{ID: "domains", Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	p := f.s.Platform()
	calls := 0
	type act = func(tx *sql.Tx, now time.Time, org string, revision int64) (*PlatformOrg, error)
	write := func(org string, fn act) (*PlatformOrg, error) {
		calls++
		revision := f.read(org).Revision + 1
		return lifecycle(f.s, fmt.Sprint("call-", calls), func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) { return fn(tx, now, org, revision) })
	}
	suspend := func(tx *sql.Tx, now time.Time, org string, revision int64) (*PlatformOrg, error) {
		return p.SuspendOrg(tx, now, testCaller, org, "payment", revision)
	}
	schedule := func(tx *sql.Tx, now time.Time, org string, revision int64) (*PlatformOrg, error) {
		return p.ScheduleDeletion(tx, now, testCaller, org, 30, revision)
	}
	resume := func(tx *sql.Tx, now time.Time, org string, revision int64) (*PlatformOrg, error) {
		return p.ResumeOrg(tx, now, testCaller, org, revision)
	}
	guided, completed := setupCompletedGuidedOrg(t, f.s, "guided")
	passkey, activated := setupActivatedPasskeyOrg(t, f.s, "passkey")
	end := time.Now().Add(10 * 24 * time.Hour).Unix()
	expire := func(activated, completed *int64) act {
		return func(tx *sql.Tx, now time.Time, org string, revision int64) (*PlatformOrg, error) {
			return p.ExpireHostedOrg(tx, now, testCaller, org, revision, activated, completed, end)
		}
	}
	for _, c := range []struct {
		name, org string
		act       act
		status    string
	}{
		{"suspend for payment", f.org(""), suspend, "suspended"},
		{"schedule the deletion", f.org(""), schedule, "deletion_scheduled"},
		{"end a guided trial", guided, expire(nil, &completed), "deletion_scheduled"},
		{"end a passkey trial", passkey, expire(&activated, nil), "deletion_scheduled"},
	} {
		if _, err := f.block(c.org); err != nil {
			t.Fatal(c.name, err)
		}
		o, err := write(c.org, c.act)
		if err != nil || o.Status != c.status || o.StatusReason != "abuse" || (o.DeleteAfter != nil) != (c.status == "deletion_scheduled") || f.exports(c.org) {
			t.Fatalf("%s: %+v %v", c.name, o, err)
		}
		if _, err := write(c.org, resume); !errors.Is(err, ErrOrgState) {
			t.Fatalf("%s: resumed during the block: %v", c.name, err)
		}
		if o.Status == "deletion_scheduled" {
			if lifted, err := f.lift(c.org, "deletion_scheduled"); err != nil || *lifted.DeleteAfter != *o.DeleteAfter || !f.exports(c.org) {
				t.Fatalf("%s: lifted %+v %v", c.name, lifted, err)
			}
		} else if _, err := f.lift(c.org, "suspended"); err != nil {
			t.Fatal(c.name, err)
		}
		if o, err = write(c.org, resume); err != nil || o.Status != "active" {
			t.Fatalf("%s: resumed after the block: %+v %v", c.name, o, err)
		}
	}
}

// Members hear nothing of the export while staff block their organisation, and of its date once
// the block is lifted. A holder who asked for the deletion isn't invited to export.
func TestLiftedBlockTellsMembersTheDate(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	for _, org := range []string{"billed", "asked"} {
		erasureOrg(t, f.s, org, map[string]string{"kid": "active"})
	}
	if _, err := erase(t, f.s, "asked", "asked-holder", "totp"); err != nil {
		t.Fatal(err)
	}
	mustExec(t, f.s, `UPDATE orgs SET status='deletion_scheduled',delete_after=? WHERE id='billed'`, time.Now().Add(time.Hour).Unix())
	mailed := func() map[string]time.Time {
		t.Helper()
		got := map[string]time.Time{}
		if _, err := f.s.Platform().SendEraseNotices(t.Context(), time.Now().Add(time.Second), func(n EraseNotice) error { got[n.Name] = n.DeleteAfter; return nil }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, org := range []string{"billed", "asked"} {
		if _, err := f.block(org); err != nil {
			t.Fatal(err)
		}
	}
	if got := mailed(); len(got) != 0 {
		t.Fatalf("told to export during the block: %v", got)
	}
	want := map[string]time.Time{}
	for org, names := range map[string][]string{"billed": {"billed-holder", "billed-kid"}, "asked": {"asked-kid"}} {
		o, err := f.lift(org, "deletion_scheduled")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			want[name] = time.Unix(*o.DeleteAfter, 0).UTC()
		}
	}
	if got := mailed(); !maps.Equal(got, want) {
		t.Fatalf("told %v, want %v", got, want)
	}
}
