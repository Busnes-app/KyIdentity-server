package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
