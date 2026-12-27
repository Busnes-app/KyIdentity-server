package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// An app's storage report names an organisation the restored directory doesn't have. Staff see
// it; a deleted organisation, one the app may not know and one that comes back are not on the list.
func TestUnknownOrgsAreListedForStaff(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	org, _ := poolFixtureApps(t, f.s, OrgLimits{MaxSeats: 5, StorageBytes: MinPoolBytes}, "kydrive", "kypost")
	deleted, other := uuid.NewString(), f.org("")
	newTestOrg(t, f.s, deleted, "deleted")
	f.hold(time.Now().UTC())
	lost, lost2 := uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()
	seq := int64(0)
	report := func(client string, used int64, at time.Time, ids ...string) {
		t.Helper()
		var in []StorageReport
		for _, id := range ids {
			seq++
			in = append(in, StorageReport{OrgID: id, UsedBytes: used, Seq: seq})
		}
		out, err := f.s.Platform().ReportStorage(context.Background(), client, in, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range out {
			if (r.Result == "unknown_org") == (r.OrgID == org.id) {
				t.Fatalf("%+v", r)
			}
		}
		if err := f.s.Platform().NoteUnknownOrgs(context.Background(), client, in, out, at); err != nil {
			t.Fatal(err)
		}
	}
	list := func() (int, []UnknownOrg) {
		t.Helper()
		holds, err := f.s.Platform().RestoreHolds()
		if err != nil {
			t.Fatal(err)
		}
		return holds.Unknown, holds.UnknownOrgs
	}
	if n, got := list(); n != 0 || len(got) != 0 {
		t.Fatal(n, got)
	}
	report("kydrive", 7, now, org.id, deleted, other, lost, lost2)
	report("kypost", 9, now, lost)
	if n, got := list(); n != 2 || len(got) != 3 || countRows(t, f.s, `SELECT COUNT(*) FROM unknown_orgs`) != 3 {
		t.Fatal(n, got)
	}
	// Written at most once an hour; the first time stays.
	report("kydrive", 8, now.Add(time.Minute), lost)
	report("kypost", 10, now.Add(2*time.Hour), lost)
	for _, u := range second(list()) {
		if u.ID != lost {
			continue
		}
		want := UnknownOrg{ID: lost, App: u.App, UsedBytes: 7, FirstSeen: now.Unix(), LastSeen: now.Unix()}
		if u.App == "kypost" {
			want.UsedBytes, want.LastSeen = 10, now.Add(2*time.Hour).Unix()
		}
		if u != want {
			t.Fatalf("%+v, want %+v", u, want)
		}
	}
	// One that is here again leaves the list, and old rows go.
	newTestOrg(t, f.s, lost2, "suspended")
	if n, got := list(); n != 1 || len(got) != 2 {
		t.Fatal(n, got)
	}
	if err := f.s.Platform().DeleteOldUnknownOrgs(now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, got := list(); n != 1 || len(got) != 1 || got[0].App != "kypost" {
		t.Fatal(n, got)
	}
	// Another restore starts the list again.
	f.hold(now.Add(3 * time.Hour))
	if n := countRows(t, f.s, `SELECT COUNT(*) FROM unknown_orgs`); n != 0 {
		t.Fatal(n)
	}
}

func second[A, B any](_ A, b B) B { return b }

// An app can't fill the database with invented IDs, not with several reports at once either.
func TestUnknownOrgsAreBounded(t *testing.T) {
	t.Parallel()
	f := newHoldsFixture(t)
	poolFixtureApps(t, f.s, OrgLimits{MaxSeats: 5, StorageBytes: MinPoolBytes}, "kydrive")
	now := time.Now().UTC()
	note := func(n int) error {
		var in []StorageReport
		var out []StorageResult
		for range n {
			id := uuid.NewString()
			in, out = append(in, StorageReport{OrgID: id}), append(out, StorageResult{OrgID: id, Result: "unknown_org"})
		}
		return f.s.Platform().NoteUnknownOrgs(context.Background(), "kydrive", in, out, now)
	}
	if err := note(maxUnknownOrgs - 5); err != nil {
		t.Fatal(err)
	}
	// Small ones: on SQLite each waits for the others' whole transaction.
	errs := make(chan error)
	for range 6 {
		go func() { errs <- note(4) }()
	}
	for range 6 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := countRows(t, f.s, `SELECT COUNT(*) FROM unknown_orgs`); n != maxUnknownOrgs {
		t.Error("rows of one app:", n)
	}
	// One organisation in several reports at once: the first note stands for the hour.
	mustExec(t, f.s, `DELETE FROM unknown_orgs WHERE org_id=(SELECT MIN(org_id) FROM unknown_orgs)`)
	id := uuid.NewString()
	for i := range 6 {
		go func() {
			errs <- f.s.Platform().NoteUnknownOrgs(context.Background(), "kydrive", []StorageReport{{OrgID: id, UsedBytes: int64(i)}}, []StorageResult{{OrgID: id, Result: "unknown_org"}}, now.Add(time.Duration(i)*time.Second))
		}()
	}
	for range 6 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM unknown_orgs WHERE org_id=? AND last_seen=first_seen AND used_bytes=last_seen-?`, id, now.Unix()); n != 1 {
		t.Error("a note was replaced within the hour")
	}
	holds, err := f.s.Platform().RestoreHolds()
	if err != nil || holds.Unknown != maxUnknownOrgs || len(holds.UnknownOrgs) != maxHeldOrgs {
		t.Fatal(err, holds.Unknown, len(holds.UnknownOrgs))
	}
}
