package store

import (
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func officeMark(t *testing.T, s *Store, at time.Time) OfficeServiceMark {
	t.Helper()
	mark, err := s.markOfficeService(fixedOfficeClock(at), &AuditEvent{ID: uuid.NewString(), ActorUsername: "system", Outcome: "success"})
	if err != nil {
		t.Fatal(err)
	}
	return mark
}

// The lapse rules count only time the switch was on (the review finding on #486): a range
// last seen two weeks before the switch went off for three weeks is not lapsed by the first
// pass after it comes back on, while a range unseen for more than 30 days of service time
// still lapses, at that first pass and later.
func TestOfficeLapseCountsOnlyServiceTime(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-svc", 0)
	day := 24 * time.Hour
	// Noon, so the day-granular last_seen_on does not sit on a cutoff.
	t0 := time.Now().UTC().Truncate(day).Add(-200*day + 12*time.Hour)
	ranges := map[string]string{}
	for name, prefix := range map[string]string{"recent": "198.51.100.1/32", "stale": "198.51.100.2/32", "lapsed": "198.51.100.3/32"} {
		n, err := f.request(t, prefix)
		if err != nil {
			t.Fatal(err)
		}
		ranges[name] = n.ID
	}
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified', verify_by=NULL WHERE id IN ('`+ranges["recent"]+`','`+ranges["stale"]+`')`)
	tenancyExec(t, s, `UPDATE org_office_networks SET state='lapsed', verify_by=NULL WHERE id='`+ranges["lapsed"]+`'`)
	// recent: seen on day 0. stale: seen 20 days before. lapsed: lapsed 70 days before.
	for id, seen := range map[string]time.Time{ranges["recent"]: t0, ranges["stale"]: t0.Add(-20 * day)} {
		if _, err := s.db.Exec(`UPDATE org_office_networks SET last_seen_on=? WHERE id=?`, officeDay(seen), id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`UPDATE org_office_networks SET lapsed_at=? WHERE id=?`, t0.Add(-70*day), ranges["lapsed"]); err != nil {
		t.Fatal(err)
	}
	pass := func(at time.Time) map[string]string {
		t.Helper()
		cands, err := s.officeLapseCandidates(fixedOfficeClock(at))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, c := range cands {
			action, err := f.orgStore.applyOfficeLapse(c.ID, fixedOfficeClock(at), &AuditEvent{ID: uuid.NewString(), Outcome: "success"})
			if err != nil {
				t.Fatal(err)
			}
			got[c.ID] = action
		}
		return got
	}

	// The switch is on from day 0 to day 14 (the last mark), then off for three weeks.
	if m := officeMark(t, s, t0); m.Paused {
		t.Fatalf("the first mark recorded a pause: %+v", m)
	}
	for at := t0; !at.After(t0.Add(14 * day)); at = at.Add(OfficeServiceGrace) {
		if m := officeMark(t, s, at); m.Paused {
			t.Fatalf("an hourly mark recorded a pause at %s", at)
		}
	}
	on := t0.Add(35 * day)
	m := officeMark(t, s, on)
	if !m.Paused || !m.From.Equal(t0.Add(14*day+OfficeServiceGrace)) || !m.To.Equal(on.Add(-OfficeServiceGrace)) {
		t.Fatalf("switching back on recorded %+v", m)
	}
	if m := officeMark(t, s, on); m.Paused {
		t.Fatal("a second mark at the same time recorded the pause again")
	}
	// First pass after switching back on: recent has 14 days of service unseen (35 wall
	// days) and stays; stale has 34 and lapses; lapsed has 84 of its 90 and stays.
	got := pass(on)
	if got[ranges["recent"]] != "" || got[ranges["lapsed"]] != "" || got[ranges["stale"]] != "system.office_network_lapsed" {
		t.Fatalf("first pass after the pause = %v", got)
	}
	// Service time keeps counting from where it stopped: never extended past 30 days of it.
	// Day 50 is 50 wall days unseen but under 30 of service; day 53 is over 30.
	for at := on; !at.After(t0.Add(53 * day)); at = at.Add(OfficeServiceGrace) {
		officeMark(t, s, at)
	}
	if got := pass(t0.Add(50 * day)); got[ranges["recent"]] != "" {
		t.Fatalf("day 50 (under 30 days of service) = %v", got)
	}
	if got := pass(t0.Add(53 * day)); got[ranges["recent"]] != "system.office_network_lapsed" {
		t.Fatalf("day 53 (over 30 days of service) = %v", got)
	}
	// One audit row for the pause, with no address.
	if n := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action='system.office_networks_resumed' AND ip_address=''`); n != 1 {
		t.Fatalf("resumed audit rows = %d, want 1", n)
	}
}

// Gaps shorter than the two graces are not credited, a mark never moves back, and replicas
// marking at once after a gap record it once.
func TestOfficeServiceMarks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	t0 := time.Now().UTC().Truncate(time.Hour)
	officeMark(t, s, t0)
	if m := officeMark(t, s, t0.Add(2*OfficeServiceGrace)); m.Paused {
		t.Fatalf("a gap of exactly two graces credited %+v", m)
	}
	if m := officeMark(t, s, t0); m.Paused {
		t.Fatalf("a mark behind the last one credited %+v", m)
	}
	// The production mark reads the database's clock: right after a mark at the true time
	// it sees no gap and moves the mark to the database's now.
	fresh, cleanupFresh := setupTestStore(t)
	defer cleanupFresh()
	real := time.Now().UTC().Truncate(time.Second)
	officeMark(t, fresh, real)
	if m, err := fresh.MarkOfficeService(nil); err != nil || m.Paused {
		t.Fatalf("a database-clock mark after a current one = %+v, %v", m, err)
	}
	if sv, err := readOfficeService(fresh.db); err != nil || sv.MarkedAt.Sub(real) > 5*time.Second || sv.MarkedAt.Before(real) {
		t.Fatalf("database-clock mark at %s, true time %s: %v", sv.MarkedAt, real, err)
	}
	at := t0.Add(2*OfficeServiceGrace + 3*24*time.Hour)
	var wg sync.WaitGroup
	var mu sync.Mutex
	paused := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := s.markOfficeService(fixedOfficeClock(at), &AuditEvent{ID: uuid.NewString(), Outcome: "success"})
			if err != nil {
				t.Error(err)
				return
			}
			if m.Paused {
				mu.Lock()
				paused++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if paused != 1 {
		t.Fatalf("%d replicas recorded the pause, want 1", paused)
	}
	if n := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action='system.office_networks_resumed'`); n != 1 {
		t.Fatalf("resumed audit rows = %d, want 1", n)
	}
}

// cutoff walks back over every pause; pauses older than the longest rule are dropped.
func TestOfficeServiceCutoff(t *testing.T) {
	t.Parallel()
	day := 24 * time.Hour
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sv := officeService{Pauses: []officePause{
		{From: now.Add(-40 * day), To: now.Add(-30 * day)},
		{From: now.Add(-10 * day), To: now.Add(-5 * day)},
	}}
	for _, tc := range []struct {
		d    time.Duration
		want time.Time
	}{
		{3 * day, now.Add(-3 * day)},
		{5 * day, now.Add(-5 * day)},
		{6 * day, now.Add(-11 * day)},
		{25 * day, now.Add(-30 * day)},
		{26 * day, now.Add(-41 * day)},
	} {
		if got := sv.cutoff(now, tc.d); !got.Equal(tc.want) {
			t.Errorf("cutoff(%s) = %s, want %s", tc.d, got, tc.want)
		}
	}
	// A pause still running at now (recorded by a mark later than the pass) counts as one.
	if got := (officeService{Pauses: []officePause{{From: now.Add(-2 * day), To: now.Add(day)}}}).cutoff(now, day); !got.Equal(now.Add(-3 * day)) {
		t.Errorf("cutoff across a pause reaching now = %s", got)
	}

	s, cleanup := setupTestStore(t)
	defer cleanup()
	// A pause that ended 100 days ago, then service ever since: it can no longer move a
	// cutoff, so the next mark drops it; a pause 80 days ago is kept.
	old := `{"markedAt":"` + now.Add(-30*time.Minute).Format(time.RFC3339) + `","pauses":[` +
		`{"from":"` + now.Add(-110*day).Format(time.RFC3339) + `","to":"` + now.Add(-100*day).Format(time.RFC3339) + `"},` +
		`{"from":"` + now.Add(-85*day).Format(time.RFC3339) + `","to":"` + now.Add(-80*day).Format(time.RFC3339) + `"}]}`
	if err := s.SetSetting(OfficeServiceSetting, old); err != nil {
		t.Fatal(err)
	}
	officeMark(t, s, now)
	sv, err := readOfficeService(s.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(sv.Pauses) != 1 || !sv.Pauses[0].From.Equal(now.Add(-85*day)) || !sv.MarkedAt.Equal(now) {
		t.Fatalf("pauses older than %s kept: %+v", OfficeLapseDelete, sv.Pauses)
	}
}
