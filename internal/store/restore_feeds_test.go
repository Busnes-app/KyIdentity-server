package store

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// After a restore an app goes on with the position it has, which the restored database has not
// reached again. It must be given every restored row, in the old order, and every new one.
func TestRestoreRenumbersSuiteFeeds(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	s, p := f.s, f.s.Platform()
	org, holder := f.org("feeds")
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kypost", ClientName: "KyPost", ClientType: "confidential",
		RedirectURIsJSON: `["https://mail.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='kypost'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	if err := EnableOrgAppForTest(s, OrgID{id: org}, app, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	erase := func(subject string) {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := s.tombstoneTx(tx, org, []string{subject}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// Each read goes page by page and returns the names and the position after the last one.
	erased := func(since int64) (subjects []string, _ int64) {
		t.Helper()
		for {
			page, err := p.SuiteErased("kypost", since, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				return subjects, since
			}
			if page[0].Revision <= since {
				t.Fatalf("%+v after %d", page[0], since)
			}
			subjects, since = append(subjects, page[0].Sub), page[0].Revision
		}
	}
	domains := func(since int64) (names []string, _ int64) {
		t.Helper()
		id := ""
		for {
			page, err := p.SuiteDomains("kypost", "", since, id, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				return names, since
			}
			if page[0].Revision <= since {
				t.Fatalf("%+v after %d", page[0], since)
			}
			names, since, id = append(names, page[0].Domain+" "+page[0].State), page[0].Revision, page[0].ID
		}
	}
	check := func(when string, wantErased, wantDomains []string, atErased, atDomains int64) (int64, int64) {
		t.Helper()
		gotErased, nextErased := erased(atErased)
		if !slices.Equal(gotErased, wantErased) {
			t.Errorf("%s: erased %v, want %v", when, gotErased, wantErased)
		}
		gotDomains, nextDomains := domains(atDomains)
		if !slices.Equal(gotDomains, wantDomains) {
			t.Errorf("%s: domains %v, want %v", when, gotDomains, wantDomains)
		}
		return nextErased, nextDomains
	}

	first, second := f.mustAdd(org, holder, "first.com"), f.mustAdd(org, holder, "second.com")
	f.publish(first, second)
	for _, d := range []*OrgDomain{second, first} { // the feed's order is not the order they came in
		if _, err := f.verify(org, holder, d); err != nil {
			t.Fatal(err)
		}
	}
	erase("zoe")
	erase("adam")
	atErased, atDomains := check("before", []string{"zoe", "adam"}, []string{"second.com verified", "first.com verified"}, 0, 0)
	check("nothing new", nil, nil, atErased, atDomains)

	// The app has read five changes that the backup does not hold.
	atErased, atDomains = atErased+5, atDomains+5
	now := time.Now().UTC()
	if _, err := s.ApplyRestoredState(now, nil); err != nil {
		t.Fatal(err)
	}
	erase("mia")
	if _, err := s.db.Exec(`UPDATE org_domains SET state='lapsed',lapsed_at=1 WHERE org_id=? AND id=?`, org, first.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+` WHERE org_id=? AND id=?`, org, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	restoredErased, restoredDomains := check("restored", []string{"zoe", "adam", "mia"}, []string{"first.com lapsed", "second.com verified"}, atErased, atDomains)
	if restoredErased < now.UnixMilli() || restoredDomains < now.UnixMilli() {
		t.Fatalf("positions %d and %d are below the restore's time %d", restoredErased, restoredDomains, now.UnixMilli())
	}
	check("nothing new after it", nil, nil, restoredErased, restoredDomains)

	// A second restore, of the backup from before the first one: it knows neither position.
	if _, err := s.db.Exec(`DELETE FROM system_settings WHERE key IN (?,?)`, ErasedFeedBaseSetting, RestoreGenerationSetting); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE org_domains SET revision=CASE domain WHEN 'first.com' THEN 1 ELSE 2 END`, `UPDATE org_domain_feed SET revision=2`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	later := now.Add(time.Minute)
	if _, err := s.ApplyRestoredState(later, nil); err != nil {
		t.Fatal(err)
	}
	againErased, againDomains := check("second restore", []string{"zoe", "adam", "mia"}, []string{"first.com lapsed", "second.com verified"}, restoredErased, restoredDomains)

	// With a clock that is behind, the numbers still rise.
	if _, err := s.ApplyRestoredState(now.Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	check("clock behind", []string{"zoe", "adam", "mia"}, []string{"first.com lapsed", "second.com verified"}, againErased, againDomains)
}

// Without a row in either feed, a restore still leaves later ones above an app's position.
func TestRestoreRaisesEmptySuiteFeeds(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	if err := f.s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := f.s.ApplyRestoredState(now, nil); err != nil {
		t.Fatal(err)
	}
	org, holder := f.org("late")
	d := f.mustAdd(org, holder, "late.com")
	var revision int64
	if err := f.s.db.QueryRow(`SELECT revision FROM org_domains WHERE org_id=? AND id=?`, org, d.ID).Scan(&revision); err != nil || revision <= now.UnixMilli() {
		t.Fatalf("revision %d %v, want above %d", revision, err, now.UnixMilli())
	}
}

// Every organisation gets a new number at a restore, in the order it had and above every number
// given out before, and later changes go on from there.
func TestRestoreRenumbersOrganisations(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	s := f.s
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"one", "two", "three"} {
		id, _ := f.org(name)
		ids = append(ids, id)
	}
	order := func() (got []string, lowest, highest int64) {
		t.Helper()
		rows, err := s.db.Query(`SELECT id,revision FROM orgs ORDER BY revision,id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var revision int64
			if err := rows.Scan(&id, &revision); err != nil {
				t.Fatal(err)
			}
			if len(got) == 0 {
				lowest = revision
			} else if revision <= highest {
				t.Fatalf("%s has %d after %d", id, revision, highest)
			}
			got, highest = append(got, id), revision
		}
		return got, lowest, highest
	}
	change := func(id string) {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE orgs SET revision=`+nextOrgRevisionSQL+` WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
	}
	// Suspended already, so the restore itself changes no organisation and must keep the order.
	if _, err := s.db.Exec(`UPDATE orgs SET status='suspended' WHERE kind='customer'`); err != nil {
		t.Fatal(err)
	}
	change(ids[1])
	change(ids[0])
	want, _, given := order()
	backup := map[string]int64{}
	for i, id := range want {
		backup[id] = int64(i + 1)
	}
	// Billing drops an event whose revision isn't above the one it holds.
	told := func(when string, above int64) {
		t.Helper()
		rows, err := s.db.Query(`SELECT o.id,o.revision,e.payload_json FROM platform_events e JOIN orgs o ON o.id=e.org_id WHERE e.status='queued' AND e.type='org.restore_reconciliation_required' ORDER BY o.id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var id, payload string
			var revision int64
			if err := rows.Scan(&id, &revision, &payload); err != nil {
				t.Fatal(err)
			}
			var event struct {
				Revision int64 `json:"revision"`
			}
			if err := json.Unmarshal([]byte(payload), &event); err != nil || event.Revision != revision || event.Revision <= above {
				t.Errorf("%s: %s has %d and is told with %d after %d (%v)", when, id, revision, event.Revision, above, err)
			}
			got = append(got, id)
		}
		if !slices.Equal(got, slices.Sorted(slices.Values(ids))) {
			t.Errorf("%s: told %v, want each of %v once", when, got, ids)
		}
	}
	now := time.Now().UTC()
	for _, restore := range []struct {
		when string
		at   time.Time
		old  bool // of the backup from before every restore
	}{
		{"first", now, false},
		{"again, a minute later", now.Add(time.Minute), true},
		{"in the same millisecond", now.Add(time.Minute + time.Microsecond), false},
		{"clock behind", now.Add(-time.Hour), false},
	} {
		if restore.old {
			for id, revision := range backup {
				if _, err := s.db.Exec(`UPDATE orgs SET revision=? WHERE id=?`, revision, id); err != nil {
					t.Fatal(err)
				}
			}
			want = slices.SortedFunc(slices.Values(want), func(a, b string) int { return int(backup[a] - backup[b]) })
		}
		if _, err := s.ApplyRestoredState(restore.at, nil); err != nil {
			t.Fatal(err)
		}
		got, lowest, highest := order()
		if !slices.Equal(got, want) || lowest <= given || lowest <= restore.at.UnixMilli() || highest >= 1<<43 {
			t.Fatalf("%s: %v from %d to %d after %d, want %v", restore.when, got, lowest, highest, given, want)
		}
		told(restore.when, given)
		if _, err := s.ApplyRestoredState(restore.at, nil); err != nil {
			t.Fatal(err)
		}
		told(restore.when+", applied twice", given)
		change(ids[2])
		if want, _, given = order(); want[len(want)-1] != ids[2] || given != highest+1 {
			t.Fatalf("%s: a change after it has %d, want %d", restore.when, given, highest+1)
		}
	}
}
