package store

import (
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
		if err := tombstoneTx(tx, org, subject, time.Now().UTC()); err != nil {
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
