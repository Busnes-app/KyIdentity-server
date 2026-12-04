package store

import (
	"path/filepath"
	"testing"
)

func TestKyPostSendEntitlementsReplayOnUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	for len(migrations) > 0 && migrations[len(migrations)-1].version > 29 {
		migrations = migrations[:len(migrations)-1]
	}
	path := filepath.Join(t.TempDir(), "entitlements.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	for _, id := range []string{"kypost", "kycalendar"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, app := range []string{"kypost", "kypost", "kycalendar"} {
		o, err := CreateOrgForTest(s, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.suiteAppID(app)
		if err != nil || id == "" {
			t.Fatal(id, err)
		}
		if err := EnableOrgAppForTest(s, o, id, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	feed := func(app string, since int64) []SuiteOrg {
		t.Helper()
		if len(migrations) < len(saved) {
			rows, err := s.db.Query(`SELECT o.id,o.revision FROM orgs o JOIN org_apps oa ON oa.org_id=o.id
 JOIN app_registry a ON a.id=oa.app_id WHERE a.client_id=? AND o.revision>? ORDER BY o.revision,o.id`, app, since)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			out := []SuiteOrg{}
			for rows.Next() {
				var o SuiteOrg
				if err := rows.Scan(&o.ID, &o.Revision); err != nil {
					t.Fatal(err)
				}
				out = append(out, o)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			return out
		}
		got, err := s.Platform().SuiteOrgs(app, since, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := feed("kypost", 0)
	calendar := feed("kycalendar", 0)
	if len(before) != 2 || len(calendar) != 1 || before[1].Revision >= calendar[0].Revision {
		t.Fatalf("pre-upgrade feeds: KyPost %+v, Calendar %+v", before, calendar)
	}
	reopen := func() {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		next, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		s = next
	}
	migrations = saved
	reopen()
	last := calendar[0].Revision
	changed := feed("kypost", before[1].Revision)
	if len(changed) != len(before) {
		t.Fatalf("upgrade did not resend KyPost's orgs: %+v", changed)
	}
	for i, org := range changed {
		if org.ID != before[i].ID || org.Revision <= last {
			t.Fatalf("upgrade replay out of order: %+v, after %d", org, last)
		}
		last = org.Revision
	}
	if other := feed("kycalendar", calendar[0].Revision); len(other) != 0 {
		t.Fatalf("upgrade resent a Calendar-only org: %+v", other)
	}
	reopen()
	if again := feed("kypost", last); len(again) != 0 {
		t.Fatalf("restart repeated the replay: %+v", again)
	}
}
