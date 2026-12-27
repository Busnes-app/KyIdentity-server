package store

import (
	"database/sql"
	"testing"
	"time"
)

func holderFeedClients(t *testing.T, s *Store) {
	t.Helper()
	for _, id := range []string{"kypost", "kydrive", "kycalendar"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://` + id + `.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// KyPost alone hears who holds the account, from the creation on, and each change of it
// arrives under a new revision.
func TestSuiteOrgsAccountHolder(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	holderFeedClients(t, s)
	created, first := platformOrg(t, s, "holder")
	org := created.ID
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='`+org+`'`,
		`INSERT INTO orgs(id,name,kind,status,home_region,all_apps,max_seats,created_at,updated_at) VALUES('staff-feed','staff','staff','active','local',TRUE,10,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`)
	newOrgUser(t, s, "staff-holder", "staff-feed", "active", false)
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='staff-holder' WHERE id='staff-feed'`)
	entry := func(client, id string) SuiteOrg {
		t.Helper()
		orgs, err := s.Platform().SuiteOrgs(client, 0, "", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range orgs {
			if o.ID == id {
				return o
			}
		}
		t.Fatalf("%s isn't told about %s", client, id)
		return SuiteOrg{}
	}
	before := entry("kypost", org)
	if first == nil || before.AccountHolder != first.ID {
		t.Fatalf("after the creation KyPost reads %q, want the holder %+v", before.AccountHolder, first)
	}
	for _, client := range []string{"kydrive", "kycalendar"} {
		if o := entry(client, org); o.AccountHolder != "" {
			t.Errorf("%s reads the holder %q", client, o.AccountHolder)
		}
	}
	if o := entry("kypost", "staff-feed"); o.AccountHolder != "" {
		t.Errorf("the staff org has the holder %q", o.AccountHolder)
	}
	newOrgUser(t, s, "next-holder", org, "active", false)
	next := "next-holder"
	if _, err := lifecycle(s, "move", func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		o, _, err := s.Platform().PatchOrg(tx, now, testCaller, org, OrgPatch{Revision: 2, AccountHolderUserID: &next})
		return o, err
	}); err != nil {
		t.Fatal(err)
	}
	after, err := s.Platform().SuiteOrgs("kypost", before.Revision, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	moved := false
	for _, o := range after {
		moved = moved || o.ID == org && o.AccountHolder == next
	}
	if !moved {
		t.Errorf("the new holder isn't in what changed: %+v", after)
	}
	// Waiting for its deletion the org still has its holder, once deleted it has none.
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id='`+org+`'`)
	if o := entry("kypost", org); o.AccountHolder != next {
		t.Errorf("waiting for its deletion the org has the holder %q", o.AccountHolder)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='deleted',name='' WHERE id='`+org+`'`)
	if o := entry("kypost", org); o.AccountHolder != "" {
		t.Errorf("a deleted org has the holder %q", o.AccountHolder)
	}
}

// The upgrade sends KyPost every org with a holder again, in the old order, and no other one.
func TestHolderFeedReplay(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	holderFeedClients(t, s)
	for _, id := range []string{"mail-a", "everything", "mail-b", "calendar", "gone"} {
		erasureOrg(t, s, id, nil)
	}
	newTestOrg(t, s, "nobody", "active")
	for id, client := range map[string]string{"mail-a": "kypost", "mail-b": "kypost", "calendar": "kycalendar", "gone": "kypost", "nobody": "kypost"} {
		app, err := s.suiteAppID(client)
		if err != nil {
			t.Fatal(err)
		}
		if err := EnableOrgAppForTest(s, OrgID{id}, app, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='everything'`,
		`UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id='gone'`, `UPDATE orgs SET status='deleted',name='' WHERE id='gone'`)
	for i, id := range []string{"mail-b", "gone", "everything", "calendar", "nobody", "mail-a"} {
		if _, err := s.db.Exec(`UPDATE orgs SET revision=? WHERE id=?`, 1000+i, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.inTx(migrateOrgHolderFeed); err != nil {
		t.Fatal(err)
	}
	got, err := s.Platform().SuiteOrgs("kypost", 1005, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mail-b", "everything", "mail-a"}
	if len(got) != len(want) {
		t.Fatalf("replayed %+v, want %v", got, want)
	}
	for i, o := range got {
		if o.ID != want[i] || o.AccountHolder != want[i]+"-holder" {
			t.Errorf("entry %d is %s with the holder %q, want %s", i, o.ID, o.AccountHolder, want[i])
		}
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM orgs WHERE revision>1005`); n != len(want) {
		t.Errorf("%d orgs moved, want %d", n, len(want))
	}
}
