package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

// schemaBefore opens a database as the migrations below version left it, and returns what
// upgrades it to today's.
func schemaBefore(t *testing.T, version int) (*Store, func() *Store) {
	t.Helper()
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version >= version })
	path := filepath.Join(t.TempDir(), "before.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, func() *Store {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		migrations = saved
		up, err := New(path)
		if err != nil {
			t.Fatal("upgrade:", err)
		}
		t.Cleanup(func() { up.Close() })
		return up
	}
}

// People deleted at schema 68 are known afterwards as their own org's, from the removals this
// server recorded, and an order for that org covers them. Nobody else becomes known.
func TestAccountsDeletedBeforeTheRecordAreFilledIn(t *testing.T) {
	s, upgrade := schemaBefore(t, 69)
	if n := rowCount(t, s, `SELECT MAX(version) FROM schema_migrations`); n != 68 {
		t.Fatalf("the old database is at schema %d, want 68", n)
	}
	for _, sys := range []string{"mail", "files"} {
		tenancyExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('`+sys+`','`+sys+`','suite_webhook','https://`+sys+`.test/cb','x','active')`)
	}
	state := func(org, sys, id, kind string, active bool) {
		t.Helper()
		mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,?,?,?,?,TRUE,1)`, org, sys, id, kind, active)
	}
	erasureOrg(t, s, "home", map[string]string{"left": "active", "onesided": "active", "off": "disabled", "stays": "active", "erased": "active", "heldon": "active", "unseen": "active"})
	erasureOrg(t, s, "other", map[string]string{"left": "active"})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='home'`)
	// Gone already when the upgrade comes.
	erasureOrg(t, s, "gone", map[string]string{"left": "active"})

	state("home", "mail", "home-left", "user", false)
	state("home", "files", "home-left", "user", false)
	state("home", "mail", "home-onesided", "user", false)
	state("home", "files", "home-onesided", "user", true) // a connector that was off at the deletion
	state("home", "mail", "home-off", "user", false)      // disabled, not deleted
	state("home", "mail", "home-stays", "user", true)
	state("home", "mail", "home-erased", "user", false)
	state("home", "mail", "home-heldon", "user", true) // no removal on record
	state("home", "mail", "home-team", "group", false)
	state("home", "mail", "two-orgs", "user", false)
	state("other", "files", "two-orgs", "user", false)
	state("other", "mail", "other-left", "user", false)
	state("gone", "mail", "gone-left", "user", false)
	tenancyExec(t, s, `INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES('home-erased','home',1,CURRENT_TIMESTAMP)`,
		`DELETE FROM users WHERE id IN ('home-left','home-onesided','home-erased','home-heldon','home-unseen','other-left','gone-left')`)
	end := func(s *Store, org string) {
		t.Helper()
		tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id='`+org+`'`,
			`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) SELECT id,org_id,(SELECT COALESCE(MAX(revision),0) FROM erased_subjects)+ROW_NUMBER() OVER (ORDER BY id),CURRENT_TIMESTAMP FROM users WHERE org_id='`+org+`'`,
			`UPDATE orgs SET status='deleted',account_holder_user_id=NULL WHERE id='`+org+`'`,
			`DELETE FROM users WHERE org_id='`+org+`'`)
	}
	end(s, "gone")

	s = upgrade()
	recorded := func(s *Store) []string {
		t.Helper()
		got, err := scanStrings(s.db.Query(`SELECT user_id||' '||org_id FROM deleted_accounts ORDER BY user_id`))
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		return got
	}
	want := []string{"gone-left gone", "home-left home", "home-onesided home", "other-left other"}
	if got := recorded(s); !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}

	purge := func(org string, listed ...string) string {
		t.Helper()
		_, err := s.Platform().CheckPurge(t.Context(), "", org, "", listed)
		var refusal *PurgeRefusal
		if errors.As(err, &refusal) {
			return refusal.Reason + " " + refusal.Subject
		}
		if err != nil {
			t.Fatal(err)
		}
		return ""
	}
	check := func(want, org string, listed ...string) {
		t.Helper()
		if got := purge(org, listed...); got != want {
			t.Errorf("an order for %s with %q: %q, want %q", org, listed, got, want)
		}
	}
	check("", "gone", "gone-left", "gone-holder")
	check("unknown_member home-left", "gone", "gone-left", "home-left")
	check("not_erased ", "home", "home-left")
	check("current_account home-off", "home", "home-left", "home-off")

	end(s, "home") // an org that was active at the upgrade and ends later
	check("", "home", "home-left", "home-onesided", "home-erased", "home-off", "home-stays", "home-holder")
	for _, id := range []string{"nobody", "other-left", "gone-left", "two-orgs", "home-heldon", "home-unseen", "home-team"} {
		check("unknown_member "+id, "home", "home-left", id)
	}
	check("current_account other-holder", "home", "home-left", "other-holder")
}

// Both ways a state row got revision 0 at schema 68, through the code that wrote them. A
// deletion told an app that had no row for the person: that is recorded. An event of somebody this
// server never had an account for left a row too, and a resync then makes it look like a decided
// removal: only the default org takes such an event, and nobody of that org is recorded.
func TestEarlierDeletionsAreToldFromUnknownPeople(t *testing.T) {
	s, upgrade := schemaBefore(t, 69)
	erasureOrg(t, s, "home", map[string]string{"left": "active"})
	tenancyExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','mail','suite_webhook','https://mail.test/cb','x','active')`)
	// Today's code reads these columns of version 71, which adds only what is missing.
	for _, column := range []string{"deleted_at BIGINT", "erase_after BIGINT", "deleted_status TEXT", "deleted_by TEXT"} {
		tenancyExec(t, s, `ALTER TABLE users ADD COLUMN `+column)
	}
	// And these of version 81, likewise.
	for _, c := range busyColumns {
		typ := c[2]
		if s.postgres {
			typ = "TIMESTAMPTZ"
		}
		tenancyExec(t, s, `ALTER TABLE `+c[0]+` ADD COLUMN `+c[1]+` `+typ)
	}
	// And these of version 87, likewise.
	removedAt := "DATETIME"
	if s.postgres {
		removedAt = "TIMESTAMPTZ"
	}
	tenancyExec(t, s, `ALTER TABLE sync_resource_state ADD COLUMN removed_at `+removedAt)
	tenancyExec(t, s, `ALTER TABLE account_sync_events ADD COLUMN replay BOOLEAN NOT NULL DEFAULT FALSE`)
	// And this of version 91.
	tenancyExec(t, s, `ALTER TABLE users ADD COLUMN restore_hold TEXT NOT NULL DEFAULT ''`)
	revisions := func(id string) int {
		t.Helper()
		if n := rowCount(t, s, `SELECT COUNT(*) FROM sync_resource_state WHERE resource_id='`+id+`' AND NOT active`); n != 1 {
			t.Fatalf("%d removals of %s on record, want 1", n, id)
		}
		return rowCount(t, s, `SELECT revision FROM sync_resource_state WHERE resource_id='`+id+`'`)
	}

	if err := (&OrgStore{s: s, org: "home"}).DeleteUserAtOnceForTest("home-left", nil); err != nil {
		t.Fatal(err)
	}
	if n := revisions("home-left"); n != 0 {
		t.Fatalf("the deletion has revision %d, want 0", n)
	}

	event := func(id string) error {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := insertResourceEventTx(tx, "mail", id, "user.updated", scimInactivePayload(id), 0, time.Now().UTC()); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := event("nobody"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimDueSyncEvents(10, time.Minute); err != nil {
		t.Fatal(err)
	}
	if n := revisions("nobody"); n != 0 {
		t.Fatalf("the event left revision %d, want 0", n)
	}
	if _, err := s.ResyncSystem("mail", nil); err != nil {
		t.Fatal(err)
	}
	if n := revisions("nobody"); n == 0 {
		t.Fatal("the resync did not raise the revision")
	}

	s = upgrade()
	got, err := scanStrings(s.db.Query(`SELECT user_id||' '||org_id FROM deleted_accounts ORDER BY user_id`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"home-left home"}; !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}
	// A multi-tenant install has no default org, so there the event is refused.
	tenancyExec(t, s, `DELETE FROM account_sync_events WHERE org_id='`+DefaultOrgID+`'`,
		`DELETE FROM sync_resource_state WHERE org_id='`+DefaultOrgID+`'`,
		`DELETE FROM orgs WHERE id='`+DefaultOrgID+`'`)
	if err := event("nobody-else"); err == nil {
		t.Fatal("an event of an unknown person was taken without a default org")
	}
}

// How long the migration takes: KYIDENTITY_BACKFILL_ROWS deleted accounts, each with a state row.
func TestEarlierDeletedAccountsDuration(t *testing.T) {
	rows, _ := strconv.Atoi(os.Getenv("KYIDENTITY_BACKFILL_ROWS"))
	if rows == 0 {
		t.Skip("set KYIDENTITY_BACKFILL_ROWS, for example to 100000")
	}
	s, upgrade := schemaBefore(t, 80)
	newTestOrg(t, s, "home", "active")
	tenancyExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','mail','suite_webhook','https://mail.test/cb','x','active')`,
		fmt.Sprintf(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<%d)
 INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) SELECT 'home','mail','person-'||i,'user',FALSE,TRUE,1 FROM n`, rows))
	s = upgrade()
	if n := rowCount(t, s, `SELECT COUNT(*) FROM deleted_accounts`); n != rows {
		t.Fatalf("%d recorded, want %d", n, rows)
	}
	tenancyExec(t, s, `DELETE FROM deleted_accounts`)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	start := time.Now()
	if err := migrateEarlierDeletedAccounts(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d rows in %s", rows, time.Since(start))
}
