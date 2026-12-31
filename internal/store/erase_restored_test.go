package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// eraseFixture is a hosted server before and after a restore: old went on after the restore
// point, restored is the fenced copy.
type eraseFixture struct {
	old, restored *Store
	orgs          map[string]string
	people        map[string]*User
}

const eraseTestClient = "kycalendar"

// newEraseFixture makes the organisations and people, takes the copy, lets happen go on in the
// old database, and fences the copy.
func newEraseFixture(t *testing.T, happen func(f *eraseFixture)) *eraseFixture {
	t.Helper()
	_, create := carryDatabases(t)
	open := func(dbURL string) *Store {
		t.Helper()
		s, err := NewPostgres(dbURL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	name, oldURL := create("template0")
	before := open(oldURL)
	if err := before.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	carryClient(t, before, "notes")
	if err := before.CreateOAuthClient(&OAuthClient{ID: eraseTestClient, ClientName: "Calendar", ClientType: "confidential",
		RedirectURIsJSON: `["https://calendar.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := before.db.QueryRow(`SELECT id FROM app_registry WHERE client_id=?`, eraseTestClient).Scan(&app); err != nil {
		t.Fatal(err)
	}
	f := &eraseFixture{orgs: map[string]string{}, people: map[string]*User{}}
	for _, org := range []string{"alpha", "beta", "gamma"} {
		id, err := CreateOrgForTest(before, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		f.orgs[org] = id.id
		if err := EnableOrgAppForTest(before, id, app, `{}`); err != nil {
			t.Fatal(err)
		}
		for _, who := range []string{"holder", "second", "third"} {
			u := &User{ID: uuid.NewString(), Username: org + who, Email: org + who + "@x.test", Role: "user", Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
			if err := before.Org(id).CreateUser(u); err != nil {
				t.Fatal(err)
			}
			f.people[org+" "+who] = u
		}
		if err := SetAccountHolderForTest(before, id, f.people[org+" holder"].ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	_, restoredURL := create(name) // the restore point
	f.old, f.restored = open(oldURL), open(restoredURL)
	happen(f)
	if _, err := f.restored.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *eraseFixture) id(who string) string { return f.people[who].ID }

// erase is an erasure in the old database, by the code that does it there.
func (f *eraseFixture) erase(t *testing.T, org string, who ...string) {
	t.Helper()
	work := eraseAgainWork{people: map[string][]string{}}
	for _, w := range who {
		work.people[f.orgs[org]] = append(work.people[f.orgs[org]], f.id(w))
	}
	if err := f.old.auditedTx(nil, func(tx *sql.Tx) error { return f.old.eraseAgainTx(tx, work, time.Now().UTC()) }); err != nil {
		t.Fatal(err)
	}
}

func (f *eraseFixture) end(t *testing.T, org string) {
	t.Helper()
	if err := f.old.auditedTx(nil, func(tx *sql.Tx) error {
		return f.old.eraseAgainTx(tx, eraseAgainWork{orgs: []string{f.orgs[org]}}, time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *eraseFixture) bin(t *testing.T, s *Store, who string, at, until int64) {
	t.Helper()
	carryExec(t, s, `UPDATE users SET status='disabled',deleted_status='active',deleted_by='someone',deleted_at=?,erase_after=? WHERE id=?`, at, until, f.id(who))
}

func (f *eraseFixture) carry(t *testing.T) (KeyringCarryReport, EraseAgainList) {
	t.Helper()
	var list EraseAgainList
	report, err := f.restored.CarryKeyrings(f.old, carryAuditRow(), KeyringCarryOptions{EraseAgain: func(l EraseAgainList) error { list = l; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return report, list
}

func (f *eraseFixture) run(list EraseAgainList, dry bool) (EraseRestoredReport, error) {
	audit := carryAuditRow()
	audit.Action = "system.restored_accounts_erased"
	return f.restored.EraseRestored(list, audit, EraseRestoredOptions{DryRun: dry})
}

// state is every row that an erasure or an ending may change, as text.
func (f *eraseFixture) state(t *testing.T) (out string) {
	t.Helper()
	for _, q := range []string{`SELECT string_agg(o::text,'|' ORDER BY id) FROM orgs o`, `SELECT string_agg(u::text,'|' ORDER BY id) FROM users u`,
		`SELECT COALESCE(string_agg(e::text,'|' ORDER BY subject),'') FROM erased_subjects e`, `SELECT COALESCE(string_agg(k::text,'|' ORDER BY user_id),'') FROM keyrings k`,
		`SELECT COUNT(*)::text FROM audit_events`, `SELECT COUNT(*)::text FROM platform_events`} {
		var part string
		if err := f.restored.db.QueryRow(q).Scan(&part); err != nil {
			t.Fatal(err)
		}
		out += part + "\n"
	}
	return out
}

func (f *eraseFixture) refused(t *testing.T, name string, list EraseAgainList, want ...RefusedRow) {
	t.Helper()
	_ = refusalOf(want) // sorts them: the IDs are random
	before := f.state(t)
	for _, dry := range []bool{true, false} {
		_, err := f.run(list, dry)
		var rows *RefusedRows
		if !errors.As(err, &rows) || !slices.Equal(rows.Rows, want) {
			t.Errorf("%s (trial %v): %v, %+v", name, dry, err, rows)
		}
	}
	if f.state(t) != before {
		t.Fatalf("%s: a refusal changed the database", name)
	}
}

func kindsOf(list EraseAgainList) (out []string) {
	for _, l := range list.Lines {
		out = append(out, l.Kind+" "+l.OrgID+" "+l.UserID)
	}
	return out
}

func userGone(t *testing.T, s *Store, id string) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 0
}

// Who was erased and what ended after the restore point is erased and ended again, an app that
// was ahead of the backup hears of all of it, and a second run changes nothing.
func TestEraseRestoredAfterARestore(t *testing.T) {
	t.Parallel()
	erasedOnly, waits := uuid.NewString(), time.Now().Add(20*24*time.Hour).Unix()
	erasedAt := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	f := newEraseFixture(t, func(f *eraseFixture) {
		// alpha: the holder changed and the first one was erased, as was a member with a keyring.
		carryExec(t, f.restored, `INSERT INTO keyrings(org_id,user_id,version) VALUES (?,?,'v')`, f.orgs["alpha"], f.id("alpha third"))
		f.bin(t, f.restored, "alpha third", time.Now().Unix(), time.Now().Add(time.Hour).Unix()) // waited already at the restore point
		if err := SetAccountHolderForTest(f.old, OrgID{f.orgs["alpha"]}, f.id("alpha second")); err != nil {
			t.Fatal(err)
		}
		f.erase(t, "alpha", "alpha holder", "alpha third")
		// Somebody who came and went after the restore point.
		if err := f.old.auditedTx(nil, func(tx *sql.Tx) error {
			return f.old.tombstoneTx(tx, f.orgs["alpha"], []string{erasedOnly}, erasedAt)
		}); err != nil {
			t.Fatal(err)
		}
		f.end(t, "beta")
		carryExec(t, f.old, `UPDATE orgs SET status='deletion_scheduled',delete_after=?,revision=`+nextOrgRevisionSQL+` WHERE id=?`, waits, f.orgs["gamma"])
	})
	report, list := f.carry(t)
	if report.EraseAgain != 2 || report.EndAgain != 1 || report.ErasedOnly != 1 || report.OrgsWaiting != 1 || report.DeleteAgain != 0 || report.Deletions != 0 {
		t.Fatalf("carry: %+v", report)
	}
	want := []string{"end_org " + f.orgs["beta"] + " ", "holder " + f.orgs["alpha"] + " " + f.id("alpha second")}
	people := []string{f.id("alpha holder"), f.id("alpha third")}
	slices.Sort(people)
	for _, id := range people {
		want = append(want, "erase "+f.orgs["alpha"]+" "+id)
	}
	want = append(want, "erased_only "+f.orgs["alpha"]+" "+erasedOnly, "org_waits "+f.orgs["gamma"]+" ")
	if got := kindsOf(list); !slices.Equal(got, want) {
		t.Fatalf("the list:\n%q\nwant\n%q", got, want)
	}
	if last := list.Lines[len(list.Lines)-1]; last.At.Unix() != waits {
		t.Fatalf("the date is %v", last.At)
	}

	before := f.state(t)
	counts := EraseRestoredReport{Erased: 2, OrgsEnded: 1, Holders: 1, ErasedOnly: 1, OrgsWaiting: 1}
	if got, err := f.run(list, true); err != nil || got != counts || f.state(t) != before {
		t.Fatalf("trial run: %+v, %v", got, err)
	}
	if got, err := f.run(list, false); err != nil || got != counts {
		t.Fatalf("run: %+v, %v", got, err)
	}
	for _, who := range []string{"alpha holder", "alpha third", "beta holder", "beta second", "beta third"} {
		if !userGone(t, f.restored, f.id(who)) {
			t.Errorf("%s is still there", who)
		}
	}
	for _, who := range []string{"alpha second", "gamma holder", "gamma second", "gamma third"} {
		if userGone(t, f.restored, f.id(who)) {
			t.Errorf("%s is gone", who)
		}
	}
	var holder string
	if err := f.restored.db.QueryRow(`SELECT account_holder_user_id FROM orgs WHERE id=?`, f.orgs["alpha"]).Scan(&holder); err != nil || holder != f.id("alpha second") {
		t.Fatalf("alpha's holder is %q, %v", holder, err)
	}
	var at time.Time
	if err := f.restored.db.QueryRow(`SELECT erased_at FROM erased_subjects WHERE subject=?`, erasedOnly).Scan(&at); err != nil || !at.Equal(erasedAt) {
		t.Fatalf("the copied note is from %v, %v", at, err)
	}

	// The app read everything the old database gave out.
	erased, err := f.restored.Platform().SuiteErased(eraseTestClient, list.ErasedRevision, 100)
	if err != nil {
		t.Fatal(err)
	}
	heard := map[string]bool{}
	for _, e := range erased {
		heard[e.Sub] = true
	}
	for _, id := range []string{f.id("alpha holder"), f.id("alpha third"), erasedOnly} {
		if !heard[id] {
			t.Errorf("an app from before the restore doesn't hear that %s was erased", id)
		}
	}
	orgs, err := f.restored.Platform().SuiteOrgs(eraseTestClient, list.OrgRevision, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(orgs, func(o SuiteOrg) bool { return o.ID == f.orgs["beta"] && o.Status == "deleted" }) {
		t.Errorf("an app from before the restore doesn't hear of the ending: %+v", orgs)
	}

	done := f.state(t)
	if got, err := f.run(list, false); err != nil || got != (EraseRestoredReport{AlreadyDone: 5, OrgsWaiting: 1}) || f.state(t) != done {
		t.Fatalf("second run: %+v, %v", got, err)
	}
	if again, l := f.carry(t); again.EraseAgain+again.EndAgain+again.ErasedOnly+again.Deletions != 0 || len(l.Lines) != 1 {
		t.Fatalf("carry after the erasure: %+v, %+v", again, l)
	}
}

// Everything that doesn't fit is refused with nothing written, also what does fit in the same list.
func TestEraseRestoredRefusals(t *testing.T) {
	t.Parallel()
	f := newEraseFixture(t, func(f *eraseFixture) {
		f.erase(t, "alpha", "alpha third")
		// The holder had confirmed beta's erasure for a later date: that date stands.
		beta := f.orgs["beta"]
		carryExec(t, f.restored, `INSERT INTO org_erasures(org_id,holder_user_id,immediate,requested_at) VALUES (?,?,FALSE,CURRENT_TIMESTAMP)`, beta, f.id("beta holder"))
		carryExec(t, f.restored, `UPDATE orgs SET status='deletion_scheduled',delete_after=? WHERE id=?`, time.Now().Add(5*24*time.Hour).Unix(), beta)
	})
	_, list := f.carry(t)
	if len(list.Lines) != 1 {
		t.Fatalf("%+v", list)
	}
	alpha, beta := f.orgs["alpha"], f.orgs["beta"]
	nobody := uuid.NewString()
	with := func(lines ...EraseAgainLine) EraseAgainList {
		l := list
		l.Lines = append(slices.Clone(lines), list.Lines...)
		return l
	}
	f.refused(t, "no such account", with(EraseAgainLine{Kind: AgainErase, OrgID: alpha, UserID: nobody}), RefusedRow{RefusedNoAccount, alpha, nobody})
	f.refused(t, "another organisation", with(EraseAgainLine{Kind: AgainErase, OrgID: alpha, UserID: f.id("beta third")}), RefusedRow{RefusedOtherOrg, alpha, f.id("beta third")})
	f.refused(t, "the holder without a new one", with(EraseAgainLine{Kind: AgainErase, OrgID: alpha, UserID: f.id("alpha holder")}), RefusedRow{RefusedHolder, alpha, f.id("alpha holder")})
	f.refused(t, "a new holder who isn't here", with(EraseAgainLine{Kind: AgainHolder, OrgID: alpha, UserID: nobody}, EraseAgainLine{Kind: AgainErase, OrgID: alpha, UserID: f.id("alpha holder")}),
		RefusedRow{RefusedHolder, alpha, f.id("alpha holder")}, RefusedRow{RefusedHolder, alpha, nobody})
	f.refused(t, "a note about somebody who is here", with(EraseAgainLine{Kind: AgainErasedOnly, OrgID: alpha, UserID: f.id("alpha second"), At: time.Now()}), RefusedRow{RefusedStillExists, alpha, f.id("alpha second")})
	f.refused(t, "an unknown organisation", with(EraseAgainLine{Kind: AgainEndOrg, OrgID: nobody}), RefusedRow{RefusedNoOrg, nobody, ""})

	other := list
	other.Restore = "1:1"
	if _, err := f.run(other, false); !errors.Is(err, ErrEraseRestored) {
		t.Fatalf("another restore's list: %v", err)
	}
	ahead := list
	ahead.ErasedRevision = 1 << 60
	if _, err := f.run(ahead, false); !errors.Is(err, ErrEraseRestored) {
		t.Fatalf("apps are ahead: %v", err)
	}

	f.refused(t, "not due", with(EraseAgainLine{Kind: AgainEndOrg, OrgID: beta}), RefusedRow{RefusedNotDue, beta, ""})

	// Staff opened it.
	gamma := f.orgs["gamma"]
	carryExec(t, f.restored, `UPDATE orgs SET status='active',restore_hold='' WHERE id=?`, gamma)
	f.refused(t, "opened already", with(EraseAgainLine{Kind: AgainEndOrg, OrgID: gamma}), RefusedRow{RefusedOpened, gamma, ""})

	if got, err := f.run(list, false); err != nil || got.Erased != 1 {
		t.Fatalf("the list itself: %+v, %v", got, err)
	}
}

// The list has the highest numbers the old database gave out. A restored database that would
// give out lower ones is refused, for each feed by itself.
func TestEraseRestoredRefusesLowerFeedNumbers(t *testing.T) {
	t.Parallel()
	f := newEraseFixture(t, func(f *eraseFixture) { f.erase(t, "alpha", "alpha third") })
	numbers := func(s *Store) (orgs, erased int64) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT (SELECT MAX(revision) FROM orgs),(SELECT COALESCE(MAX(revision),0) FROM erased_subjects)+`+erasedFeedBaseSQL).Scan(&orgs, &erased); err != nil {
			t.Fatal(err)
		}
		return orgs, erased
	}
	_, list := f.carry(t)
	if orgs, erased := numbers(f.old); orgs == 0 || erased == 0 || list.OrgRevision != orgs || list.ErasedRevision != erased {
		t.Fatalf("the list says %d and %d, the old database %d and %d", list.OrgRevision, list.ErasedRevision, orgs, erased)
	}

	hereOrgs, hereErased := numbers(f.restored)
	before := f.state(t)
	refused := func(what string) {
		t.Helper()
		_, ahead := f.carry(t)
		if ahead.OrgRevision <= hereOrgs && ahead.ErasedRevision <= hereErased {
			t.Fatalf("%s: the list says %d and %d, not above %d and %d", what, ahead.OrgRevision, ahead.ErasedRevision, hereOrgs, hereErased)
		}
		if _, err := f.run(ahead, false); !errors.Is(err, ErrEraseRestored) || !strings.Contains(err.Error(), "higher numbers") || f.state(t) != before {
			t.Fatalf("%s: %v", what, err)
		}
	}
	was := list.OrgRevision
	carryExec(t, f.old, `UPDATE orgs SET revision=? WHERE id=?`, hereOrgs+1, f.orgs["gamma"])
	refused("organisations")
	carryExec(t, f.old, `UPDATE orgs SET revision=? WHERE id=?`, was, f.orgs["gamma"])
	carryExec(t, f.old, `INSERT INTO erased_subjects(subject,org_id,erased_at,revision) VALUES (?,?,CURRENT_TIMESTAMP,?)`, uuid.NewString(), f.orgs["alpha"], hereErased+1)
	refused("erasures")
}

// A deletion that still waits is carried with its keyring and its own dates, also when they have
// passed; one that was cancelled is only named.
func TestCarryKeyringsCarriesDeletions(t *testing.T) {
	t.Parallel()
	deleted := time.Now().Add(-40 * 24 * time.Hour).Unix()
	passed, later := time.Now().Add(-10*24*time.Hour).Unix(), time.Now().Add(9*24*time.Hour).Unix()
	f := newEraseFixture(t, func(f *eraseFixture) {
		f.bin(t, f.old, "alpha second", deleted, passed)
		f.bin(t, f.old, "alpha third", deleted, later)
		f.bin(t, f.restored, "beta third", deleted, later) // cancelled since
		if err := SetAccountHolderForTest(f.old, OrgID{f.orgs["gamma"]}, f.id("gamma second")); err != nil {
			t.Fatal(err)
		}
		f.bin(t, f.old, "gamma holder", deleted, later)
		carryExec(t, f.old, `INSERT INTO keyrings(org_id,user_id,version) VALUES (?,?,'newest')`, f.orgs["alpha"], f.id("alpha third"))
	})
	report, list := f.carry(t)
	if report.Deletions != 3 || report.CancelledSince != 1 || report.Carried != 1 || report.EraseAgain != 0 || report.DeleteAgain != 0 {
		t.Fatalf("%+v", report)
	}
	if got := kindsOf(list); !slices.Equal(got, []string{"cancelled " + f.orgs["beta"] + " " + f.id("beta third")}) {
		t.Fatalf("%q", got)
	}
	dates := func(who string) (out string) {
		t.Helper()
		if err := f.restored.db.QueryRow(`SELECT status||' '||COALESCE(deleted_at,0)||' '||COALESCE(erase_after,0) FROM users WHERE id=?`, f.id(who)).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for who, until := range map[string]int64{"alpha second": passed, "alpha third": later, "gamma holder": later} {
		if got := dates(who); got != fmt.Sprint("disabled ", deleted, " ", until) {
			t.Errorf("%s: %s", who, got)
		}
	}
	var version, holder string
	if err := f.restored.db.QueryRow(`SELECT (SELECT version FROM keyrings WHERE user_id=?),(SELECT account_holder_user_id FROM orgs WHERE id=?)`,
		f.id("alpha third"), f.orgs["gamma"]).Scan(&version, &holder); err != nil || version != "newest" || holder != f.id("gamma second") {
		t.Fatalf("keyring %q, holder %q, %v", version, holder, err)
	}
	done := f.state(t)
	if again, _ := f.carry(t); again.Deletions != 0 || again.Carried != 0 || f.state(t) != done {
		t.Fatalf("second run: %+v", again)
	}
}

// Whom an earlier release deleted has no account in the old database, but the apps hold the data
// until a date. That is a deletion that waits, not an erasure: it is carried with that date.
func TestCarryKeyringsCarriesEarlierDeletions(t *testing.T) {
	t.Parallel()
	later, passed := time.Now().Add(9*24*time.Hour).Unix(), time.Now().Add(-24*time.Hour).Unix()
	f := newEraseFixture(t, func(f *eraseFixture) {
		if err := SetAccountHolderForTest(f.old, OrgID{f.orgs["alpha"]}, f.id("alpha second")); err != nil {
			t.Fatal(err)
		}
		for who, until := range map[string]int64{"alpha holder": later, "beta third": passed, "gamma third": later} {
			carryExec(t, f.old, `INSERT INTO earlier_deletions(subject,org_id,erase_after) SELECT id,org_id,? FROM users WHERE id=?`, until, f.id(who))
			carryExec(t, f.old, `DELETE FROM users WHERE id=?`, f.id(who)) // the trigger leaves its own note
		}
		// gamma third's date came, and the old servers erased the rest.
		if err := f.old.auditedTx(nil, func(tx *sql.Tx) error {
			return f.old.tombstoneTx(tx, f.orgs["gamma"], []string{f.id("gamma third")}, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
	})
	report, list := f.carry(t)
	if report.Deletions != 2 || report.EraseAgain != 1 || report.DeleteAgain != 0 {
		t.Fatalf("%+v", report)
	}
	if got := kindsOf(list); !slices.Equal(got, []string{"erase " + f.orgs["gamma"] + " " + f.id("gamma third")}) {
		t.Fatalf("%q", got)
	}
	for who, until := range map[string]int64{"alpha holder": later, "beta third": passed} {
		var got string
		if err := f.restored.db.QueryRow(`SELECT status||' '||COALESCE(deleted_at,0)||' '||COALESCE(erase_after,0)||COALESCE(deleted_status,'')||COALESCE(deleted_by,'') FROM users WHERE id=?`, f.id(who)).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != fmt.Sprint("disabled ", until-30*24*60*60, " ", until) {
			t.Errorf("%s: %s", who, got)
		}
	}
	var holder string
	if err := f.restored.db.QueryRow(`SELECT account_holder_user_id FROM orgs WHERE id=?`, f.orgs["alpha"]).Scan(&holder); err != nil || holder != f.id("alpha second") {
		t.Fatalf("alpha's holder is %q, %v", holder, err)
	}
	done := f.state(t)
	if again, _ := f.carry(t); again.Deletions != 0 || f.state(t) != done {
		t.Fatalf("second run: %+v", again)
	}
	if got, err := f.run(list, false); err != nil || got.Erased != 1 || userGone(t, f.restored, f.id("alpha holder")) || userGone(t, f.restored, f.id("beta third")) {
		t.Fatalf("the erasure took somebody who waits: %+v, %v", got, err)
	}
}

// What a command did on the restored database after the old one's last use is later use, as a
// server's is; only the fence's and the erasure's own rows are not.
func TestCarryKeyringsNoticesOtherCommands(t *testing.T) {
	t.Parallel()
	f := newEraseFixture(t, func(*eraseFixture) {})
	f.carry(t)
	row := func(action string) *AuditEvent {
		return &AuditEvent{ID: uuid.NewString(), ActorID: cliActor, Action: action, Outcome: "success", CreatedAt: time.Now().UTC().Add(time.Hour)}
	}
	for _, action := range []string{"account.erased", "org.erased"} {
		if err := f.restored.RecordAuditEvent(row(action)); err != nil {
			t.Fatal(err)
		}
	}
	f.carry(t)
	if err := f.restored.RecordAuditEvent(row("platform.token_created")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.restored.CarryKeyrings(f.old, carryAuditRow(), KeyringCarryOptions{}); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), "used later") {
		t.Fatalf("another command's use went unnoticed: %v", err)
	}
}

// Somebody erased in another organisation than the one they have here stops the carry.
func TestCarryKeyringsRefusesAnotherOrganisation(t *testing.T) {
	t.Parallel()
	f := newEraseFixture(t, func(f *eraseFixture) {
		if err := f.old.auditedTx(nil, func(tx *sql.Tx) error {
			if _, err := tx.Exec(`DELETE FROM users WHERE id=?`, f.id("alpha third")); err != nil {
				return err
			}
			return f.old.tombstoneTx(tx, f.orgs["beta"], []string{f.id("alpha third")}, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
	})
	f.carryRefused(t, RefusedRow{RefusedOtherOrg, f.orgs["alpha"], f.id("alpha third")})
}

// So does a deleted holder whose follower isn't here.
func TestCarryKeyringsRefusesAMissingHolder(t *testing.T) {
	t.Parallel()
	f := newEraseFixture(t, func(f *eraseFixture) {
		late := &User{ID: uuid.NewString(), Username: "late", Email: "late@x.test", Role: "user", Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
		if err := f.old.Org(OrgID{f.orgs["gamma"]}).CreateUser(late); err != nil {
			t.Fatal(err)
		}
		f.people["late"] = late
		if err := SetAccountHolderForTest(f.old, OrgID{f.orgs["gamma"]}, late.ID); err != nil {
			t.Fatal(err)
		}
		f.bin(t, f.old, "gamma holder", time.Now().Unix(), time.Now().Add(time.Hour).Unix())
	})
	f.carryRefused(t, RefusedRow{RefusedHolder, f.orgs["gamma"], f.id("late")})
}

// Nobody could sign in as an administrator afterwards, so neither command goes that far.
func TestARestoreKeepsAnAdministrator(t *testing.T) {
	t.Parallel()
	admin := &User{ID: uuid.NewString(), Username: "admin", Email: "admin@x.test", Role: "admin", Status: "active", CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC()}
	f := newEraseFixture(t, func(f *eraseFixture) {
		for _, s := range []*Store{f.old, f.restored} {
			u := *admin
			if err := s.DefaultOrg().CreateUser(&u); err != nil {
				t.Fatal(err)
			}
			// The same account in both: CreateUser takes the time itself.
			carryExec(t, s, `UPDATE users SET created_at=? WHERE id=?`, admin.CreatedAt, u.ID)
		}
		f.people["admin"] = admin
		f.bin(t, f.old, "admin", time.Now().Unix(), time.Now().Add(time.Hour).Unix())
	})
	before := f.state(t)
	if _, err := f.restored.CarryKeyrings(f.old, carryAuditRow(), KeyringCarryOptions{}); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), "administrator") || f.state(t) != before {
		t.Fatalf("carry: %v", err)
	}
	carryExec(t, f.old, `UPDATE users SET status='active',deleted_status=NULL,deleted_by=NULL,deleted_at=NULL,erase_after=NULL WHERE id=?`, admin.ID)
	_, list := f.carry(t)
	before = f.state(t) // the first carry after a restore leaves its audit row, also with nothing to carry
	list.Lines = []EraseAgainLine{{Kind: AgainErase, OrgID: DefaultOrgID, UserID: admin.ID}}
	if _, err := f.run(list, false); !errors.Is(err, ErrEraseRestored) || !strings.Contains(err.Error(), "administrator") || f.state(t) != before {
		t.Fatalf("erase: %v", err)
	}
}

// An organisation from after the restore point has no place for the notes of its erased people.
func TestCarryKeyringsNamesAMissingOrganisation(t *testing.T) {
	t.Parallel()
	var missing string
	f := newEraseFixture(t, func(f *eraseFixture) {
		org, err := CreateOrgForTest(f.old, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		missing = org.id
		if err := f.old.auditedTx(nil, func(tx *sql.Tx) error {
			return f.old.tombstoneTx(tx, org.id, []string{uuid.NewString(), uuid.NewString()}, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
	})
	report, list := f.carry(t)
	if report.OrgsMissing != 1 || report.ErasedOnly != 0 || !slices.Equal(kindsOf(list), []string{"org_missing " + missing + " "}) {
		t.Fatalf("%+v, %q", report, kindsOf(list))
	}
	if got, err := f.run(list, false); err != nil || got != (EraseRestoredReport{}) {
		t.Fatalf("%+v, %v", got, err)
	}
}

func (f *eraseFixture) carryRefused(t *testing.T, want RefusedRow) {
	t.Helper()
	before := f.state(t)
	for _, dry := range []bool{true, false} {
		var rows *RefusedRows
		if _, err := f.restored.CarryKeyrings(f.old, carryAuditRow(), KeyringCarryOptions{DryRun: dry}); !errors.As(err, &rows) || !slices.Equal(rows.Rows, []RefusedRow{want}) {
			t.Errorf("%v, want %+v", err, want)
		}
	}
	if f.state(t) != before {
		t.Fatal("a refusal changed the database")
	}
}

func TestEraseRestoredIsForPostgresOnly(t *testing.T) {
	t.Parallel()
	SkipOnPostgres(t, "refuses SQLite")
	s, _ := newStoreWithUser(t, "user")
	if _, err := s.EraseRestored(EraseAgainList{}, carryAuditRow(), EraseRestoredOptions{}); !errors.Is(err, ErrEraseRestored) {
		t.Fatal(err)
	}
}
