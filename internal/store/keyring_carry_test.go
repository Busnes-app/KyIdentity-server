package store

import (
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/google/uuid"
)

// carryDatabases answers a way to make whole databases, so that one can be a copy of another as
// a restore makes it.
func carryDatabases(t *testing.T) (admin *sql.DB, create func(template string) (name, dbURL string)) {
	t.Helper()
	requirePostgres(t)
	admin, err := sql.Open("pgx", testDatabaseURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	return admin, func(template string) (string, string) {
		t.Helper()
		name := "kt_carry_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
		q := `CREATE DATABASE ` + name + ` TEMPLATE ` + template
		if template == "template0" {
			q += ` ENCODING 'UTF8' LOCALE 'C'`
		}
		if _, err := admin.Exec(q); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
		u, err := url.Parse(testDatabaseURL())
		if err != nil {
			t.Fatal("the test database address is not a URL")
		}
		u.Path = "/" + name
		return name, u.String()
	}
}

func carryExec(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	if _, err := s.db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// carryRing gives a person a keyring whose every value comes from seed, in place of any other.
func carryRing(t *testing.T, s *Store, u *User, seed string, clients ...string) {
	t.Helper()
	carryRingIn(t, s, DefaultOrgID, u, seed, clients...)
}

func carryRingIn(t *testing.T, s *Store, org string, u *User, seed string, clients ...string) {
	t.Helper()
	sealed := strings.Repeat(seed, 80)
	carryExec(t, s, `DELETE FROM keyrings WHERE user_id=?`, u.ID)
	carryExec(t, s, `INSERT INTO keyrings(org_id,user_id,version) VALUES (?,?,?)`, org, u.ID, "version-"+seed)
	for _, w := range [][]string{{"device", strings.Repeat(seed, 64), ""}, {"recovery", "", ""}, {"prf", "", "credential-" + seed}} {
		carryExec(t, s, `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES (?,?,?,?,?,?,?)`,
			org, u.ID, w[0]+"-"+seed, w[0], sealed, w[1], w[2])
	}
	for _, c := range clients {
		carryExec(t, s, `INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES (?,?,?,1,?)`, org, u.ID, c, sealed)
	}
}

// carryRows is everything a person's keyring holds, as text.
func carryRows(t *testing.T, s *Store, u *User) string {
	t.Helper()
	var out string
	if err := s.db.QueryRow(`SELECT COALESCE((SELECT version FROM keyrings WHERE user_id=?),'none')
 || COALESCE((SELECT string_agg(id||kind||sealed||device_hash||credential_id||COALESCE(sign_in_credential,'')||COALESCE(capability_hash,''), ',' ORDER BY id) FROM keyring_wrappers WHERE user_id=?),'')
 || COALESCE((SELECT string_agg(client_id||key_version||sealed, ',' ORDER BY client_id) FROM keyring_app_keys WHERE user_id=?),'')`, u.ID, u.ID, u.ID).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func carryClient(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "public", RedirectURIsJSON: `["https://x.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
}

func carryAuditRow() *AuditEvent {
	return &AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.keyrings_carried", TargetType: "system", Outcome: "success",
		DetailsJSON: `{"reason":"test"}`, CreatedAt: time.Now().UTC()}
}

type carryFixture struct {
	restored, old *Store
	oldURL        string
	people        map[string]*User
}

// newCarryFixture lives through a restore: people get keyrings, the database is copied, the old
// one goes on, and the copy is fenced.
func newCarryFixture(t *testing.T) *carryFixture {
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
	carryClient(t, before, "notes")
	carryClient(t, before, "drive")
	f := &carryFixture{people: map[string]*User{}, oldURL: oldURL}
	for _, who := range []string{"same", "newkey", "changed", "binned", "erased"} {
		f.people[who] = createTestUserNamed(t, before, who)
	}
	carryRing(t, before, f.people["same"], "a", "notes")
	for _, who := range []string{"changed", "binned", "erased"} {
		carryRing(t, before, f.people[who], "b", "notes")
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	_, restoredURL := create(name) // the restore point
	f.old, f.restored = open(oldURL), open(restoredURL)

	carryRing(t, f.old, f.people["newkey"], "c", "notes", "drive")
	carryRing(t, f.old, f.people["changed"], "d", "notes")
	carryRing(t, f.old, f.people["binned"], "e", "notes")
	carryExec(t, f.old, `UPDATE users SET status='disabled',erase_after=? WHERE id=?`, time.Now().Add(time.Hour).Unix(), f.people["binned"].ID)
	carryExec(t, f.old, `DELETE FROM users WHERE id=?`, f.people["erased"].ID)
	f.people["later"] = createTestUserNamed(t, f.old, "later")
	carryRing(t, f.old, f.people["later"], "f", "notes")

	if _, err := f.restored.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *carryFixture) carry(opt KeyringCarryOptions) (KeyringCarryReport, error) {
	return f.restored.CarryKeyrings(f.old, carryAuditRow(), opt)
}

func (f *carryFixture) state(t *testing.T) string {
	t.Helper()
	out := ""
	for _, who := range []string{"same", "newkey", "changed", "binned", "erased"} {
		out += who + carryRows(t, f.restored, f.people[who]) + "\n"
	}
	return out
}

func (f *carryFixture) audits(t *testing.T) int {
	t.Helper()
	return countRows(t, f.restored, `SELECT COUNT(*) FROM audit_events WHERE action='system.keyrings_carried'`)
}

// People who are live in both databases get exactly the old database's keyring; nobody deleted
// since comes back; a second run writes nothing.
func TestCarryKeyringsAfterARestore(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	source, err := OpenCarrySource(f.oldURL, "carry-test")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.db.Exec(`DELETE FROM keyrings`); err == nil {
		t.Fatal("the old database can be written")
	}
	live := f.old
	f.old = source

	want := KeyringCarryReport{InOld: 5, Carried: 2, Unchanged: 1, Deleted: 1, NoAccount: 1, AtRisk: 4, DeleteAgain: 2}
	before := f.state(t)
	var list []KeyringAtRisk
	opt := KeyringCarryOptions{DryRun: true, AtRisk: func(l []KeyringAtRisk) error { list = l; return nil }}
	if got, err := f.carry(opt); err != nil || got != want {
		t.Fatalf("trial run: %+v, %v", got, err)
	}
	if f.state(t) != before || f.audits(t) != 0 {
		t.Fatal("a trial run changed the database")
	}
	after := map[string]string{}
	for _, k := range list {
		after[k.UserID+k.ClientID] = k.After
	}
	id := func(who string) string { return f.people[who].ID }
	if len(list) != 6 || after[id("binned")] != AtRiskDeleteAgain || after[id("erased")] != AtRiskDeleteAgain || after[id("newkey")+"notes"] != AtRiskCarried || after[id("newkey")+"drive"] != AtRiskCarried ||
		after[id("changed")+"notes"] != AtRiskCarried || after[id("later")+"notes"] != AtRiskNoAccount {
		t.Fatalf("at risk: %+v", list)
	}

	opt.DryRun, opt.AtRisk = false, func([]KeyringAtRisk) error { return errors.New("disk full") }
	if _, err := f.carry(opt); err == nil || f.state(t) != before || f.audits(t) != 0 {
		t.Fatalf("carried without its list: %v", err)
	}
	if got, err := f.carry(KeyringCarryOptions{}); err != nil || got != want {
		t.Fatalf("carry: %+v, %v", got, err)
	}
	for _, who := range []string{"same", "newkey", "changed"} {
		if got := carryRows(t, f.restored, f.people[who]); got != carryRows(t, live, f.people[who]) || got == "none" {
			t.Errorf("%s: not the old database's keyring", who)
		}
	}
	for _, who := range []string{"binned", "erased"} {
		if !strings.Contains(before, who+carryRows(t, f.restored, f.people[who])+"\n") {
			t.Errorf("%s: a deleted person's rows were touched", who)
		}
	}
	if carryRows(t, f.restored, f.people["later"]) != "none" || f.audits(t) != 1 {
		t.Fatal("somebody without an account got a keyring, or the audit row is missing")
	}
	var details string
	if err := f.restored.db.QueryRow(`SELECT details_json FROM audit_events WHERE action='system.keyrings_carried'`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	for _, u := range f.people {
		if strings.Contains(details, u.ID) || strings.Contains(details, `"`+u.Username+`"`) {
			t.Fatal("the audit row names people")
		}
	}

	again := want
	again.Carried, again.Unchanged, again.AtRisk = 0, 3, 1
	done := f.state(t)
	if got, err := f.carry(KeyringCarryOptions{}); err != nil || got != again || f.state(t) != done || f.audits(t) != 1 {
		t.Fatalf("second run: %+v, %v", got, err)
	}
}

// A passkey that opens data is carried with its link only if the restored database has that very
// passkey for that person. One removed after the backup is there again and opens nothing.
func TestCarryKeyringsWithDataPasskeys(t *testing.T) {
	t.Parallel()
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
	link := func(s *Store, c *WebAuthnCredential) {
		t.Helper()
		w := opensWith(c)
		carryExec(t, s, `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id,sign_in_credential,capability_hash) VALUES (?,?,?,'prf',?,'',?,?,?)`,
			DefaultOrgID, c.UserID, w.ID, w.Sealed, w.CredentialID, c.ID, w.CapabilityHash)
	}
	name, oldURL := create("template0")
	before := open(oldURL)
	people, passkeys := map[string]*User{}, map[string]*WebAuthnCredential{}
	for _, who := range []string{"kept", "linked", "removed", "added", "another", "swapped"} {
		people[who] = createTestUserNamed(t, before, who)
		carryRing(t, before, people[who], "a")
		passkeys[who] = testPasskey(t, before, people[who].ID)
	}
	for _, who := range []string{"kept", "removed"} {
		link(before, passkeys[who])
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	_, restoredURL := create(name) // the restore point
	old, restored := open(oldURL), open(restoredURL)

	link(old, passkeys["linked"])
	carryExec(t, old, `DELETE FROM webauthn_credentials WHERE id=?`, passkeys["removed"].ID)
	for range 2 {
		link(old, testPasskey(t, old, people["added"].ID))
	}
	// The same ID, but another passkey, or another person's.
	link(old, passkeys["another"])
	carryExec(t, restored, `UPDATE webauthn_credentials SET credential_id='another' WHERE id=?`, passkeys["another"].ID)
	link(old, passkeys["swapped"])
	carryExec(t, restored, `UPDATE webauthn_credentials SET user_id=? WHERE id=?`, people["kept"].ID, passkeys["swapped"].ID)

	links := func(s *Store, who string) int {
		t.Helper()
		return countRows(t, s, `SELECT COUNT(*) FROM keyring_wrappers WHERE user_id='`+people[who].ID+`' AND sign_in_credential IS NOT NULL`)
	}
	report, err := restored.FenceRestoredDatabase(fenceAudit(), false, false, true)
	if err != nil || report.PasskeyLinks != 2 || links(restored, "removed") != 1 {
		t.Fatalf("fence: %+v, %v", report, err)
	}
	want := KeyringCarryReport{InOld: 6, Carried: 2, Unchanged: 4, PasskeysLeft: 4, PasskeyLinks: 2}
	var list []KeyringAtRisk
	if got, err := restored.CarryKeyrings(old, carryAuditRow(), KeyringCarryOptions{DryRun: true}); err != nil || got != want {
		t.Fatalf("trial run: %+v, %v", got, err)
	}
	audit := carryAuditRow()
	if got, err := restored.CarryKeyrings(old, audit, KeyringCarryOptions{AtRisk: func(l []KeyringAtRisk) error { list = l; return nil }}); err != nil || got != want {
		t.Fatalf("carry: %+v, %v", got, err)
	}
	left := map[string]bool{}
	for _, k := range list {
		if k.After != AtRiskPasskeyLeft || k.ClientID != "" {
			t.Fatalf("at risk: %+v", k)
		}
		left[k.UserID] = true
	}
	if len(list) != 3 || !left[people["added"].ID] || !left[people["another"].ID] || !left[people["swapped"].ID] {
		t.Fatalf("at risk: %+v", list)
	}
	if !strings.Contains(audit.DetailsJSON, `"passkeysLeftOut":4`) {
		t.Fatal(audit.DetailsJSON)
	}
	for _, who := range []string{"kept", "linked", "removed"} {
		if got := carryRows(t, restored, people[who]); got != carryRows(t, old, people[who]) {
			t.Errorf("%s: not the old database's keyring", who)
		}
	}
	for who, n := range map[string]int{"kept": 1, "linked": 1, "removed": 0, "added": 0, "another": 0, "swapped": 0} {
		if got := links(restored, who); got != n {
			t.Errorf("%s: %d linked, not %d", who, got, n)
		}
		if got := countRows(t, restored, `SELECT COUNT(*) FROM keyring_wrappers WHERE user_id='`+people[who].ID+`' AND sign_in_credential IS NULL`); got != 3 {
			t.Errorf("%s: %d other wrappers", who, got)
		}
	}
	if countRows(t, restored, `SELECT COUNT(*) FROM webauthn_credentials WHERE id='`+passkeys["removed"].ID+`'`) != 1 {
		t.Error("the removed passkey should still sign in after a restore")
	}
	want.Carried, want.Unchanged = 0, 6
	if got, err := restored.CarryKeyrings(old, carryAuditRow(), KeyringCarryOptions{}); err != nil || got != want {
		t.Fatalf("second run: %+v, %v", got, err)
	}
}

// The fence writes an audit row for every customer organisation. Those rows are no use of the
// restored database, also after a second fence; any other later row is.
func TestCarryKeyringsOfSeveralOrganisations(t *testing.T) {
	t.Parallel()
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
	var orgs []string
	var people []*User
	for _, status := range []string{"active", "active", "suspended", "deleted"} {
		org, err := CreateOrgForTest(before, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		orgs = append(orgs, org.id)
		for range 2 {
			id := uuid.NewString()
			u := &User{ID: id, Username: id, Email: id + "@x.test", Role: "user", Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
			if err := before.Org(org).CreateUser(u); err != nil {
				t.Fatal(err)
			}
			if status == "active" {
				carryRingIn(t, before, org.id, u, "a", "notes")
				people = append(people, u)
			}
		}
		if status == "deleted" { // only from a deletion whose date has passed
			carryExec(t, before, `UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id=?`, org.id)
			carryExec(t, before, `UPDATE orgs SET status='deleted',name='' WHERE id=?`, org.id)
		} else if status != "active" {
			carryExec(t, before, `UPDATE orgs SET status=? WHERE id=?`, status, org.id)
		}
	}
	staff, err := CreateOrgForTest(before, "staff")
	if err != nil {
		t.Fatal(err)
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	_, restoredURL := create(name)
	old, restored := open(oldURL), open(restoredURL)
	for i, u := range people {
		carryRingIn(t, old, orgs[i/2], u, "b", "notes")
	}

	fence := func(again bool) string {
		t.Helper()
		audit := fenceAudit()
		if _, err := restored.FenceRestoredDatabase(audit, again, false, true); err != nil {
			t.Fatal(err)
		}
		var details string
		if err := restored.db.QueryRow(`SELECT details_json FROM audit_events WHERE org_id=? AND action=? ORDER BY created_at DESC LIMIT 1`, orgs[0], restoreOrgAction).Scan(&details); err != nil {
			t.Fatal(err)
		}
		return details
	}
	trial := func() error {
		_, err := restored.CarryKeyrings(old, carryAuditRow(), KeyringCarryOptions{DryRun: true})
		return err
	}
	// Each row on its own, right after the fence.
	foreign := func(details string) {
		t.Helper()
		var fenced time.Time
		if err := restored.db.QueryRow(`SELECT MAX(created_at) FROM audit_events WHERE action=?`, restoreOrgAction).Scan(&fenced); err != nil {
			t.Fatal(err)
		}
		for name, row := range map[string]struct {
			org, target, actor, action, details string
			at                                  time.Time
			drop                                string // the fence's own row, put away so that this one is no second one
		}{
			"a sign-in":                    {orgs[0], "somebody", "somebody", "auth.login", `{}`, fenced, ""},
			"a second row":                 {orgs[0], orgs[0], "system", restoreOrgAction, details, fenced, ""},
			"without a run":                {orgs[0], orgs[0], "system", restoreOrgAction, `{"reason":"restore_reconciliation"}`, fenced, orgs[0]},
			"without details":              {orgs[0], orgs[0], "system", restoreOrgAction, ``, fenced, orgs[0]},
			"of a run nobody knows":        {orgs[0], orgs[0], "system", restoreOrgAction, `{"restore":"` + restoreGeneration(fenced.Add(time.Hour)) + `"}`, fenced, orgs[0]},
			"later than its run":           {orgs[0], orgs[0], "system", restoreOrgAction, details, fenced.Add(time.Second), orgs[0]},
			"by somebody":                  {orgs[0], orgs[0], "somebody", restoreOrgAction, details, fenced, orgs[0]},
			"about another organisation":   {orgs[0], orgs[1], "system", restoreOrgAction, details, fenced, orgs[0]},
			"for the staff's organisation": {staff.id, staff.id, "system", restoreOrgAction, details, fenced, ""},
		} {
			id, away := uuid.NewString(), fenced.Add(-240*time.Hour)
			if row.drop != "" {
				// A system.* row is no use of the database, so only the row below can refuse.
				carryExec(t, restored, `UPDATE audit_events SET created_at=?,action='system.away' WHERE org_id=? AND action=? AND created_at=?`, away, row.drop, restoreOrgAction, fenced)
			}
			carryExec(t, restored, `INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at) VALUES (?,?,?,'',?,?,'org','','','success',?,?)`,
				row.org, id, row.actor, row.action, row.target, row.details, row.at)
			if err := trial(); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), "the wrong way round") {
				t.Errorf("%s: %v", name, err)
			}
			carryExec(t, restored, `DELETE FROM audit_events WHERE id=?`, id)
			carryExec(t, restored, `UPDATE audit_events SET created_at=?,action=? WHERE action='system.away'`, fenced, restoreOrgAction)
			if err := trial(); err != nil {
				t.Fatalf("after %s: %v", name, err)
			}
		}
	}
	holds := func() int {
		return countRows(t, restored, `SELECT COUNT(*) FROM audit_events WHERE action='`+restoreOrgAction+`'`)
	}

	first := fence(false)
	if holds() != len(orgs) {
		t.Fatalf("%d rows for %d organisations", holds(), len(orgs))
	}
	foreign(first)
	second := fence(true)
	if holds() != 2*len(orgs) || second == first {
		t.Fatalf("%d rows after a second fence: %s", holds(), second)
	}
	foreign(second)

	if got, err := restored.CarryKeyrings(old, carryAuditRow(), KeyringCarryOptions{}); err != nil || got.Carried != len(people) {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, u := range people {
		if carryRows(t, restored, u) != carryRows(t, old, u) {
			t.Error("a keyring was not carried")
		}
	}
	if got, err := restored.CarryKeyrings(old, carryAuditRow(), KeyringCarryOptions{}); err != nil || got.Carried != 0 || got.Unchanged != len(people) {
		t.Fatalf("second run: %+v, %v", got, err)
	}
}

// Two databases that don't fit together are refused with nothing written.
func TestCarryKeyringsRefusals(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	before := f.state(t)
	refused := func(name, text string, opt KeyringCarryOptions) {
		t.Helper()
		for _, dry := range []bool{true, false} {
			opt.DryRun = dry
			if _, err := f.carry(opt); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), text) {
				t.Errorf("%s (trial %v): %v", name, dry, err)
			}
		}
		if f.state(t) != before || f.audits(t) != 0 {
			t.Fatalf("%s: a refusal changed the database", name)
		}
	}
	none := KeyringCarryOptions{}

	fenced, err := f.restored.GetSetting(RestoreFenceSetting)
	if err != nil {
		t.Fatal(err)
	}
	carryExec(t, f.restored, `DELETE FROM system_settings WHERE key=?`, RestoreFenceSetting)
	refused("not fenced", "isn't fenced", none)
	if err := f.restored.SetSetting(RestoreFenceSetting, fenced); err != nil {
		t.Fatal(err)
	}

	if err := f.restored.SetSetting(config.ReplicaConfigSetting, `{}`); err != nil {
		t.Fatal(err)
	}
	refused("a server ran", "a server has started", none)
	carryExec(t, f.restored, `DELETE FROM system_settings WHERE key=?`, config.ReplicaConfigSetting)

	for name, s := range map[string]*Store{"restored": f.restored, "old": f.old} {
		top := migrations[len(migrations)-1]
		carryExec(t, s, `DELETE FROM schema_migrations WHERE version=?`, top.version)
		refused("older schema", "the "+name+" database has the schema of an older release", none)
		carryExec(t, s, `INSERT INTO schema_migrations(version,name,applied_at) VALUES (?,?,?)`, top.version, top.name, time.Now().UTC())
	}

	later := &AuditEvent{ID: uuid.NewString(), ActorID: "x", Action: "auth.login", Outcome: "success", CreatedAt: time.Now().UTC().Add(time.Hour)}
	if err := f.restored.RecordAuditEvent(later); err != nil {
		t.Fatal(err)
	}
	refused("the wrong way round", "the wrong way round", none)
	carryExec(t, f.restored, `DELETE FROM audit_events WHERE id=?`, later.ID)

	carryRing(t, f.restored, f.people["newkey"], "z", "notes")
	before = f.state(t)
	carryExec(t, f.old, `DELETE FROM keyrings WHERE user_id=?`, f.people["newkey"].ID)
	refused("a keyring only in the restored one", "none in the old one", none)
	carryExec(t, f.restored, `DELETE FROM keyrings WHERE user_id=?`, f.people["newkey"].ID)
	carryRing(t, f.old, f.people["newkey"], "c", "notes", "drive")

	// Only people who are carried need a client: "later" and "binned" have the only keys for this one.
	carryClient(t, f.old, "photos")
	for _, who := range []string{"later", "binned"} {
		carryExec(t, f.old, `INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES (?,?,'photos',1,?)`,
			DefaultOrgID, f.people[who].ID, strings.Repeat("p", 80))
	}
	if got, err := f.carry(KeyringCarryOptions{DryRun: true}); err != nil || got.AppKeysLeft != 0 || got.Carried != 2 {
		t.Fatalf("a client nobody carried needs: %+v, %v", got, err)
	}
	before = f.state(t)
	refused("a client nobody carried needs", "--without-client photos", KeyringCarryOptions{WithoutClients: []string{"photos"}})

	carryExec(t, f.restored, `DELETE FROM oauth_clients WHERE id='drive'`)
	before = f.state(t)
	refused("a client is missing", "no OAuth client drive", none)
	refused("a client that is there", "--without-client notes", KeyringCarryOptions{WithoutClients: []string{"drive", "notes"}})

	// Another account that got the same ID keeps what it has.
	carryExec(t, f.restored, `UPDATE users SET created_at=? WHERE id=?`, time.Now().UTC(), f.people["changed"].ID)
	changed := carryRows(t, f.restored, f.people["changed"])
	left := KeyringCarryOptions{WithoutClients: []string{"drive"}}
	got, err := f.carry(left)
	if err != nil || got.AppKeysLeft != 1 || got.OtherAccount != 1 || got.Carried != 1 || f.audits(t) != 1 {
		t.Fatalf("without a client: %+v, %v", got, err)
	}
	if rows := carryRows(t, f.restored, f.people["newkey"]); !strings.Contains(rows, "notes1") || strings.Contains(rows, "drive") || carryRows(t, f.restored, f.people["changed"]) != changed {
		t.Fatal("the wrong rows were left out")
	}
	if got, err := f.carry(left); err != nil || got.Carried != 0 || f.audits(t) != 1 {
		t.Fatalf("second run without a client: %+v, %v", got, err)
	}
}

// Rows a policy would hide are a refusal, never a smaller copy.
func TestCarryKeyringsRefusesHiddenRows(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	admin, _ := carryDatabases(t)
	role := "kt_carry_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	if _, err := admin.Exec(`CREATE ROLE ` + role); err != nil {
		t.Fatal(err)
	}
	owner := f.old
	t.Cleanup(func() {
		_, _ = owner.db.Exec(`DROP OWNED BY ` + role)
		if _, err := admin.Exec(`DROP ROLE ` + role); err != nil {
			t.Error(err)
		}
	})
	for _, q := range []string{`GRANT USAGE ON SCHEMA public TO ` + role, `GRANT SELECT,UPDATE ON ALL TABLES IN SCHEMA public TO ` + role} {
		carryExec(t, f.old, q)
	}
	u, err := url.Parse(f.oldURL)
	if err != nil {
		t.Fatal("not a URL")
	}
	q := u.Query()
	q.Set("role", role)
	u.RawQuery = q.Encode()
	source, err := OpenCarrySource(u.String(), "carry-test")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	var user string
	if err := source.rdb.QueryRow(`SELECT current_user`).Scan(&user); err != nil || user != role {
		t.Fatalf("the test reads as %q: %v", user, err)
	}
	// The role in the address changes current_user, not whose sessions these are.
	if n, err := source.OtherSessions("carry-test"); err != nil || n < 1 {
		t.Fatalf("the other sessions of the login: %d, %v", n, err)
	}
	f.old = source
	if _, err := f.carry(KeyringCarryOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	before := f.state(t)
	carryExec(t, owner, `REVOKE UPDATE ON orgs FROM `+role)
	if _, err := f.carry(KeyringCarryOptions{}); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), "may not lock the tables of the old database") {
		t.Fatal(err)
	}
	carryExec(t, owner, `GRANT UPDATE ON orgs TO `+role)
	carryExec(t, owner, `ALTER TABLE keyring_app_keys ENABLE ROW LEVEL SECURITY`)
	if _, err := f.carry(KeyringCarryOptions{}); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), "may not read every row of the old database") {
		t.Fatal(err)
	}
	if f.state(t) != before {
		t.Fatal("a refusal changed the database")
	}
}

func TestCarryKeyringsIsForPostgresOnly(t *testing.T) {
	t.Parallel()
	SkipOnPostgres(t, "refuses SQLite")
	s, _ := newStoreWithUser(t, "user")
	if _, err := s.CarryKeyrings(s, carryAuditRow(), KeyringCarryOptions{}); !errors.Is(err, ErrKeyringCarry) {
		t.Fatal(err)
	}
}

// From before the old database is read until the restored one has committed, no server can change
// a keyring in the old one, also when its address names the schema in another way; a server that is writing when the command comes is a refusal.
func TestCarryKeyringsHoldsTheOldDatabase(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	before := f.state(t)
	u, err := url.Parse(f.oldURL)
	if err != nil {
		t.Fatal("not a URL")
	}
	q := u.Query()
	q.Set("search_path", "public")
	u.RawQuery = q.Encode()
	source, err := OpenCarrySource(u.String(), "carry-test")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	server := f.old
	f.old = source

	busy, err := server.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := busy.Exec(`UPDATE keyrings SET version=version`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.carry(KeyringCarryOptions{}); !errors.Is(err, ErrKeyringCarry) || !strings.Contains(err.Error(), "still writing to the old database") {
		t.Fatal(err)
	}
	if err := busy.Rollback(); err != nil {
		t.Fatal(err)
	}

	free := func() bool {
		t.Helper()
		for _, table := range []string{"users", "keyrings", "keyring_wrappers", "keyring_app_keys"} {
			tx, err := server.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(`LOCK TABLE ` + table + ` IN ROW EXCLUSIVE MODE NOWAIT`) // what any write takes
			_ = tx.Rollback()
			if err != nil {
				return false
			}
		}
		return true
	}
	stop := errors.New("a server came")
	asked := 0
	for _, answer := range []error{stop, nil} {
		_, err := f.carry(KeyringCarryOptions{Alone: func() error {
			asked++
			if free() {
				t.Error("a server could write to the old database during the carry")
			}
			return answer
		}, AtRisk: func([]KeyringAtRisk) error {
			if free() {
				t.Error("a server could write to the old database before the commit")
			}
			return nil
		}})
		if !errors.Is(err, answer) {
			t.Fatal(err)
		}
		if (answer != nil) != (f.state(t) == before) {
			t.Fatalf("after %v the database is wrong", answer)
		}
		if !free() {
			t.Fatal("the old database stays locked")
		}
	}
	if asked != 2 {
		t.Fatalf("asked %d times", asked)
	}
}

// A lost connection to the old database gives up the lock, so nothing is committed.
func TestCarryKeyringsNeedsTheLockUntilTheEnd(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	before := f.state(t)
	_, err := f.carry(KeyringCarryOptions{AtRisk: func([]KeyringAtRisk) error {
		_, err := f.old.atomicDB().Exec(`SELECT pg_terminate_backend(l.pid) FROM pg_locks l JOIN pg_database d ON d.oid=l.database
 WHERE l.relation='keyrings'::regclass AND l.mode='ShareLock' AND d.datname=current_database()`)
		return err
	}})
	if err == nil || !strings.Contains(err.Error(), "the connection to the old database was lost") {
		t.Fatal(err)
	}
	if f.state(t) != before || f.audits(t) != 0 {
		t.Fatal("it was carried without the lock")
	}
}

// A commit that answers with an error is looked up: carried, not carried, or not known.
func TestCarryKeyringsSettlesACommit(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	before := f.state(t)
	carryExec(t, f.restored, `CREATE FUNCTION carry_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not at commit'; END $$`)
	carryExec(t, f.restored, `CREATE CONSTRAINT TRIGGER carry_fail AFTER INSERT ON keyrings DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION carry_fail()`)
	if _, err := f.carry(KeyringCarryOptions{}); err == nil || errors.Is(err, ErrCarryUncertain) || !strings.Contains(err.Error(), "not at commit") {
		t.Fatal(err)
	}
	if f.state(t) != before || f.audits(t) != 0 {
		t.Fatal("a failed commit changed the database")
	}
	carryExec(t, f.restored, `DROP TRIGGER carry_fail ON keyrings`)

	row := carryAuditRow()
	if _, err := f.restored.CarryKeyrings(f.old, row, KeyringCarryOptions{}); err != nil {
		t.Fatal(err)
	}
	lost := errors.New("lost")
	if err := f.restored.settleCarry(row.ID, lost); err != nil {
		t.Fatal("a commit that happened:", err)
	}
	if err := f.restored.settleCarry(uuid.NewString(), lost); err != lost {
		t.Fatal("a commit that didn't happen:", err)
	}
	if err := f.restored.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.restored.settleCarry(row.ID, lost); !errors.Is(err, ErrCarryUncertain) || !errors.Is(err, lost) {
		t.Fatal("a commit nobody can look up:", err)
	}
}

// The lock lost between the last look and the commit: the carry stands, but it says so, and
// another run brings what changed meanwhile.
func TestCarryKeyringsNoticesALockLostAtTheCommit(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	u, err := url.Parse(f.oldURL)
	if err != nil {
		t.Fatal("not a URL")
	}
	// Deferred, so it runs in the COMMIT.
	carryExec(t, f.restored, `CREATE FUNCTION carry_cut() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 PERFORM pg_terminate_backend(l.pid, 5000) FROM pg_locks l JOIN pg_database d ON d.oid=l.database
 WHERE l.locktype='relation' AND l.mode='ShareLock' AND d.datname='`+strings.TrimPrefix(u.Path, "/")+`'; RETURN NULL; END $$`)
	carryExec(t, f.restored, `CREATE CONSTRAINT TRIGGER carry_cut AFTER INSERT ON keyring_wrappers DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION carry_cut()`)
	if _, err := f.carry(KeyringCarryOptions{}); !errors.Is(err, ErrCarryStale) {
		t.Fatal(err)
	}
	if f.audits(t) != 1 {
		t.Fatal("it was not carried")
	}
	carryExec(t, f.restored, `DROP TRIGGER carry_cut ON keyring_wrappers`)
	withdrawn := f.people["changed"]
	carryExec(t, f.old, `DELETE FROM keyring_wrappers WHERE user_id=? AND kind='device'`, withdrawn.ID)
	if got, err := f.carry(KeyringCarryOptions{}); err != nil || got.Carried != 1 || carryRows(t, f.restored, withdrawn) != carryRows(t, f.old, withdrawn) {
		t.Fatalf("the next run: %+v, %v", got, err)
	}
}

// The hourly limit on transfers to a new browser goes on after the carry.
func TestCarryKeyringsKeepsTheTransferLimit(t *testing.T) {
	t.Parallel()
	f := newCarryFixture(t)
	who := f.people["changed"]
	carryExec(t, f.restored, `INSERT INTO keyring_transfer_ledger(org_id,user_id,id,created_at) VALUES (?,?,'used',?)`, DefaultOrgID, who.ID, time.Now().Unix())
	if got, err := f.carry(KeyringCarryOptions{}); err != nil || got.Carried != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	if carryRows(t, f.restored, who) != carryRows(t, f.old, who) || countRows(t, f.restored, `SELECT COUNT(*) FROM keyring_transfer_ledger WHERE id='used'`) != 1 {
		t.Fatal("the keyring wasn't replaced, or its ledger is gone")
	}
}
