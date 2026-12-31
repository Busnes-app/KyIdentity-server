package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const putBackMail = "kypost"

// putBackFixture is an eraseFixture whose calendar and mail get updates. The organisation delta
// (holder, second, third) and alpha's late member came after the restore point.
type putBackFixture struct {
	*eraseFixture
	lists []AppPeople
}

func newPutBackFixture(t *testing.T, happen func(f *eraseFixture)) *putBackFixture {
	t.Helper()
	f := &putBackFixture{}
	f.eraseFixture = newEraseFixture(t, func(f *eraseFixture) {
		for _, s := range []*Store{f.old, f.restored} {
			carryExec(t, s, `INSERT INTO system_settings(key,value) VALUES('suite_email_domains','["mail.test"]') ON CONFLICT(key) DO UPDATE SET value=excluded.value`)
			carryClient(t, s, putBackMail)
			for client, kind := range map[string]string{eraseTestClient: "suite_webhook", putBackMail: "kypost"} {
				carryExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES(?,?,?,'https://x.test/cb','x','active')`, "sys-"+client, client, kind)
				carryExec(t, s, `DELETE FROM app_registry WHERE system_id=?`, "sys-"+client)
				carryExec(t, s, `UPDATE app_registry SET system_id=? WHERE client_id=?`, "sys-"+client, client)
			}
		}
		org, err := CreateOrgForTest(f.old, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		f.orgs["delta"] = org.id
		carryExec(t, f.old, `UPDATE orgs SET name='Delta Ltd',plan='team',max_seats=3,storage_bytes=500,billing_ref='bill-delta',billing_revision=7 WHERE id=?`, org.id)
		carryExec(t, f.old, `INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) SELECT ?,id,TRUE,'{}' FROM app_registry WHERE client_id IN (?,?)`, org.id, eraseTestClient, putBackMail)
		for _, who := range []string{"delta holder", "delta second", "delta third", "alpha late"} {
			name, _ := strings.CutPrefix(who, "")
			at, _, _ := strings.Cut(who, " ")
			u := &User{ID: uuid.NewString(), Username: strings.ReplaceAll(name, " ", ""), DisplayName: "Name of " + who, Email: strings.ReplaceAll(name, " ", "") + "@x.test", Role: "user", Status: "active",
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
			if err := f.old.Org(OrgID{f.orgs[at]}).CreateUser(u); err != nil {
				t.Fatal(err)
			}
			f.people[who] = u
		}
		if err := SetAccountHolderForTest(f.old, org, f.id("delta holder")); err != nil {
			t.Fatal(err)
		}
		if happen != nil {
			happen(f)
		}
	})
	f.lists = f.appLists()
	return f
}

// appLists is what the apps and billing would give: everybody, also who was erased meanwhile.
func (f *putBackFixture) appLists() []AppPeople {
	calendar, mail, billing := AppPeople{Client: eraseTestClient}, AppPeople{Client: putBackMail}, AppPeople{Client: BillingList}
	for name, id := range f.orgs {
		calendar.Rows = append(calendar.Rows, AppPeopleRow{Org: id, Active: true})
		b := AppPeopleRow{Org: id, Active: true, BillingRef: "bill-" + name, Plan: "team", MaxSeats: 3, StorageBytes: 500, Revision: 7, HolderEmail: name + "holder@x.test", HolderName: "Holder"}
		billing.Rows = append(billing.Rows, b)
	}
	for who, u := range f.people {
		at, _, _ := strings.Cut(who, " ")
		r := AppPeopleRow{User: u.ID, Org: f.orgs[at], Active: true, Name: "App's " + who, Email: u.Email}
		calendar.Rows = append(calendar.Rows, r)
		if at == "delta" {
			r.Email, r.Mailbox = "", u.Username+"@mail.test"
			mail.Rows = append(mail.Rows, r)
		}
	}
	return []AppPeople{calendar, mail, billing}
}

func (f *putBackFixture) list(client string) *AppPeople {
	return &f.lists[slices.IndexFunc(f.lists, func(l AppPeople) bool { return l.Client == client })]
}

func (f *putBackFixture) putBack(old *Store, dry bool) (PutBackReport, map[string]string, error) {
	audit, lines := carryAuditRow(), map[string]string{}
	audit.Action = "system.restored_records_added"
	report, err := f.restored.PutBackRecords(audit, PutBackOptions{Lists: f.lists, Old: old, DryRun: dry, Report: func(all []PutBackLine) error {
		for _, l := range all {
			lines[l.OrgID+l.UserID] = l.Kind + " " + strings.Join(l.Notes, " ")
		}
		return nil
	}})
	return report, lines, err
}

func (f *putBackFixture) mustPutBack(t *testing.T, old *Store, want PutBackReport) map[string]string {
	t.Helper()
	report, lines, err := f.putBack(old, false)
	if err != nil || report != want {
		t.Fatalf("put back: %+v, %v; want %+v\n%v", report, err, want, lines)
	}
	return lines
}

func (f *putBackFixture) text(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	all, err := scanStrings(s.db.Query(query, args...))
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return strings.Join(all, "\n")
}

// release ends the hold that every restore puts on the connections.
func (f *putBackFixture) release(t *testing.T) {
	t.Helper()
	for _, client := range []string{eraseTestClient, putBackMail} {
		if err := f.restored.ResumeProvisioning("sys-"+client, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// updates are the updates an app gets about somebody, as the worker sends them.
func (f *putBackFixture) updates(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for {
		events, err := f.restored.ClaimDueSyncEvents(100, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 {
			return out
		}
		for _, ev := range events {
			if int64(ev.DeliveryRevision) < time.Now().Add(-time.Minute).UnixMilli() {
				t.Errorf("an app would drop revision %d", ev.DeliveryRevision)
			}
			out[ev.SystemID+" "+ev.UserID] = append(out[ev.SystemID+" "+ev.UserID], ev.EventType+" "+ev.PayloadJSON)
			if ok, err := f.restored.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
				t.Fatalf("begin: %v, %v", ok, err)
			}
			if err := f.restored.FinishSyncDelivery(ev, "delivered", "", 1, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// bare checks that an update closes the account and says nothing else about it.
func bare(t *testing.T, id string, updates []string) {
	t.Helper()
	if len(updates) != 1 {
		t.Errorf("%d updates about %s: %q", len(updates), id, updates)
		return
	}
	kind, body, _ := strings.Cut(updates[0], " ")
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"userName", "displayName", "name", "emails", "roles", "ky_mailbox"} {
		if got[name] != nil {
			t.Errorf("the update carries %s: %s", name, body)
		}
	}
	if kind != "user.updated" || got["active"] != false || got["ky_reason"] != LogoutOrgNotActive {
		t.Errorf("update %s %s", kind, body)
	}
}

// With the old database people and organisations come back as they were there, closed; the
// commands after it still run, and who was erased after the restore point is erased again.
func TestPutBackRecordsWithTheOldDatabase(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, func(f *eraseFixture) {
		carryRingIn(t, f.old, f.orgs["alpha"], f.people["alpha late"], "a", "notes")
		f.erase(t, "delta", "delta third")
		f.bin(t, f.old, "delta second", time.Now().Unix(), time.Now().Add(20*24*time.Hour).Unix())
	})
	before := f.state(t)
	want := PutBackReport{People: 4, Orgs: 1, Known: 9}
	if got, _, err := f.putBack(f.old, true); err != nil || got != want || f.state(t) != before {
		t.Fatalf("trial: %+v, %v", got, err)
	}
	lines := f.mustPutBack(t, f.old, want)
	delta := f.orgs["delta"]
	if got := lines[delta+f.id("delta third")]; !strings.Contains(got, PutBackWasDeleted) || strings.Contains(got, PutBackMayBeErased) {
		t.Errorf("the erased one: %q", got)
	}
	org := `SELECT name||'|'||kind||'|'||status||'|'||status_reason||'|'||plan||'|'||max_seats||'|'||storage_bytes||'|'||billing_ref||'|'||billing_revision||'|'||account_holder_user_id FROM orgs WHERE id=?`
	if got, want := f.text(t, f.restored, org, delta), "Delta Ltd|customer|suspended|"+restoreOrgReason+"|team|3|500|bill-delta|7|"+f.id("delta holder"); got != want {
		t.Errorf("delta is\n%s, want\n%s", got, want)
	}
	if got := f.text(t, f.restored, `SELECT username||'|'||display_name||'|'||email||'|'||status||'|'||pending||'|'||email_unsettled||'|'||(restore_hold<>'')||'|'||(password_hash='') FROM users WHERE id=?`, f.id("alpha late")); got != "alphalate|Name of alpha late|alphalate@x.test|disabled|true|true|true|true" {
		t.Errorf("alpha late is %s", got)
	}

	done := f.state(t)
	if got, _, err := f.putBack(f.old, false); err != nil || got != (PutBackReport{Known: 13}) || f.state(t) != done {
		t.Fatalf("second run: %+v, %v", got, err)
	}
	report, list := f.carry(t)
	if report.EraseAgain != 1 || report.Deletions != 1 || report.EndAgain != 0 || report.ErasedOnly != 0 {
		t.Fatalf("carry: %+v", report)
	}
	if got := f.text(t, f.restored, `SELECT COUNT(*)::text FROM keyrings WHERE user_id=?`, f.id("alpha late")); got != "1" {
		t.Errorf("%s keyrings came along", got)
	}
	if got, err := f.run(list, false); err != nil || got.Erased != 1 {
		t.Fatalf("erase: %+v, %v", got, err)
	}
	if !userGone(t, f.restored, f.id("delta third")) || userGone(t, f.restored, f.id("delta second")) {
		t.Error("the wrong accounts are gone")
	}
	if check, err := f.restored.CheckPutBack(f.lists, nil); err != nil || check.Waiting != 3 {
		t.Errorf("check before the connections are open: %+v, %v", check, err)
	}
	f.release(t)
	updates := f.updates(t)
	bare(t, "alpha late", updates["sys-"+eraseTestClient+" "+f.id("alpha late")])
	for _, app := range []string{eraseTestClient, putBackMail} {
		bare(t, "delta holder", updates["sys-"+app+" "+f.id("delta holder")])
	}
	// The last step of a restore sends everything again, and these still say no more.
	for _, client := range []string{eraseTestClient, putBackMail} {
		if err := f.restored.ReconcileProvisioning(); err != nil {
			t.Fatal(err)
		}
		if _, err := f.restored.ResyncSystem("sys-"+client, nil); err != nil {
			t.Fatal(err)
		}
		bare(t, "delta holder after a resync", f.updates(t)["sys-"+client+" "+f.id("delta holder")])
	}
	if check, err := f.restored.CheckPutBack(f.lists, nil); err != nil || check.Unknown != 0 || check.Waiting != 0 || check.StillActive != 3 || check.OrgsActive != 4 {
		t.Errorf("check with old lists: %+v, %v", check, err)
	}
	for i := range f.lists {
		for j := range f.lists[i].Rows {
			f.lists[i].Rows[j].Active = false
		}
	}
	if check, err := f.restored.CheckPutBack(f.lists, nil); err != nil || !check.Done() {
		t.Errorf("check: %+v, %v", check, err)
	}
}

// An organisation that was ended in the old database comes back closed and is ended again.
func TestPutBackRecordsEndsAnEndedOrgAgain(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, func(f *eraseFixture) { f.end(t, "delta") })
	lines := f.mustPutBack(t, f.old, PutBackReport{People: 4, Orgs: 1, Known: 9})
	delta := f.orgs["delta"]
	if got := lines[delta]; !strings.Contains(got, PutBackWasDeleted) {
		t.Errorf("the ended one: %q", got)
	}
	report, list := f.carry(t)
	if report.EndAgain != 1 || report.DeleteAgain != 0 {
		t.Fatalf("carry: %+v", report)
	}
	if _, err := f.run(list, false); err != nil {
		t.Fatal(err)
	}
	if got := f.text(t, f.restored, `SELECT status FROM orgs WHERE id=?`, delta); got != "deleted" {
		t.Errorf("delta is %s", got)
	}
	if got := f.text(t, f.restored, `SELECT COUNT(*)::text FROM users WHERE org_id=? AND status='active'`, delta); got != "0" {
		t.Errorf("%s people of delta may sign in", got)
	}
}

// Without it the lists are all there is: names and the holder come from them, and every record
// that may have been erased since is named.
func TestPutBackRecordsFromTheListsAlone(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	delta := f.orgs["delta"]
	lines := f.mustPutBack(t, nil, PutBackReport{People: 4, Orgs: 1, Known: 9, MayBeErased: 5})
	for _, who := range []string{"delta holder", "delta second", "delta third", "alpha late"} {
		if got := lines[f.orgs[strings.Fields(who)[0]]+f.id(who)]; got != "person "+PutBackMayBeErased {
			t.Errorf("%s: %q", who, got)
		}
	}
	if got := lines[delta]; got != "organisation "+PutBackMayBeErased+" "+PutBackNoName {
		t.Errorf("delta: %q", got)
	}
	if got, want := f.text(t, f.restored, `SELECT status||'|'||max_seats||'|'||storage_bytes||'|'||billing_ref||'|'||billing_revision||'|'||account_holder_user_id FROM orgs WHERE id=?`, delta), "suspended|3|500|bill-delta|7|"+f.id("delta holder"); got != want {
		t.Errorf("delta is %s, want %s", got, want)
	}
	if got := f.text(t, f.restored, `SELECT display_name||'|'||email||'|'||mailbox_address FROM users WHERE id=?`, f.id("delta second")); got != "App's delta second|deltasecond@x.test|deltasecond@mail.test" {
		t.Errorf("delta second is %s", got)
	}

	// Nothing signs them in, and no link goes out before staff settle the address. Once somebody
	// is let in, or deleted, the mark is gone and the app gets the whole account.
	f.release(t)
	f.updates(t)
	carryExec(t, f.restored, `UPDATE orgs SET status='active',restore_hold='' WHERE id=?`, delta)
	o := f.restored.Org(OrgID{delta})
	if _, err := o.EditUser(f.id("delta second"), nil, func(u *User) (bool, error) { u.Status, u.Pending = "active", false; return true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := o.DeleteUser(f.id("delta third"), nil); err != nil {
		t.Fatal(err)
	}
	if got := f.text(t, f.restored, `SELECT id FROM users WHERE restore_hold<>'' AND org_id=?`, delta); got != f.id("delta holder") {
		t.Errorf("still marked: %s", got)
	}
	updates := f.updates(t)
	for _, app := range []string{eraseTestClient, putBackMail} {
		got := updates["sys-"+app+" "+f.id("delta second")]
		if len(got) != 1 || !strings.Contains(got[0], `"active":true`) || !strings.Contains(got[0], "deltasecond") {
			t.Errorf("%s hears of the return: %q", app, got)
		}
		for _, u := range updates["sys-"+app+" "+f.id("delta holder")] {
			if strings.Contains(u, UpdateAccessEnded) || strings.Contains(u, `"active":true`) {
				t.Errorf("%s hears of the closed one: %q", app, u)
			}
		}
	}
}

// Nobody who is here changes, nobody erased here returns, and a taken name or address stays with
// its owner. A person that two lists have in two organisations is refused with everything else.
func TestPutBackRecordsLeavesOthersAlone(t *testing.T) {
	t.Parallel()
	gone := uuid.NewString()
	f := newPutBackFixture(t, func(f *eraseFixture) {
		if err := f.restored.auditedTx(nil, func(tx *sql.Tx) error {
			return f.restored.tombstoneTx(tx, f.orgs["alpha"], []string{gone}, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
		carryExec(t, f.restored, `UPDATE users SET username='alphalate',email='alphalate@x.test' WHERE id=?`, f.id("alpha third"))
	})
	calendar := f.list(eraseTestClient)
	calendar.Rows = append(calendar.Rows, AppPeopleRow{User: gone, Org: f.orgs["alpha"], Active: true})
	others := `SELECT string_agg(u::text,'|' ORDER BY id) FROM users u WHERE id IN (SELECT id FROM users WHERE restore_hold='')`
	before := f.text(t, f.restored, others)
	lines := f.mustPutBack(t, nil, PutBackReport{People: 4, Orgs: 1, Known: 9, Erased: 1, MayBeErased: 5})
	if f.text(t, f.restored, others) != before {
		t.Error("somebody else changed")
	}
	if got := lines[f.orgs["alpha"]+gone]; got != "left_out "+PutBackErasedHere {
		t.Errorf("the erased one: %q", got)
	}
	late := f.id("alpha late")
	if got := f.text(t, f.restored, `SELECT username||'|'||email FROM users WHERE id=?`, late); got != "restored-"+late+"|restored-"+late+"@restored.invalid" {
		t.Errorf("the taken name: %s", got)
	}

	g := newPutBackFixture(t, nil)
	mail := g.list(putBackMail)
	mail.Rows = append(mail.Rows, AppPeopleRow{User: g.id("alpha late"), Org: g.orgs["beta"], Active: true})
	was := g.state(t)
	_, _, err := g.putBack(nil, false)
	var rows *RefusedRows
	if !errors.As(err, &rows) || len(rows.Rows) != 2 || g.state(t) != was {
		t.Fatalf("two organisations: %v", err)
	}
	mail.Rows = mail.Rows[:len(mail.Rows)-1]
	g.lists = g.lists[:2]
	if _, _, err := g.putBack(nil, false); !errors.Is(err, ErrPutBack) || !strings.Contains(err.Error(), BillingList) || g.state(t) != was {
		t.Fatalf("a missing list: %v", err)
	}
}

// More people than seats, an unknown holder and no billing entry: they come back all the same.
func TestPutBackRecordsWithoutRoomOrHolder(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	delta := f.orgs["delta"]
	billing := f.list(BillingList)
	for i := range billing.Rows {
		if billing.Rows[i].Org == delta {
			billing.Rows[i].MaxSeats, billing.Rows[i].HolderEmail = 1, "someone@x.test"
		}
	}
	lines := f.mustPutBack(t, nil, PutBackReport{People: 5, Orgs: 1, Known: 9, MayBeErased: 5})
	holder := f.text(t, f.restored, `SELECT account_holder_user_id FROM orgs WHERE id=? AND max_seats=1`, delta)
	if got := lines[delta+holder]; holder == "" || !strings.Contains(got, PutBackHolderAdded) {
		t.Errorf("the holder %q: %q", holder, got)
	}

	g := newPutBackFixture(t, nil)
	rows := &g.list(BillingList).Rows
	*rows = slices.DeleteFunc(*rows, func(r AppPeopleRow) bool { return r.Org == g.orgs["delta"] })
	lines = g.mustPutBack(t, nil, PutBackReport{People: 4, Orgs: 1, Known: 9, NoHolder: 1, MayBeErased: 5})
	if got := lines[g.orgs["delta"]]; !strings.Contains(got, PutBackNoHolder) {
		t.Errorf("no holder: %q", got)
	}
}

func TestReadAppPeople(t *testing.T) {
	t.Parallel()
	org, user := uuid.NewString(), uuid.NewString()
	head := `{"format":"ky-app-people/1","issuer":"https://id.test","client":"%s","at":"2026-12-31T06:40:01Z"}` + "\n"
	person := `{"user":"` + user + `","org":"` + org + `","active":true,"email":"A@x.test"}` + "\n"
	good := fmt.Sprintf(head, "kynotes") + `{"org":"` + org + `"}` + "\n" + person + `{"end":2}` + "\n"
	list, err := ReadAppPeople(strings.NewReader(good), "https://id.test")
	if err != nil || len(list.Rows) != 2 || list.Client != "kynotes" || list.Rows[1].Email != "a@x.test" {
		t.Fatalf("%+v, %v", list, err)
	}
	for name, text := range map[string]string{
		"cut off":           strings.TrimSuffix(good, `{"end":2}`+"\n"),
		"wrong number":      strings.Replace(good, `"end":2`, `"end":3`, 1),
		"something after":   good + "\n",
		"twice":             strings.Replace(good, `{"end":2}`, strings.TrimSpace(person)+"\n"+`{"end":3}`, 1),
		"unknown field":     strings.Replace(good, `"active"`, `"aktive"`, 1),
		"another server":    strings.Replace(good, "id.test", "id2.test", 1),
		"no heading":        person + `{"end":1}` + "\n",
		"upper case":        strings.Replace(good, user, strings.ToUpper(user), 1),
		"billing's field":   strings.Replace(good, `"active":true`, `"plan":"x"`, 1),
		"person in billing": strings.Replace(good, "kynotes", BillingList, 1),
	} {
		if _, err := ReadAppPeople(strings.NewReader(text), "https://id.test"); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "x.test") || strings.Contains(err.Error(), user) {
			t.Errorf("%s: the error quotes the list: %v", name, err)
		}
	}
}
