package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/google/uuid"
)

const putBackMail = "kypost"

// putBackWithout is the fixture's client that has no connection and gives no list.
var putBackWithout = []string{"notes"}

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
	f.restored.SetSealKey(bytes.Repeat([]byte{7}, 32))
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
	lists := []AppPeople{calendar, mail, billing}
	for i := range lists {
		lists[i].At = time.Now().Add(time.Minute) // later than all that a test does before it checks
	}
	return lists
}

func (f *putBackFixture) list(client string) *AppPeople {
	return &f.lists[slices.IndexFunc(f.lists, func(l AppPeople) bool { return l.Client == client })]
}

func (f *putBackFixture) putBack(old *Store, dry bool) (PutBackReport, map[string]string, error) {
	audit, lines := carryAuditRow(), map[string]string{}
	audit.Action = "system.restored_records_added"
	report, err := f.restored.PutBackRecords(audit, PutBackOptions{Lists: f.lists, Without: putBackWithout, Old: old, DryRun: dry, Report: func(all []PutBackLine) error {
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
	// Any other field could carry a name, an email or a role that nobody has checked.
	allowed := []string{"active", "externalId", "id", "ky_reason", "schemas"}
	for name := range got {
		if !slices.Contains(allowed, name) && !strings.HasPrefix(name, "ky_event") {
			t.Errorf("the update carries %s: %s", name, body)
		}
	}
	for _, name := range []string{"id", "externalId"} {
		if v, _ := got[name].(string); uuid.Validate(v) != nil {
			t.Errorf("%s is no ID: %s", name, body)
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
		for who, refund := range map[string]string{"delta holder": "2026-01-04", "delta third": "", "alpha late": ""} {
			carryExec(t, f.old, `INSERT INTO user_agreements(user_id,agreed_at,eula_version,privacy_version,refund_version) VALUES(?,1790000000,'2026-01-02','2026-01-03',?)`, f.id(who), refund)
		}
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

	// What they agreed to comes along as it was, and the erased one has none.
	agreed := `SELECT COALESCE((SELECT agreed_at||' '||eula_version||' '||privacy_version||' '||refund_version FROM user_agreements WHERE user_id=?),'')`
	for who, want := range map[string]string{"delta holder": "1790000000 2026-01-02 2026-01-03 2026-01-04", "alpha late": "1790000000 2026-01-02 2026-01-03 ", "delta second": "", "delta third": ""} {
		if got := f.text(t, f.restored, agreed, f.id(who)); got != want {
			t.Errorf("%s agreed to %q, want %q", who, got, want)
		}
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
	if check, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || check.Waiting != 3 {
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
	carryExec(t, f.restored, `UPDATE app_registry SET access_mode='all_active_users'`) // else the known people have no app either
	if check, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || check.Unknown != 0 || check.Waiting != 0 || check.StillActive != 7 || check.OrgsActive != 4 {
		t.Errorf("check with old lists: %+v, %v", check, err)
	}
	for i := range f.lists {
		for j := range f.lists[i].Rows {
			f.lists[i].Rows[j].Active = false
		}
	}
	if check, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || !check.Done() {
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
		want := "person " + PutBackActiveIn + eraseTestClient + " " + PutBackMayBeErased
		if strings.HasPrefix(who, "delta") {
			want = "person " + PutBackActiveIn + eraseTestClient + " " + PutBackActiveIn + putBackMail + " " + PutBackMayBeErased
		}
		if got := lines[f.orgs[strings.Fields(who)[0]]+f.id(who)]; got != want {
			t.Errorf("%s: %q, want %q", who, got, want)
		}
	}
	// Nobody's agreement is made up: they are asked at their new activation link.
	if got := f.text(t, f.restored, `SELECT COUNT(*)::text FROM user_agreements`); got != "0" {
		t.Errorf("%s agreements from lists alone", got)
	}
	// A list is no grant: staff give the apps back.
	if got := f.text(t, f.restored, `SELECT COUNT(*)::text FROM app_user_assignments d JOIN users u ON u.id=d.user_id WHERE u.restore_hold<>''`); got != "0" {
		t.Errorf("%s app assignments", got)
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
	f.linksOnlyToSettled(t, o, f.id("delta holder"))
	// Staff give the apps back first, else the apps would hear that the person's access has ended.
	for _, app := range strings.Fields(f.text(t, f.restored, `SELECT id FROM app_registry WHERE client_id IN (?,?)`, eraseTestClient, putBackMail)) {
		if err := o.SetAppAssignment(app, "users", f.id("delta second"), true, nil); err != nil {
			t.Fatal(err)
		}
	}
	for app, got := range f.updates(t) {
		bare(t, "a closed one with an app given back: "+app, got)
	}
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

// linksOnlyToSettled: in an open organisation the holder may ask for a link without signing in, and
// Billing may resend one. Neither goes to an address that only an app's list has given.
func (f *putBackFixture) linksOnlyToSettled(t *testing.T, o *OrgStore, holder string) {
	t.Helper()
	p, now := f.restored.Platform(), time.Now().UTC()
	resend := func() (*Invite, error) {
		return p.ResendHolderActivation("deltaholder@x.test", "192.0.2.1", "test", now, func(string) bool { return true })
	}
	invite := func() error {
		return f.restored.auditedTx(nil, func(tx *sql.Tx) error {
			_, _, _, err := p.ResendInvite(tx, now, testCaller, o.org, holder)
			return err
		})
	}
	if inv, err := resend(); inv != nil || err != nil {
		t.Errorf("a link to an unsettled address: %v, %v", inv, err)
	}
	if err := invite(); !errors.Is(err, ErrEmailUnsettled) {
		t.Errorf("an invitation to an unsettled address: %v", err)
	}
	if _, err := o.EditUser(holder, nil, func(u *User) (bool, error) { u.MailAddressConfirmed = true; return true, nil }); err != nil {
		t.Fatal(err)
	}
	inv, err := resend()
	if err != nil || inv == nil {
		t.Fatalf("no link to the confirmed address: %v", err)
	}
	if live, err := f.restored.AccountTokenLive(inv.Raw, "activation"); err != nil || !live {
		t.Errorf("the link is dead: %v", err)
	}
	// A mailed link is worth nothing once its address is in doubt.
	carryExec(t, f.restored, `UPDATE users SET email_unsettled=TRUE WHERE id=?`, holder)
	if live, err := f.restored.AccountTokenLive(inv.Raw, "activation"); err != nil || live {
		t.Errorf("the link lives: %v", err)
	}
	if _, err := f.restored.RedeemAccountToken(inv.Raw, "activation", 1, 1, []byte("x"), nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("redeemed: %v", err)
	}
}

// Nobody who is here changes, nobody erased here returns, and a taken name or address stays with
// its owner. A person that two lists have in two organisations is refused with everything else.
// A list agrees with the directory row by row, whatever the reason somebody isn't let in here.
func TestCheckPutBackComparesWithTheDirectory(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	f.mustPutBack(t, nil, PutBackReport{People: 4, Orgs: 1, Known: 9, MayBeErased: 5})
	f.release(t)
	f.updates(t)
	alpha, person := f.orgs["alpha"], f.id("alpha third")
	carryExec(t, f.restored, `UPDATE orgs SET status='active',status_reason='',restore_hold='',all_apps=FALSE WHERE id=?`, alpha)
	carryExec(t, f.restored, `INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) SELECT ?,id,TRUE,'{}' FROM app_registry WHERE client_id=? ON CONFLICT(org_id,app_id) DO UPDATE SET enabled=TRUE`, alpha, eraseTestClient)
	carryExec(t, f.restored, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id=?`, eraseTestClient)
	for i := range f.lists {
		f.lists[i].Rows = nil
	}
	f.list(eraseTestClient).Rows = []AppPeopleRow{{Org: alpha, Active: true}, {User: person, Org: alpha, Active: true}}
	for _, c := range []struct {
		name, change, back string
		people, orgs       int
	}{
		{"nothing", ``, ``, 0, 0},
		{"disabled", `UPDATE users SET status='disabled' WHERE id=?`, `UPDATE users SET status='active' WHERE id=?`, 1, 0},
		{"invited", `UPDATE users SET status='disabled',pending=TRUE WHERE id=?`, `UPDATE users SET status='active',pending=FALSE WHERE id=?`, 1, 0},
		{"ended", `UPDATE users SET ends_at=1 WHERE id=?`, `UPDATE users SET ends_at=NULL WHERE id=?`, 1, 0},
		{"without the app", `UPDATE org_apps SET access_mode='assigned_only' WHERE org_id=?`, `UPDATE org_apps SET access_mode='all_active_users' WHERE org_id=?`, 1, 0},
		{"suspended", `UPDATE orgs SET status='suspended',status_reason='payment' WHERE id=?`, `UPDATE orgs SET status='active',status_reason='' WHERE id=?`, 0, 1},
		{"blocked", `UPDATE orgs SET status='suspended',status_reason='abuse' WHERE id=?`, `UPDATE orgs SET status='active',status_reason='' WHERE id=?`, 0, 1},
		{"app off", `UPDATE org_apps SET enabled=FALSE WHERE org_id=?`, `UPDATE org_apps SET enabled=TRUE WHERE org_id=?`, 0, 1},
		{"being deleted", `UPDATE orgs SET status='deletion_scheduled' WHERE id=?`, `UPDATE orgs SET status='active' WHERE id=?`, 0, 1},
		{"to be erased", `UPDATE users SET status='disabled',erase_after=9999999999 WHERE id=?`, `UPDATE users SET status='active',erase_after=NULL WHERE id=?`, 1, 0},
		{"put back", `UPDATE users SET status='disabled',restore_hold='put_back' WHERE id=?`, `UPDATE users SET status='active',restore_hold='' WHERE id=?`, 1, 0},
		// They keep their access here. Mail keeps whom it pauses as active, so a list can't show that an app is off for everybody.
		{"address unsettled", `UPDATE users SET email_verified_at=NULL,email_unsettled=TRUE WHERE id=?`, `UPDATE users SET email_unsettled=FALSE WHERE id=?`, 0, 0},
		{"off for everybody", `UPDATE app_registry SET enabled=FALSE WHERE client_id=?`, `UPDATE app_registry SET enabled=TRUE WHERE client_id=?`, 0, 0},
	} {
		id := person
		if strings.Contains(c.change, "app_registry") {
			id = eraseTestClient
		} else if strings.Contains(c.change, "org") {
			id = alpha
		}
		if c.change != "" {
			carryExec(t, f.restored, c.change, id)
		}
		if check, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || !reflect.DeepEqual(check, PutBackCheck{StillActive: c.people, OrgsActive: c.orgs}) {
			t.Errorf("%s: %+v, %v", c.name, check, err)
		}
		// Without the organisation's own row, its people stand for it.
		if c.orgs > 0 {
			rows := f.list(eraseTestClient).Rows
			f.list(eraseTestClient).Rows = rows[1:]
			if check, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || !reflect.DeepEqual(check, PutBackCheck{StillActive: 1}) {
				t.Errorf("%s, no row of the organisation: %+v, %v", c.name, check, err)
			}
			f.list(eraseTestClient).Rows = rows
		}
		if c.back != "" {
			carryExec(t, f.restored, c.back, id)
		}
	}

	check := func(name string, want PutBackCheck) {
		t.Helper()
		if got, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	rows := f.list(eraseTestClient).Rows
	f.list(eraseTestClient).Rows = []AppPeopleRow{{Org: f.orgs["beta"], Active: true}, {User: person, Org: f.orgs["beta"], Active: true}}
	carryExec(t, f.restored, `UPDATE orgs SET status='active',status_reason='',restore_hold='',all_apps=TRUE WHERE id=?`, f.orgs["beta"])
	check("in another organisation", PutBackCheck{StillActive: 1})
	f.list(eraseTestClient).Rows = rows

	// Each app is held against its own switch: what one app may, another may not.
	carryExec(t, f.restored, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id=?`, putBackMail)
	carryExec(t, f.restored, `INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) SELECT ?,id,FALSE,'{}' FROM app_registry WHERE client_id=? ON CONFLICT(org_id,app_id) DO UPDATE SET enabled=FALSE`, alpha, putBackMail)
	f.list(putBackMail).Rows = rows
	check("off in one of two apps", PutBackCheck{OrgsActive: 1})
	carryExec(t, f.restored, `UPDATE org_apps SET enabled=TRUE,access_mode='assigned_only' WHERE org_id=? AND app_id=(SELECT id FROM app_registry WHERE client_id=?)`, alpha, putBackMail)
	check("no access to one of two apps", PutBackCheck{StillActive: 1})
}

// An app can have the Staff organisation from its own setting. Without a row in org_apps no update
// names it to that app, so its row isn't open. Everything else about it is, and so is a customer.
func TestCheckPutBackLeavesOutUntoldStaff(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	f.mustPutBack(t, nil, PutBackReport{People: 4, Orgs: 1, Known: 9, MayBeErased: 5})
	f.release(t)
	f.updates(t)
	alpha, person := f.orgs["alpha"], f.id("alpha third")
	carryExec(t, f.restored, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id IN (?,?)`, eraseTestClient, putBackMail)
	set := func(kind, status string, all bool) {
		t.Helper()
		carryExec(t, f.restored, `UPDATE orgs SET kind=?,status=?,status_reason='',restore_hold='',all_apps=? WHERE id=?`, kind, status, all, alpha)
	}
	row := func(client, enabled string) {
		t.Helper()
		carryExec(t, f.restored, `DELETE FROM org_apps WHERE org_id=? AND app_id=(SELECT id FROM app_registry WHERE client_id=?)`, alpha, client)
		if enabled != "" {
			carryExec(t, f.restored, `INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) SELECT ?,id,`+enabled+`,'{}' FROM app_registry WHERE client_id=?`, alpha, client)
		}
	}
	for i := range f.lists {
		f.lists[i].Rows = nil
	}
	org := AppPeopleRow{Org: alpha, Active: true}
	both := []AppPeopleRow{org, {User: person, Org: alpha, Active: true}}
	check := func(name string, rows []AppPeopleRow, done bool, want PutBackCheck) {
		t.Helper()
		f.list(eraseTestClient).Rows = rows
		if got, err := f.restored.CheckPutBack(f.lists, putBackWithout); err != nil || !reflect.DeepEqual(got, want) || got.Done() != done {
			t.Errorf("%s: %+v, done %v, %v", name, got, got.Done(), err)
		}
	}
	untold := []string{eraseTestClient}

	row(eraseTestClient, "")
	row(putBackMail, "TRUE")
	set("staff", "active", false)
	check("Staff without a row", both[:1], true, PutBackCheck{NotTold: untold})
	check("a person in it without access", both, false, PutBackCheck{StillActive: 1, NotTold: untold})
	check("a person, but no row of the organisation", both[1:], false, PutBackCheck{StillActive: 1})
	check("not active in the app", []AppPeopleRow{{Org: alpha}}, true, PutBackCheck{})
	f.list(putBackMail).Rows = both
	check("on in one of two apps", both[:1], true, PutBackCheck{NotTold: untold})
	row(putBackMail, "FALSE")
	check("off in the other", both[:1], false, PutBackCheck{OrgsActive: 1, NotTold: untold}) // the organisation's row stands for its people
	f.list(putBackMail).Rows = nil
	set("staff", "suspended", true) // all_apps: every app is told
	check("suspended Staff with every app", both[:1], false, PutBackCheck{OrgsActive: 1})
	set("customer", "active", false)
	check("a customer without a row", both[:1], false, PutBackCheck{OrgsActive: 1})
	row(eraseTestClient, "FALSE")
	set("staff", "active", false)
	check("Staff with the app off", both[:1], false, PutBackCheck{OrgsActive: 1})
	row(eraseTestClient, "TRUE")
	check("Staff with the app on", both, true, PutBackCheck{})
	row(eraseTestClient, "")
	carryExec(t, f.restored, `UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id=?`, alpha)
	set("staff", "deleted", false) // every app is told of a deletion
	check("deleted Staff", both[:1], false, PutBackCheck{OrgsActive: 1})
}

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
	active := func(id string, on bool) int {
		for _, l := range f.lists {
			for i := range l.Rows {
				l.Rows[i].Active = on && l.Rows[i].User == id
			}
		}
		check, err := f.restored.CheckPutBack(f.lists, putBackWithout)
		if err != nil {
			t.Fatal(err)
		}
		return check.StillActive
	}
	if off, on := active(gone, false), active(gone, true); off != 0 || on != 1 {
		t.Errorf("an app lets the erased one in: %d open, %d when it doesn't", on, off)
	}
	late := f.id("alpha late")
	if got := f.text(t, f.restored, `SELECT username||'|'||email FROM users WHERE id=?`, late); got != "restored-"+late+"|restored-"+late+"@restored.invalid" {
		t.Errorf("the taken name: %s", got)
	}

	g := newPutBackFixture(t, nil)
	carryExec(t, g.restored, `INSERT INTO system_settings(key,value) VALUES(?,'{}')`, config.ReplicaConfigSetting)
	if _, _, err := g.putBack(nil, false); !errors.Is(err, ErrPutBack) || !strings.Contains(err.Error(), "a server has started") {
		t.Fatalf("after a start: %v", err)
	}
	carryExec(t, g.restored, `DELETE FROM system_settings WHERE key=?`, config.ReplicaConfigSetting)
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
		"a huge line":       strings.Replace(good, "A@x.test", "A@x.test"+strings.Repeat("x", maxAppPeopleLine), 1),
	} {
		if _, err := ReadAppPeople(strings.NewReader(text), "https://id.test"); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "x.test") || strings.Contains(err.Error(), user) {
			t.Errorf("%s: the error quotes the list: %v", name, err)
		}
	}
}

// The line's length is known before the whole line is in memory.
func TestReadAppPeopleStopsAtAHugeLine(t *testing.T) {
	t.Parallel()
	from := &endlessLine{}
	if _, err := ReadAppPeople(from, "https://id.test"); err == nil || !strings.Contains(err.Error(), "line 1: ") || !strings.Contains(err.Error(), "too long") {
		t.Errorf("%v", err)
	}
	if from.read > 4*maxAppPeopleLine {
		t.Errorf("read %d bytes of one line", from.read)
	}
}

type endlessLine struct{ read int }

func (e *endlessLine) Read(p []byte) (int, error) {
	if e.read += len(p); e.read > 64<<20 {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// A list from before the restore looks whole and lacks who came later, so neither the run nor the
// check at the end may take it for the present state.
func TestPutBackRefusesOldLists(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	at := func(s *Store, query string) time.Time {
		t.Helper()
		var at time.Time
		if err := s.db.QueryRow(query).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	fresh := time.Now().Add(time.Minute)
	refused := func(name string, when time.Time, want string, do func() error) {
		t.Helper()
		for i := range f.lists { // any one of them
			f.lists[i].At = when
			if err := do(); !errors.Is(err, ErrPutBack) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), f.lists[i].Client) {
				t.Errorf("%s, list %d: %v", name, i, err)
			}
			f.lists[i].At = fresh
		}
	}
	run := func(dry bool) func() error {
		return func() error { _, _, err := f.putBack(nil, dry); return err }
	}
	check := func() error { _, err := f.restored.CheckPutBack(f.lists, putBackWithout); return err }
	var fence time.Time
	if err := f.restored.auditedTx(nil, func(tx *sql.Tx) (err error) { fence, err = fencedAt(tx); return err }); err != nil {
		t.Fatal(err)
	}
	was := f.state(t)
	for name, do := range map[string]func() error{"trial run": run(true), "run": run(false), "check": check} {
		refused(name+", before the fence", fence.Add(-time.Second), "not newer than the fence", do)
		refused(name+", in the future", time.Now().Add(time.Hour), "later than the clock", do)
	}
	if f.state(t) != was {
		t.Fatal("a refusal changed something")
	}
	// Apps give whole seconds, so one from the fence's own second can be older than the fence.
	refused("the fence's second", fence.Truncate(time.Second), "not newer than the fence", run(false))
	for i := range f.lists {
		f.lists[i].At = fence.Truncate(time.Second).Add(time.Second)
	}
	if err := run(false)(); err != nil {
		t.Fatalf("lists of the next second: %v", err)
	}
	for i := range f.lists {
		f.lists[i].At = fresh
	}
	added := at(f.restored, `SELECT MAX(created_at) FROM audit_events WHERE action='system.restored_records_added'`)
	refused("before the run", added.Add(-time.Second), "not newer than the last run", check)
	carryExec(t, f.restored, `UPDATE audit_events SET created_at=? WHERE action='system.restored_records_added'`, fence)
	f.release(t)
	f.updates(t)
	confirmed := at(f.restored, `SELECT MAX(updated_at) FROM account_sync_events WHERE status='delivered'`)
	refused("before the last confirmed update", confirmed.Add(-time.Second), "not newer than the last update", check)
	if err := check(); err != nil {
		t.Errorf("new lists: %v", err)
	}
	carryExec(t, f.restored, `DELETE FROM system_settings WHERE key=?`, RestoreFenceSetting)
	if err := check(); !errors.Is(err, ErrPutBack) || !strings.Contains(err.Error(), "never fenced") {
		t.Errorf("no fence: %v", err)
	}
}

// Only an update that closes and says nothing else goes out as it was queued. Every other profile
// is refreshed, also one in the old form, whose global role an app must not get.
func TestSaysOnlyClosed(t *testing.T) {
	bare, err := putBackPayload("u")
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]bool{
		string(bare): true,
		`{"schemas":[],"id":"u","externalId":"u","active":false,"ky_reason":"r","ky_event_at":1}`: true,
		`{"id":"u","username":"n","status":"active","role":"admin"}`:                              false,
		`{"id":"u","active":false,"role":"admin"}`:                                                false,
		`{"id":"u","active":false,"username":"n"}`:                                                false,
		`{"id":"u","active":false,"roles":[]}`:                                                    false,
		`{"id":"u","active":true}`:                                                                false,
		`{"id":"u"}`:                                                                              false,
		string(scimInactivePayload("u")):                                                          false,
	} {
		var profile map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &profile); err != nil {
			t.Fatal(err)
		}
		if got := saysOnlyClosed(profile); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// An app that only signs people in has no connection that closes them, so its list is needed too,
// unless the operator says to go on without it.
func TestPutBackNeedsTheListOfAnAppWithoutConnection(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	was := f.state(t)
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrPutBack) || !strings.Contains(err.Error(), "the lists of notes are missing") || f.state(t) != was {
			t.Fatalf("%s: %v", what, err)
		}
	}
	audit := carryAuditRow()
	audit.Action = "system.restored_records_added"
	_, err := f.restored.PutBackRecords(audit, PutBackOptions{Lists: f.lists})
	refused("the run", err)
	_, err = f.restored.CheckPutBack(f.lists, nil)
	refused("the check", err)

	notes := AppPeople{Client: "notes", At: f.lists[0].At, Rows: []AppPeopleRow{{Org: f.orgs["delta"], Active: true}, {User: f.id("delta second"), Org: f.orgs["delta"], Active: true}}}
	if _, err := f.restored.PutBackRecords(audit, PutBackOptions{Lists: append(slices.Clone(f.lists), notes)}); err != nil {
		t.Fatal(err)
	}
	if got := f.text(t, f.restored, `SELECT COUNT(*)::text FROM org_apps x JOIN app_registry a ON a.id=x.app_id WHERE a.client_id='notes' AND x.org_id=?`, f.orgs["delta"]); got != "1" {
		t.Errorf("notes doesn't hear of the organisation: %s rows", got)
	}
}

// A list can't give an address that staff couldn't give either.
func TestPutBackChecksAddresses(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	second, third := f.id("delta second"), f.id("delta third")
	carryExec(t, f.restored, `UPDATE users SET mailbox_address='taken@mail.test' WHERE id=?`, f.id("alpha second"))
	if err := f.restored.inTx(func(tx *sql.Tx) error {
		for address, by := range map[string]string{"retired@mail.test": "", "other@mail.test": third, "own@mail.test": second} {
			if err := f.restored.retireAddressTx(tx, address, by, time.Now().UTC()); err != nil {
				return err
			}
		}
		domains, err := suiteEmailDomains(settingsTx{tx})
		if err != nil {
			return err
		}
		w := &putBack{s: f.restored, tx: tx, domains: domains}
		p := &putBackPerson{id: second, org: f.orgs["alpha"]}
		for address, want := range map[string]string{
			"Second@MAIL.test":     "second@mail.test",
			"own@mail.test":        "own@mail.test",
			"a+b@mail.test":        "",
			"a..b@mail.test":       "",
			"a!b@mail.test":        "",
			"second@other.test":    "",
			"Retired@mail.test":    "",
			"other@mail.test":      "",
			"Taken@mail.test":      "",
			"postmaster@mail.test": "",
		} {
			if got, err := w.mailboxOf(p, address); err != nil || got != want {
				t.Errorf("%s: %q, %v; want %q", address, got, err, want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// The same through a whole run: left out, and said so.
	mail := f.list(putBackMail)
	for i := range mail.Rows {
		switch mail.Rows[i].User {
		case second:
			mail.Rows[i].Mailbox = "retired@mail.test"
		case third:
			mail.Rows[i].Mailbox = "Third@MAIL.test"
		}
	}
	_, lines, err := f.putBack(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{second: "", third: "third@mail.test"} {
		if got := f.text(t, f.restored, `SELECT COALESCE(mailbox_address,'') FROM users WHERE id=?`, id); got != want {
			t.Errorf("stored %q, want %q", got, want)
		}
		if noted := strings.Contains(lines[f.orgs["delta"]+id], PutBackNoMailbox); noted != (want == "") {
			t.Errorf("%q: noted %v", want, noted)
		}
	}
}

// With the old database a sign-in name or email can be on a mail domain of this server.
func TestPutBackLeavesOutRetiredNames(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	second := f.id("delta second")
	carryExec(t, f.old, `UPDATE users SET username='gone@mail.test',email='gone@mail.test' WHERE id=?`, second)
	if err := f.restored.inTx(func(tx *sql.Tx) error {
		return f.restored.retireAddressTx(tx, "gone@mail.test", "", time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	_, lines, err := f.putBack(f.old, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.text(t, f.restored, `SELECT username||' '||email FROM users WHERE id=?`, second); strings.Contains(got, "gone@") {
		t.Errorf("stored %q", got)
	}
	if got := lines[f.orgs["delta"]+second]; !strings.Contains(got, PutBackNoUsername) || !strings.Contains(got, PutBackNoEmail) {
		t.Errorf("notes: %q", got)
	}
}
