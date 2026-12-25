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

func unsigned(*PairedSystem, []byte, time.Time) error { return nil }

func exportPart(s *Store, audit *AuditEvent, sign func(*PairedSystem, []byte, time.Time) error, ids ...string) ([]byte, error) {
	return s.ExportRecoveryPart("mail", "https://identity.test", false, strings.Repeat("a", 64), RecoveryPart{Part: 2, Parts: 3, SetCount: 2001, SetSHA256: strings.Repeat("b", 64)}, ids, audit, sign)
}

func readPart(t *testing.T, s *Store, ids ...string) RecoveryPartEvidence {
	t.Helper()
	b, err := exportPart(s, nil, unsigned, ids...)
	if err != nil {
		t.Fatal(err)
	}
	var e RecoveryPartEvidence
	if err := json.Unmarshal(b, &e); err != nil || len(e.Subjects) != len(ids) {
		t.Fatalf("%d of %d people: %v", len(e.Subjects), len(ids), err)
	}
	for i, id := range ids {
		if e.Subjects[i].ID != id {
			t.Fatalf("person %d is %s, want %s", i, e.Subjects[i].ID, id)
		}
	}
	return e
}

// The number signed for a person is above every update before it and below every later one,
// also for somebody who never changed.
func TestRecoveryPartNumbersComeBetweenTheUpdates(t *testing.T) {
	t.Parallel()
	for name, last := range map[string]int64{"clock ahead of the last number": 7, "last number ahead of the clock": time.Now().Add(time.Hour).UnixMilli()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := recoveryFixture(t, s)
			u := createTestUser(t, s)
			assign := func(on bool) {
				t.Helper()
				if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, on, nil); err != nil {
					t.Fatal(err)
				}
			}
			assign(true)
			before := deliverAll(t, s)
			if len(before) != 1 {
				t.Fatal("no first update")
			}
			mustExec(t, s, `UPDATE sync_resource_state SET delivery_revision=?`, last)
			one, two := readPart(t, s, u.ID).Subjects[0], readPart(t, s, u.ID).Subjects[0]
			if one.Revision == nil || two.Revision == nil || *one.Revision <= last || *two.Revision <= *one.Revision || last > 7 && *one.Revision != last+1 {
				t.Fatalf("after %d: %v, then %v", last, one.Revision, two.Revision)
			}
			assign(false)
			after := deliverAll(t, s)
			if len(after) != 1 || int64(after[0].DeliveryRevision) <= *two.Revision {
				t.Fatalf("a later update isn't above %d: %+v", *two.Revision, after)
			}
		})
	}
}

func TestRecoveryPartStates(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := recoveryFixture(t, s)
	o := s.DefaultOrg()
	person := map[string]*User{}
	for _, name := range []string{"active", "suspended", "unassigned", "deleted", "ended", "no record", "other org"} {
		u := createTestUser(t, s)
		person[name] = u
		if name == "other org" {
			continue
		}
		if err := o.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"writer", "admin", "reader"} {
		role, err := s.CreateAppRole(app, name, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if name == "admin" {
			continue
		}
		if err := o.SetAppRoleAssignment(app, role.ID, "users", person["active"].ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	deliverAll(t, s)
	if _, err := o.EditUser(person["suspended"].ID, nil, func(u *User) (bool, error) { u.Status = "disabled"; return false, nil }); err != nil {
		t.Fatal(err)
	}
	if err := o.SetAppAssignment(app, "users", person["unassigned"].ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.DeleteUserWithSyncEvents(person["deleted"].ID, nil); err != nil {
		t.Fatal(err)
	}
	// The end passed and no worker has seen it yet.
	mustExec(t, s, `UPDATE users SET ends_at=unixepoch()-1 WHERE id=?`, person["ended"].ID)
	// A new pairing drops the records; access alone is not a record.
	mustExec(t, s, `DELETE FROM sync_resource_state WHERE resource_id=?`, person["no record"].ID)
	// Another connector's record says nothing about this one.
	provisioningFixture(t, s, "other")
	mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision) SELECT org_id,'other',id,'user',TRUE,1 FROM users WHERE id=?`, person["other org"].ID)

	ids := []string{"never-existed"}
	for _, u := range person {
		ids = append(ids, u.ID)
	}
	slices.Sort(ids)
	e := readPart(t, s, ids...)
	if e.Version != 2 || e.SystemID != "mail" || e.Issuer != "https://identity.test" || e.Nonce != strings.Repeat("a", 64) || e.ExpiresAt.Sub(e.IssuedAt) != time.Hour ||
		e.IssuedAt.Nanosecond() != 0 || e.RecoveryPart != (RecoveryPart{2, 3, 2001, strings.Repeat("b", 64)}) {
		t.Fatalf("envelope: %+v", e)
	}
	got := map[string]RecoveryPartSubject{}
	for _, x := range e.Subjects {
		got[x.ID] = x
	}
	u := person["active"]
	if want := `{"id":"` + u.ID + `","externalId":"` + u.ID + `","userName":"` + u.Username + `","active":true,"roles":[{"value":"reader","primary":true},{"value":"writer"}],"emails":[{"value":"` + u.Email + `","type":"work","primary":true}]}`; string(got[u.ID].Profile) != want || got[u.ID].Deleted {
		t.Fatalf("active:\n%s\nwant\n%s", got[u.ID].Profile, want)
	}
	for name, u := range person {
		x := got[u.ID]
		if known := name != "no record" && name != "other org"; (x.Revision != nil) != known {
			t.Errorf("%s: number %v", name, x.Revision)
		}
		if x.Deleted != (name == "deleted") {
			t.Errorf("%s: deleted %v", name, x.Deleted)
		}
		if name != "active" {
			profile := string(x.Profile)
			if x.Revision != nil {
				profile = strings.Replace(profile, `"ky_reason":"`+UpdateAccessEnded+`",`, "", 1)
				if profile == string(x.Profile) {
					t.Errorf("%s: no reason in %s", name, profile)
				}
			}
			assertRecoveryInactive(t, RecoverySubject{ID: x.ID, Profile: json.RawMessage(profile)})
		}
	}
	if x := got["never-existed"]; x.Revision != nil || x.Deleted {
		t.Errorf("unknown: %+v", x)
	}
}

// The evidence says of everybody what their update says, and why, whichever is signed first.
func TestRecoveryPartSaysWhyAsTheUpdateDoes(t *testing.T) {
	t.Parallel()
	type said struct {
		Active bool   `json:"active"`
		Reason string `json:"ky_reason"`
	}
	active, off, ended := said{Active: true}, said{Reason: LogoutOrgNotActive}, said{Reason: UpdateAccessEnded}
	for _, tc := range []struct {
		name   string
		change func(f *reasonFixture)
		want   said
	}{
		{"nothing", func(*reasonFixture) {}, active},
		{"organisation suspended", (*reasonFixture).suspend, active},
		{"organisation scheduled for deletion", (*reasonFixture).scheduleDeletion, active},
		{"app off for the organisation", func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}) }, off},
		{"app off for everyone", func(f *reasonFixture) { f.appPolicy("all_active_users", false) }, off},
		{"app off, organisation suspended", func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}); f.suspend() }, off},
		{"app for assigned people only", func(f *reasonFixture) { f.appPolicy("assigned_only", true) }, ended},
		{"disabled", (*reasonFixture).disable, ended},
		{"disabled, app off", func(f *reasonFixture) { f.disable(); f.setApps(map[string]bool{"app": false}) }, ended},
		{"removed", func(f *reasonFixture) { f.ok(f.o.DeleteUserWithSyncEvents(f.member.ID, nil)) }, ended},
	} {
		for _, evidenceFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, evidence first %v", tc.name, evidenceFirst), func(t *testing.T) {
				t.Parallel()
				f := newReasonFixture(t)
				f.pair("kypost")
				tc.change(f)
				if deliverAll(t, f.s); tc.name == "removed" {
					deliverAll(t, f.s)
				}
				evidence := func() (said, int64) {
					b, err := f.s.ExportRecoveryPart("sys-app", "https://identity.test", true, strings.Repeat("a", 64), RecoveryPart{1, 1, 1, strings.Repeat("b", 64)}, []string{f.member.ID}, nil, unsigned)
					f.ok(err)
					var e RecoveryPartEvidence
					f.ok(json.Unmarshal(b, &e))
					var s said
					f.ok(json.Unmarshal(e.Subjects[0].Profile, &s))
					return s, *e.Subjects[0].Revision
				}
				update := func() (said, int64) {
					_, err := f.s.ResyncSystem("sys-app", nil)
					f.ok(err)
					for _, ev := range deliverAll(t, f.s) {
						if ev.SystemID != "sys-app" || ev.UserID != f.member.ID {
							continue
						}
						var s said
						f.ok(json.Unmarshal([]byte(ev.PayloadJSON), &s))
						return s, int64(ev.DeliveryRevision)
					}
					t.Fatal("no update")
					return said{}, 0
				}
				first, second := evidence, update
				if !evidenceFirst {
					first, second = update, evidence
				}
				one, n := first()
				two, m := second()
				said1, said2 := tc.want, tc.want
				if tc.name == "removed" { // the update is a deletion, which needs no reason
					*map[bool]*said{true: &said2, false: &said1}[evidenceFirst] = said{}
				}
				if one != said1 || two != said2 || m <= n {
					t.Fatalf("%+v (%d), then %+v (%d), want %+v and %+v", one, n, two, m, said1, said2)
				}
			})
		}
	}
}

// A person without any role is an ordinary user, and says so with an empty list.
func TestRecoveryPartWithoutRoles(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := recoveryFixture(t, s)
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if p := string(readPart(t, s, u.ID).Subjects[0].Profile); !strings.Contains(p, `"active":true,"roles":[]`) {
		t.Fatal(p)
	}
}

// Hosted, the mailbox address and the org go along as in an update, so that the receiver can
// place somebody it had no record of when its backup was made. Of somebody without a record
// here nothing is said, and in single-tenant mode neither is there at all.
func TestRecoveryPartHasTheMailboxAddressAndTheOrg(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "example.com")
	if _, _, err := org.SetMailboxAddress(u.ID, "alex@example.com", true, nil); err != nil {
		t.Fatal(err)
	}
	app := recoveryFixture(t, s)
	mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT org_id,?,TRUE FROM users WHERE id=? ON CONFLICT DO NOTHING`, app, u.ID)
	gone := testOrgUser(t, org, "user")
	for _, id := range []string{u.ID, gone.ID} {
		if err := org.SetAppAssignment(app, "users", id, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	deliverAll(t, s)
	if err := org.DeleteUserWithSyncEvents(gone.ID, nil); err != nil {
		t.Fatal(err)
	}
	ids := []string{u.ID, gone.ID, "zz-unknown"}
	slices.Sort(ids)
	for _, hosted := range []bool{true, false} {
		b, err := s.ExportRecoveryPart("mail", "https://identity.test", hosted, strings.Repeat("a", 64), RecoveryPart{1, 1, 3, strings.Repeat("b", 64)}, ids, nil, unsigned)
		if err != nil {
			t.Fatal(err)
		}
		var e RecoveryPartEvidence
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		for _, x := range e.Subjects {
			p := string(x.Profile)
			if want := hosted && x.ID != "zz-unknown"; strings.Contains(p, `"org_id":"`+org.ID().String()+`"`) != want || strings.Contains(p, "org_id") != want {
				t.Errorf("hosted %v: %s", hosted, p)
			}
			if x.ID == u.ID && !strings.Contains(p, `"userName":"alex@example.com"`) { // as the feed says it
				t.Errorf("hosted %v: %s", hosted, p)
			}
			if x.ID == u.ID && strings.Contains(p, `{"value":"alex@example.com","type":"mailbox"}`) != hosted {
				t.Errorf("hosted %v: %s", hosted, p)
			}
		}
	}
}

func TestRecoveryPartAndReleaseFailClosed(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := recoveryFixture(t, s)
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	number := func() int { return count(t, s, `SELECT delivery_revision FROM sync_resource_state`) }
	exports := map[string]func(*AuditEvent, func(*PairedSystem, []byte, time.Time) error) ([]byte, error){
		"part": func(a *AuditEvent, sign func(*PairedSystem, []byte, time.Time) error) ([]byte, error) {
			return exportPart(s, a, sign, u.ID)
		},
		"release": func(a *AuditEvent, sign func(*PairedSystem, []byte, time.Time) error) ([]byte, error) {
			return s.ExportRecoveryRelease("mail", "https://identity.test", strings.Repeat("a", 64), a, sign)
		},
	}
	for name, export := range exports {
		for change, refused := range map[string]bool{`status='failing'`: false, `status='disabled'`: true, `provisioning_hold=TRUE`: true, `system_type='scim'`: true, `hmac_secret_encrypted=''`: true} {
			mustExec(t, s, `UPDATE paired_systems SET `+change+` WHERE id='mail'`)
			before := number()
			b, err := export(nil, unsigned)
			if refused != errors.Is(err, ErrRecoveryEvidenceUnavailable) || refused != (b == nil) || !refused && err != nil || refused && number() != before {
				t.Fatalf("%s, %s: %s %v", name, change, b, err)
			}
			mustExec(t, s, `UPDATE paired_systems SET status='active',provisioning_hold=FALSE,system_type='kypost',hmac_secret_encrypted='encrypted-test-credential' WHERE id='mail'`)
		}
		before, failure := number(), errors.New("signing failed")
		if b, err := export(nil, func(*PairedSystem, []byte, time.Time) error { return failure }); b != nil || !errors.Is(err, failure) || number() != before {
			t.Fatalf("%s, signing failed: %s %v", name, b, err)
		}
	}
	before := number()
	audit := poisonedAudit(t, s, "admin.recovery_evidence_exported", "mail")
	for name, export := range exports {
		if b, err := export(audit, unsigned); b != nil || err == nil || number() != before {
			t.Fatalf("%s without its audit entry: %s %v", name, b, err)
		}
	}
}

// One person who doesn't fit is named, and nobody's number is used up.
func TestRecoveryPartNamesAPersonWhoIsTooLarge(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := recoveryFixture(t, s)
	ids := []string{createTestUser(t, s).ID, createTestUser(t, s).ID}
	slices.Sort(ids)
	for _, id := range ids {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", id, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	size := func() int {
		b, err := json.Marshal(readPart(t, s, ids[1]).Subjects[0])
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	mustExec(t, s, `UPDATE users SET username=? WHERE id=?`, "", ids[1])
	room := MaxRecoveryPersonBytes - size()
	mustExec(t, s, `UPDATE users SET username=? WHERE id=?`, strings.Repeat("x", room), ids[1])
	if n := size(); n != MaxRecoveryPersonBytes {
		t.Fatalf("%d bytes at the limit", n)
	}
	mustExec(t, s, `UPDATE users SET username=? WHERE id=?`, strings.Repeat("x", room+1), ids[1])
	before := count(t, s, `SELECT MAX(delivery_revision) FROM sync_resource_state`)
	b, err := exportPart(s, nil, func(*PairedSystem, []byte, time.Time) error { t.Error("signed"); return nil }, ids...)
	var large *RecoveryPersonTooLargeError
	if b != nil || !errors.As(err, &large) || large.ID != ids[1] || count(t, s, `SELECT MAX(delivery_revision) FROM sync_resource_state`) != before {
		t.Fatalf("%s %v", b, err)
	}
}

// A full part: everybody has a number of their own state, and the longest one stays below
// what the receiver takes.
func TestRecoveryPartOfAThousand(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := recoveryFixture(t, s)
	mustExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE id=?`, app)
	ids := make([]string, MaxRecoveryPartPeople)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range ids {
		ids[i] = fmt.Sprintf("person-%04d-%s", i, strings.Repeat("x", 100))
		name := fmt.Sprintf("n%04d", i)
		if _, err := tx.Exec(`INSERT INTO users(org_id,id,username,display_name,email,password_hash,role,status,pending,created_at,updated_at) VALUES(?,?,?,?,?,'x','user',?,FALSE,?,?)`,
			DefaultOrgID, ids[i], name, name, name+"@test.invalid", map[bool]string{true: "active", false: "disabled"}[i%3 != 0], time.Now().UTC(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision,delivery_revision) VALUES(?,'mail',?,'user',TRUE,1,?)`, DefaultOrgID, ids[i], i); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for i, x := range readPart(t, s, ids...).Subjects {
		if want := fmt.Sprintf(`"active":%v`, i%3 != 0); x.Revision == nil || !strings.Contains(string(x.Profile), want) {
			t.Fatalf("person %d: %v %s, want %s", i, x.Revision, x.Profile, want)
		}
	}
	if most := MaxRecoveryPartPeople*(MaxRecoveryPersonBytes+1) + 1<<10; most > 8<<20 {
		t.Fatalf("a full part may have %d bytes", most)
	}
}

func readRelease(t *testing.T, s *Store) (RecoveryRelease, map[string]string) {
	t.Helper()
	audit := &AuditEvent{ID: uuid.NewString(), Action: "admin.recovery_release_exported", Outcome: "success", TargetID: "mail", TargetType: "system"}
	b, err := s.ExportRecoveryRelease("mail", "https://identity.test", strings.Repeat("a", 64), audit, unsigned)
	if err != nil {
		t.Fatal(err)
	}
	var r RecoveryRelease
	if err := json.Unmarshal(b, &r); err != nil || r.Version != 2 || r.Issuer != "https://identity.test" || r.SystemID != "mail" || r.Nonce != strings.Repeat("a", 64) || r.Open == nil {
		t.Fatalf("%s %v", b, err)
	}
	if want := fmt.Sprintf(`{"openCount":%d}`, r.OpenCount); audit.DetailsJSON != want {
		t.Fatalf("audit %s, want %s", audit.DetailsJSON, want)
	}
	open := map[string]string{}
	for _, x := range r.Open {
		open[x.ID] = x.State
	}
	if len(open) != len(r.Open) {
		t.Fatalf("somebody is named twice: %+v", r.Open)
	}
	return r, open
}

// Every way an update can be open, and what isn't one.
func TestRecoveryReleaseStates(t *testing.T) {
	t.Parallel()
	claimed := func(t *testing.T, s *Store) AccountSyncEvent {
		t.Helper()
		events, err := s.ClaimDueSyncEvents(10, time.Minute)
		if err != nil || len(events) != 1 {
			t.Fatal(events, err)
		}
		if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		return events[0]
	}
	answered := func(status string, code int) func(*testing.T, *Store, string) {
		return func(t *testing.T, s *Store, _ string) {
			t.Helper()
			next := time.Now().UTC().Add(time.Hour)
			if err := s.FinishSyncDeliveryAnswer(claimed(t, s), status, "answer", 1, &next, DeliveryAnswer{HTTPStatus: code}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		prepare func(*testing.T, *Store, string)
		state   string
	}{
		"not sent yet":          {func(*testing.T, *Store, string) {}, "waiting"},
		"under way":             {func(t *testing.T, s *Store, _ string) { claimed(t, s) }, "waiting"},
		"answered with a fault": {answered("pending", 503), "failing"},
		"given up":              {answered("failed", 503), "failing"},
		"refused":               {answered("pending", 422), "refused"},
		"refused and given up":  {answered("failed", 409), "refused"},
		"delivered":             {func(t *testing.T, s *Store, _ string) { deliverAll(t, s) }, ""},
		"no answer":             {func(t *testing.T, s *Store, _ string) { _ = s.MarkSyncDeliveryUncertain(claimed(t, s)) }, "unknown"},
		"no answer in time": {func(t *testing.T, s *Store, _ string) {
			claimed(t, s)
			mustExec(t, s, `UPDATE sync_delivery_attempts SET recover_after=?`, time.Now().UTC().Add(-time.Second))
		}, "unknown"},
		"an attempt without its update": {func(t *testing.T, s *Store, _ string) {
			claimed(t, s)
			mustExec(t, s, `DELETE FROM account_sync_events`)
		}, "unknown"},
		"two updates": {func(t *testing.T, s *Store, id string) {
			if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "second", SystemID: "mail", UserID: id, EventType: "user.mfa_reset", PayloadJSON: `{"active":true}`, Status: "pending"}); err != nil {
				t.Fatal(err)
			}
		}, "unknown"},
		"another connector's, and a group": {func(t *testing.T, s *Store, id string) {
			deliverAll(t, s)
			provisioningFixture(t, s, "other")
			for i, ev := range []AccountSyncEvent{{SystemID: "other", EventType: "user.updated"}, {SystemID: "mail", EventType: "group.updated"}} {
				ev.ID, ev.UserID, ev.PayloadJSON, ev.Status = fmt.Sprint("ev", i), id, `{"active":true}`, "pending"
				if err := s.CreateAccountSyncEvent(&ev); err != nil {
					t.Fatal(err)
				}
			}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := recoveryFixture(t, s)
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			c.prepare(t, s, u.ID)
			// The connector is failing now in some of these, and is signed for all the same.
			r, open := readRelease(t, s)
			want := map[string]string{u.ID: c.state}
			if c.state == "" {
				want = map[string]string{}
			}
			if r.OpenCount != len(want) || len(open) != len(want) || open[u.ID] != c.state {
				t.Fatalf("%+v, want %v", r, want)
			}
		})
	}
}

// What is due and not queued yet is queued first: an end date that has passed, an app that was
// switched off. Without that the statement would leave these people out.
func TestRecoveryReleaseQueuesWhatIsDue(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"end date passed": `UPDATE users SET ends_at=unixepoch()-1`,
		"app off":         `UPDATE app_registry SET enabled=FALSE`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := recoveryFixture(t, s)
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			deliverAll(t, s)
			if r, _ := readRelease(t, s); r.OpenCount != 0 {
				t.Fatalf("before: %+v", r)
			}
			mustExec(t, s, change)
			if r, open := readRelease(t, s); r.OpenCount != 1 || open[u.ID] != "waiting" {
				t.Fatalf("%+v", r)
			}
			deliverAll(t, s)
			if r, _ := readRelease(t, s); r.OpenCount != 0 {
				t.Fatalf("delivered: %+v", r)
			}
		})
	}
}

// The same for an app that was switched off for one organization.
func TestRecoveryReleaseQueuesAnAppSwitchedOffForAnOrg(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t)
	app := recoveryFixture(t, s)
	mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT org_id,?,TRUE FROM users WHERE id=? ON CONFLICT DO NOTHING`, app, u.ID)
	if err := org.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	if r, _ := readRelease(t, s); r.OpenCount != 0 {
		t.Fatalf("before: %+v", r)
	}
	mustExec(t, s, `UPDATE org_apps SET enabled=FALSE WHERE app_id=?`, app)
	if r, open := readRelease(t, s); r.OpenCount != 1 || open[u.ID] != "waiting" {
		t.Fatalf("%+v", r)
	}
	if x := readPart(t, s, u.ID).Subjects[0]; x.Revision == nil || !strings.Contains(string(x.Profile), `"active":false`) {
		t.Fatalf("%+v", x)
	}
}

// Somebody keeps the app through a grant of their own and loses a role with a membership that
// ends between their evidence and the statement. No access is gained or lost, and the
// statement names them all the same.
func TestRecoveryReleaseNamesWhoLosesOnlyARole(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app, o := recoveryFixture(t, s), s.DefaultOrg()
	u := createTestUser(t, s)
	if err := o.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	role, err := s.CreateAppRole(app, "admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	other := provisioningFixture(t, s, "other")
	otherRole, err := s.CreateAppRole(other, "admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for id, grant := range map[string][2]string{"mail-admins": {app, role.ID}, "other-admins": {other, otherRole.ID}} {
		if err := o.CreateGroup(&Group{ID: id, Name: id}, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.SetAppRoleAssignment(grant[0], grant[1], "groups", id, true, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.SetGroupMembership(id, u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	deliverAll(t, s)
	evidence := readPart(t, s, u.ID).Subjects[0]
	if !strings.Contains(string(evidence.Profile), `"roles":[{"value":"admin","primary":true}]`) {
		t.Fatalf("the evidence: %s", evidence.Profile)
	}
	if r, _ := readRelease(t, s); r.OpenCount != 0 {
		t.Fatalf("before: %+v", r)
	}
	mustExec(t, s, `UPDATE group_memberships SET expires_at=unixepoch()-1`)
	// Memberships end before the statement's own transaction, so also when that one fails.
	if _, err := s.ExportRecoveryRelease("mail", "https://identity.test", strings.Repeat("a", 64), nil, func(*PairedSystem, []byte, time.Time) error { return sql.ErrTxDone }); err != sql.ErrTxDone {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM group_memberships WHERE group_id='mail-admins'`); n != 0 {
		t.Fatal("the statement's transaction ends the membership")
	}
	if r, open := readRelease(t, s); r.OpenCount != 1 || open[u.ID] != "waiting" {
		t.Fatalf("the role ended: %+v", r)
	}
	// What the worker does for an ended membership was done, for this connector's roles only.
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='group.membership_expired' AND target_id='mail-admins'`); n != 1 {
		t.Fatalf("%d audit entries", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM group_memberships WHERE group_id='other-admins'`); n != 1 {
		t.Fatal("another app's membership was ended")
	}
	events := deliverAll(t, s)
	if len(events) != 1 || int64(events[0].DeliveryRevision) <= *evidence.Revision || !strings.Contains(events[0].PayloadJSON, `"roles":[]`) {
		t.Fatalf("the update: %+v", events)
	}
	// It is queued once: the next statement is empty, also before the worker's own pass.
	if r, _ := readRelease(t, s); r.OpenCount != 0 {
		t.Fatalf("delivered: %+v", r)
	}
}

// The statement queues for its own connector. The others keep to the worker, which doesn't
// hold up everybody's writes for them.
// An administrator shortens a membership, and the new end passes before the change is
// committed. Whatever was read before that commit doesn't show it.
func TestRecoveryReleaseSeesAMembershipShortenedMeanwhile(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app, o := recoveryFixture(t, s), s.DefaultOrg()
	u := createTestUser(t, s)
	if err := o.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	role, err := s.CreateAppRole(app, "admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.CreateGroup(&Group{ID: "admins", Name: "admins"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.SetAppRoleAssignment(app, role.ID, "groups", "admins", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.SetGroupMembership("admins", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE group_memberships SET expires_at=unixepoch()+3600`)
	deliverAll(t, s)

	change, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer change.Rollback()
	ends := time.Now().Unix() + 1
	if _, err := change.Exec(`UPDATE group_memberships SET expires_at=?`, ends); err != nil {
		t.Fatal(err)
	}
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := s.ExportRecoveryRelease("mail", "https://identity.test", strings.Repeat("a", 64), nil, unsigned)
		done <- result{b, err}
	}()
	time.Sleep(time.Until(time.Unix(ends+1, 0)))
	if err := change.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	var r RecoveryRelease
	if got.err != nil || json.Unmarshal(got.b, &r) != nil || r.IssuedAt.Unix() < ends || len(r.Open) != 1 || r.Open[0] != (RecoveryOpen{ID: u.ID, State: "waiting"}) {
		t.Fatalf("%s %v, the role ended at %d", got.b, got.err, ends)
	}
}

func TestRecoveryReleaseLeavesOtherConnectorsAlone(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	for _, app := range []string{recoveryFixture(t, s), provisioningFixture(t, s, "other")} {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	deliverAll(t, s)
	mustExec(t, s, `UPDATE users SET ends_at=unixepoch()-1`)
	if r, open := readRelease(t, s); r.OpenCount != 1 || open[u.ID] != "waiting" {
		t.Fatalf("%+v", r)
	}
	if got := pendingFor(t, s, "other", u.ID); len(got) != 0 {
		t.Fatal("queued for another connector", got)
	}

	// Another connector has work of every kind that a reconciliation finds.
	o := s.DefaultOrg()
	mustExec(t, s, `UPDATE paired_systems SET groups_enabled=TRUE WHERE id='other'`)
	for _, id := range []string{"new", "lost"} {
		if err := o.CreateGroup(&Group{ID: id, Name: id}, nil); err != nil {
			t.Fatal(err)
		}
	}
	late := createTestUser(t, s)
	mustExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='other'`)
	mustExec(t, s, `INSERT INTO app_group_assignments(app_id,group_id) SELECT id,'new' FROM app_registry WHERE system_id='other'`)
	mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,'other','lost','group',TRUE,TRUE,1)`, DefaultOrgID)
	for _, id := range []string{"stale", "retry"} {
		mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,'other',?,'user',FALSE,TRUE,1)`, DefaultOrgID, id)
		mustExec(t, s, `INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,status,attempts,revision,created_at,updated_at) VALUES(?,?,?,'other','user.updated','{"active":false}','failed',9,?,?,?)`,
			DefaultOrgID, id, id, map[string]int{"stale": 0, "retry": 1}[id], time.Now().UTC(), time.Now().UTC())
	}
	// And one of our own apps an account whose cause has changed.
	provisioningFixture(t, s, "own")
	mustExec(t, s, `UPDATE paired_systems SET system_type='kydrive' WHERE id='own'`)
	mustExec(t, s, `INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision,reason) VALUES(?,'own',?,'user',FALSE,TRUE,1,?)`, DefaultOrgID, late.ID, LogoutOrgNotActive)
	other := func() string {
		return fmt.Sprint(count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='other' AND status='failed'`),
			count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE system_id='other' AND status='pending'`), len(pendingFor(t, s, "other", late.ID)))
	}
	readRelease(t, s)
	if got := other(); got != "2 0 0" {
		t.Fatal("another connector's work was touched:", got)
	}
	if got := pendingFor(t, s, "own", late.ID); len(got) != 0 {
		t.Fatal("a changed cause was queued for another connector", got)
	}
	// The worker does all of it: one stale event goes, one is tried again, two people and two
	// groups are queued.
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if got := other(); got != "0 5 1" {
		t.Fatal("the worker:", got)
	}
	if got := pendingFor(t, s, "own", late.ID); len(got) != 1 {
		t.Fatal("the worker, changed cause:", got)
	}
}

func TestUpdateOrgID(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		multi      bool
		kind, want string
	}{{true, "kypost", "o1"}, {true, "suite_webhook", "o1"}, {false, "kypost", ""}, {true, "scim", ""}, {true, "active_directory", ""}} {
		if got := UpdateOrgID(c.multi, c.kind, "o1"); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// The export waits for the writer lock and only then reads the clock and who is open. An end date
// that passes while it waits is part of the statement: the person is named, and the statement's
// time is after the end date. Either one from before the wait would contradict the other.
func TestRecoveryReleaseIsAsOldAsItsReading(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := recoveryFixture(t, s)
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	holder, err := s.db.Begin() // takes the writer lock
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	clock := func() int64 {
		t.Helper()
		at, err := s.databaseClock(holder)
		if err != nil {
			t.Fatal(err)
		}
		return at.Unix()
	}
	type answer struct {
		b   []byte
		err error
	}
	started, done := make(chan struct{}), make(chan answer, 1)
	go func() {
		close(started)
		b, err := s.ExportRecoveryRelease("mail", "https://identity.test", strings.Repeat("a", 64), nil, unsigned)
		done <- answer{b, err}
	}()
	<-started
	// Far enough ahead for the export to reach the lock. On a machine too slow for that the test
	// proves less, but never fails for it.
	ends := clock() + 2
	if _, err := holder.Exec(`UPDATE users SET ends_at=? WHERE org_id=? AND id=?`, ends, DefaultOrgID, u.ID); err != nil {
		t.Fatal(err)
	}
	for clock() < ends {
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case a := <-done:
		t.Fatalf("the export didn't wait for the writer lock: %s %v", a.b, a.err)
	default:
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	a := <-done
	var r RecoveryRelease
	if a.err != nil || json.Unmarshal(a.b, &r) != nil || r.IssuedAt.Unix() < ends || r.OpenCount != 1 || len(r.Open) != 1 || r.Open[0] != (RecoveryOpen{ID: u.ID, State: "waiting"}) {
		t.Fatalf("%s %v, the access ended at %d", a.b, a.err, ends)
	}
}

// A recovery starts with a resync, because the receiver doesn't know who was added after its
// backup and their updates were delivered long ago.
func TestRecoveryResyncNamesPeopleTheBackupLacks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app, nonce := recoveryFixture(t, s), strings.Repeat("a", 64)
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	if r, _ := readRelease(t, s); r.OpenCount != 0 || r.ResyncQueued {
		t.Fatalf("without a resync: %+v", r)
	}
	before := *readPart(t, s, u.ID).Subjects[0].Revision

	// One that fails half-way leaves neither updates nor the nonce.
	mustExec(t, s, `CREATE UNIQUE INDEX only_one_event ON account_sync_events(system_id) WHERE status='pending'`)
	if _, err := s.db.Exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,'mail','gone','user',FALSE,TRUE,1)`, DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResyncForRecovery("mail", nonce, nil); err == nil {
		t.Fatal("the second update was queued")
	}
	if r, _ := readRelease(t, s); r.OpenCount != 0 || r.ResyncQueued {
		t.Fatalf("after a failed resync: %+v", r)
	}
	mustExec(t, s, `DROP INDEX only_one_event`)

	if _, err := s.ResyncForRecovery("mail", nonce, nil); err != nil {
		t.Fatal(err)
	}
	r, open := readRelease(t, s)
	if !r.ResyncQueued || len(open) != 2 || open[u.ID] != "waiting" || open["gone"] != "waiting" {
		t.Fatalf("after the resync: %+v", r)
	}
	// Evidence signed before or after the resync is older than its updates, as long as they
	// were not tried yet.
	after := *readPart(t, s, u.ID).Subjects[0].Revision
	// Named until confirmed, also when the receiver answers with an error.
	next := time.Now().UTC().Add(time.Hour)
	for _, who := range []string{"gone", u.ID} { // the removal goes first
		events, err := s.ClaimDueSyncEvents(50, time.Minute)
		if err != nil || len(events) != 1 || events[0].UserID != who {
			t.Fatal(events, err)
		}
		ev := events[0]
		if who == u.ID && (after <= before || int64(ev.DeliveryRevision) <= after) {
			t.Fatalf("evidence %d and %d, update %d", before, after, ev.DeliveryRevision)
		}
		if ok, err := s.BeginSyncDelivery(ev, time.Minute); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := s.FinishSyncDelivery(ev, "pending", "receiver answered 503", ev.Attempts+1, &next); err != nil {
			t.Fatal(err)
		}
	}
	if _, open := readRelease(t, s); open[u.ID] != "failing" || open["gone"] != "failing" {
		t.Fatalf("not confirmed: %+v", open)
	}
	mustExec(t, s, `UPDATE account_sync_events SET next_attempt_at=NULL`)
	if again := deliverAll(t, s); len(again) != 2 {
		t.Fatalf("again: %+v", again)
	}
	if r, _ := readRelease(t, s); r.OpenCount != 0 || !r.ResyncQueued {
		t.Fatalf("confirmed: %+v", r)
	}

	// The last run's nonce counts; a restore of KyIdentity or a removed connector ends it.
	if _, err := s.ResyncForRecovery("mail", strings.Repeat("b", 64), nil); err != nil {
		t.Fatal(err)
	}
	if r, _ := readRelease(t, s); r.ResyncQueued {
		t.Fatalf("another run's resync: %+v", r)
	}
	recorded := func() int {
		return count(t, s, `SELECT COUNT(*) FROM system_settings WHERE key LIKE 'recovery_resync:%'`)
	}
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil || recorded() != 0 {
		t.Fatal("a restore keeps the nonce", err)
	}
	if _, err := s.ResyncForRecovery("mail", nonce, nil); err != ErrRecoveryEvidenceUnavailable || recorded() != 0 {
		t.Fatal("a held connector", err)
	}
	mustExec(t, s, `UPDATE paired_systems SET provisioning_hold=FALSE`)
	if _, err := s.ResyncForRecovery("mail", nonce, nil); err != nil || recorded() != 1 {
		t.Fatal(err)
	}
	if ok, err := s.DeletePairedSystem("mail", nil); err != nil || !ok || recorded() != 0 {
		t.Fatal("a removed connector keeps the nonce", ok, err)
	}
}

func TestRecoveryReleaseCountsPastItsEntries(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	recoveryFixture(t, s)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range MaxRecoveryOpen + 1 {
		if _, err := tx.Exec(`INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,status,created_at,updated_at) VALUES(?,?,?,'mail','user.deleted','{"active":false}','pending',?,?)`,
			DefaultOrgID, fmt.Sprint("e", i), fmt.Sprintf("p%04d", i), time.Now().UTC(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if r, open := readRelease(t, s); r.OpenCount != MaxRecoveryOpen+1 || len(open) != MaxRecoveryOpen || open["p0000"] != "waiting" {
		t.Fatalf("%d open, %d named", r.OpenCount, len(open))
	}
}
