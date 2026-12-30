package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExternalSendPayment(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "payment.db"))
	if err != nil {
		t.Fatal(err)
	}
	s.sealKey = bytes.Repeat([]byte{7}, 32)
	t.Cleanup(func() { s.Close() })
	platformTestTokenRow(t, s)
	o, _ := platformOrg(t, s, "external")
	others := []string{"kycalendar", "kymessage", "kymessage-chat", "kyvault"}
	for _, id := range append([]string{"kypost", "kydrive", "kynotes"}, others...) {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		app, err := s.suiteAppID(id)
		if err != nil {
			t.Fatal(err)
		}
		if err := EnableOrgAppForTest(s, OrgID{o.ID}, app, `{"external_send":"plan","external_send_since":1}`); err != nil {
			t.Fatal(err)
		}
	}
	paid := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	at := paid.Unix()
	feed := func(client string, now time.Time, since int64) []SuiteOrg {
		t.Helper()
		rows, err := s.Platform().suiteOrgsAt(client, since, "", 10, now)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	check := func(now time.Time, state string) SuiteOrg {
		t.Helper()
		rows := feed("kypost", now, 0)
		if len(rows) != 1 || rows[0].ExternalSend != state {
			t.Fatalf("at %s: %+v, want %s", now, rows, state)
		}
		if rows[0].ExternalSendPerHour != 10 || rows[0].ExternalRecipientsPerDay != 50 {
			t.Fatalf("wrong outside limits: %+v", rows[0])
		}
		if state == "none" && rows[0].ExternalSendSince != nil || state != "none" && (rows[0].ExternalSendSince == nil || *rows[0].ExternalSendSince != at) {
			t.Fatalf("wrong first payment: %+v", rows[0])
		}
		// KyDrive and KyNotes get the same state, and none of the mail limits.
		for _, client := range []string{"kydrive", "kynotes"} {
			got := feed(client, now, 0)
			if len(got) != 1 || got[0].ExternalSend != state || (got[0].ExternalSendSince == nil) != (state == "none") || state != "none" && *got[0].ExternalSendSince != at {
				t.Fatalf("at %s %s reads %+v, want %s", now, client, got, state)
			}
			if o := got[0]; o.MemberSendPerHour != 0 || o.MemberRecipientsPerDay != 0 || o.ExternalSendPerHour != 0 || o.ExternalRecipientsPerDay != 0 {
				t.Fatalf("mail limits on %s: %+v", client, o)
			}
		}
		return rows[0]
	}
	before := check(paid.Add(time.Hour), "none")
	patch := func(key string, rev int64, value *int64) error {
		_, err := lifecycle(s, key, func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			next, _, err := s.Platform().PatchOrg(tx, now, testCaller, o.ID, OrgPatch{Revision: rev, FirstPaymentCompletedAt: value})
			return next, err
		})
		return err
	}
	if err := patch("paid", 2, &at); err != nil {
		t.Fatal(err)
	}
	check(paid, "ramp")
	check(paid.Add(externalSendRamp-time.Nanosecond), "ramp")
	check(paid.Add(externalSendRamp), "plan")
	check(paid.Add(-billingClockSkew), "ramp") // billing's clock runs a little ahead
	check(paid.Add(-billingClockSkew-time.Second), "none")
	changes := feed("kypost", paid, before.Revision)
	if len(changes) != 1 || changes[0].Revision <= before.Revision || changes[0].ExternalSend != "ramp" {
		t.Fatalf("first payment not published incrementally: %+v", changes)
	}
	for _, client := range []string{"kydrive", "kynotes"} {
		if got := feed(client, paid, before.Revision); len(got) != 1 || got[0].ExternalSend != "ramp" {
			t.Fatalf("first payment not published to %s incrementally: %+v", client, got)
		}
	}
	for i, value := range []int64{at + 1, at - 8*86400} {
		if err := patch([]string{"renewal", "earlier"}[i], int64(3+i), &value); err != nil {
			t.Fatal(err)
		}
		check(paid, "ramp")
	}
	for i, value := range []int64{0, -1, time.Now().Add(time.Hour).Unix()} {
		if err := patch([]string{"zero", "negative", "future"}[i], 5, &value); err == nil {
			t.Fatal("accepted invalid payment time", value)
		}
	}
	if err := patch("omitted", 5, nil); err != nil {
		t.Fatal(err)
	}
	check(paid, "ramp")
	for _, client := range others {
		got := feed(client, paid, 0)
		if len(got) != 1 || got[0].ExternalSend != "" || got[0].ExternalSendSince != nil || got[0].ExternalSendPerHour != 0 || got[0].ExternalRecipientsPerDay != 0 {
			t.Fatalf("payment leaked to %s: %+v", client, got)
		}
		raw, err := json.Marshal(got[0])
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields["external_send"] != nil || fields["external_send_since"] != nil || fields["externalSendPerHour"] != nil || fields["externalRecipientsPerDay"] != nil {
			t.Fatalf("payment fields on %s: %s", client, raw)
		}
	}
}

// Billing's date opens outside mail for KyPost alone, is never a payment, and ends by the clock.
func TestExternalSendGrant(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	o, _ := platformOrg(t, s, "granted")
	apps := []string{"kypost", "kydrive", "kynotes", "kycalendar"}
	for _, id := range apps {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`UPDATE orgs SET all_apps=TRUE WHERE id=?`, o.ID); err != nil {
		t.Fatal(err)
	}
	current := func() *PlatformOrg {
		t.Helper()
		got, err := platformOrgTx(s.db, o.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	rev, calls := int64(1), 0
	// patch sends one PATCH and returns the audit details it left.
	patch := func(req OrgPatch) (string, error) {
		t.Helper()
		calls++
		req.Revision = rev + 1
		_, err := lifecycle(s, fmt.Sprint("grant-", calls), func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			next, _, err := s.Platform().PatchOrg(tx, now, testCaller, o.ID, req)
			return next, err
		})
		if err != nil {
			return "", err
		}
		rev++
		var details string
		err = s.db.QueryRow(`SELECT details_json FROM audit_events WHERE action='platform.org_updated' AND target_id=? AND details_json LIKE ?`,
			o.ID, fmt.Sprintf(`%%"revision":%d%%`, rev)).Scan(&details)
		if err != nil {
			t.Fatal(err)
		}
		return details, nil
	}
	entry := func(client string, at time.Time) map[string]any {
		t.Helper()
		rows, err := s.Platform().suiteOrgsAt(client, 0, "", 10, at)
		if err != nil || len(rows) != 1 {
			t.Fatal(client, rows, err)
		}
		raw, err := json.Marshal(rows[0])
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// check reads the state KyPost gets at a time, and that no other app hears of a grant.
	check := func(at time.Time, state string, until int64) {
		t.Helper()
		e := entry("kypost", at)
		if e["external_send"] != state {
			t.Fatalf("KyPost at %s reads %v, want %s", at, e, state)
		}
		if state == "granted" {
			if e["external_send_until"] != float64(until) || e["external_send_since"] != nil || e["externalSendPerHour"] != 10.0 || e["externalRecipientsPerDay"] != 30.0 {
				t.Fatalf("grant %v, want until %d", e, until)
			}
		} else if e["external_send_until"] != nil || e["externalRecipientsPerDay"] == 30.0 {
			t.Fatalf("%s carries a grant: %v", state, e)
		}
		for _, client := range apps[1:] {
			e := entry(client, at)
			want := any(state)
			if state == "granted" {
				want = "none"
			}
			if client == "kycalendar" {
				want = nil
			}
			if e["external_send"] != want || e["external_send_until"] != nil || e["externalSendPerHour"] != nil {
				t.Fatalf("%s reads %v, want %v", client, e, want)
			}
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	in := func(d time.Duration) *int64 { at := now.Add(d).Unix(); return &at }
	zero, plan := int64(0), "business"
	check(now, "none", 0)

	// One value after the other; changed says whether the org takes a new revision and an audit detail.
	for _, step := range []struct {
		name    string
		until   *int64
		stored  int64
		changed bool
	}{
		{"a past date before any grant", in(-time.Hour), *in(-time.Hour), true},
		{"half a year", in(180 * 24 * time.Hour), *in(180 * 24 * time.Hour), true},
		{"the same again", in(180 * 24 * time.Hour), *in(180 * 24 * time.Hour), false},
		{"left out", nil, *in(180 * 24 * time.Hour), false},
		{"400 days", in(400 * 24 * time.Hour), *in(400 * 24 * time.Hour), true},
		{"earlier", in(time.Hour), *in(time.Hour), true},
		{"off", &zero, 0, true},
		{"off again", &zero, 0, false},
	} {
		before := current()
		details, err := patch(OrgPatch{ExternalSendUntil: step.until})
		after := current()
		if err != nil || after.ExternalSendUntil != step.stored || (after.OrgRevision > before.OrgRevision) != step.changed || strings.Contains(details, "external_send_until") != step.changed {
			t.Fatalf("%s: %v, stored %d, revision %d to %d, audit %s", step.name, err, after.ExternalSendUntil, before.OrgRevision, after.OrgRevision, details)
		}
		if after.FirstPaymentCompletedAt != nil {
			t.Fatalf("%s counts as a payment", step.name)
		}
		if step.stored > now.Unix() {
			check(now, "granted", step.stored)
			check(time.Unix(step.stored-1, 0), "granted", step.stored)
		} else {
			check(now, "none", 0)
		}
		check(time.Unix(step.stored, 0), "none", 0)
	}

	for _, bad := range []int64{-1, *in(401 * 24 * time.Hour), 1 << 62} {
		before := current()
		var input InputError
		if _, err := patch(OrgPatch{ExternalSendUntil: &bad, Plan: &plan}); !errors.As(err, &input) {
			t.Fatalf("%d: %v", bad, err)
		}
		if after := current(); after.OrgRevision != before.OrgRevision || after.ExternalSendUntil != before.ExternalSendUntil || after.Plan != before.Plan {
			t.Fatalf("%d changed the org", bad)
		}
	}

	// The plan doesn't raise a grant, and the first payment replaces it although the date is still ahead.
	until := in(24 * time.Hour)
	if _, err := patch(OrgPatch{ExternalSendUntil: until, Plan: &plan}); err != nil {
		t.Fatal(err)
	}
	check(now, "granted", *until)
	if _, err := patch(OrgPatch{ExternalSendUntil: until, FirstPaymentCompletedAt: in(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	check(now, "ramp", 0)
	check(now.Add(externalSendRamp), "plan", 0)

	// Billing repeats its old date with a first payment.
	if _, err := s.db.Exec(`UPDATE orgs SET first_payment_completed_at=NULL WHERE id=?`, o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := patch(OrgPatch{ExternalSendUntil: in(-time.Hour), FirstPaymentCompletedAt: in(-time.Minute)}); err != nil {
		t.Fatal("a past date refused the payment:", err)
	}
	check(now, "ramp", 0)

	// A deleted org has none, whatever its date.
	if _, err := s.db.Exec(`UPDATE orgs SET first_payment_completed_at=NULL,external_send_until=?,status='deletion_scheduled',delete_after=1 WHERE id=?`, *until, o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE id=?`, o.ID); err != nil {
		t.Fatal(err)
	}
	check(now, "none", 0)
}

// Every entry names external_send, whatever the org is and wherever it stands: KyDrive
// and KyNotes take a missing one for an older server and read the whole list again.
func TestExternalSendIsOnEveryEntry(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, id := range []string{"kypost", "kydrive", "kynotes"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://app.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{}
	add := func(kind, set string) {
		t.Helper()
		org, err := CreateOrgForTest(s, kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE orgs SET all_apps=TRUE`+set+` WHERE id=?`, org.String()); err != nil {
			t.Fatal(kind, set, err)
		}
		want[org.String()] = kind + set
	}
	add("staff", "")
	add(customerKind, "")
	add(customerKind, `,status='suspended',status_reason='payment'`)
	add(customerKind, `,status='deletion_scheduled'`)
	add(customerKind, `,status='deletion_scheduled',delete_after=1`)
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE delete_after=1`); err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"kypost", "kydrive", "kynotes"} {
		orgs, err := s.Platform().SuiteOrgs(client, 0, "", 100)
		if err != nil || len(orgs) != len(want) {
			t.Fatalf("%s: %d entries, want %d, %v", client, len(orgs), len(want), err)
		}
		for _, o := range orgs {
			raw, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(`"external_send":"none"`)) || bytes.Contains(raw, []byte("external_send_since")) {
				t.Errorf("%s, %s: %s", client, want[o.ID], raw)
			}
		}
	}
}

// The time kept of a payment, also in the audit entry, is never later than this server's own.
func TestFirstPaymentAheadIsKeptAsNow(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "payment.db"))
	if err != nil {
		t.Fatal(err)
	}
	s.sealKey = bytes.Repeat([]byte{7}, 32)
	t.Cleanup(func() { s.Close() })
	platformTestTokenRow(t, s)
	for i, ahead := range []time.Duration{-time.Hour, 0, billingClockSkew} {
		unpaid, _ := platformOrg(t, s, fmt.Sprint("later", i))
		for action, pay := range map[string]func(*sql.Tx, time.Time, *int64) (*PlatformOrg, error){
			"platform.org_created": func(tx *sql.Tx, now time.Time, at *int64) (*PlatformOrg, error) {
				ref := fmt.Sprint("first", i)
				_, o, _, err := s.Platform().CreateOrg(tx, now, testCaller, NewOrg{Name: ref, HomeRegion: "us-east-2", Plan: "family", MaxSeats: 5,
					StorageBytes: 10 << 30, HolderEmail: ref + "@example.test", HolderName: "H", BillingRef: ref, Revision: 1, FirstPaymentCompletedAt: at}, ref)
				return o, err
			},
			"platform.org_updated": func(tx *sql.Tx, now time.Time, at *int64) (*PlatformOrg, error) {
				o, _, err := s.Platform().PatchOrg(tx, now, testCaller, unpaid.ID, OrgPatch{Revision: 2, FirstPaymentCompletedAt: at})
				return o, err
			},
		} {
			var want int64
			o, err := lifecycle(s, fmt.Sprint(action, i), func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
				at := now.Add(ahead).Unix()
				want = min(at, now.Unix())
				return pay(tx, now, &at)
			})
			if err != nil {
				t.Fatal(action, err)
			}
			var details string
			if err := s.db.QueryRow(`SELECT details_json FROM audit_events WHERE target_id=? AND action=?`, o.ID, action).Scan(&details); err != nil {
				t.Fatal(action, err)
			}
			if o.FirstPaymentCompletedAt == nil || *o.FirstPaymentCompletedAt != want || !strings.Contains(details, fmt.Sprintf(`"first_payment_completed_at":%d`, want)) {
				t.Errorf("%s, %s ahead: %v, %s, want %d", action, ahead, o.FirstPaymentCompletedAt, details, want)
			}
		}
	}
}

// Billing's clock may run a little ahead: a payment just completed counts at once.
func TestFirstPaymentAllowsForAnotherClock(t *testing.T) {
	now := time.Now()
	for ahead, ok := range map[time.Duration]bool{0: true, billingClockSkew: true, billingClockSkew + time.Second: false} {
		at := now.Add(ahead).Unix()
		if err := validFirstPayment(&at, now); (err == nil) != ok {
			t.Errorf("%s ahead: %v", ahead, err)
		}
		if state, _ := externalSendState(sql.NullInt64{Int64: at, Valid: true}, now); (state == "ramp") != ok {
			t.Errorf("%s ahead: %s", ahead, state)
		}
	}
}

func TestExternalSendReplayOnUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	for len(migrations) > 0 && migrations[len(migrations)-1].version >= 38 {
		migrations = migrations[:len(migrations)-1]
	}
	path := filepath.Join(t.TempDir(), "payment.db")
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
	ids := []OrgID{}
	for _, client := range []string{"kypost", "kypost", "kycalendar"} {
		o, err := CreateOrgForTest(s, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		app, err := s.suiteAppID(client)
		if err != nil {
			t.Fatal(err)
		}
		if err := EnableOrgAppForTest(s, o, app, `{}`); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, o)
	}
	var checkpoint, calendarRevision int64
	if err := s.db.QueryRow(`SELECT MAX(revision) FROM orgs`).Scan(&checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT revision FROM orgs WHERE id=?`, ids[2].String()).Scan(&calendarRevision); err != nil {
		t.Fatal(err)
	}
	reopen := func() {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s, err = New(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	migrations = saved
	reopen()
	rows, err := s.Platform().SuiteOrgs("kypost", checkpoint, "", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("upgrade replay missing: %+v %v", rows, err)
	}
	for i, row := range rows {
		if row.ID != ids[i].String() || row.Revision <= checkpoint || row.ExternalSend != "none" || row.ExternalSendSince != nil {
			t.Fatalf("unsafe upgrade default: %+v", row)
		}
		checkpoint = row.Revision
	}
	var after int64
	if err := s.db.QueryRow(`SELECT revision FROM orgs WHERE id=?`, ids[2].String()).Scan(&after); err != nil || after != calendarRevision {
		t.Fatal("unrelated org replayed", after, err)
	}
	reopen()
	if rows, err := s.Platform().SuiteOrgs("kypost", checkpoint, "", 10); err != nil || len(rows) != 0 {
		t.Fatal("replay repeated", rows, err)
	}
}
