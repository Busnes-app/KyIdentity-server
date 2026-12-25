package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func newSessionFor(s *Store, userID string) (*Session, error) {
	sess := &Session{ID: uuid.NewString(), UserID: userID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	return sess, s.CreateSession(sess)
}

func exportOnly(t *testing.T, s *Store, sess *Session) bool {
	t.Helper()
	on, err := s.SessionExportOnly(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	return on
}

// Who may sign in while an org is not active, and what goes with it: only as an export-only
// session, the same answer for a password reset, the recovery of a guided holder and the
// apps' organisation list. Every reason that isn't known to allow it is closed.
func TestExportOnlySessions(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const later, past = "4102444800", "1000000000"
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kydrive", ClientName: "d", ClientType: "confidential", RedirectURIsJSON: `["https://drive.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	members := map[string]string{"kid": "active", "invited": "pending", "left": "disabled"}
	open := map[string]bool{}
	for _, c := range []struct {
		org, state string
		open       bool
	}{
		{"cancelled", `status='deletion_scheduled',delete_after=` + later, true},
		{"trialover", `status='deletion_scheduled',hosted_expiry_at=` + later + `,delete_after=` + later, true},
		{"planover", `status='deletion_scheduled',first_payment_completed_at=1,delete_after=` + later, true},
		{"unpaid", `status='deletion_scheduled',status_reason='payment',first_payment_completed_at=1,delete_after=` + later, true},
		{"restored", `status='deletion_scheduled',status_reason='restore_reconciliation',delete_after=` + later, false},
		{"paused", `status='suspended',status_reason='payment'`, true},
		{"blocked", `status='suspended',status_reason='abuse'`, false},
		{"blockedthengoing", `status='deletion_scheduled',status_reason='abuse',delete_after=` + later, false},
		{"unknown", `status='suspended'`, false},
		{"operator", `status='suspended',status_reason='operator'`, false},
		{"operatorgoing", `status='deletion_scheduled',status_reason='operator',delete_after=` + later, false},
		{"held", `status='suspended',status_reason='restore_reconciliation'`, false},
		{"due", `status='deletion_scheduled',delete_after=` + past, false},
	} {
		erasureOrg(t, s, c.org, members)
		tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE,onboarding_deadline=2,onboarding_completed_at=1 WHERE id='`+c.org+`'`,
			`UPDATE users SET hosted_guided=TRUE WHERE id='`+c.org+`-holder'`,
			`UPDATE orgs SET `+c.state+` WHERE id='`+c.org+`'`)
		open[c.org] = c.open
		for user, may := range map[string]bool{"holder": c.open, "kid": c.open, "invited": false, "left": false} {
			user = c.org + "-" + user
			sess, err := newSessionFor(s, user)
			if (err == nil) != may || may && !exportOnly(t, s, sess) {
				t.Errorf("%s: %v, may export %v", user, err, may)
			}
			if err != nil && strings.HasSuffix(user, "-kid") && !errors.Is(err, ErrOrgSuspended) {
				t.Errorf("%s: %v, want ErrOrgSuspended", user, err)
			}
			if n := rowCount(t, s, `SELECT COUNT(*) FROM sessions WHERE user_id='`+user+`'`); (n == 1) != may {
				t.Errorf("%s: %d sessions written", user, n)
			}
			if err != nil {
				continue
			}
			status, err := s.SessionEnrollmentStatus(user, sess.ID)
			until, _ := strconv.ParseInt(later, 10, 64)
			if c.org == "paused" {
				until = 0
			}
			if err != nil || !status.ExportOnly || status.PaymentPaused != (c.org == "paused") || status.ExportUntil != until || status.AccountHolder != strings.HasSuffix(user, "-holder") ||
				status.EndReason != map[string]string{"trialover": EndReasonTrial, "planover": EndReasonPlan, "unpaid": EndReasonPayment}[c.org] {
				t.Errorf("%s: status %+v %v", user, status, err)
			}
			if _, _, read, err := s.SessionSubject(sess.SessionTokenHash, time.Hour); err != nil || read == nil || !reflect.DeepEqual(*read, status) {
				t.Errorf("%s: session read %+v %v", user, read, err)
			}
		}
		// A password reset goes with the sign-in; an activation never does.
		o := s.Org(OrgID{c.org})
		raw, err := o.IssueAccountToken(c.org+"-kid", "reset", "manual", time.Hour, nil)
		if (err == nil) != c.open {
			t.Errorf("%s: reset link: %v, open %v", c.org, err, c.open)
		}
		if err == nil {
			if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
				t.Errorf("%s: reset: %v", c.org, err)
			}
			// The org is blocked for abuse while a link is out.
			if raw, err = o.IssueAccountToken(c.org+"-kid", "reset", "manual", time.Hour, nil); err != nil {
				t.Fatal(err)
			}
			tenancyExec(t, s, `UPDATE orgs SET status_reason='abuse' WHERE id='`+c.org+`'`)
			if _, err := s.RedeemAccountToken(raw, "reset", 1, 1, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: reset after the block: %v", c.org, err)
			}
			tenancyExec(t, s, `UPDATE orgs SET `+c.state+` WHERE id='`+c.org+`'`)
			if !strings.Contains(c.state, "status_reason") {
				tenancyExec(t, s, `UPDATE orgs SET status_reason='' WHERE id='`+c.org+`'`)
			}
		}
		if _, err := o.IssueAccountToken(c.org+"-invited", "activation", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: activation link: %v", c.org, err)
		}
		if u, err := s.RecoveryPasskeyHolder(c.org + "-holder"); err != nil || (u != nil) != c.open {
			t.Errorf("%s: guided holder's recovery %v %v, open %v", c.org, u != nil, err, c.open)
		}
	}
	// An invitation that was never taken up doesn't count as a member, whatever its status says.
	tenancyExec(t, s, `UPDATE users SET status='active' WHERE id='paused-invited'`)
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users u JOIN orgs o ON o.id=u.org_id WHERE o.id='paused' AND u.status='active' AND `+exportOnlySQL("u", "o")); n != 2 {
		t.Errorf("%d people of the paused org may export, want the holder and the member", n)
	}
	// The holder asked for this one: every other activated member exports, the holder never.
	erasureOrg(t, s, "asked", members)
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='asked'`)
	if _, err := erase(t, s, "asked", "asked-holder", "totp"); err != nil {
		t.Fatal(err)
	}
	open["asked"] = true
	if _, err := newSessionFor(s, "asked-holder"); !errors.Is(err, ErrOrgSuspended) {
		t.Errorf("the holder who asked: %v", err)
	}
	if sess, err := newSessionFor(s, "asked-kid"); err != nil || !exportOnly(t, s, sess) {
		t.Errorf("the other member: %v", err)
	}
	erasureOrg(t, s, "open", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='open'`)
	open["open"] = false
	for _, user := range []string{"open-holder", "open-kid"} {
		if sess, err := newSessionFor(s, user); err != nil || exportOnly(t, s, sess) {
			t.Errorf("%s: %v", user, err)
		}
	}
	// The apps are told the same.
	orgs, err := s.Platform().SuiteOrgs("kydrive", 0, "", 100)
	if err != nil || len(orgs) != len(open) {
		t.Fatalf("%d orgs listed, want %d (%v)", len(orgs), len(open), err)
	}
	for _, o := range orgs {
		if o.Export != open[o.ID] {
			t.Errorf("%s listed with export %v, want %v", o.ID, o.Export, open[o.ID])
		}
	}
	if b, _ := json.Marshal(SuiteOrg{Export: true}); !strings.Contains(string(b), `"export":true`) {
		t.Errorf("wire form %s", b)
	}
	if b, _ := json.Marshal(SuiteOrg{}); strings.Contains(string(b), "export") {
		t.Errorf("wire form without it %s", b)
	}
	// An admitted user refused for another reason (the password changed after the sign-in
	// read it) gets that reason, not org_suspended.
	stale := &Session{ID: uuid.NewString(), UserID: "paused-holder", SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour), ProvenCredential: "an-older-hash"}
	if err := s.CreateSession(stale); !errors.Is(err, ErrAppAccessDenied) {
		t.Errorf("export-eligible user with a changed password: %v, want ErrAppAccessDenied", err)
	}
	// The single-tenant default org is always active.
	u := createTestUserNamed(t, s, "alice")
	if sess, err := newSessionFor(s, u.ID); err != nil || exportOnly(t, s, sess) {
		t.Fatalf("default org: %v", err)
	}
}

// A setup that ran out before it was finished had no trial, so no reason is given.
func TestEndReasonOfAnUnfinishedSetup(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "setup", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE,onboarding_deadline=2 WHERE id='setup'`,
		`UPDATE orgs SET status='deletion_scheduled',hosted_expiry_at=4102444800,delete_after=4102444800 WHERE id='setup'`)
	sess := mustSession(t, s, "setup-kid")
	if status, err := s.SessionEnrollmentStatus("setup-kid", sess.ID); err != nil || !status.ExportOnly || status.EndReason != "" {
		t.Errorf("status %+v %v, want an export without a reason", status, err)
	}
}

// After a restore an org is open for exports again only once it was opened with the present
// restore generation, whatever the backup said about it. The apps are told both times.
func TestRestoredOrgsExportOnlyOnceConfirmed(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kydrive", ClientName: "d", ClientType: "confidential", RedirectURIsJSON: `["https://drive.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	p := s.Platform()
	const paused, going = `status='suspended',status_reason='payment'`, `status='deletion_scheduled',delete_after=4102444800`
	states := map[string]string{"paused": paused, "going": going, "running": `status='active'`}
	for org, state := range states {
		erasureOrg(t, s, org, map[string]string{"kid": "active"})
		tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE,`+state+` WHERE id='`+org+`'`)
	}
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	check := func(when string, open map[string]bool, since int64) {
		t.Helper()
		listed, err := p.SuiteOrgs("kydrive", since, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		feed := map[string]bool{}
		for _, o := range listed {
			feed[o.ID] = o.Export
		}
		if !reflect.DeepEqual(feed, open) {
			t.Errorf("%s: the feed says %v, want %v", when, feed, open)
		}
		for org, may := range open {
			for _, user := range []string{org + "-holder", org + "-kid"} {
				if _, err := newSessionFor(s, user); (err == nil) != may || !may && !errors.Is(err, ErrOrgSuspended) {
					t.Errorf("%s: %s signs in: %v, may export %v", when, user, err, may)
				}
			}
			if _, err := s.Org(OrgID{org}).IssueAccountToken(org+"-kid", "reset", "manual", time.Hour, nil); (err == nil) != may {
				t.Errorf("%s: %s: reset link: %v, may export %v", when, org, err, may)
			}
		}
	}
	newest := func() (n int64) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT MAX(revision) FROM orgs`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	since, restored := newest(), time.Now().UTC()
	if _, err := s.ApplyRestoredState(restored, nil); err != nil {
		t.Fatal(err)
	}
	check("restored", map[string]bool{"paused": false, "going": false, "running": false}, since)
	generation, err := p.OrgRestoreGeneration()
	if err != nil || generation == "" {
		t.Fatal(generation, err)
	}
	billing := int64(1)
	write := func(fn func(tx *sql.Tx, now time.Time) (*PlatformOrg, error)) error {
		billing++
		_, err := lifecycle(s, uuid.NewString(), fn)
		return err
	}
	suspend := func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.SuspendOrg(tx, now, testCaller, "paused", "payment", billing)
	}
	schedule := func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ScheduleDeletion(tx, now, testCaller, "going", 30, billing)
	}
	resume := func(org string, generation ...string) error {
		return write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeOrg(tx, now, testCaller, org, billing, generation...)
		})
	}
	// Billing's writes that don't name the restore confirm nothing.
	since = newest()
	if err := write(suspend); err != nil {
		t.Fatal(err)
	}
	if err := write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ScheduleDeletion(tx, now, testCaller, "running", 30, billing)
	}); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"paused", "going", "running"} {
		for _, old := range [][]string{nil, {"an-older-restore"}} {
			if err := resume(org, old...); !errors.Is(err, ErrRestoreReconciliation) {
				t.Errorf("%s resumed naming %v: %v", org, old, err)
			}
		}
	}
	check("not confirmed", map[string]bool{"paused": false, "running": false}, since)
	// Confirmed, and then paused or on its way out again.
	since = newest()
	for _, org := range []string{"paused", "going"} {
		if err := resume(org, generation); err != nil {
			t.Fatal(org, err)
		}
	}
	if err := errors.Join(write(suspend), write(schedule)); err != nil {
		t.Fatal(err)
	}
	check("confirmed", map[string]bool{"paused": true, "going": true}, since)
	// The same restore marker again changes nothing. The next restore starts over.
	if _, err := s.ApplyRestoredState(restored, nil); err != nil {
		t.Fatal(err)
	}
	check("the same restore again", map[string]bool{"paused": true, "going": true}, since)
	since = newest()
	if _, err := s.ApplyRestoredState(restored.Add(time.Second), nil); err != nil {
		t.Fatal(err)
	}
	check("restored again", map[string]bool{"paused": false, "going": false, "running": false}, since)
}

// An app reads only the orgs whose revision rose, so each change of export brings one.
func TestExportChangesReachTheFeed(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kydrive", ClientName: "d", ClientType: "confidential", RedirectURIsJSON: `["https://drive.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	p := s.Platform()
	org, _ := platformOrg(t, s, "feed")
	erasureOrg(t, s, "asked", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE kind='customer'`)
	billing := int64(1)
	write := func(fn func(tx *sql.Tx, now time.Time) (*PlatformOrg, error)) func() error {
		return func() error { billing++; _, err := lifecycle(s, uuid.NewString(), fn); return err }
	}
	suspend := func(reason string) func() error {
		return write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.SuspendOrg(tx, now, testCaller, org.ID, reason, billing)
		})
	}
	resume := write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ResumeOrg(tx, now, testCaller, org.ID, billing)
	})
	schedule := write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ScheduleDeletion(tx, now, testCaller, org.ID, 30, billing)
	})
	dateComes := func() error {
		tenancyExec(t, s, `UPDATE orgs SET delete_after=1000000000 WHERE id='`+org.ID+`'`)
		if n, err := p.EndDueExports(); err != nil || n != 1 {
			return fmt.Errorf("told of %d orgs, want 1: %v", n, err)
		}
		return nil
	}
	for i, c := range []struct {
		name   string
		act    func() error
		org    string
		export bool
	}{
		{"paused for an open payment", suspend("payment"), org.ID, true},
		{"paid again", resume, org.ID, false},
		{"paused once more", suspend("payment"), org.ID, true},
		{"blocked for abuse", suspend("abuse"), org.ID, false},
		{"unblocked", resume, org.ID, false},
		{"deletion scheduled", schedule, org.ID, true},
		{"blocked while it waits", suspend("abuse"), org.ID, false},
		{"deletion cancelled", resume, org.ID, false},
		{"deletion scheduled again", schedule, org.ID, true},
		{"the date comes", dateComes, org.ID, false},
		{"the holder asks for the deletion", func() error { _, err := erase(t, s, "asked", "asked-holder", "totp"); return err }, "asked", true},
	} {
		var since int64
		if err := s.db.QueryRow(`SELECT MAX(revision) FROM orgs`).Scan(&since); err != nil {
			t.Fatal(err)
		}
		if err := c.act(); err != nil {
			t.Fatalf("%d %s: %v", i, c.name, err)
		}
		if got, err := p.SuiteOrgs("kydrive", since, "", 10); err != nil || len(got) != 1 || got[0].ID != c.org || got[0].Export != c.export {
			t.Errorf("%d %s: feed %+v %v, want %s with export %v", i, c.name, got, err, c.org, c.export)
		} else {
			var stored sql.NullInt64
			if err := s.db.QueryRow(`SELECT delete_after FROM orgs WHERE id=?`, c.org).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			dated := c.export && got[0].Status == "deletion_scheduled"
			if (got[0].DeleteAfter != nil) != dated || dated && *got[0].DeleteAfter != stored.Int64 {
				t.Errorf("%d %s: the feed's deletion date is %v, stored %v", i, c.name, got[0].DeleteAfter, stored)
			}
		}
		// Told once, and nothing is told before its date.
		if n, err := p.EndDueExports(); err != nil || n != 0 {
			t.Errorf("%d %s: told of %d orgs again: %v", i, c.name, n, err)
		}
	}
	// A later date is a new one.
	tenancyExec(t, s, `UPDATE orgs SET delete_after=1000000001 WHERE id='`+org.ID+`'`)
	if n, err := p.EndDueExports(); err != nil || n != 1 {
		t.Errorf("a new date: told of %d orgs: %v", n, err)
	}
}

// Waiting for its deletion without being open for exports, an org has every app off in the
// feed. The stored settings stay for a resume, and the final deletion still runs.
func TestClosedDeletionTurnsAppsOffInTheFeed(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	for _, id := range []string{"kydrive", "kypost"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://` + id + `.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	p := s.Platform()
	org, _ := platformOrg(t, s, "closed")
	billing := int64(1)
	write := func(fn func(tx *sql.Tx, now time.Time) (*PlatformOrg, error)) {
		t.Helper()
		billing++
		if _, err := lifecycle(s, uuid.NewString(), fn); err != nil {
			t.Fatal(err)
		}
	}
	on, off := true, false
	write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		o, _, err := p.PatchOrg(tx, now, testCaller, org.ID, OrgPatch{Revision: billing, Apps: map[string]OrgApp{
			"kydrive": {Enabled: &on, Quotas: json.RawMessage(`{"storage_gb":5}`)}, "kypost": {Enabled: &off}}})
		return o, err
	})
	suspend := func(reason string) {
		t.Helper()
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.SuspendOrg(tx, now, testCaller, org.ID, reason, billing)
		})
	}
	resume := func() {
		t.Helper()
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeOrg(tx, now, testCaller, org.ID, billing)
		})
	}
	schedule := func() {
		t.Helper()
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ScheduleDeletion(tx, now, testCaller, org.ID, 30, billing)
		})
	}
	// check reads the org as each app does. admits is the apps' own rule for an export.
	check := func(step, status string, enabled, admits bool) {
		t.Helper()
		for _, app := range []string{"kydrive", "kypost"} {
			got, err := p.SuiteOrgs(app, 0, "", 10)
			if err != nil || len(got) != 1 || got[0].ID != org.ID || got[0].Status != status {
				t.Fatalf("%s: %s reads %+v %v, want %s", step, app, got, err, status)
			}
			o, turnedOn := got[0], app == "kydrive"
			if o.Enabled != (enabled && turnedOn) {
				t.Errorf("%s: %s enabled %v", step, app, o.Enabled)
			}
			if may := o.Enabled && (o.Status == "deletion_scheduled" || o.Status == "suspended" && o.Export); may != (admits && turnedOn) {
				t.Errorf("%s: %s admits an export: %v", step, app, may)
			}
			if turnedOn && status != "deleted" && string(o.Quotas) != `{"storage_gb":5}` {
				t.Errorf("%s: quotas %s", step, o.Quotas)
			}
		}
	}
	deleteAfter := func(at int64) {
		tenancyExec(t, s, fmt.Sprintf(`UPDATE orgs SET delete_after=%d WHERE id='%s'`, at, org.ID))
	}
	check("active", "active", true, false)
	suspend("payment")
	check("paused for an open payment", "suspended", true, true)
	schedule()
	check("paused, then scheduled", "deletion_scheduled", true, true)
	deleteAfter(1000000000)
	check("the date passed", "deletion_scheduled", false, false)
	deleteAfter(time.Now().Add(time.Hour).Unix())
	resume()
	check("resumed", "active", true, false)
	suspend("abuse")
	check("blocked for abuse", "suspended", true, false)
	schedule()
	check("blocked, then scheduled", "deletion_scheduled", false, false)
	resume()
	check("the block lifted", "active", true, false)
	suspend("abuse")
	schedule()
	deleteAfter(1000000000)
	write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) { return p.DeleteOrg(tx, now, testCaller, org.ID) })
	check("deleted", "deleted", false, false)
}

// An app that read the orgs before the feed carried export gets every one that isn't active
// again, once.
func TestExportFeedReplayOnUpgrade(t *testing.T) {
	for _, restored := range []bool{false, true} {
		t.Run(fmt.Sprintf("restored=%v", restored), func(t *testing.T) { exportFeedReplayOnUpgrade(t, restored) })
	}
}

func exportFeedReplayOnUpgrade(t *testing.T, restored bool) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	for migrations[len(migrations)-1].version >= 68 {
		migrations = migrations[:len(migrations)-1]
	}
	before := migrations // what is on master: versions up to 67
	if last := before[len(before)-1].version; last != 67 {
		t.Fatalf("the version before is %d, want 67", last)
	}
	path := filepath.Join(t.TempDir(), "export.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	for _, id := range []string{"kydrive", "kycalendar"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "confidential", RedirectURIsJSON: `["https://` + id + `.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Each org that isn't active, and each running one KyDrive is told about.
	want := map[string]bool{"running": false, "drive": false, "paused": true, "going": true, "blocked": false}
	for org, state := range map[string]string{
		"running": `status='active'`,
		"drive":   `status='active'`,
		"other":   `status='active'`,
		"paused":  `status='suspended',status_reason='payment'`,
		"going":   `status='deletion_scheduled',delete_after=4102444800`,
		"blocked": `status='suspended',status_reason='abuse'`,
		"gone":    `status='deletion_scheduled',delete_after=1000000000`,
	} {
		o, err := CreateOrgForTest(s, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		tenancyExec(t, s, `UPDATE orgs SET id='`+org+`',all_apps=TRUE,`+state+` WHERE id='`+o.String()+`'`)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='deleted',name='' WHERE id='gone'`)
	for org, client := range map[string]string{"drive": "kydrive", "other": "kycalendar"} {
		app, err := s.suiteAppID(client)
		if err != nil {
			t.Fatal(err)
		}
		tenancyExec(t, s, `UPDATE orgs SET all_apps=FALSE WHERE id='`+org+`'`)
		if err := EnableOrgAppForTest(s, OrgID{org}, app, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	var since int64
	if err := s.db.QueryRow(`SELECT MAX(revision) FROM orgs`).Scan(&since); err != nil {
		t.Fatal(err)
	}
	calendar := func() (rev int64) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT revision FROM orgs WHERE id='other'`).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		return rev
	}
	untouched := calendar()
	if restored {
		// Restored under the version before, so nobody knows which orgs were confirmed since.
		if err := s.SetSetting(RestoreGenerationSetting, "before"); err != nil {
			t.Fatal(err)
		}
		want["paused"], want["going"] = false, false
	}
	migrations = saved
	for range 2 {
		s.Close()
		if s, err = New(path); err != nil {
			t.Fatal(err)
		}
		got, err := s.Platform().SuiteOrgs("kydrive", since, "", 10)
		if err != nil || len(got) != len(want) {
			t.Fatalf("replayed %+v %v, want %d orgs", got, err, len(want))
		}
		last := since
		for _, o := range got {
			if export, ok := want[o.ID]; !ok || o.Export != export || o.Revision <= last {
				t.Errorf("replayed %+v after revision %d, want export %v", o, last, export)
			}
			if o.ExternalSend != "none" {
				t.Errorf("%s replayed with external_send %q, want none", o.ID, o.ExternalSend)
			}
			last = o.Revision
		}
		if rev := calendar(); rev != untouched {
			t.Errorf("an org KyDrive isn't told about moved from revision %d to %d", untouched, rev)
		}
	}
	// Its number is above the ones before it, so an older build refuses the upgraded database.
	migrations = before
	if old, err := New(path); err == nil || !strings.Contains(err.Error(), "knows only up to 67") {
		if old != nil {
			old.Close()
		}
		t.Errorf("a build that knows version 67 opened the database: %v", err)
	}
}

// A grant from a full session of an org that stopped being active is refused at every
// choke point: a new code, a new token, and a check of a token already issued.
func TestGrantsNeedAnActiveOrgOrExportOnly(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	if err := s.CreateOAuthClient(&OAuthClient{ID: "c", ClientName: "c", ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: "[]", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='c'`,
		`INSERT INTO org_apps(org_id,app_id,enabled) SELECT 'home',id,TRUE FROM app_registry WHERE client_id='c'`)
	full, err := newSessionFor(s, "home-kid")
	if err != nil {
		t.Fatal(err)
	}
	code := func() error {
		return s.CreateAuthorizationCode(&AuthorizationCode{ID: uuid.NewString(), CodeHash: uuid.NewString(), ClientID: "c", UserID: "home-kid", RedirectURI: "https://example.com/cb", SessionID: full.ID, ExpiresAt: time.Now().UTC().Add(time.Minute)})
	}
	token := func() error {
		return s.RecordIssuedToken(&IssuedToken{JTI: uuid.NewString(), UserID: "home-kid", ClientID: "c", ExpiresAt: time.Now().UTC().Add(time.Minute), SessionID: full.ID})
	}
	if err := code(); err != nil {
		t.Fatalf("code in an active org: %v", err)
	}
	if err := token(); err != nil {
		t.Fatalf("token in an active org: %v", err)
	}
	jti := uuid.NewString()
	tenancyExec(t, s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,created_at,session_id) VALUES('`+jti+`','home-kid','c','2100-01-01 00:00:00','2026-01-01 00:00:00','`+full.ID+`')`)
	if revoked, err := s.IsTokenRevoked(jti); err != nil || revoked {
		t.Fatalf("an active org's token reads revoked: %v %v", revoked, err)
	}
	// Billing schedules deletion without revoking (as a stale replica might see it).
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='home'`)
	if revoked, err := s.IsTokenRevoked(jti); err != nil || !revoked {
		t.Fatalf("a token of a non-active org reads live: %v %v", revoked, err)
	}
	if err := token(); !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("token from a full session of a non-active org: %v", err)
	}
	if err := code(); !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("code from a full session of a non-active org: %v", err)
	}
	// The browser session itself is refused too; resuming the org restores it.
	if got, err := s.GetSessionByTokenHash(full.SessionTokenHash, time.Hour); err != nil || got != nil {
		t.Fatalf("browser session of a non-active org: %+v %v", got, err)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='active', delete_after=NULL WHERE id='home'`)
	if got, err := s.GetSessionByTokenHash(full.SessionTokenHash, time.Hour); err != nil || got == nil {
		t.Fatalf("browser session after the resume: %+v %v", got, err)
	}
}

// An export-only session and its tokens end with the exception itself: at a block for
// abuse, at the deletion date and when the holder asks for the deletion.
func TestExportOnlySessionEndsWithItsReason(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for org, end := range map[string]string{
		"blocked": `UPDATE orgs SET status_reason='abuse' WHERE id='blocked'`,
		"due":     `UPDATE orgs SET delete_after=1000000000 WHERE id='due'`,
		// Its session is over, by its own end or an hour after it began.
		"ended": `UPDATE sessions SET expires_at='2020-01-01 00:00:00' WHERE user_id='ended-kid'`,
		"old":   `UPDATE sessions SET created_at='2020-01-01 00:00:00' WHERE user_id='old-kid'`,
	} {
		erasureOrg(t, s, org, map[string]string{"kid": "active"})
		tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled',status_reason='payment',delete_after=4102444800 WHERE id='`+org+`'`)
		sess, err := newSessionFor(s, org+"-kid")
		if err != nil {
			t.Fatal(err)
		}
		jti := uuid.NewString()
		tenancyExec(t, s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,created_at,session_id) VALUES('`+jti+`','`+org+`-kid','c','2100-01-01 00:00:00','2026-01-01 00:00:00','`+sess.ID+`')`)
		for _, live := range []bool{true, false} {
			if got, err := s.GetSessionByTokenHash(sess.SessionTokenHash, time.Hour); err != nil || (got != nil) != live {
				t.Errorf("%s: session live %v %v, want %v", org, got != nil, err, live)
			}
			if revoked, err := s.IsTokenRevoked(jti); err != nil || revoked == live {
				t.Errorf("%s: token revoked %v %v, want %v", org, revoked, err, !live)
			}
			if live {
				tenancyExec(t, s, end)
			}
		}
	}
}

// A code of an export-only session carries a scope cut for the export: a resume ends it, one
// written after the resume is refused, and an ordinary code of the same session is not.
func TestResumeEndsExportCodes(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if err := s.CreateOAuthClient(&OAuthClient{ID: "c", ClientName: "c", ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: "[]", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='c'`)
	p := s.Platform()
	deadline := time.Now().Add(30 * 24 * time.Hour).Unix()
	for org, resume := range map[string]func(tx *sql.Tx, now time.Time) (*PlatformOrg, error){
		"paid": func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeOrg(tx, now, testCaller, "paid", 1000)
		},
		"trial": func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeHostedOrg(tx, now, testCaller, "trial", 1000, deadline)
		},
	} {
		erasureOrg(t, s, org, map[string]string{"kid": "active"})
		tenancyExec(t, s, fmt.Sprintf(`UPDATE orgs SET all_apps=TRUE,status='deletion_scheduled',delete_after=%d,hosted_expiry_at=%[1]d,onboarding_deadline=2,onboarding_completed_at=1 WHERE id='%s'`, deadline, org))
		sess := mustSession(t, s, org+"-kid")
		if !exportOnly(t, s, sess) {
			t.Fatalf("%s: not an export-only session", org)
		}
		code := func(export bool) (string, error) {
			hash := uuid.NewString()
			return hash, s.CreateAuthorizationCode(&AuthorizationCode{ID: uuid.NewString(), CodeHash: hash, ClientID: "c", UserID: org + "-kid", RedirectURI: "https://example.com/cb",
				SessionID: sess.ID, ExportOnly: export, ExpiresAt: time.Now().UTC().Add(time.Minute)})
		}
		early, err := code(true)
		if err != nil {
			t.Fatalf("%s: %v", org, err)
		}
		if _, err := lifecycle(s, uuid.NewString(), resume); err != nil {
			t.Fatalf("%s: resume: %v", org, err)
		}
		if c, err := s.GetValidAuthorizationCode(early); err != nil || c != nil {
			t.Errorf("%s: the export's code outlived the resume: %+v %v", org, c, err)
		}
		if _, err := code(true); !errors.Is(err, ErrAppAccessDenied) {
			t.Errorf("%s: an export's code after the resume: %v", org, err)
		}
		if _, err := code(false); err != nil {
			t.Errorf("%s: an ordinary code after the resume: %v", org, err)
		}
	}
}

// A session that was export-only is whole again once billing resumes its org.
func TestExportOnlyEndsWhenTheOrgResumes(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "billed", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='billed'`)
	sess, err := newSessionFor(s, "billed-holder")
	if err != nil || !exportOnly(t, s, sess) {
		t.Fatalf("scheduled: %v", err)
	}
	if got, err := s.GetSessionByTokenHash(sess.SessionTokenHash, time.Hour); err != nil || got == nil {
		t.Fatalf("export-only browser session: %+v %v", got, err)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='active', delete_after=NULL WHERE id='billed'`)
	if exportOnly(t, s, sess) {
		t.Error("export_only outlived the resume")
	}
	if status, err := s.SessionEnrollmentStatus("billed-holder", sess.ID); err != nil || status.ExportOnly {
		t.Errorf("status after the resume: %+v %v", status, err)
	}
}

// A pause for payment, a block and a scheduled deletion are the organisation's own state:
// no app hears that a person may no longer use it, not even when the background pass runs,
// a profile changes or an administrator resyncs the app. An app that shuts a person out on
// such an update would otherwise refuse the export.
func TestAnOrgsStateTurnsNoAppOffForAPerson(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	const client = "kymessage-chat"
	if err := s.CreateOAuthClient(&OAuthClient{ID: client, ClientName: "c", ClientType: "confidential", RedirectURIsJSON: `["https://chat.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePairedSystem(&PairedSystem{ID: "chat", Name: "Chat", SystemType: "kymessage", CallbackURL: "https://chat.test/api/sync/events", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	// One app: its sign-in and its directory updates.
	tenancyExec(t, s, `DELETE FROM app_registry WHERE system_id='chat'`,
		`UPDATE app_registry SET system_id='chat',access_mode='all_active_users' WHERE client_id='`+client+`'`)
	p := s.Platform()
	org, holder := platformOrg(t, s, "calm")
	billing := int64(1)
	write := func(fn func(tx *sql.Tx, now time.Time) (*PlatformOrg, error)) {
		t.Helper()
		billing++
		if _, err := lifecycle(s, uuid.NewString(), fn); err != nil {
			t.Fatal(err)
		}
	}
	write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		enabled := true
		o, _, err := p.PatchOrg(tx, now, testCaller, org.ID, OrgPatch{Revision: billing, Apps: map[string]OrgApp{client: {Enabled: &enabled}}})
		return o, err
	})
	member := testOrgUser(t, s.Org(holder.Org()), "user")
	// The holder's deletion: the others still export.
	erasureOrg(t, s, "asked", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='asked'`)
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	on := func(step, user string) {
		t.Helper()
		if n := rowCount(t, s, `SELECT COUNT(*) FROM sync_resource_state WHERE system_id='chat' AND resource_id=? AND active`, user); n != 1 {
			t.Errorf("%s: Chat isn't on for %s", step, user)
		}
		for _, e := range pendingFor(t, s, "chat", user) {
			if !e.Active {
				t.Errorf("%s: Chat is told that %s is off: %+v", step, user, e)
			}
		}
		if apps, err := s.LauncherAppAccess(user); err != nil || !apps["client:"+client] {
			t.Errorf("%s: the launcher of %s: %v %v", step, user, apps, err)
		}
	}
	on("active", member.ID)
	on("active", "asked-kid")
	suspend := func(reason string) func() {
		return func() {
			write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
				return p.SuspendOrg(tx, now, testCaller, org.ID, reason, billing)
			})
		}
	}
	resume := func() {
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeOrg(tx, now, testCaller, org.ID, billing)
		})
	}
	schedule := func() {
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ScheduleDeletion(tx, now, testCaller, org.ID, 30, billing)
		})
	}
	for _, c := range []struct {
		name, user string
		act        func()
	}{
		{"paused for an open payment", member.ID, suspend("payment")},
		{"deletion scheduled while paused", member.ID, schedule},
		{"active again", member.ID, resume},
		{"deletion scheduled", member.ID, schedule},
		{"the date comes", member.ID, func() {
			tenancyExec(t, s, `UPDATE orgs SET delete_after=1000000000 WHERE id='`+org.ID+`'`)
			if _, err := p.EndDueExports(); err != nil {
				t.Fatal(err)
			}
		}},
		{"the holder asks for the deletion", "asked-kid", func() {
			if _, err := erase(t, s, "asked", "asked-holder", "totp"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		c.act()
		on(c.name, c.user)
		if _, err := p.RunDueExpiries(time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := s.ReconcileProvisioning(); err != nil {
			t.Fatal(err)
		}
		on(c.name+", background pass", c.user)
		org := s.Org(OrgID{org.ID})
		if c.user == "asked-kid" {
			org = s.Org(OrgID{"asked"})
		}
		if _, err := org.EditUser(c.user, nil, func(u *User) (bool, error) { u.DisplayName = c.name; return false, nil }); err != nil {
			t.Fatal(err)
		}
		if got := pendingFor(t, s, "chat", c.user); len(got) == 0 {
			t.Errorf("%s: no update for a new name", c.name)
		}
		on(c.name+", new name", c.user)
		if _, err := s.ResyncSystem("chat", nil); err != nil {
			t.Fatal(err)
		}
		on(c.name+", resync", c.user)
		deliverAll(t, s)
	}
	// The same check sees an app that is turned off.
	tenancyExec(t, s, `UPDATE orgs SET all_apps=FALSE WHERE id='asked'`)
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "chat", "asked-kid"); len(got) != 1 || got[0].Active {
		t.Errorf("an app turned off: %+v", got)
	}
}
