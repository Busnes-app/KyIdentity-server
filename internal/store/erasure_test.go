package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// erasureOrg is a customer org with an activated holder and the members given (id: status).
func erasureOrg(t *testing.T, s *Store, org string, members map[string]string) {
	t.Helper()
	newTestOrg(t, s, org, "active")
	newOrgUser(t, s, org+"-holder", org, "active", false)
	for _, id := range slices.Sorted(maps.Keys(members)) {
		if members[id] == "pending" {
			newOrgUser(t, s, org+"-"+id, org, "disabled", true)
		} else {
			newOrgUser(t, s, org+"-"+id, org, members[id], false)
		}
	}
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='`+org+`-holder' WHERE id='`+org+`'`)
}

// endsAt gives id an end date that far from now; none for 0.
func endsAt(t *testing.T, s *Store, id string, in time.Duration) {
	t.Helper()
	if in != 0 {
		tenancyExec(t, s, fmt.Sprintf(`UPDATE users SET ends_at=%d WHERE id='%s'`, time.Now().Add(in).Unix(), id))
	}
}

// erasureGrant gives userID a session and a step-up grant for the button proved with factor.
func erasureGrant(t *testing.T, s *Store, userID, factor string) (session, hash string) {
	t.Helper()
	session, hash = uuid.NewString(), uuid.NewString()
	if err := s.CreateSession(&Session{ID: session, UserID: userID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: userID, SessionID: session, TokenHash: hash,
		Operation: testEraseOp, FactorMethod: factor, ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	return session, hash
}

const testEraseOp = "POST /api/user/erase"

func erase(t *testing.T, s *Store, org, userID, factor string) (*Erasure, error) {
	t.Helper()
	session, hash := erasureGrant(t, s, userID, factor)
	return s.Org(OrgID{org}).Erase(userID, session, hash, testEraseOp, &AuditEvent{ID: uuid.NewString(), ActorID: userID, Action: "account.erased", TargetID: userID, TargetType: "user", Outcome: "success"})
}

func rowCount(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// An older replica deletes accounts with its own SQL and knows nothing of deleted_accounts: the
// trigger records them, and nobody who was erased.
func TestDeletedAccountsSurviveAnOlderReplicasDelete(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "erased": "active", "stays": "active"})
	tenancyExec(t, s, `INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES('home-erased','home',1,CURRENT_TIMESTAMP)`,
		`DELETE FROM users WHERE id IN ('home-kid','home-erased')`)
	var got string
	if err := s.db.QueryRow(`SELECT user_id||' '||org_id FROM deleted_accounts`).Scan(&got); err != nil || got != "home-kid home" {
		t.Errorf("recorded %q, %v", got, err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM deleted_accounts`); n != 1 {
		t.Errorf("%d records, want 1", n)
	}
}

// The new trigger paths, and every refusal around them.
func TestErasureTriggers(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "solo", nil)
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	newTestOrg(t, s, "gone", "suspended")
	ins := func(org, holder, immediate string) string {
		return `INSERT INTO org_erasures(org_id,holder_user_id,immediate,requested_at) VALUES('` + org + `','` + holder + `',` + immediate + `,CURRENT_TIMESTAMP)`
	}
	// Only the holder of an active customer org asks, and immediate is exact.
	refused(t, s, msgErasureAskCustomer, ins("home", "home-kid", "FALSE"))
	refused(t, s, msgErasureAskCustomer, ins("home", "home-holder", "TRUE"))
	refused(t, s, msgErasureAskCustomer, ins("solo", "solo-holder", "FALSE"))
	refused(t, s, msgErasureAskCustomer, ins("gone", "nobody", "TRUE"))
	refused(t, s, msgErasureAskCustomer, ins(DefaultOrgID, "nobody", "TRUE"))
	// Without a request, active never goes straight to deleted.
	refused(t, s, msgDeleted, `UPDATE orgs SET status='deleted' WHERE id='solo'`)
	refused(t, s, msgHolderNotLive, `UPDATE orgs SET account_holder_user_id=NULL WHERE id='solo'`)

	// holder_erased: with the request, and nobody else live, it does.
	tenancyExec(t, s, ins("solo", "solo-holder", "TRUE"))
	refused(t, s, msgErasureKept, `UPDATE org_erasures SET immediate=FALSE WHERE org_id='solo'`)
	refused(t, s, msgErasureKept, `DELETE FROM org_erasures WHERE org_id='solo'`)
	refused(t, s, "org_erasures", ins("solo", "solo-holder", "TRUE")) // a second request
	// A member who turns up live closes the path.
	newOrgUser(t, s, "solo-late", "solo", "active", false)
	refused(t, s, msgDeleted, `UPDATE orgs SET status='deleted' WHERE id='solo'`)
	tenancyExec(t, s, `UPDATE users SET status='disabled' WHERE id='solo-late'`,
		`UPDATE orgs SET status='deleted', name='', account_holder_user_id=NULL WHERE id='solo'`)
	refused(t, s, msgDeleted, `UPDATE orgs SET status='active' WHERE id='solo'`)

	// The scheduled path: resume, suspension and a new delete_after are refused.
	tenancyExec(t, s, ins("home", "home-holder", "FALSE"),
		`UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='home'`)
	for _, q := range []string{
		`UPDATE orgs SET status='active', delete_after=NULL WHERE id='home'`,
		`UPDATE orgs SET status='active' WHERE id='home'`,
		`UPDATE orgs SET status='suspended' WHERE id='home'`,
		`UPDATE orgs SET delete_after=4102444801 WHERE id='home'`,
		`UPDATE orgs SET delete_after=1 WHERE id='home'`,
	} {
		refused(t, s, msgErased, q)
	}
	refused(t, s, msgDeleted, `UPDATE orgs SET status='deleted', name='', account_holder_user_id=NULL WHERE id='home'`)
	tenancyExec(t, s, `UPDATE orgs SET plan='x' WHERE id='home'`) // other columns are not the request's

	// Tombstones are kept, and their subjects never come back.
	tenancyExec(t, s, `INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES('home-kid2','home',1,CURRENT_TIMESTAMP)`)
	refused(t, s, msgErasureKept, `UPDATE erased_subjects SET revision=2`)
	refused(t, s, msgErasureKept, `DELETE FROM erased_subjects`)
	refused(t, s, msgErasedReused, `INSERT INTO users(id,username,display_name,email,password_hash,role,status,org_id) VALUES('home-kid2','k2','k2','k2@test.invalid','','user','active','home')`)
}

// A member with an end date still to come may export until then, so Delete everything waits as
// for any other; one whose date has passed doesn't count.
func TestEraseWaitsForAMemberWithAnEndDate(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for org, c := range map[string]struct {
		in     time.Duration
		others int
	}{"coming": {time.Hour, 1}, "passed": {-time.Hour, 0}} {
		erasureOrg(t, s, org, map[string]string{"kid": "active"})
		endsAt(t, s, org+"-kid", c.in)
		scope, err := s.Org(OrgID{org}).ErasureScope(org + "-holder")
		if err != nil || scope.OtherMembers != c.others {
			t.Errorf("%s: the page says %+v, %v", org, scope, err)
		}
		out, err := erase(t, s, org, org+"-holder", "totp")
		if err != nil || out.Deleted != (c.others == 0) || out.Notices != c.others {
			t.Errorf("%s: %+v, %v", org, out, err)
		}
	}
}

// The page counts only members who can export. An open invitation still makes the deletion wait.
func TestErasureScopeCountsWhoCanExport(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for org, c := range map[string]struct {
		members map[string]string
		others  int
		waits   bool
	}{
		"alone":   {map[string]string{"off": "disabled"}, 0, false},
		"invited": {map[string]string{"new": "pending"}, 0, true},
		"both":    {map[string]string{"new": "pending", "kid": "active"}, 1, true},
	} {
		erasureOrg(t, s, org, c.members)
		scope, err := s.Org(OrgID{org}).ErasureScope(org + "-holder")
		if err != nil || *scope != (ErasureScope{Holder: true, OtherMembers: c.others, Waits: c.waits}) {
			t.Errorf("%s: the page says %+v, %v", org, scope, err)
		}
		out, err := erase(t, s, org, org+"-holder", "totp")
		if err != nil || out.Deleted == c.waits || out.Notices != c.others {
			t.Errorf("%s: %+v, %v", org, out, err)
		}
	}
}

// A holder alone: the org is deleted now, every org row goes, and the tombstones stay.
func TestEraseHolderAlone(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "solo", map[string]string{"old": "disabled", "invited": "pending"})
	// A pending member is live, so the org would be scheduled; end the invite first.
	tenancyExec(t, s, `DELETE FROM users WHERE id='solo-invited'`)
	erasureOrg(t, s, "next", nil)
	if err := s.CreatePairedSystem(&PairedSystem{ID: "post", Name: "Post", SystemType: "kypost", CallbackURL: "https://post.example/api/sync/events", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	g := &Group{ID: "solo-g", Name: "solo group"}
	if err := s.Org(OrgID{"solo"}).CreateGroup(g, nil); err != nil {
		t.Fatal(err)
	}
	// The holder is signed in to an app that takes back-channel logout.
	session, hash := erasureGrant(t, s, "solo-holder", "totp")
	seedLogoutClient(t, s, "app", "https://app.example/bc")
	if _, err := s.EnsureClientSession("app", session, "solo-holder"); err != nil {
		t.Fatal(err)
	}
	out, err := s.Org(OrgID{"solo"}).Erase("solo-holder", session, hash, testEraseOp, &AuditEvent{ID: uuid.NewString(), ActorID: "solo-holder", Action: "account.erased", TargetID: "solo-holder", TargetType: "user", Outcome: "success"})
	if err != nil || !out.Holder || !out.Deleted || out.Notices != 0 {
		t.Fatalf("erase = %+v, %v", out, err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM logout_deliveries WHERE user_id='solo-holder' AND client_id='app' AND status='queued'`); n != 1 {
		t.Errorf("%d back-channel logouts queued for the holder's app, want 1", n)
	}
	var status, name string
	if err := s.db.QueryRow(`SELECT status,name FROM orgs WHERE id='solo'`).Scan(&status, &name); err != nil || status != "deleted" || name != "" {
		t.Fatalf("org is %q %q (%v)", status, name, err)
	}
	for _, table := range orgRowTables {
		if n := rowCount(t, s, `SELECT COUNT(*) FROM `+table+` WHERE org_id='solo'`); n != 0 {
			t.Errorf("%s keeps %d rows of the deleted org", table, n)
		}
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id='solo'`); n != 0 {
		t.Errorf("the org's audit kept %d rows", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id IS NULL AND action='account.erased' AND target_id='solo' AND target_type='org'`); n != 1 {
		t.Errorf("%d platform erasure rows, want 1", n)
	}
	// Every member is offboarded first: the suite app is told to erase each, with bare bodies.
	for _, id := range []string{"solo-holder", "solo-old"} {
		var payload string
		if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE system_id='post' AND user_id=? AND event_type='user.erased' AND status='pending'`, id).Scan(&payload); err != nil || payload != string(scimInactivePayload(id)) {
			t.Errorf("%s: user.erased %q (%v)", id, payload, err)
		}
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM erased_subjects WHERE org_id='solo'`); n != 2 {
		t.Errorf("%d tombstones, want the holder and the disabled member", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM platform_events WHERE org_id='solo' AND type='org.deleted'`); n != 1 {
		t.Errorf("%d org.deleted events", n)
	}
	// The other org is untouched.
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users WHERE org_id='next'`); n != 1 {
		t.Errorf("the other org lost its users: %d", n)
	}
}

// A holder with members: deletion is scheduled, everyone's access ends, nobody can resume,
// and the sweep deletes the org only once the window has passed.
func TestEraseHolderWithMembers(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "invited": "pending"})
	kidSession, _ := erasureGrant(t, s, "home-kid", "totp")
	out, err := erase(t, s, "home", "home-holder", "webauthn")
	if err != nil || !out.Holder || out.Deleted || out.Notices != 1 {
		t.Fatalf("erase = %+v, %v", out, err)
	}
	if d := time.Until(out.DeleteAfter); d < 6*24*time.Hour || d > 7*24*time.Hour {
		t.Fatalf("delete after %v", out.DeleteAfter)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM sessions WHERE user_id IN ('home-holder','home-kid')`); n != 0 {
		t.Errorf("%d sessions survive the request (kid's was %s)", n, kidSession)
	}
	var status string
	if err := s.db.QueryRow(`SELECT status FROM orgs WHERE id='home'`).Scan(&status); err != nil || status != "deletion_scheduled" {
		t.Fatalf("org is %q (%v)", status, err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id='home' AND action='account.erased' AND target_type='org'`); n != 1 {
		t.Errorf("%d erasure rows in the org's log", n)
	}
	if _, err := s.db.Exec(`UPDATE orgs SET status='active' WHERE id='home'`); !errors.Is(erasureError(err), ErrOrgErased) {
		t.Fatalf("resume: %v", err)
	}
	if n, err := s.Platform().FinishDueErasures(); err != nil || n != 0 {
		t.Fatalf("sweep inside the window: %d %v", n, err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users WHERE org_id='home'`); n != 3 {
		t.Fatalf("the window deleted %d users early", 3-n)
	}

	// A second household whose window has already passed.
	erasureGrace = -time.Minute
	defer func() { erasureGrace = 7 * 24 * time.Hour }()
	erasureOrg(t, s, "past", map[string]string{"kid": "active"})
	if _, err := erase(t, s, "past", "past-holder", "push"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Platform().FinishDueErasures(); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if n, err := s.Platform().FinishDueErasures(); err != nil || n != 0 {
		t.Fatalf("second sweep: %d %v", n, err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users WHERE org_id='past'`); n != 0 {
		t.Errorf("%d users left after the sweep", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM erased_subjects WHERE org_id='past'`); n != 2 {
		t.Errorf("%d tombstones", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users WHERE org_id='home'`); n != 3 {
		t.Errorf("the sweep reached the household still in its window")
	}
}

// A member erases only themselves: user.erased to suite webhooks, user.deleted to SCIM,
// both with the bare inactive body, their rows deleted, and their subject tombstoned.
func TestEraseMember(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	erasureOrg(t, s, "away", map[string]string{"kid": "active"})
	for _, ps := range []*PairedSystem{
		{ID: "post", Name: "Post", SystemType: "kypost", CallbackURL: "https://post.example/api/sync/events", Status: "active"},
		{ID: "scim", Name: "SCIM", SystemType: "scim", CallbackURL: "https://scim.example/scim", Status: "active"},
	} {
		if err := s.CreatePairedSystem(ps, nil); err != nil {
			t.Fatal(err)
		}
	}
	tenancyExec(t, s, `INSERT INTO audit_events(id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at,org_id)
 VALUES('ae-kid','home-kid','home-kid@test.invalid','user.password_changed','home-kid','user','','','success','{}',CURRENT_TIMESTAMP,'home')`,
		// A group change by the holder that names the member, and one that does not.
		`INSERT INTO audit_events(id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at,org_id)
 VALUES('ae-group','home-holder','','admin.group_member_added','g1','group','','','success','{"member":"home-kid"}',CURRENT_TIMESTAMP,'home')`,
		`INSERT INTO audit_events(id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at,org_id)
 VALUES('ae-other','home-holder','','admin.group_member_added','g1','group','','','success','{"member":"home-holder"}',CURRENT_TIMESTAMP,'home')`,
		// Rows that only contain the member's name as part of another value stay.
		`INSERT INTO audit_events(id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at,org_id)
 VALUES('ae-near','home-holder','','admin.group_member_added','g1','group','','','success','{"member":"home-kid-2","note":"x home-kid"}',CURRENT_TIMESTAMP,'home')`,
		`INSERT INTO alerts(id,rule,key,severity,title,summary,status,first_seen,last_seen,org_id) VALUES('al-kid','login_failures','home-kid','warning','Failed sign-ins','home-kid failed 9 times','open',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'home')`,
		`INSERT INTO alerts(id,rule,key,severity,title,summary,status,first_seen,last_seen,org_id) VALUES('al-other','login_failures','home-holder','warning','Failed sign-ins','home-holder failed 9 times','open',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'home')`)

	// Another org's handle finds no such member, and changes nothing.
	session, hash := erasureGrant(t, s, "home-kid", "totp")
	if _, err := s.Org(OrgID{"away"}).Erase("home-kid", session, hash, testEraseOp, nil); !errors.Is(err, ErrErasureStepUp) {
		t.Fatalf("cross-org erase: %v", err)
	}
	out, err := s.Org(OrgID{"home"}).Erase("home-kid", session, hash, testEraseOp, &AuditEvent{ID: "ae-erased", ActorID: "home-kid", Action: "account.erased", TargetID: "home-kid", TargetType: "user", Outcome: "success"})
	if err != nil || out.Holder || !out.Deleted {
		t.Fatalf("erase = %+v, %v", out, err)
	}
	// Replay: the grant and the session are spent.
	if _, err := s.Org(OrgID{"home"}).Erase("home-kid", session, hash, testEraseOp, nil); !errors.Is(err, ErrErasureStepUp) {
		t.Fatalf("replay: %v", err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users WHERE id='home-kid'`); n != 0 {
		t.Fatal("the member is still there")
	}
	for sys, want := range map[string]string{"post": "user.erased", "scim": "user.deleted"} {
		var typ, payload string
		if err := s.db.QueryRow(`SELECT event_type,payload_json FROM account_sync_events WHERE system_id=? AND user_id='home-kid' AND status='pending'`, sys).Scan(&typ, &payload); err != nil || typ != want {
			t.Errorf("%s: %q (%v), want %s", sys, typ, err, want)
		}
		if payload != string(scimInactivePayload("home-kid")) {
			t.Errorf("%s payload carries more than the subject: %s", sys, payload)
		}
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE (actor_id='home-kid' OR target_id='home-kid') AND id<>'ae-erased'`); n != 0 {
		t.Errorf("%d audit rows still name the member", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE id='ae-group'`) + rowCount(t, s, `SELECT COUNT(*) FROM alerts WHERE id='al-kid'`); n != 0 {
		t.Errorf("%d audit rows or alerts still name the member in their text", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE id IN ('ae-other','ae-near')`) + rowCount(t, s, `SELECT COUNT(*) FROM alerts WHERE id='al-other'`); n != 3 {
		t.Errorf("rows about someone else went with the member: %d of 3 left", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE id='ae-erased' AND org_id='home'`); n != 1 {
		t.Error("the erasure row is not in the org's log")
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM erased_subjects WHERE subject='home-kid' AND org_id='home'`); n != 1 {
		t.Error("no tombstone")
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users WHERE id IN ('home-holder','away-kid')`); n != 2 {
		t.Error("someone else was erased")
	}
	ev := AccountSyncEvent{EventType: "user.erased"}
	if !ev.Removal() {
		t.Error("user.erased is not a removal")
	}
}

// The grant must have proved a second factor, for this operation, and only once; the
// default org, staff, pending and non-active orgs have no button.
func TestErasureRefusals(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	for _, factor := range []string{"", "recovery", "password"} {
		if _, err := erase(t, s, "home", "home-kid", factor); !errors.Is(err, ErrErasureStepUp) {
			t.Errorf("factor %q: %v", factor, err)
		}
	}
	session, hash := erasureGrant(t, s, "home-kid", "totp")
	if _, err := s.Org(OrgID{"home"}).Erase("home-kid", session, hash, "POST /api/user/password", nil); !errors.Is(err, ErrErasureStepUp) {
		t.Errorf("another operation's grant: %v", err)
	}
	if _, err := s.Org(OrgID{"home"}).Erase("home-kid", uuid.NewString(), hash, testEraseOp, nil); !errors.Is(err, ErrErasureStepUp) {
		t.Errorf("another session: %v", err)
	}
	u := createTestUserNamed(t, s, "alice")
	if _, err := erase(t, s, DefaultOrgID, u.ID, "totp"); !errors.Is(err, ErrErasureRefused) {
		t.Errorf("default org: %v", err)
	}
	session, hash = erasureGrant(t, s, "home-kid", "totp")
	tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='home'`)
	if _, err := s.Org(OrgID{"home"}).Erase("home-kid", session, hash, testEraseOp, nil); !errors.Is(err, ErrErasureRefused) {
		t.Errorf("suspended org: %v", err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM org_erasures`) + rowCount(t, s, `SELECT COUNT(*) FROM erased_subjects`); n != 0 {
		t.Errorf("a refusal wrote %d rows", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users`); n != 3 {
		t.Errorf("a refusal deleted users: %d left", n)
	}
}

// deleteOrgTx empties every org-owned table.
func TestDeleteOrgEmptiesEveryOrgTable(t *testing.T) {
	if got, want := slices.Sorted(slices.Values(append(append([]string{}, orgRowTables...), orgKeptTables...))), slices.Sorted(slices.Values(orgOwnedTables)); !slices.Equal(got, want) {
		t.Fatalf("orgRowTables and orgKeptTables %v, want the org-owned tables %v", got, want)
	}
}

// The notices are owed in the request's transaction and retried until one is sent.
func TestEraseNoticesAreRetriedUntilSent(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "invited": "pending"})
	out, err := erase(t, s, "home", "home-holder", "totp")
	if err != nil || out.Notices != 1 {
		t.Fatalf("erase = %+v, %v", out, err)
	}
	now := time.Now().UTC()
	var got []EraseNotice
	send := func(fail bool) func(EraseNotice) error {
		return func(n EraseNotice) error {
			got = append(got, n)
			if fail {
				return errors.New("relay down")
			}
			return nil
		}
	}
	// A pass whose budget is spent claims and sends nothing.
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if n, err := s.Platform().SendEraseNotices(done, now, send(false)); err != nil || n != 0 || len(got) != 0 {
		t.Fatalf("cancelled pass = %d, %v, %d sends", n, err, len(got))
	}
	// A failed send stays owed, backs off, and is audited once.
	if n, err := s.Platform().SendEraseNotices(context.Background(), now, send(true)); err != nil || n != 0 {
		t.Fatalf("failing pass = %d, %v", n, err)
	}
	if n, err := s.Platform().SendEraseNotices(context.Background(), now, send(false)); err != nil || n != 0 || len(got) != 1 {
		t.Fatalf("backed-off pass = %d, %v, %d sends", n, err, len(got))
	}
	if _, err := s.Platform().SendEraseNotices(context.Background(), now.Add(5*time.Minute), send(true)); err != nil {
		t.Fatal(err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id='home' AND action='account.erase_notice' AND outcome='failure'`); n != 1 {
		t.Errorf("%d failure rows, want 1", n)
	}
	if n, err := s.Platform().SendEraseNotices(context.Background(), now.Add(time.Hour), send(false)); err != nil || n != 1 {
		t.Fatalf("retry = %d, %v", n, err)
	}
	if len(got) != 3 || got[2].Email != "home-kid@test.invalid" || !got[2].DeleteAfter.Equal(out.DeleteAfter) {
		t.Fatalf("sends = %+v", got)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM erase_notices`); n != 0 {
		t.Errorf("%d notices still owed after a send", n)
	}
}

// A member whose username is a common detail value takes only the rows that name them as a
// person, matched exactly.
func TestEraseMemberKeepsRowsThatOnlyShareAValue(t *testing.T) {
	s, _ := setupTestStore(t) // the rows are of the kind earlier releases wrote, with names
	defer s.Close()
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE users SET username='user' WHERE id='home-kid'`)
	row := func(id, details string) string {
		return `INSERT INTO audit_events(id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at,org_id)
 VALUES('` + id + `','home-holder','','admin.change','g1','group','','','success','` + details + `',CURRENT_TIMESTAMP,'home')`
	}
	tenancyExec(t, s,
		row("ae-role", `{"role":"user"}`),
		row("ae-key", `{"user":"home-holder"}`),
		row("ae-other-key", `{"scope":"self","note":"user"}`),
		row("ae-case", `{"username":"User"}`),
		row("ae-list", `{"members":["home-holder","user"]}`),
		row("ae-nested", `{"change":{"userId":"home-kid"}}`),
		row("ae-platform", `{"user_id":"home-kid","change":"invited"}`),
		row("ae-grant", `{"kind":"users","principalId":"home-kid"}`))
	session, hash := erasureGrant(t, s, "home-kid", "totp")
	if _, err := s.Org(OrgID{"home"}).Erase("home-kid", session, hash, testEraseOp, nil); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]int{"ae-role": 1, "ae-key": 1, "ae-other-key": 1, "ae-case": 1, "ae-list": 0, "ae-nested": 0, "ae-platform": 0, "ae-grant": 0} {
		if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE id='`+id+`'`); n != want {
			t.Errorf("%s: %d rows, want %d", id, n, want)
		}
	}
}

// Every activated member hears at the start of the export time and once more a week before its
// end, the account holder too: billing writes only about the plan. Somebody whose sign-in email
// is a mailbox here is told at the recovery email.
func TestMembersAreToldTwiceThatThePlanEnded(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	p := s.Platform()
	if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, nil); err != nil {
		t.Fatal(err)
	}
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "hosted": "active", "unreached": "active", "invited": "pending", "left": "disabled"})
	tenancyExec(t, s, `UPDATE orgs SET first_payment_completed_at=1 WHERE id='home'`,
		`UPDATE users SET email=id||'@mail.example.test' WHERE id IN ('home-hosted','home-unreached')`,
		`INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) VALUES('home','home-hosted','email','contact','sealed','d',1),
 ('home','home-unreached','sms','phone','sealed-phone','p',1),('home','home-kid','email','unused','sealed-kid','k',1)`)
	billing := int64(1)
	write := func(fn func(tx *sql.Tx, now time.Time) (*PlatformOrg, error)) *PlatformOrg {
		t.Helper()
		billing++
		o, err := lifecycle(s, uuid.NewString(), fn)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	schedule := func(days int) time.Time {
		return time.Unix(*write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ScheduleDeletion(tx, now, testCaller, "home", days, billing)
		}).DeleteAfter, 0).UTC()
	}
	resume := func() {
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeOrg(tx, now, testCaller, "home", billing)
		})
	}
	mailed := func(at time.Time) []EraseNotice {
		t.Helper()
		got := []EraseNotice{}
		n, err := p.SendEraseNotices(context.Background(), at, func(n EraseNotice) error { got = append(got, n); return nil })
		if err != nil || n != len(got) {
			t.Fatalf("%d sent, %d counted, %v", len(got), n, err)
		}
		return got
	}
	want := func(when string, got []EraseNotice, date time.Time, reminder bool) {
		t.Helper()
		all := []EraseNotice{
			{Email: "home-holder@test.invalid", Name: "home-holder"},
			{Email: "home-hosted@mail.example.test", Name: "home-hosted", RecoveryID: "contact", RecoverySealed: "sealed"},
			{Email: "home-kid@test.invalid", Name: "home-kid"},
		}
		for i := range all {
			all[i].DeleteAfter, all[i].Reason, all[i].Reminder = date, EndReasonPlan, reminder
		}
		if !slices.Equal(got, all) {
			t.Errorf("%s: %+v", when, got)
		}
	}
	missed := func(n int) {
		t.Helper()
		if got := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id='home' AND action='account.erase_notice' AND details_json LIKE '%home-unreached%no_address%'`); got != n {
			t.Errorf("%d audited as not reached, want %d", got, n)
		}
	}

	// Everything owed so far is due then, however long the test took to get here.
	due := func() time.Time { return time.Now().UTC().Add(time.Second) }
	date := schedule(30)
	want("at the start", mailed(due()), date, false)
	missed(1)
	if got := mailed(date.Add(-exportReminder - time.Minute)); len(got) != 0 {
		t.Errorf("told again too early: %+v", got)
	}
	want("a week before", mailed(date.Add(-exportReminder)), date, true)
	if got := mailed(date.Add(-time.Hour)); len(got) != 0 {
		t.Errorf("told a third time: %+v", got)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM erase_notices`); n != 0 {
		t.Errorf("%d notices still owed", n)
	}

	// The plan goes on: nobody is reminded. The next end starts from the beginning, and one a
	// week away needs no reminder.
	resume()
	date = schedule(30)
	want("the second end", mailed(due()), date, false)
	resume()
	if got := mailed(date.Add(-exportReminder)); len(got) != 0 {
		t.Errorf("reminded although the plan goes on: %+v", got)
	}
	date = schedule(7)
	want("a short export time", mailed(due()), date, false)
	missed(3)
	if n := rowCount(t, s, `SELECT COUNT(*) FROM erase_notices`); n != 0 {
		t.Errorf("%d reminders owed within the same week", n)
	}

	// No export, no mail: blocked for abuse before.
	resume()
	schedule(30)
	tenancyExec(t, s, `UPDATE orgs SET status_reason='abuse' WHERE id='home'`)
	if got := mailed(due()); len(got) != 0 {
		t.Errorf("a blocked organisation is told to export: %+v", got)
	}
}

// What changes while the notices go out counts for the next one, and a mail sent for the earlier
// date uses up nothing of the later one.
func TestNoticesFollowChangesDuringAPass(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	p := s.Platform()
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "sister": "active"})
	billing := int64(1)
	write := func(fn func(tx *sql.Tx, now time.Time) (*PlatformOrg, error)) {
		t.Helper()
		billing++
		if _, err := lifecycle(s, uuid.NewString(), fn); err != nil {
			t.Fatal(err)
		}
	}
	schedule := func(days int) {
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ScheduleDeletion(tx, now, testCaller, "home", days, billing)
		})
	}
	resume := func() {
		write(func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return p.ResumeOrg(tx, now, testCaller, "home", billing)
		})
	}
	// pass sends the due notices; during runs inside the first mail, which ends with result.
	// It runs that long after now, so everything owed so far is due.
	pass := func(in time.Duration, during func(), result error) (names []string) {
		t.Helper()
		at := time.Now().UTC().Add(in)
		if _, err := p.SendEraseNotices(context.Background(), at, func(n EraseNotice) error {
			names = append(names, n.Name)
			if len(names) > 1 {
				return nil
			}
			during()
			return result
		}); err != nil {
			t.Fatal(err)
		}
		return names
	}
	all := []string{"home-holder", "home-kid", "home-sister"}
	for _, result := range []error{nil, errors.New("refused")} {
		for _, days := range []int{7, 30} {
			schedule(days)
			if got := pass(time.Second, func() { resume(); schedule(30) }, result); !slices.Equal(got, all[:1]) && !slices.Equal(got, all) {
				t.Errorf("%d days: told %v", days, got)
			}
			if n := rowCount(t, s, `SELECT COUNT(*) FROM erase_notices WHERE user_id='home-holder' AND NOT reminder AND attempts=0`); n != 1 {
				t.Errorf("%d days, %v: the new date's notice was used up", days, result)
			}
			if got := pass(time.Hour, func() {}, nil); !slices.Contains(got, "home-holder") {
				t.Errorf("%d days, %v: told of the new date: %v", days, result, got)
			}
			resume()
		}
	}

	schedule(30)
	if got := pass(time.Second, resume, nil); !slices.Equal(got, all[:1]) {
		t.Errorf("told of a deletion taken back during the pass: %v", got)
	}
	schedule(30)
	if got := pass(time.Second, func() { tenancyExec(t, s, `UPDATE orgs SET status_reason='abuse' WHERE id='home'`) }, nil); !slices.Equal(got, all[:1]) {
		t.Errorf("told to export after the block: %v", got)
	}
	tenancyExec(t, s, `UPDATE orgs SET status_reason='' WHERE id='home'`)
	resume()
	schedule(30)
	if got := pass(time.Second, func() { tenancyExec(t, s, `UPDATE users SET status='disabled' WHERE id='home-kid'`) }, nil); !slices.Equal(got, []string{"home-holder", "home-sister"}) {
		t.Errorf("a member disabled during the pass: %v", got)
	}

	// The address stops receiving after a failed mail: dropped, and the reason is on record.
	resume()
	schedule(30)
	pass(time.Second, func() {}, errors.New("refused"))
	if _, _, err := s.SetSuiteEmailDomains([]string{"test.invalid"}, nil); err != nil {
		t.Fatal(err)
	}
	pass(time.Hour, func() {}, nil)
	if n := rowCount(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='account.erase_notice' AND details_json LIKE '%home-holder%no_address%'`); n != 1 {
		t.Errorf("%d audited as not reached after an earlier failure", n)
	}
}

// The mail gives the reason on record, and somebody whose own account ends before the deletion
// hears of that date; nobody hears after it.
func TestNoticesNameTheReasonAndTheOwnEnd(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	p := s.Platform()
	now := time.Now().UTC()
	soon, later := now.AddDate(0, 0, 10).Truncate(time.Second), now.AddDate(0, 0, 60)
	erasureOrg(t, s, "home", map[string]string{"ended": "active", "leaving": "active", "staying": "active"})
	for id, at := range map[string]time.Time{"ended": now.Add(-time.Minute), "leaving": soon, "staying": later} {
		tenancyExec(t, s, fmt.Sprintf(`UPDATE users SET ends_at=%d WHERE id='home-%s'`, at.Unix(), id))
	}
	o, err := lifecycle(s, uuid.NewString(), func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
		return p.ScheduleDeletion(tx, now, testCaller, "home", 30, 2)
	})
	if err != nil {
		t.Fatal(err)
	}
	date := time.Unix(*o.DeleteAfter, 0).UTC()
	mailed := func(at time.Time) map[string]EraseNotice {
		t.Helper()
		got := map[string]EraseNotice{}
		if _, err := p.SendEraseNotices(context.Background(), at, func(n EraseNotice) error { got[n.Name] = n; return nil }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, c := range []struct{ set, reason string }{
		{`first_payment_completed_at=NULL`, ""},
		{`first_payment_completed_at=1`, EndReasonPlan},
		{`status_reason='payment'`, EndReasonPayment},
		{`status_reason='',hosted_expiry_at=delete_after`, EndReasonTrial},
	} {
		tenancyExec(t, s, `UPDATE orgs SET `+c.set+` WHERE id='home'`, `UPDATE erase_notices SET reminder=FALSE,next_attempt_at='2020-01-01 00:00:00+00:00'`)
		want := map[string]EraseNotice{}
		for _, id := range []string{"home-holder", "home-leaving", "home-staying"} {
			want[id] = EraseNotice{Email: id + "@test.invalid", Name: id, DeleteAfter: date, Reason: c.reason}
		}
		leaving := want["home-leaving"]
		leaving.AccessEnds = soon
		want["home-leaving"] = leaving
		if got := mailed(time.Now().UTC().Add(time.Second)); !maps.Equal(got, want) {
			t.Errorf("%q: %+v", c.reason, got)
		}
	}
	if got := mailed(date.Add(-exportReminder)); len(got) != 2 || got["home-leaving"].Name != "" || !got["home-staying"].Reminder {
		t.Errorf("reminded: %+v", got)
	}
}
