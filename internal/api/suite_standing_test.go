package api

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func standingPath(org, sub string) string { return "/api/suite/standing?org=" + org + "&sub=" + sub }

// standingJSON is the whole answer, byte for byte: the caller refuses a field more or less.
func standingJSON(orgActive, orgHeld, personActive, mayOpen, orgAdmin bool) string {
	raw, _ := json.Marshal(struct {
		A bool `json:"org_active"`
		B bool `json:"org_held"`
		C bool `json:"person_active"`
		D bool `json:"may_open"`
		E bool `json:"org_admin"`
	}{orgActive, orgHeld, personActive, mayOpen, orgAdmin})
	return string(raw)
}

// What an app hears about one person of an organisation it serves follows the rows at once, and
// each of the five values has a cause of its own.
func TestSuiteStanding(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	me, _, _ := suiteOrgFixture(t, db, db.Org(orgA), "a")
	stranger, _, _ := suiteOrgFixture(t, db, db.Org(orgB), "b")
	person := func(org store.OrgID, id, role string) {
		t.Helper()
		if err := db.Org(org).CreateUser(&store.User{ID: id, Username: id, Email: id + "@example.test", PasswordHash: "x", Role: role, Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	holder := func(org store.OrgID, id string) {
		t.Helper()
		if err := store.SetAccountHolderForTest(db, org, id); err != nil {
			t.Fatal(err)
		}
	}
	// A customer organisation's administrator is its account holder.
	person(orgA, "a-admin", "user")
	person(orgB, "b-admin", "user")
	holder(orgA, "a-admin")
	holder(orgB, "b-admin")
	staff, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	bare, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	person(staff, "s-admin", "admin")
	person(staff, "s-user", "user")
	if err := store.EnableOrgAppForTest(db, staff, suiteAppRecord(t, db, "kycalendar"), `{}`); err != nil {
		t.Fatal(err)
	}
	person(bare, "c-user", "user")
	if err := store.EnableOrgAppForTest(db, bare, suiteAppRecord(t, db, "kycalendar"), `{}`); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(query string) {
		t.Helper()
		if _, err := raw.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	is := func(name, org, sub, want string) {
		t.Helper()
		if code, body := suiteBody(t, srv, standingPath(org, sub), ""); code != http.StatusOK || body != want {
			t.Errorf("%s: %d %s, want %s", name, code, body, want)
		}
	}
	a, app := orgA.String(), suiteAppRecord(t, db, "kycalendar")
	member, admin, nobody := standingJSON(true, false, true, true, false), standingJSON(true, false, true, true, true), standingJSON(true, false, false, false, false)
	noApp := standingJSON(true, false, true, false, false)

	is("a member", a, me.ID, member)
	// The app's own administrator role is no administrator of the organisation.
	role, err := db.CreateAppRole(app, "kycalendar.admin", "Calendar administrator", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Org(orgA).SetAppRoleAssignment(app, role.ID, "users", me.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	is("a member with the app's administrator role", a, me.ID, member)
	is("a member of an organisation without a holder", bare.String(), "c-user", member)
	is("an administrator", a, "a-admin", admin)
	is("somebody unknown", a, "nobody", nobody)
	is("somebody of another organisation", a, stranger.ID, nobody)
	is("an administrator of another organisation", a, "b-admin", nobody)
	is("a staff administrator, in a customer's organisation", a, "s-admin", nobody)
	is("a staff administrator", staff.String(), "s-admin", admin)
	is("somebody else of the staff", staff.String(), "s-user", member)

	exec(`UPDATE org_apps SET enabled=FALSE WHERE org_id='` + a + `'`)
	is("the app is off for the organisation", a, me.ID, noApp)
	is("the app is off for the administrator", a, "a-admin", standingJSON(true, false, true, false, true))
	is("and on in the other", orgB.String(), stranger.ID, member)
	exec(`UPDATE org_apps SET enabled=TRUE,access_mode='assigned_only' WHERE org_id='` + a + `'`)
	is("the app isn't given to the person", a, me.ID, noApp)
	exec(`INSERT INTO app_user_assignments(app_id,user_id) VALUES('` + app + `','a-me')`)
	is("the app is given to the person", a, me.ID, member)
	exec(`UPDATE org_apps SET access_mode=NULL WHERE org_id='` + a + `'`)

	exec(`UPDATE users SET password_change_required=TRUE WHERE id='` + me.ID + `'`)
	is("somebody who must choose a new password first", a, me.ID, noApp)
	exec(`UPDATE users SET password_change_required=FALSE WHERE id='` + me.ID + `'`)
	is("after choosing it", a, me.ID, member)

	// Two-step sign-in the organisation requires: from the deadline on, only with a permitted way.
	if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	scope := "org:" + a
	exec(`UPDATE enrollment_policies SET required=TRUE,allowed_mask=1 WHERE scope='` + scope + `'`)
	due := func(at string) {
		t.Helper()
		exec(`DELETE FROM enrollment_deadlines WHERE user_id='a-me'`)
		exec(`INSERT INTO enrollment_deadlines(user_id,scope,due_at) VALUES('a-me','` + scope + `',` + at + `)`)
	}
	due("4000000000")
	is("two-step sign-in is required later", a, me.ID, member)
	due("1000000000")
	is("two-step sign-in is missing after the deadline", a, me.ID, noApp)
	is("the other organisation doesn't require it", orgB.String(), stranger.ID, member)
	exec(`INSERT INTO mfa_methods(id,user_id,method_type) VALUES('a-totp','a-me','totp')`)
	is("two-step sign-in is set up", a, me.ID, member)
	exec(`UPDATE enrollment_policies SET allowed_mask=4 WHERE scope='` + scope + `'`)
	is("set up in a way that isn't permitted", a, me.ID, noApp)
	exec(`UPDATE enrollment_policies SET required=FALSE,allowed_mask=7 WHERE scope='` + scope + `'`)
	is("two-step sign-in is no longer required", a, me.ID, member)

	holder(orgA, me.ID)
	is("a removed administrator", a, "a-admin", member)
	is("the new one", a, me.ID, admin)
	// A holder can't be disabled; one who hasn't activated the account is stored disabled.
	exec(`UPDATE users SET status='disabled',pending=TRUE WHERE id='` + me.ID + `'`)
	is("a disabled holder", a, me.ID, nobody)
	exec(`UPDATE users SET status='active',pending=FALSE WHERE id='` + me.ID + `'`)
	is("the holder, active again", a, me.ID, admin)
	// The staff's own account holder is no administrator without the role.
	holder(staff, "s-user")
	is("a staff account holder without the role", staff.String(), "s-user", member)
	exec(`UPDATE users SET status='disabled' WHERE id='a-admin'`)
	is("a disabled person who was an administrator", a, "a-admin", nobody)
	exec(`UPDATE users SET status='active',ends_at=1000000000 WHERE id='a-admin'`)
	is("a person whose account has ended", a, "a-admin", nobody)
	exec(`UPDATE users SET ends_at=1000000000 WHERE id='s-admin'`)
	is("a staff administrator whose account has ended", staff.String(), "s-admin", nobody)
	exec(`UPDATE users SET ends_at=NULL WHERE id='s-admin'`)
	is("a staff administrator again", staff.String(), "s-admin", admin)
	exec(`UPDATE users SET status='disabled' WHERE id='s-admin'`)
	is("a disabled staff administrator", staff.String(), "s-admin", nobody)

	exec(`UPDATE users SET status='disabled' WHERE id='a-other'`)
	is("a disabled person", a, "a-other", nobody)
	exec(`UPDATE users SET status='active' WHERE id='a-other'`)
	if _, err := db.Org(orgA).DeleteUser("a-other", nil); err != nil {
		t.Fatal(err)
	}
	is("a deleted person", a, "a-other", nobody)
	person(orgA, "a-gone", "user")
	is("before the erasure", a, "a-gone", member)
	if err := db.Org(orgA).DeleteUserAtOnceForTest("a-gone", nil); err != nil {
		t.Fatal(err)
	}
	is("an erased person", a, "a-gone", nobody)

	// Nobody opens the app in an organisation that isn't open, whatever the app's switches say.
	for _, set := range []string{
		`status='suspended',status_reason='payment'`,
		`status='suspended',status_reason='abuse'`,
		`status='deletion_scheduled',status_reason='',delete_after=4000000000`,
	} {
		exec(`UPDATE orgs SET ` + set + ` WHERE id='` + a + `'`)
		is("a closed organisation, "+set, a, me.ID, standingJSON(false, false, true, false, true))
	}
	exec(`UPDATE orgs SET status='active',status_reason='',delete_after=NULL WHERE id='` + a + `'`)
	is("open again", a, me.ID, admin)
	if _, err := db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	is("an organisation a restore holds", a, me.ID, standingJSON(false, true, true, false, true))
}

// An organisation the app isn't told about answers as one that doesn't exist, without a word
// about it; a question that names not exactly one of each is refused.
func TestSuiteStandingRefusals(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	me, _, _ := suiteOrgFixture(t, db, db.Org(orgA), "a")
	unknown, invalid, client := `{"error":"unknown_org"}`, `{"error":"invalid_request"}`, `{"error":"invalid_client"}`
	a := orgA.String()
	for _, c := range []struct {
		name, client, secret, path string
		code                       int
		want                       string
	}{
		{"not the app's organisation", "kypost", "post-secret", standingPath(a, me.ID), 404, unknown},
		{"no such organisation", "kypost", "post-secret", standingPath("nope", me.ID), 404, unknown},
		{"the default organisation", "kycalendar", "cal-secret", standingPath(store.DefaultOrgID, me.ID), 404, unknown},
		{"no organisation", "kycalendar", "cal-secret", "/api/suite/standing?sub=" + me.ID, 400, invalid},
		{"no person", "kycalendar", "cal-secret", "/api/suite/standing?org=" + a, 400, invalid},
		{"two persons", "kycalendar", "cal-secret", standingPath(a, me.ID) + "&sub=x", 400, invalid},
		{"two organisations", "kycalendar", "cal-secret", standingPath(a, me.ID) + "&org=" + orgB.String(), 400, invalid},
		{"not text", "kycalendar", "cal-secret", standingPath(a, "a%00b"), 400, invalid},
		{"a broken query", "kycalendar", "cal-secret", standingPath(a, me.ID) + "&x=%zz", 400, invalid},
		{"too long", "kycalendar", "cal-secret", standingPath(a, strings.Repeat("x", 257)), 400, invalid},
		{"wrong secret", "kycalendar", "wrong", standingPath(a, me.ID), 401, client},
		{"no credentials", "", "", standingPath(a, me.ID), 401, client},
	} {
		rr := suiteGet(t, srv, c.path, c.client, c.secret)
		if body := strings.TrimSpace(rr.Body.String()); rr.Code != c.code || body != c.want {
			t.Errorf("%s: %d %s, want %d %s", c.name, rr.Code, body, c.code, c.want)
		}
	}
}

// What can't be read is 503, never false: the caller takes a complete "no" as final. The log
// names neither the person nor the organisation. Not parallel: it reads the process's log.
func TestSuiteStandingFailureIsNoAnswer(t *testing.T) {
	srv, db, orgA, _, cleanup := multiSuite(t)
	defer cleanup()
	me, _, _ := suiteOrgFixture(t, db, db.Org(orgA), "a")
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`DROP VIEW effective_app_access`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	before := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(before)
	rr := suiteGet(t, srv, standingPath(orgA.String(), me.ID), "kycalendar", "cal-secret")
	log.SetOutput(before)
	if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), "person_active") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	if text := out.String(); !strings.Contains(text, "suite request failed") || strings.Contains(text, me.ID) || strings.Contains(text, orgA.String()) {
		t.Fatalf("log: %s", text)
	}
}

// The questions have a budget of their own, so many of them leave the app's other calls alone.
func TestSuiteStandingHasItsOwnLimit(t *testing.T) {
	t.Parallel()
	srv, db, orgA, _, cleanup := multiSuite(t)
	defer cleanup()
	me, _, _ := suiteOrgFixture(t, db, db.Org(orgA), "a")
	now := time.Now()
	srv.middleware.now = func() time.Time { return now }
	path := standingPath(orgA.String(), me.ID)
	for i := range suiteStandingBurst {
		if rr := suiteGet(t, srv, path, "kycalendar", "cal-secret"); rr.Code != http.StatusOK {
			t.Fatalf("question %d: %d %s", i+1, rr.Code, rr.Body)
		}
	}
	if rr := suiteGet(t, srv, path, "kycalendar", "cal-secret"); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("past the limit: %d", rr.Code)
	}
	if rr := suiteGet(t, srv, "/api/suite/apps", "kycalendar", "cal-secret"); rr.Code != http.StatusOK {
		t.Fatalf("another call of the app: %d", rr.Code)
	}
}

// A single-tenant install doesn't have the route.
func TestSingleTenantHasNoSuiteStanding(t *testing.T) {
	t.Parallel()
	srv, _, cleanup := suiteFixture(t)
	defer cleanup()
	if rr := suiteGet(t, srv, standingPath(store.DefaultOrgID, "x"), "kycalendar", "cal-secret"); rr.Code != http.StatusNotFound {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
}
