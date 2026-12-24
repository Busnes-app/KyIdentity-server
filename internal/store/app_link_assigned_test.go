package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

// linkAssigned is a client's app with people assigned and a connector in a record of its own:
// acme may use the app, zeta's organisation doesn't have it.
type linkAssigned struct {
	s              *Store
	client, system AppRecord
}

func newLinkAssigned(t *testing.T) linkAssigned {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	uri := "https://app.example.com/logout"
	if err := s.CreateOAuthClient(&OAuthClient{ID: "client", ClientName: "App", ClientType: "confidential", ClientSecretHash: "x", RedirectURIsJSON: `["https://app.example.com/cb"]`, AllowedScopesJSON: `["openid"]`, BackchannelLogoutURI: uri, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePairedSystem(&PairedSystem{ID: "app-sync", Name: "App sync", SystemType: "suite_webhook", CallbackURL: "https://app.example.com/sync", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	f := linkAssigned{s: s}
	f.client = f.record(t, "client_id", "client")
	erasureOrg(t, s, "acme", map[string]string{"direct": "active", "limited": "active", "grouped": "active", "both": "active", "over": "active", "none": "active", "off": "disabled", "invited": "pending"})
	erasureOrg(t, s, "zeta", map[string]string{"direct": "active"})
	if err := EnableOrgAppForTest(s, OrgID{"acme"}, f.client.ID, `{}`); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"acme", "zeta"} {
		o := s.Org(OrgID{org})
		if err := o.CreateGroup(&Group{ID: org + "-group", Name: "Everybody at " + org}, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.SetAppAssignment(f.client.ID, "users", org+"-direct", true, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.SetAppAssignment(f.client.ID, "groups", org+"-group", true, nil); err != nil {
			t.Fatal(err)
		}
	}
	acme := s.Org(OrgID{"acme"})
	for _, user := range []string{"grouped", "both", "off", "invited"} {
		if err := acme.SetGroupMembership("acme-group", "acme-"+user, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	ends := time.Now().Add(7 * 24 * time.Hour).Truncate(time.Second)
	for _, user := range []string{"limited", "over"} {
		if err := acme.SetAppAssignmentUntil(f.client.ID, "users", "acme-"+user, &ends, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := acme.SetAppAssignment(f.client.ID, "users", "acme-both", true, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE app_user_assignments SET expires_at=1000000000 WHERE user_id='acme-over'`)
	f.client, f.system = f.record(t, "client_id", "client"), f.record(t, "system_id", "app-sync")
	return f
}

func (f linkAssigned) record(t *testing.T, column, id string) AppRecord {
	t.Helper()
	var app string
	if err := f.s.db.QueryRow(`SELECT id FROM app_registry WHERE `+column+`=?`, id).Scan(&app); err != nil {
		t.Fatal(err)
	}
	a, err := f.s.GetAppRecord(app)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f linkAssigned) rows(t *testing.T, query string, args ...any) string {
	t.Helper()
	out, err := scanStrings(f.s.db.Query(query, args...))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, " ")
}

// A connector joins a client whose people are already assigned. It hears of each of them
// once, and nothing changes for anybody.
func TestLinkSystemToAssignedClient(t *testing.T) {
	t.Parallel()
	f := newLinkAssigned(t)
	s := f.s
	// The client's own sign-in settings, refresh tokens among them, stay with it. The
	// connector's record can't be given them, so they are no reason to refuse.
	policy := AppAuthenticationPolicy{Mode: "reuse", Factor: "password", RefreshIdle: 3600, RefreshLifetime: 7200}
	if err := s.SetAppAuthenticationPolicy(f.client.ID, policy, f.client.Revision, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAppAuthenticationPolicy(f.system.ID, policy, f.system.Revision, nil); !errors.Is(err, ErrAppAuthentication) {
		t.Fatalf("a connector's record took sign-in settings: %v", err)
	}
	f.client = f.record(t, "client_id", "client")

	// A login with everything that a link could end.
	now := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "session", UserID: "acme-direct", SessionTokenHash: "hash", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureClientSession("client", "session", "acme-direct"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"used", "unused"} {
		if err := s.CreateAuthorizationCode(&AuthorizationCode{ID: id, CodeHash: id, ClientID: "client", UserID: "acme-direct", RedirectURI: "https://app.example.com/cb", SessionID: "session", ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	redeem := func(code string) error {
		mustExec(t, s, `UPDATE authorization_codes SET used_at=? WHERE id=?`, now, code)
		return s.RecordIssuedToken(&IssuedToken{JTI: code + "-token", UserID: "acme-direct", ClientID: "client", SessionID: "session", AuthorizationCodeID: code, ExpiresAt: now.Add(time.Hour)})
	}
	if err := redeem("used"); err != nil {
		t.Fatal(err)
	}
	family := &RefreshFamily{JTI: "family", UserID: "acme-direct", ClientID: "client", SessionID: "session", Scope: "openid", Idle: time.Hour, ExpiresAt: now.Add(2 * time.Hour),
		Policy: AppPolicyBinding{AppID: f.client.ID, AuthRevision: f.client.AuthenticationRevision, RoleRevision: f.client.RoleRevision}}
	if err := s.CreateRefreshFamily(family, "used", "refresh"); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		return strings.Join([]string{
			f.rows(t, `SELECT user_id FROM effective_app_access WHERE app_id=? ORDER BY user_id`, f.client.ID),
			f.rows(t, `SELECT app_id||':'||user_id||':'||COALESCE(expires_at,0) FROM app_user_assignments ORDER BY user_id`),
			f.rows(t, `SELECT app_id||':'||group_id FROM app_group_assignments ORDER BY group_id`),
			f.rows(t, `SELECT id FROM sessions ORDER BY id`), f.rows(t, `SELECT id FROM authorization_codes ORDER BY id`),
			f.rows(t, `SELECT jti FROM issued_tokens WHERE revoked_at IS NULL ORDER BY jti`),
			f.rows(t, `SELECT r.token_hash||':'||f.jti||':'||f.auth_app_id||':'||f.auth_revision||':'||f.role_revision||':'||f.idle_seconds FROM refresh_tokens r JOIN refresh_families f ON f.jti=r.family_jti`),
			f.rows(t, `SELECT sid FROM oidc_client_sessions ORDER BY sid`), f.rows(t, `SELECT id FROM logout_deliveries`),
			f.rows(t, `SELECT org_id||':'||app_id FROM org_apps ORDER BY org_id`),
			fmt.Sprint(f.record(t, "client_id", "client").Authentication, f.record(t, "client_id", "client").AuthenticationRevision, f.record(t, "client_id", "client").RoleRevision),
		}, "\n")
	}
	queued := func() string {
		return f.rows(t, `SELECT org_id||':'||user_id||':'||event_type FROM account_sync_events WHERE system_id='app-sync' ORDER BY user_id`)
	}
	before := state()
	if !strings.HasPrefix(before, "acme-both acme-direct acme-grouped acme-limited\n") || !strings.Contains(before, "used-token") || !strings.Contains(before, "unused") || !strings.Contains(before, "refresh:family:") {
		t.Fatalf("the fixture:\n%s", before)
	}
	if got := queued(); got != "" {
		t.Fatal("the connector already heard of somebody:", got)
	}

	if err := s.LinkAppRecords(f.client.ID, f.system.ID, f.client.Revision, f.system.Revision, &AuditEvent{ID: "linked", Action: "admin.app_linked", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	if after := state(); after != before {
		t.Errorf("the link changed something:\n%s\nwas:\n%s", after, before)
	}
	const want = "acme:acme-both:user.created acme:acme-direct:user.created acme:acme-grouped:user.created acme:acme-limited:user.created"
	if got := queued(); got != want {
		t.Errorf("queued %q, want %q", got, want)
	}
	if got := f.record(t, "system_id", "app-sync"); got.ID != f.client.ID || got.ClientID != "client" || got.Revision != f.client.Revision+1 {
		t.Errorf("linked record %+v", got)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM app_registry WHERE id=?`, f.system.ID); n != 0 {
		t.Error("the connector's old record is still there")
	}
	if got := f.rows(t, `SELECT details_json FROM audit_events WHERE id='linked'`); !strings.Contains(got, f.system.ID) || !strings.Contains(got, f.client.ID) {
		t.Errorf("audit %q", got)
	}
	// Later passes find nothing more to do or to end.
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	swept := strings.Replace(before, " "+f.client.ID+":acme-over:1000000000", "", 1) // had ended before the link
	if got, after := queued(), state(); got != want || after != swept {
		t.Errorf("after the next pass: %q\n%s\nwant:\n%s", got, after, swept)
	}

	// A sign-in that was under way finishes.
	if err := redeem("unused"); err != nil {
		t.Errorf("the code from before the link: %v", err)
	}
	// So does a refresh token from before it.
	if _, err := s.RotateRefreshToken("refresh", "client", "refresh-2", refreshAccess("refreshed")); err != nil {
		t.Errorf("the refresh token from before the link: %v", err)
	}

	// From now on the connector hears of a change.
	deliverAll(t, s)
	if err := s.Org(OrgID{"acme"}).SetAppAssignment(f.client.ID, "users", "acme-direct", false, nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "app-sync", "acme-direct"); len(got) != 1 || got[0].Active {
		t.Errorf("a removed assignment: %+v", got)
	}
}

// Every other link with assignments, roles or different settings stays refused, and leaves
// both records as they were.
func TestLinkWithAssignmentsRefusals(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]struct {
		why     string
		act     func(t *testing.T, f linkAssigned)
		reverse bool
	}{
		"a person assigned to the connector": {why: "remove assignments", act: func(t *testing.T, f linkAssigned) {
			mustExec(t, f.s, `INSERT INTO app_user_assignments(app_id,user_id) VALUES(?,'acme-direct')`, f.system.ID)
		}},
		"a group assigned to the connector": {why: "remove assignments", act: func(t *testing.T, f linkAssigned) {
			mustExec(t, f.s, `INSERT INTO app_group_assignments(app_id,group_id) VALUES(?,'acme-group')`, f.system.ID)
		}},
		"a role on the connector": {why: "remove app roles", act: func(t *testing.T, f linkAssigned) { linkRole(t, f, f.system.ID) }},
		// Never switched by the link itself: that would take the app away or give it.
		"the connector open to all active users": {why: "one app is open to all active users, the other to assigned people only", act: func(t *testing.T, f linkAssigned) {
			mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users' WHERE id=?`, f.system.ID)
		}},
		"the client open to all active users": {why: "one app is open to all active users, the other to assigned people only", act: func(t *testing.T, f linkAssigned) {
			mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users' WHERE id=?`, f.client.ID)
		}},
		"the connector off": {why: "access settings differ", act: func(t *testing.T, f linkAssigned) {
			mustExec(t, f.s, `UPDATE app_registry SET enabled=FALSE WHERE id=?`, f.system.ID)
		}},
		"other claims": {why: "claim settings differ", act: func(t *testing.T, f linkAssigned) {
			mustExec(t, f.s, `UPDATE app_registry SET groups_claim=NOT groups_claim WHERE id=?`, f.system.ID)
		}},
		"a card on the connector's record": {why: "remove assignments", act: func(t *testing.T, f linkAssigned) {
			linkCard(t, f, `UPDATE app_registry SET launcher_id='card' WHERE id='`+f.system.ID+`'`)
		}},
		"no client on the record that stays": {why: "remove assignments", act: func(t *testing.T, f linkAssigned) {
			linkCard(t, f, `UPDATE app_registry SET client_id=NULL,launcher_id='card' WHERE id='`+f.client.ID+`'`)
		}},
		"the other way round": {why: "organisations use the app that would be merged away", act: func(*testing.T, linkAssigned) {}, reverse: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLinkAssigned(t)
			change.act(t, f)
			target, err := f.s.GetAppRecord(f.client.ID)
			if err != nil {
				t.Fatal(err)
			}
			source, err := f.s.GetAppRecord(f.system.ID)
			if err != nil {
				t.Fatal(err)
			}
			if change.reverse {
				target, source = source, target
			}
			if err := f.s.LinkAppRecords(target.ID, source.ID, target.Revision, source.Revision, nil); !errors.Is(err, ErrAppLinkConflict) || !strings.Contains(err.Error(), change.why) {
				t.Errorf("got %v, want a refusal: %s", err, change.why)
			}
			if got, err := f.s.GetAppRecord(source.ID); err != nil || got != source {
				t.Errorf("the refused link changed %+v to %+v: %v", source, got, err)
			}
		})
	}
}

func linkRole(t *testing.T, f linkAssigned, app string) {
	t.Helper()
	if _, err := f.s.CreateAppRole(app, "editor", "", nil); err != nil {
		t.Fatal(err)
	}
}

// The client's roles stay with their holders, and the connector hears of exactly those.
func TestLinkKeepsAppRoles(t *testing.T) {
	t.Parallel()
	f := newLinkAssigned(t)
	acme := f.s.Org(OrgID{"acme"})
	for name, holder := range map[string][2]string{"admin": {"users", "acme-direct"}, "editor": {"groups", "acme-group"}, "unused": {}} {
		role, err := f.s.CreateAppRole(f.client.ID, name, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if holder[0] == "" {
			continue
		}
		if err := acme.SetAppRoleAssignment(f.client.ID, role.ID, holder[0], holder[1], true, nil); err != nil {
			t.Fatal(err)
		}
		if name == "editor" {
			if err := acme.SetAppRoleAssignment(f.client.ID, role.ID, "users", "acme-direct", true, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.client = f.record(t, "client_id", "client")
	people := map[string]string{"direct": "admin,editor", "grouped": "editor", "both": "editor", "limited": ""}
	held := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for user := range people {
			c, err := f.s.UserAppClaims("acme-"+user, "client")
			if err != nil {
				t.Fatal(err)
			}
			out[user] = strings.Join(c.Roles, ",")
		}
		return out
	}
	rows := func() string {
		return f.rows(t, `SELECT id||':'||app_id||':'||name FROM app_roles ORDER BY id`) + "\n" +
			f.rows(t, `SELECT role_id||':'||user_id FROM app_role_user_assignments ORDER BY 1`) + "\n" +
			f.rows(t, `SELECT role_id||':'||group_id FROM app_role_group_assignments ORDER BY 1`)
	}
	if got := held(); !maps.Equal(got, people) {
		t.Fatalf("the fixture: %v", got)
	}
	before := rows()
	if err := f.s.LinkAppRecords(f.client.ID, f.system.ID, f.client.Revision, f.system.Revision, nil); err != nil {
		t.Fatal(err)
	}
	if got := held(); !maps.Equal(got, people) || rows() != before {
		t.Errorf("roles after the link %v\n%s\nwas\n%s", got, rows(), before)
	}
	told := map[string]string{}
	for _, ev := range deliverAll(t, f.s) {
		var body struct {
			Active bool
			Roles  []struct {
				Value   string
				Primary bool
			}
		}
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &body); err != nil || !body.Active || ev.EventType != "user.created" || !strings.Contains(ev.PayloadJSON, `"roles":[`) {
			t.Fatalf("%s for %s: %s %v", ev.EventType, ev.UserID, ev.PayloadJSON, err)
		}
		var names []string
		for i, r := range body.Roles {
			if r.Primary != (i == 0) {
				t.Errorf("%s: primary role in %s", ev.UserID, ev.PayloadJSON)
			}
			names = append(names, r.Value)
		}
		told[strings.TrimPrefix(ev.UserID, "acme-")] = strings.Join(names, ",")
	}
	if !maps.Equal(told, people) {
		t.Errorf("the connector was told %v, want %v", told, people)
	}
}

// A link while the organisation is closed leaves the connector where one that was linked all
// along ("other") is: it never hears that anybody's own access ended, and once the
// organisation is back both have everybody. A suspension changes no account, so neither is told
// of it as an account update; an app that is off has nobody to announce.
func TestLinkWhileTheOrganisationIsClosed(t *testing.T) {
	t.Parallel()
	created, again := []string{"user.created active"}, []string{activeAgain}
	for name, tc := range map[string]struct {
		close, open         func(f *reasonFixture)
		atClose             []string // sent to "other"
		atLink              []string // sent to "app"
		renamed             []string // sent to both
		atOpen, atOpenOther []string
	}{
		"suspended":              {close: (*reasonFixture).suspend, open: (*reasonFixture).resume, atLink: created, renamed: again},
		"scheduled for deletion": {close: (*reasonFixture).scheduleDeletion, open: (*reasonFixture).resume, atLink: created, renamed: again},
		"app turned off": {
			close:   func(f *reasonFixture) { f.setApps(map[string]bool{"app": false, "other": false}) },
			open:    func(f *reasonFixture) { f.setApps(map[string]bool{"app": true, "other": true}) },
			atClose: []string{appOff}, atOpen: created, atOpenOther: again,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.pair("suite_webhook")
			// "app" and its connector fall into two records, as if never linked.
			tenancyExec(t, f.s, `UPDATE app_registry SET system_id=NULL WHERE client_id='app'`,
				`INSERT INTO app_registry(id,system_id,access_mode) VALUES('apart','sys-app','assigned_only')`,
				`DELETE FROM sync_resource_state WHERE system_id='sys-app'`,
				`UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
			var app string
			f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='app'`).Scan(&app))
			f.ok(f.o.SetAppAssignment(app, "users", f.member.ID, true, nil))
			f.sent()
			settle := func(what string, app, other []string) {
				t.Helper()
				f.ok(f.s.ReconcileProvisioning())
				f.wantSent(what, app, other)
				tenancyExec(t, f.s, `UPDATE sync_resource_state SET provisioned=TRUE WHERE active`)
				f.runExpiries()
				f.wantSent(what+", the next pass", nil, nil)
			}

			tc.close(f)
			settle("closed", nil, tc.atClose)
			client, err := f.s.GetAppRecord(app)
			f.ok(err)
			system, err := f.s.GetAppRecord("apart")
			f.ok(err)
			f.ok(f.s.LinkAppRecords(client.ID, system.ID, client.Revision, system.Revision, nil))
			settle("linked", tc.atLink, nil)
			_, err = f.o.EditUser(f.member.ID, nil, func(u *User) (bool, error) { u.DisplayName = "Renamed"; return true, nil })
			f.ok(err)
			settle("renamed while closed", tc.renamed, tc.renamed)
			tc.open(f)
			settle("open again", tc.atOpen, tc.atOpenOther)
			if n := rowCount(t, f.s, `SELECT COUNT(*) FROM sync_resource_state WHERE resource_id=? AND active`, f.member.ID); n != 2 {
				t.Errorf("%d connectors have the member, want both", n)
			}
		})
	}
}

// linkCard makes a launcher card, takes its own record away and runs the change that gives
// the card to another one.
func linkCard(t *testing.T, f linkAssigned, change string) {
	t.Helper()
	if err := f.s.CreateApplication(&Application{ID: "card", Name: "Card", URL: "https://app.example.com", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, f.s, `DELETE FROM app_registry WHERE launcher_id='card'`)
	mustExec(t, f.s, change)
}

// openToAll takes the assignments away and opens both records to everybody, and gives zeta the
// app too, so that nothing but the direction is wrong with a link.
func (f *linkAssigned) openToAll(t *testing.T) {
	t.Helper()
	mustExec(t, f.s, `DELETE FROM app_user_assignments`)
	mustExec(t, f.s, `DELETE FROM app_group_assignments`)
	mustExec(t, f.s, `UPDATE app_registry SET access_mode='all_active_users'`)
	if err := EnableOrgAppForTest(f.s, OrgID{"zeta"}, f.client.ID, `{"storage":5}`); err != nil {
		t.Fatal(err)
	}
	f.client, f.system = f.record(t, "client_id", "client"), f.record(t, "system_id", "app-sync")
}

// A link that would delete the record organisations have the app under, or one with app owners
// or pending requests, is refused with its own reason. The other direction works.
func TestLinkNeverDropsWhatHangsOnTheSource(t *testing.T) {
	t.Parallel()
	const keepOther = "organisations use the app that would be merged away"
	noOrgs := `DELETE FROM org_apps`
	for name, tc := range map[string]struct {
		why     string
		change  []string
		forward bool // the connector joins the client
	}{
		"organisations have the app":      {why: keepOther},
		"the app is off for all of them":  {why: keepOther, change: []string{`UPDATE org_apps SET enabled=FALSE`}},
		"only storage figures":            {why: "storage figures", change: []string{noOrgs, `INSERT INTO org_storage(org_id,app_id,used_bytes,seq,ceiling_bytes,reported_at) SELECT 'zeta',id,1,1,1,1 FROM app_registry WHERE client_id='client'`}},
		"an app owner":                    {why: "app owners", change: []string{noOrgs, `INSERT INTO admin_delegations(user_id,kind,app_id,created_at) SELECT 'owner','app_owner',id,CURRENT_TIMESTAMP FROM app_registry WHERE client_id='client'`}},
		"a pending request":               {why: "pending access requests", change: []string{noOrgs, `INSERT INTO access_requests(id,app_id,user_id,reason,status,created_at,expires_at) SELECT 'r',id,'zeta-direct','','pending',CURRENT_TIMESTAMP,4000000000 FROM app_registry WHERE client_id='client'`}},
		"only a decided request":          {change: []string{noOrgs, `INSERT INTO access_requests(id,app_id,user_id,reason,status,created_at,expires_at) SELECT 'r',id,'zeta-direct','','denied',CURRENT_TIMESTAMP,4000000000 FROM app_registry WHERE client_id='client'`}},
		"the connector joins":             {forward: true},
		"the connector names them too":    {forward: true, change: []string{`INSERT INTO org_apps(org_id,app_id,enabled) SELECT org_id,(SELECT id FROM app_registry WHERE system_id='app-sync'),TRUE FROM org_apps`, `UPDATE org_apps SET enabled=FALSE WHERE org_id='zeta' AND app_id=(SELECT id FROM app_registry WHERE client_id='client')`}},
		"the connector names another one": {why: keepOther, forward: true, change: []string{`UPDATE org_apps SET app_id=(SELECT id FROM app_registry WHERE system_id='app-sync') WHERE org_id='zeta'`}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLinkAssigned(t)
			f.openToAll(t)
			owner := createTestUserNamed(t, f.s, "owner")
			for _, change := range tc.change {
				mustExec(t, f.s, strings.ReplaceAll(change, "'owner'", "'"+owner.ID+"'"))
			}
			target, source := f.system, f.client
			if tc.forward {
				target, source = source, target
			}
			state := func() string {
				return f.rows(t, `SELECT app_id||':'||user_id FROM effective_app_access ORDER BY 1`) + "\n" +
					f.rows(t, `SELECT org_id||':'||app_id||':'||quotas_json FROM org_apps ORDER BY 1`) + "\n" +
					f.rows(t, `SELECT app_id FROM org_storage`) + f.rows(t, `SELECT user_id FROM admin_delegations`) + f.rows(t, `SELECT status FROM access_requests`)
			}
			before := state()
			err := f.s.LinkAppRecords(target.ID, source.ID, target.Revision, source.Revision, nil)
			if tc.why == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrAppLinkConflict) || !strings.Contains(err.Error(), tc.why) {
				t.Errorf("got %v, want a refusal: %s", err, tc.why)
			}
			if after := state(); after != before {
				t.Errorf("the refused link changed\n%s\nto\n%s", before, after)
			}
		})
	}
}

// Taking one connection off an app leaves everybody of both organisations where they are: in
// the app, at the connector, and in the organisations' storage figures.
func TestUnlinkKeepsEveryOrganisation(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"system", "client"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := newLinkAssigned(t)
			s := f.s
			if err := EnableOrgAppForTest(s, OrgID{"zeta"}, f.client.ID, `{"storage":5}`); err != nil {
				t.Fatal(err)
			}
			policy := AppAuthenticationPolicy{Mode: "fresh", Factor: "mfa"}
			if err := s.SetAppAuthenticationPolicy(f.client.ID, policy, f.client.Revision, nil); err != nil {
				t.Fatal(err)
			}
			mustExec(t, s, `INSERT INTO org_storage(org_id,app_id,used_bytes,seq,ceiling_bytes,reported_at) VALUES('zeta',?,7,3,9,1)`, f.client.ID)
			f.client = f.record(t, "client_id", "client")
			if err := s.LinkAppRecords(f.client.ID, f.system.ID, f.client.Revision, f.system.Revision, nil); err != nil {
				t.Fatal(err)
			}
			held := []string{"acme-both", "acme-direct", "acme-grouped", "acme-limited", "zeta-direct"}
			if got := deliverAll(t, s); len(got) != len(held) {
				t.Fatalf("the connector was told of %d people, want %d", len(got), len(held))
			}

			linked := f.record(t, "client_id", "client")
			newID, err := s.UnlinkAppRecord(linked.ID, kind, linked.Revision, nil)
			if err != nil {
				t.Fatal(err)
			}
			client, system := f.record(t, "client_id", "client"), f.record(t, "system_id", "app-sync")
			if client.ID == system.ID || newID != client.ID && newID != system.ID {
				t.Fatalf("client %s, system %s, new %s", client.ID, system.ID, newID)
			}
			if err := s.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			if got := deliverAll(t, s); len(got) != 0 {
				t.Errorf("the connector was told something: %+v", got)
			}
			for _, app := range []AppRecord{client, system} {
				if got := f.rows(t, `SELECT user_id FROM effective_app_access WHERE app_id=? ORDER BY user_id`, app.ID); got != strings.Join(held, " ") {
					t.Errorf("access to %+v: %s", app, got)
				}
				if got := f.rows(t, `SELECT org_id||':'||quotas_json FROM org_apps WHERE app_id=? AND enabled ORDER BY org_id`, app.ID); got != `acme:{} zeta:{"storage":5}` {
					t.Errorf("organisations of %+v: %s", app, got)
				}
			}
			if client.Authentication != policy || client.AuthenticationRevision != linked.AuthenticationRevision {
				t.Errorf("the client's sign-in settings: %+v", client)
			}
			if kind == "system" && system.Authentication != f.system.Authentication {
				t.Errorf("the connector's record took sign-in settings: %+v", system.Authentication)
			}
			if got := f.rows(t, `SELECT app_id||':'||org_id||':'||used_bytes||':'||seq FROM org_storage`); got != client.ID+":zeta:7:3" {
				t.Errorf("storage figures %s", got)
			}
			// Once its own assignments are gone, the connector can join again.
			mustExec(t, s, `DELETE FROM app_user_assignments WHERE app_id=?`, system.ID)
			mustExec(t, s, `DELETE FROM app_group_assignments WHERE app_id=?`, system.ID)
			if err := s.LinkAppRecords(client.ID, system.ID, client.Revision, system.Revision, nil); err != nil {
				t.Errorf("linking it again: %v", err)
			}
			if got := deliverAll(t, s); len(got) != 0 {
				t.Errorf("linking again told the connector something: %+v", got)
			}
		})
	}
}

// A connector that already has people hears their roles once when it joins an app with roles,
// and nothing when the app has none.
func TestLinkTellsRolesOfPeopleAlreadyHeld(t *testing.T) {
	t.Parallel()
	for _, roles := range []bool{true, false} {
		t.Run(fmt.Sprint("roles ", roles), func(t *testing.T) {
			t.Parallel()
			f := newLinkAssigned(t)
			f.openToAll(t)
			s := f.s
			// Both organisations have the connector's record as well, as after an unlink.
			mustExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT org_id,?,TRUE FROM org_apps`, f.system.ID)
			if err := s.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			mustExec(t, s, `DELETE FROM account_sync_events WHERE user_id='acme-none'`)
			mustExec(t, s, `DELETE FROM sync_resource_state WHERE resource_id='acme-none'`)
			before := map[string]bool{}
			for _, ev := range deliverAll(t, s) {
				if !strings.Contains(ev.PayloadJSON, `"roles":[]`) {
					t.Fatalf("%s was told roles before the link: %s", ev.UserID, ev.PayloadJSON)
				}
				before[ev.UserID] = true
			}
			if !before["acme-direct"] || !before["zeta-direct"] || before["acme-none"] {
				t.Fatalf("the fixture: %v", before)
			}
			if roles {
				role, err := s.CreateAppRole(f.client.ID, "editor", "", nil)
				if err != nil {
					t.Fatal(err)
				}
				for org, user := range map[string]string{"acme": "acme-direct", "zeta": "zeta-direct"} {
					if err := s.Org(OrgID{org}).SetAppRoleAssignment(f.client.ID, role.ID, "users", user, true, nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			mustExec(t, s, `UPDATE users SET status='disabled' WHERE id='acme-limited'`) // no longer has access
			f.client = f.record(t, "client_id", "client")
			if err := s.LinkAppRecords(f.client.ID, f.system.ID, f.client.Revision, f.system.Revision, nil); err != nil {
				t.Fatal(err)
			}
			told := map[string]string{}
			for _, ev := range deliverAll(t, s) {
				if told[ev.UserID] != "" {
					t.Errorf("%s was told twice", ev.UserID)
				}
				told[ev.UserID] = ev.EventType + fmt.Sprint(" ", strings.Contains(ev.PayloadJSON, `"active":true`), " ", strings.Contains(ev.PayloadJSON, `"value":"editor"`))
			}
			want := map[string]string{"acme-none": "user.created true false", "acme-limited": "user.updated false false"}
			if roles {
				for user := range before {
					if user != "acme-limited" {
						want[user] = fmt.Sprint("user.updated true ", strings.HasSuffix(user, "-direct"))
					}
				}
			}
			if !maps.Equal(told, want) {
				t.Errorf("told %v\nwant %v", told, want)
			}
			if err := s.ReconcileProvisioning(); err != nil {
				t.Fatal(err)
			}
			if got := deliverAll(t, s); len(got) != 0 {
				t.Errorf("the next pass told %+v", got)
			}
		})
	}
}
