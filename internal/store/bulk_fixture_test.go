package store

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// bulkFixture is an organisation whose people stand differently towards the connectors of two
// apps. The kinds are its test's words for them.
type bulkFixture struct {
	source, other, group string // what an action's before leaves for its do
	*reasonFixture
	app, role string            // app_registry and app_roles IDs
	people    map[string]string // by kind
	names     map[string]string // by ID, for dump
}

var bulkKinds = []string{"held", "never created", "removal waits", "reset waits", "reset sent", "reset refused", "two resets",
	"under way", "reset under way", "no role", "direct role", "disabled", "ended", "mapped only", "pending", "signed out"}

// newBulkFixture has one person of each kind, and plain more like "ended" but without the end.
func newBulkFixture(t *testing.T, plain int) *bulkFixture {
	t.Helper()
	f := &bulkFixture{reasonFixture: newReasonFixture(t), people: map[string]string{}, names: map[string]string{}}
	f.names[f.org.ID], f.names[f.holder.ID], f.names[f.member.ID] = "<org>", "<holder>", "<member>"
	tenancyExec(t, f.s, `UPDATE orgs SET max_seats=1000 WHERE id='`+f.org.ID+`'`)
	f.ok(f.o.CreateGroup(&Group{ID: "team", Name: "Team"}, nil))
	f.pair("suite_webhook")
	seedLogoutClient(t, f.s, "kydrive", "https://drive.example/bc") // gets the markers
	f.ok(f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='app'`).Scan(&f.app))
	role, err := f.s.CreateAppRole(f.app, "editor", "", nil)
	f.ok(err)
	f.role = role.ID
	f.ok(f.o.SetAppRoleAssignment(f.app, f.role, "groups", "team", true, nil))
	mustExec(t, f.s, `INSERT INTO applications(id,name,url,icon_name,enabled,created_at) VALUES('proxied','Proxied','https://proxied.test/','favicon',TRUE,?)`, time.Now().UTC())
	mustExec(t, f.s, `INSERT INTO proxy_apps(application_id,host,secret_hash,login_header,session_seconds,created_at) VALUES('proxied','proxied.test','hash','X-Ky-User',43200,1)`)
	kinds := slices.Clone(bulkKinds)
	for i := range plain {
		kinds = append(kinds, fmt.Sprint("plain ", i))
	}
	for i, kind := range kinds {
		u := testOrgUser(t, f.o, "user")
		f.people[kind], f.names[u.ID] = u.ID, "<"+kind+">"
		mustExec(t, f.s, `UPDATE users SET username=?,display_name=?,email=? WHERE id=?`, fmt.Sprint("person", i), fmt.Sprint("Person ", i), fmt.Sprint("person", i, "@test.invalid"), u.ID)
		if kind != "no role" && kind != "direct role" {
			f.ok(f.o.SetGroupMembership("team", u.ID, true, nil))
		}
		if kind == "direct role" {
			f.ok(f.o.SetAppRoleAssignment(f.app, f.role, "users", u.ID, true, nil))
		}
		if kind != "signed out" {
			f.seedGrants(u.ID, fmt.Sprint(i))
		}
		if kind == "held" || kind == "direct role" {
			f.workstation(u.ID, fmt.Sprint(i))
		}
	}
	mustExec(t, f.s, `UPDATE account_sync_events SET status='delivered' WHERE user_id<>?`, f.people["never created"])
	mustExec(t, f.s, `UPDATE sync_resource_state SET provisioned=TRUE WHERE resource_id<>?`, f.people["never created"])
	now := time.Now().UTC()
	reset := func(kind, id string, sent int, status string, code any, refused any) {
		mustExec(t, f.s, `INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,attempts,status,last_error,created_at,updated_at,revision,delivery_revision,last_http_status,last_error_body,refused_at)
 VALUES(?,?,?,'sys-app','user.mfa_reset','{"active":true}',?,?,'x',?,?,1,?,?,'body',?)`, f.org.ID, id, f.people[kind], sent, status, now, now, sent, code, refused)
	}
	reset("reset waits", "reset-1", 0, "pending", nil, nil)
	reset("reset sent", "reset-2", 7, "pending", 503, nil)
	reset("reset refused", "reset-3", 9, "failed", 409, now)
	reset("two resets", "reset-4", 0, "pending", nil, nil)
	reset("two resets", "reset-5", 3, "pending", 500, nil)
	reset("reset under way", "reset-6", 5, "pending", nil, nil)
	attempt := func(kind, event, typ string) {
		mustExec(t, f.s, `INSERT INTO sync_delivery_attempts(org_id,system_id,user_id,token,event_id,event_type,started_at,recover_after) VALUES(?,'sys-app',?,?,?,?,?,?)`,
			f.org.ID, f.people[kind], "token-"+event, event, typ, now, now.Add(time.Hour))
	}
	attempt("reset under way", "reset-6", "user.mfa_reset")
	f.edit("under way", func(u *User) { u.DisplayName = "Changed" })
	var event string
	f.ok(f.s.db.QueryRow(`SELECT id FROM account_sync_events WHERE user_id=? AND system_id='sys-app' AND status='pending'`, f.people["under way"]).Scan(&event))
	attempt("under way", event, "user.updated")
	f.edit("disabled", func(u *User) { u.Status = "disabled" })
	mustExec(t, f.s, `UPDATE account_sync_events SET status='delivered' WHERE user_id=?`, f.people["disabled"])
	f.edit("removal waits", func(u *User) { u.Status = "disabled" })
	mustExec(t, f.s, `UPDATE users SET ends_at=1700000000 WHERE id=?`, f.people["ended"])
	mustExec(t, f.s, `UPDATE users SET pending=TRUE,status='disabled' WHERE id=?`, f.people["pending"])
	mustExec(t, f.s, `DELETE FROM sync_resource_state WHERE resource_id=?`, f.people["mapped only"])
	mustExec(t, f.s, `INSERT INTO scim_user_links(org_id,system_id,local_id,kind,remote_id) VALUES(?,'sys-app',?,'user','remote-1')`, f.org.ID, f.people["mapped only"])
	return f
}

func (f *bulkFixture) edit(kind string, change func(*User)) {
	f.t.Helper()
	_, err := f.o.EditUser(f.people[kind], nil, func(u *User) (bool, error) { change(u); return true, nil })
	f.ok(err)
}

// seedGrants signs user in and gives them one of everything a sign-in or a link can hold.
func (f *bulkFixture) seedGrants(user, n string) {
	f.t.Helper()
	session := f.signIn(user)
	now := time.Now().UTC()
	soon, past := now.Add(time.Hour), now.Add(-time.Hour)
	for _, app := range []string{"app", "other"} {
		mustExec(f.t, f.s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,session_id) VALUES(?,?,?,?,?)`, "jti-"+app+n, user, app, soon, session)
		mustExec(f.t, f.s, `INSERT INTO authorization_codes(id,code_hash,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,expires_at,session_id) VALUES(?,?,?,?,'https://app.test/cb','openid','c','S256',?,?)`, "code-"+app+n, "ch-"+app+n, app, user, soon, session)
		mustExec(f.t, f.s, `INSERT INTO device_codes(id,client_id,device_code_hash,user_code_hash,scope,ip_address,user_agent,interval_seconds,expires_at,created_at,user_id,status) VALUES(?,?,?,?,'openid','','',5,?,?,?,'approved')`, "dc-"+app+n, app, "dh-"+app+n, "uh-"+app+n, soon, past, user)
	}
	// A login whose browser is gone, and a logout that waits for its organisation.
	mustExec(f.t, f.s, `INSERT INTO app_session_links(sid,client_id,user_id,ended_at) VALUES(?,'app',?,?)`, "kept-"+n, user, past.Unix())
	mustExec(f.t, f.s, `INSERT INTO logout_deliveries(org_id,id,client_id,user_id,sid,reason,status,next_attempt_at,created_at,updated_at) VALUES(?,?,'app',?,?,'org_not_active','delivered',?,?,?)`, f.org.ID, "ld-"+n, user, "told-"+n, past, past, past)
	mustExec(f.t, f.s, `INSERT INTO authorization_interactions(hash,browser_hash,user_id,request,created_at,expires_at) VALUES(?,'b',?,'{}',?,?)`, "int-"+n, user, now, soon)
	mustExec(f.t, f.s, `INSERT INTO mfa_tokens(id,user_id,token_hash,expires_at) VALUES(?,?,?,?)`, "mt-"+n, user, "mth-"+n, soon)
	mustExec(f.t, f.s, `INSERT INTO webauthn_challenges(id,user_id,challenge,purpose,expires_at,created_at) VALUES(?,?,?,'login',?,?)`, "wc-"+n, user, "chal-"+n, soon, now)
	mustExec(f.t, f.s, `INSERT INTO step_up_tokens(id,user_id,session_id,token_hash,operation,expires_at,created_at) VALUES(?,?,?,?,'GET /x',?,?)`, "sut-"+n, user, session, "suth-"+n, soon, now)
	mustExec(f.t, f.s, `INSERT INTO step_up_challenges(token_hash,user_id,session_id,operation,method,proof,primary_authenticated_at,expires_at) VALUES(?,?,?,'GET /x','password','p',?,?)`, "suc-"+n, user, session, now, soon)
	mustExec(f.t, f.s, `INSERT INTO forward_codes(hash,application_id,host,session_id,user_id,nonce_hash,path,expires_at) VALUES(?,'proxied','proxied.test',?,?,'nonce','/',?)`, "fc-"+n, session, user, soon.Unix())
	mustExec(f.t, f.s, `INSERT INTO forward_sessions(hash,application_id,host,user_id,session_id,created_at,expires_at) VALUES(?,'proxied','proxied.test',?,'purged',1,?)`, "fs-"+n, user, soon.Unix())
	for _, notice := range []bool{false, true} { // a notice of what happened is still sent
		mustExec(f.t, f.s, `INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES(?,'email',?,'dest',?,'sealed',?,0)`, fmt.Sprint("ro-", notice, n), user, notice, soon.Unix())
	}
	mustExec(f.t, f.s, `INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,recipient,expires_at,created_at) VALUES(?,?,'reset',?,'email',(SELECT email FROM users WHERE id=?),?,?)`, "at-"+n, user, "ath-"+n, user, soon, now)
	mustExec(f.t, f.s, `INSERT INTO device_pairing_tokens(id,user_id,token_hash,pin_hash,expires_at) VALUES(?,?,?,'pin',?)`, "dpt-"+n, user, "dpth-"+n, soon)
	mustExec(f.t, f.s, `INSERT INTO recovery_proofs(id,org_id,user_id,purpose,kind,proof,expires_at,created_at) VALUES(?,?,?,'reset','email',?,?,?)`, "rp-"+n, f.org.ID, user, "proof-"+n, soon.Unix(), now.Unix())
}

// workstation signs user in to a computer through the app.
func (f *bulkFixture) workstation(user, n string) {
	f.t.Helper()
	now := time.Now().UTC()
	soon := now.Add(time.Hour)
	mustExec(f.t, f.s, `INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at,workstation_client_id) VALUES(?,?,?,'','',?,?,?,'app')`, "ws-"+n, user, "wsh-"+n, soon, now, now)
	mustExec(f.t, f.s, `INSERT INTO oidc_client_sessions(sid,client_id,session_id,user_id,created_at) VALUES(?,'app',?,?,?)`, "sid-ws-"+n, "ws-"+n, user, now)
	mustExec(f.t, f.s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,session_id) VALUES(?,?,'app',?,?)`, "jti-ws-"+n, user, soon, "ws-"+n)
}

// bulkTables are the tables that ending access, provisioning or a deletion writes.
var bulkTables = []string{"account_sync_events", "sync_resource_state", "sync_delivery_attempts", "scim_user_links", "logout_deliveries", "app_session_links",
	"oidc_client_sessions", "sessions", "issued_tokens", "authorization_codes", "authorization_interactions", "device_codes", "device_pairing_tokens",
	"step_up_tokens", "step_up_challenges", "forward_codes", "forward_sessions", "recovery_outbox", "mfa_tokens", "webauthn_challenges", "account_tokens", "recovery_proofs", "erased_subjects", "users", "group_memberships",
	"app_role_user_assignments", "audit_events", "platform_events"}

var (
	bulkUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	bulkHex  = regexp.MustCompile(`[0-9a-f]{32,}`)
	bulkName = regexp.MustCompile(`\bu-[0-9a-f]{8}\b`) // testOrgUser
	bulkTime = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[0-9.:TZ+ -]*(UTC)?|\b1[789]\d{8}(\d{3})?\b`)
)

// dump is every row of bulkTables with people by their kind and without times and random
// IDs. One person's queue at one connector stays in its order. Which of the people erased
// together gets which number follows their random IDs, so it is left out.
func (f *bulkFixture) dump() []string {
	f.t.Helper()
	var out []string
	for _, table := range bulkTables {
		order := ``
		if table == "account_sync_events" {
			order = ` ORDER BY system_id,user_id,rowid`
		}
		rows, err := f.s.db.Query(`SELECT * FROM ` + table + order)
		f.ok(err)
		columns, err := rows.Columns()
		f.ok(err)
		var lines []string
		place := map[string]int{}
		for rows.Next() {
			cells, into := make([]any, len(columns)), make([]any, len(columns))
			for i := range cells {
				into[i] = &cells[i]
			}
			f.ok(rows.Scan(into...))
			line, owner := []string{}, ""
			for i, c := range cells {
				if c == nil || columns[i] == "rowid" || columns[i] == "password_hash" || table == "erased_subjects" && columns[i] == "revision" {
					continue
				}
				switch v := c.(type) {
				case []byte:
					c = string(v)
				case time.Time:
					c = "TIME"
				case bool:
					c = map[bool]int{true: 1}[v]
				}
				cell := fmt.Sprint(c)
				if columns[i] == "system_id" || columns[i] == "user_id" {
					owner += cell + "/"
				}
				line = append(line, columns[i]+"="+f.plain(cell))
			}
			sort.Strings(line) // the two databases list columns differently
			text := table + " " + strings.Join(line, " ")
			if table == "account_sync_events" {
				place[owner]++
				text = fmt.Sprintf("%s %s #%02d %s", table, f.plain(owner), place[owner], strings.Join(line, " "))
			}
			lines = append(lines, text)
		}
		f.ok(rows.Err())
		rows.Close()
		sort.Strings(lines)
		out = append(out, lines...)
	}
	return out
}

func (f *bulkFixture) plain(s string) string {
	for id, name := range f.names {
		s = strings.ReplaceAll(strings.ReplaceAll(s, id, name), "member-"+id[:8], "member-"+name)
	}
	s = bulkName.ReplaceAllString(bulkUUID.ReplaceAllString(s, "ID"), "NAME")
	return bulkTime.ReplaceAllString(bulkHex.ReplaceAllString(s, "HEX"), "TIME")
}

// differ is what is only in a (-) or only in b (+).
func differ(a, b []string) (out []string) {
	count := map[string]int{}
	for _, l := range a {
		count[l]++
	}
	for _, l := range b {
		count[l]--
	}
	for l, n := range count {
		for ; n > 0; n-- {
			out = append(out, "- "+l)
		}
		for ; n < 0; n++ {
			out = append(out, "+ "+l)
		}
	}
	slices.SortFunc(out, func(x, y string) int { return strings.Compare(x[2:]+x[:1], y[2:]+y[:1]) })
	return out
}

// directory makes the people of some kinds an inbound directory's, and returns its ID.
func (f *bulkFixture) directory(kinds ...string) string {
	f.t.Helper()
	id := uuid.NewString()
	mustExec(f.t, f.s, `INSERT INTO scim_connectors(org_id,id,name,status,created_at,updated_at) VALUES(?,?,'Directory','active',?,?)`, f.org.ID, id, time.Now().UTC(), time.Now().UTC())
	for _, k := range kinds {
		mustExec(f.t, f.s, `UPDATE users SET source_connector_id=?,external_id=? WHERE id=?`, id, "ext-"+k, f.people[k])
	}
	return id
}

// bulkAction is one thing an administrator, billing or the worker does that reaches many
// people. before sets it up and is not looked at.
type bulkAction struct {
	name       string
	before, do func(f *bulkFixture)
}

func (f *bulkFixture) record(id string) AppRecord {
	f.t.Helper()
	a, err := f.s.GetAppRecord(id)
	f.ok(err)
	return a
}

func (f *bulkFixture) policy(mode string, on bool) {
	f.t.Helper()
	f.ok(f.s.SetAppPolicy(f.app, mode, on, f.record(f.app).Revision, nil))
}

func (f *bulkFixture) onlyFor(group bool) {
	f.t.Helper()
	f.ok(f.o.SetAppAssignment(f.app, "groups", "team", group, nil))
	f.policy("assigned_only", true)
}

// unlink gives the connector an app record of its own.
func (f *bulkFixture) unlink() string {
	f.t.Helper()
	id, err := f.s.UnlinkAppRecord(f.app, "system", f.record(f.app).Revision, nil)
	f.ok(err)
	return id
}

// administrator signs in one who may change two-step rules, and returns their session.
func (f *bulkFixture) administrator() string {
	f.t.Helper()
	u := testOrgUser(f.t, f.s.DefaultOrg(), "admin")
	f.names[u.ID] = "<administrator>"
	mustExec(f.t, f.s, `UPDATE users SET username='administrator',display_name='Administrator',email='administrator@test.invalid' WHERE id=?`, u.ID)
	f.ok(f.s.SetMFAMethod(&MFAMethod{ID: "admin-totp", UserID: u.ID, MethodType: "totp", EncryptedSecret: "test"}, nil))
	at := time.Now().UTC()
	f.ok(f.s.CreateSession(&Session{ID: "admin-session", UserID: u.ID, SessionTokenHash: "admin-session", ExpiresAt: at.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at, FactorAuthenticatedAt: &at, FactorMethod: "totp"}}))
	return "admin-session"
}

// ids are everybody's, in order.
func (f *bulkFixture) ids() []string { return slices.Sorted(maps.Values(f.people)) }

func bulkAudit() *AuditEvent {
	return &AuditEvent{ID: uuid.NewString(), ActorID: "actor", Action: "admin.bulk", TargetID: "target", TargetType: "app", Outcome: "success"}
}

func bulkActions() []bulkAction {
	all := func(f *bulkFixture) []string { return slices.Collect(maps.Keys(f.people)) }
	members := func(f *bulkFixture, ids []string) {
		f.ok(f.s.ReplaceUpstreamGroup(f.source, f.group, bulkAudit(), func(g *UpstreamGroup) error { g.Members = ids; return nil }))
	}
	upstreamGroup := func(f *bulkFixture, ids []string) {
		f.source = f.directory(all(f)...)
		g := &Group{Name: "Upstream", SourceConnectorID: f.source, ExternalID: "ext-group"}
		f.ok(f.s.CreateUpstreamGroup(g, ids, nil))
		f.group = g.ID
		f.ok(f.o.SetAppRoleAssignment(f.app, f.role, "groups", "team", false, bulkAudit()))
		f.ok(f.o.SetAppRoleAssignment(f.app, f.role, "groups", f.group, true, bulkAudit()))
	}
	repair := func(f *bulkFixture, listing RemoteListing) {
		_, err := f.s.ReconcileDrift("sys-app", listing, true)
		f.ok(err)
	}
	scim := func(f *bulkFixture) {
		mustExec(f.t, f.s, `UPDATE paired_systems SET system_type='scim' WHERE id='sys-app'`)
	}
	return []bulkAction{
		{"delete the last role", nil, func(f *bulkFixture) { f.ok(f.s.DeleteAppRole(f.app, f.role, bulkAudit())) }},
		{"define the first role", func(f *bulkFixture) { f.ok(f.s.DeleteAppRole(f.app, f.role, bulkAudit())) }, func(f *bulkFixture) {
			_, err := f.s.CreateAppRole(f.app, "viewer", "", nil)
			f.ok(err)
		}},
		{"take a role from a group", nil, func(f *bulkFixture) {
			f.ok(f.o.SetAppRoleAssignment(f.app, f.role, "groups", "team", false, bulkAudit()))
		}},
		{"delete a group with a role", nil, func(f *bulkFixture) { f.ok(f.o.DeleteGroup("team", bulkAudit())) }},
		{"link the connector to an app with roles", func(f *bulkFixture) {
			f.ok(f.s.DeleteAppRole(f.app, f.role, bulkAudit()))
			f.other = f.unlink()
			_, err := f.s.CreateAppRole(f.app, "viewer", "", nil)
			f.ok(err)
		}, func(f *bulkFixture) {
			f.ok(f.s.LinkAppRecords(f.app, f.other, f.record(f.app).Revision, f.record(f.other).Revision, bulkAudit()))
		}},
		{"app off for the organisation", nil, func(f *bulkFixture) { f.setApps(map[string]bool{"app": false}) }},
		{"app on for the organisation", func(f *bulkFixture) { f.setApps(map[string]bool{"app": false}) }, func(f *bulkFixture) { f.setApps(map[string]bool{"app": true}); f.runExpiries() }},
		{"app off for everyone", nil, func(f *bulkFixture) { f.policy("all_active_users", false) }},
		{"app on for everyone", func(f *bulkFixture) { f.policy("all_active_users", false) }, func(f *bulkFixture) { f.policy("all_active_users", true) }},
		{"give a group the app", func(f *bulkFixture) { f.policy("assigned_only", true) }, func(f *bulkFixture) { f.ok(f.o.SetAppAssignment(f.app, "groups", "team", true, bulkAudit())) }},
		{"take the app from a group", func(f *bulkFixture) { f.onlyFor(true) }, func(f *bulkFixture) { f.ok(f.o.SetAppAssignment(f.app, "groups", "team", false, bulkAudit())) }},
		{"suspend the organisation", nil, func(f *bulkFixture) { f.suspend() }},
		{"what the worker does after a suspension", func(f *bulkFixture) { f.suspend() }, func(f *bulkFixture) { f.runExpiries() }},
		{"resume the organisation", func(f *bulkFixture) { f.suspend(); f.runExpiries() }, func(f *bulkFixture) { f.resume(); f.runExpiries() }},
		{"schedule the deletion", nil, func(f *bulkFixture) { f.scheduleDeletion() }},
		{"delete the organisation", func(f *bulkFixture) { f.scheduleDeletion() }, func(f *bulkFixture) { f.deleteOrg() }},
		{"resync", nil, func(f *bulkFixture) {
			_, err := f.s.ResyncSystem("sys-app", bulkAudit())
			f.ok(err)
		}},
		{"edit the organisation's two-step rule", func(f *bulkFixture) { f.ok(f.s.SetSetting(TenancySetting, "multi")); f.administrator() }, func(f *bulkFixture) {
			p := EnrollmentPolicy{Scope: "org:" + f.org.ID, Required: true, AllowedMethods: []string{"totp", "webauthn"}}
			f.ok(f.s.db.QueryRow(`SELECT revision FROM enrollment_policies WHERE scope=?`, p.Scope).Scan(&p.Revision))
			f.ok(f.s.SetEnrollmentPolicy(p, "admin-session", bulkAudit()))
		}},
		{"disconnect a directory and disable its people", func(f *bulkFixture) { f.source = f.directory(all(f)...) }, func(f *bulkFixture) {
			_, err := f.o.DeleteSCIMConnector(f.source, true, bulkAudit())
			f.ok(err)
		}},
		{"disconnect a directory and keep its people", func(f *bulkFixture) { f.source = f.directory(all(f)...) }, func(f *bulkFixture) {
			_, err := f.o.DeleteSCIMConnector(f.source, false, bulkAudit())
			f.ok(err)
		}},
		{"a directory creates a group with people", func(f *bulkFixture) { f.source = f.directory(all(f)...) }, func(f *bulkFixture) {
			f.ok(f.s.CreateUpstreamGroup(&Group{Name: "Upstream", SourceConnectorID: f.source, ExternalID: "ext-group"}, f.ids(), bulkAudit()))
		}},
		{"a directory adds people to a group with a role", func(f *bulkFixture) { upstreamGroup(f, nil) }, func(f *bulkFixture) { members(f, f.ids()) }},
		{"a directory removes people from a group with a role", func(f *bulkFixture) { upstreamGroup(f, f.ids()) }, func(f *bulkFixture) { members(f, []string{f.people["held"], f.people["never created"]}) }},
		{"repair a target that lost everybody", scim, func(f *bulkFixture) { repair(f, RemoteListing{Supported: true, Complete: true}) }},
		{"repair a target that has everybody active", func(f *bulkFixture) { scim(f); f.policy("assigned_only", true) }, func(f *bulkFixture) {
			l := RemoteListing{Supported: true, Complete: true}
			for kind, id := range f.people {
				l.Users = append(l.Users, RemoteAccount{ID: "r-" + kind, ExternalID: id, UserName: "x", Active: true})
			}
			repair(f, l)
		}},
	}
}
