package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// hostedRefused is every admin route a hosted server answers with 404: its deployment owns
// these settings. The backup routes are the ones of docs/RESTORE.md, for self-hosted servers.
var hostedRefused = strings.Fields(`
DELETE:/api/admin/clients/{id}
PUT:/api/admin/clients/{id}/launcher
PUT:/api/admin/systems/{id}/connection
PUT:/api/admin/systems/{id}/active-directory
POST:/api/admin/systems/{id}/active-directory/agent-token
POST:/api/admin/app-registry/{id}/unlink
PUT:/api/admin/app-registry/{id}/claims
PUT:/api/admin/app-registry/{id}/access-policy
PUT:/api/admin/app-registry/{id}/requestable
DELETE:/api/admin/app-registry/{id}/roles/{roleId}
POST:/api/admin/proxy-apps
PUT:/api/admin/proxy-apps/{id}
POST:/api/admin/proxy-apps/{id}/secret
POST:/api/admin/workstation-apps
PUT:/api/admin/workstation-apps/{id}
POST:/api/admin/applications
PUT:/api/admin/applications/{id}
DELETE:/api/admin/applications/{id}
POST:/api/admin/icons
PUT:/api/admin/scim-connectors/{id}/hr
POST:/api/admin/scim-connectors
PUT:/api/admin/scim-connectors/{id}
POST:/api/admin/scim-connectors/{id}/tokens
DELETE:/api/admin/scim-connectors/{id}/tokens/{tokenId}
DELETE:/api/admin/scim-connectors/{id}
POST:/api/admin/access-requests/{id}/approve
POST:/api/admin/access-requests/{id}/deny
PUT:/api/admin/branding/name
PUT:/api/admin/branding/logo
DELETE:/api/admin/branding/logo
PUT:/api/admin/suite-settings/default-theme
PUT:/api/admin/mail
POST:/api/admin/mail/test
POST:/api/admin/backup/drill
GET:/api/admin/backup/export-capsule
POST:/api/admin/backup/pair-remote
POST:/api/admin/backup/deposit
DELETE:/api/admin/backup/pairing
POST:/api/admin/backup/pin-key
PUT:/api/admin/backup/schedule
GET:/api/admin/backup/status
`)

// hostedKept is what deployment tools and staff call on a hosted server. Removing or refusing
// one of these breaks a rollout, so it needs the owner of those tools first.
var hostedKept = strings.Fields(`
GET:/api/admin/app-registry
GET:/api/admin/app-registry/{id}/roles
POST:/api/admin/app-registry/{id}/roles
PUT:/api/admin/app-registry/{id}/roles/{roleId}/assignments/{kind}/{principal}
DELETE:/api/admin/app-registry/{id}/roles/{roleId}/assignments/{kind}/{principal}
PUT:/api/admin/app-registry/{id}/authentication-policy
PUT:/api/admin/app-registry/{id}/assignments/{kind}/{principal}
DELETE:/api/admin/app-registry/{id}/assignments/{kind}/{principal}
POST:/api/admin/app-registry/{id}/link
PUT:/api/admin/app-registry/{id}/staff-org
GET:/api/admin/clients
POST:/api/admin/clients
PUT:/api/admin/clients/{id}
GET:/api/admin/clients/{id}/regions
PUT:/api/admin/clients/{id}/regions
GET:/api/admin/systems
POST:/api/admin/systems
DELETE:/api/admin/systems/{id}
POST:/api/admin/systems/{id}/address-match
POST:/api/admin/systems/{id}/test
POST:/api/admin/systems/{id}/resync
POST:/api/admin/systems/{id}/recovery-evidence
POST:/api/admin/systems/{id}/recovery-release
POST:/api/admin/systems/{id}/provisioning/{userId}/retry
POST:/api/admin/systems/{id}/provisioning/resume
POST:/api/admin/systems/{id}/deliveries/{token}/resume
POST:/api/admin/systems/{id}/deliveries/resume
GET:/api/admin/alerts/settings
PUT:/api/admin/alerts/settings
GET:/api/admin/org/enrollment-policies
PUT:/api/admin/org/enrollment-policies
POST:/api/admin/org/enrollment-policies/preview
POST:/api/admin/org/block
POST:/api/admin/org/block/lift
GET:/api/admin/orgs
GET:/api/admin/suite-settings
PUT:/api/admin/suite-settings/email-domains
GET:/api/admin/users
POST:/api/admin/users
PUT:/api/admin/users/{id}
DELETE:/api/admin/users/{id}
PUT:/api/admin/users/{id}/mailbox-address
POST:/api/admin/users/{id}/activation-link
`)

func TestHostedAdminRoutes(t *testing.T) {
	t.Parallel()
	hosted, _, _, _ := staffCredentialOrgs(t)
	single, _, _, _, _, cleanup := setupTestServerWith(t)
	defer cleanup()

	fill := func(path string) string {
		return strings.NewReplacer("{id}", "x", "{roleId}", "x", "{kind}", "users", "{principal}", "x",
			"{userId}", "x", "{token}", "x", "{tokenId}", "x").Replace(path)
	}
	// Nobody is signed in: a refused route says so to everybody, any other asks for a sign-in.
	status := func(srv *Server, row string) int {
		method, path, _ := strings.Cut(row, ":")
		return staffRequest(t, srv, method, fill(path), "nobody", "", "{}", false).Code
	}
	var refused, served []string
	for _, rt := range hosted.adminRoutes {
		row := rt.method + ":" + rt.path
		served = append(served, row)
		if rt.scope == selfHostedRoute {
			refused = append(refused, row)
		}
	}
	want := slices.Clone(hostedRefused)
	slices.Sort(want)
	slices.Sort(refused)
	if !slices.Equal(refused, want) {
		t.Errorf("a hosted server refuses\n%s\nwant\n%s", strings.Join(refused, "\n"), strings.Join(want, "\n"))
	}
	for _, row := range hostedRefused {
		if got := status(hosted, row); got != http.StatusNotFound {
			t.Errorf("hosted %s = %d, want 404", row, got)
		}
		if got := status(single, row); got != http.StatusUnauthorized {
			t.Errorf("self-hosted %s = %d, want 401", row, got)
		}
	}
	for _, row := range hostedKept {
		if !slices.Contains(served, row) {
			t.Errorf("%s is gone from the route table", row)
		}
		if got := status(hosted, row); got != http.StatusUnauthorized {
			t.Errorf("hosted %s = %d, want 401", row, got)
		}
	}
	if got := status(single, "POST:/api/admin/systems/{id}/address-match"); got != http.StatusMethodNotAllowed {
		t.Errorf("self-hosted address match = %d, want 405: no such route", got)
	}
}

const canaryHost = "canary-inside.test"

// seedAddresses stores an address in every place an admin answer could show one, and returns
// the IDs that reach them.
func seedAddresses(t *testing.T, srv *Server, db *store.Store, org store.OrgID) []string {
	t.Helper()
	now := time.Now().UTC()
	address := "https://" + canaryHost + "/hook"
	user := newOrgUser(t, db, org, "user")
	for _, ps := range []store.PairedSystem{
		{ID: "sys", Name: "App", SystemType: "kynotes", CallbackURL: address, Status: "active"},
		{ID: "ad", Name: "Directory", SystemType: "active_directory", CallbackURL: "ldaps://" + canaryHost, Status: "active"},
	} {
		if err := db.CreatePairedSystem(&ps, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "app", ClientName: "App", ClientType: "confidential", RedirectURIsJSON: `["https://app.example.test/cb"]`,
		AllowedScopesJSON: `["openid"]`, BackchannelLogoutURI: address, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	hr, err := db.Org(org).CreateSCIMConnector("HR", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	lost := `Post "` + address + `": dial tcp: connection refused`
	exec(`INSERT INTO ad_connectors(system_id,bind_dn,base_dn,ca_pem) VALUES('ad','cn=bind','dc=test','')`)
	exec(`INSERT INTO hr_connections(connector_id,system_id,domain,writeback_url,writeback_secret) VALUES('` + hr.ID + `','sys','example.test','` + address + `','')`)
	exec(`INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,attempts,status,revision,last_http_status,last_error_body,refused_at,created_at,updated_at)
 VALUES('`+org.String()+`','ev','`+user.ID+`','sys','user.deleted','{}',9,'pending',1,409,'`+canaryHost+` refused',$1,$2,$3)`, now, now, now)
	exec(`INSERT INTO sync_reconcile_jobs(id,system_id,kind,status,created_at,error) VALUES('job','sys','preview','failed',$1,'`+strings.ReplaceAll(lost, "'", "")+`')`, now)
	exec(`INSERT INTO logout_deliveries(org_id,id,client_id,user_id,sid,status,attempts,last_error,next_attempt_at,created_at,updated_at)
 VALUES('`+org.String()+`','out','app','`+user.ID+`','sid','failed',5,'`+lost+`',$1,$2,$3)`, now, now, now)
	exec(`INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen)
 VALUES('`+org.String()+`','al','recovery_use','k','warning','t','s','open',1,$1,$2)`, now, now)
	exec(`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,last_error,next_attempt_at,created_at,updated_at)
 VALUES('al','`+user.ID+`','opened','failed','dial tcp: lookup `+canaryHost+`',$1,$2,$3)`, now, now, now)
	return []string{"sys", "ad", "app", hr.ID, user.ID}
}

// addressAnswers calls every admin GET with every seeded ID and returns the routes whose answer
// names the seeded host.
func addressAnswers(t *testing.T, srv *Server, ids []string, get func(path string, stepUp bool) string) []string {
	t.Helper()
	var named []string
	for _, rt := range srv.adminRoutes {
		if rt.method != "GET" || rt.scope == selfHostedRoute && srv.cfg.Tenancy == "multi" || strings.HasPrefix(rt.path, "/api/admin/backup/") {
			continue
		}
		for _, id := range ids {
			path := strings.NewReplacer("{id}", id, "{userId}", ids[len(ids)-1]).Replace(rt.path)
			if strings.Contains(get(path, rt.stepUp), canaryHost) {
				named = append(named, rt.path)
				break
			}
			if path == rt.path {
				break
			}
		}
	}
	slices.Sort(named)
	return named
}

func TestHostedAnswersNameNoAddress(t *testing.T) {
	t.Parallel()
	settings := mail.Settings{Host: canaryHost, Port: 587, From: "id@example.test", Security: "starttls", Username: "relay@" + canaryHost, Password: "fixture-only"}
	settingsJSON, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}

	// Self-hosted answers keep their addresses, which also proves that the seeds are reached.
	single, singleDB, _, _, _, cleanup := setupTestServerWith(t)
	defer cleanup()
	if err := mail.Save(singleDB, single.cfg.EncryptionKey, &settings); err != nil {
		t.Fatal(err)
	}
	ids := seedAddresses(t, single, singleDB, singleDB.DefaultOrg().ID())
	owner := newSession(t, singleDB, newOrgUser(t, singleDB, singleDB.DefaultOrg().ID(), "admin"), time.Now().UTC().Add(time.Hour))
	got := addressAnswers(t, single, ids, func(path string, stepUp bool) string {
		return staffRequest(t, single, "GET", path, owner, "", "", stepUp).Body.String()
	})
	want := []string{
		"/api/admin/alerts",
		"/api/admin/clients",
		"/api/admin/directory-tasks",
		"/api/admin/mail",
		"/api/admin/scim-connectors/{id}/hr",
		"/api/admin/systems",
		"/api/admin/systems/{id}/active-directory",
		"/api/admin/systems/{id}/deliveries/failing",
		"/api/admin/systems/{id}/reconcile",
		"/api/admin/users/{id}/offboarding",
		"/api/admin/users/{id}/sessions",
	}
	if !slices.Equal(got, want) {
		t.Errorf("self-hosted answers with an address:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	srv, db, customer, staff := staffCredentialOrgsWithMail(t, string(settingsJSON), func(c *config.Config) { c.OrgOfficeNetworks = true })
	ids = seedAddresses(t, srv, db, customer)
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), time.Now().UTC().Add(time.Hour))
	reached := 0
	if named := addressAnswers(t, srv, ids, func(path string, stepUp bool) string {
		rr := staffRequest(t, srv, "GET", path, admin, customer.String(), "", stepUp)
		if rr.Code == http.StatusOK {
			reached++
		}
		return rr.Body.String()
	}); len(named) != 0 {
		t.Errorf("hosted answers name an address: %v", named)
	}
	if reached < 40 {
		t.Errorf("only %d hosted answers were read", reached)
	}

	var systems struct {
		Systems []map[string]any `json:"systems"`
	}
	rr := staffRequest(t, srv, "GET", "/api/admin/systems", admin, "", "", false)
	if err := json.Unmarshal(rr.Body.Bytes(), &systems); err != nil {
		t.Fatal(err)
	}
	for _, s := range systems.Systems {
		if _, ok := s["callbackUrl"]; ok || s["id"] == "sys" && (s["refused"] != 1.0 || s["waiting"] != 0.0) {
			t.Errorf("hosted system = %v", s)
		}
	}

	// The answers to a deployment's own writes leave the address out too.
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/admin/systems", `{"name":"New","systemType":"kynotes","callbackUrl":"https://` + canaryHost + `/new","hmacSecret":"0123456789012345678901234567890123456789"}`},
		{"POST", "/api/admin/clients", `{"clientId":"fresh","clientName":"New","redirectUris":["https://new.example.test/cb"],"backchannelLogoutUri":"https://` + canaryHost + `/out"}`},
		{"PUT", "/api/admin/clients/app", `{"clientName":"Renamed","backchannelLogoutUri":"https://` + canaryHost + `/out"}`},
	} {
		rr := staffRequest(t, srv, c.method, c.path, admin, "", c.body, true)
		if rr.Code != http.StatusOK && rr.Code != http.StatusCreated || strings.Contains(rr.Body.String(), canaryHost) {
			t.Errorf("%s %s = %d %s", c.method, c.path, rr.Code, rr.Body)
		}
	}
	client, err := db.GetOAuthClientByID("app")
	if err != nil || client.BackchannelLogoutURI != "https://"+canaryHost+"/out" {
		t.Errorf("stored logout address = %+v, %v", client, err)
	}
}

func TestMatchSystemAddress(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	seedAddresses(t, srv, db, customer)
	exp := time.Now().UTC().Add(time.Hour)
	admin := newSession(t, db, newOrgUser(t, db, staff, "admin"), exp)
	auditor := newOrgUser(t, db, staff, "user")
	if err := db.Org(staff).SetDelegations(auditor.ID, store.Delegations{Auditor: true}, nil); err != nil {
		t.Fatal(err)
	}
	right := "https://" + canaryHost + "/hook"
	for _, c := range []struct {
		name, cookie, id, body string
		code                   int
		want                   string
	}{
		{"same", admin, "sys", `{"callbackUrl":"` + right + `"}`, 200, `{"match":true}`},
		{"other path", admin, "sys", `{"callbackUrl":"` + right + `/"}`, 200, `{"match":false}`},
		{"other case", admin, "sys", `{"callbackUrl":"` + strings.ToUpper(right) + `"}`, 200, `{"match":false}`},
		{"part", admin, "sys", `{"callbackUrl":"https://"}`, 200, `{"match":false}`},
		{"empty", admin, "sys", `{"callbackUrl":""}`, 400, "invalid_request"},
		{"no body", admin, "sys", ``, 400, "invalid_request"},
		{"unknown", admin, "none", `{"callbackUrl":"` + right + `"}`, 404, "system_not_found"},
		{"auditor", newSession(t, db, auditor, exp), "sys", `{"callbackUrl":"` + right + `"}`, 403, "forbidden"},
		{"customer", newSession(t, db, newOrgUser(t, db, customer, "user"), exp), "sys", `{"callbackUrl":"` + right + `"}`, 403, ""},
		{"nobody", "none", "sys", `{"callbackUrl":"` + right + `"}`, 401, ""},
	} {
		rr := staffRequest(t, srv, "POST", "/api/admin/systems/"+c.id+"/address-match", c.cookie, "", c.body, false)
		if rr.Code != c.code || !strings.Contains(rr.Body.String(), c.want) || strings.Contains(strings.ToLower(rr.Body.String()), canaryHost) {
			t.Errorf("%s: %d %s, want %d %s", c.name, rr.Code, rr.Body, c.code, c.want)
		}
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%` + canaryHost + `%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d audit rows name the address, %v", n, err)
	}
}
