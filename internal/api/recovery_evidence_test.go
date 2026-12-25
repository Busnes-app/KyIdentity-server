package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
)

func TestRecoveryEvidenceAdminExportAndSignature(t *testing.T) {
	t.Parallel()
	srv, db, engine, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	sys, secret, err := engine.CreateSystem(&sync.CreateSystemRequest{Name: "mail", SystemType: "kypost", CallbackURL: "https://mail.example.test/api/sync/events"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	user := newUser(t, db, "user")
	apps, _, err := db.ListAppRecords("mail", 100, 0)
	if err != nil || len(apps) != 1 {
		t.Fatal("app", apps, err)
	}
	if err := db.DefaultOrg().SetAppAssignment(apps[0].ID, "users", user.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/systems/" + sys.ID + "/recovery-evidence"
	body := `{"nonce":"` + strings.Repeat("a", 64) + `","subjects":["` + user.ID + `","unknown"]}`
	if res := adminRequestNoStepUp(t, srv, "POST", path, cookie, body); res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "step_up_required") {
		t.Fatalf("missing step-up: %d %s", res.Code, res.Body.String())
	}
	wrong := mintStepUp(t, srv, cookie, "POST /api/admin/systems/another/recovery-evidence")
	if res := adminRequestWithStepUp(t, srv, "POST", path, cookie, body, wrong); res.Code != http.StatusForbidden {
		t.Fatalf("wrong operation admitted: %d", res.Code)
	}
	grant := mintStepUp(t, srv, cookie, "POST "+path)
	res := adminRequestWithStepUp(t, srv, "POST", path, cookie, body, grant)
	if res.Code != 200 || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("export: %d %s", res.Code, res.Body.String())
	}
	raw := append([]byte(nil), res.Body.Bytes()...)
	headers := syncauth.Headers{Signature: res.Header().Get(syncauth.HeaderSignature), Timestamp: res.Header().Get(syncauth.HeaderTimestamp), EventType: res.Header().Get(syncauth.HeaderEventType), EventID: res.Header().Get(syncauth.HeaderEventID)}
	ev, err := syncauth.Verify([]byte(secret), headers, raw, syncauth.Options{})
	if err != nil || ev.Type != "recovery.evidence" || ev.ID != strings.Repeat("a", 64) {
		t.Fatal("signature", ev, err)
	}
	var evidence store.RecoveryEvidence
	if err := json.Unmarshal(raw, &evidence); err != nil || evidence.Issuer != srv.cfg.IssuerURL || evidence.SystemID != sys.ID || evidence.Nonce != ev.ID || len(evidence.Subjects) != 2 || evidence.Subjects[1].Revision != nil {
		t.Fatalf("envelope: %+v %v", evidence, err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "password") {
		t.Fatal("credential leaked")
	}
	if _, err := syncauth.Verify([]byte(secret), headers, append(raw, ' '), syncauth.Options{}); err == nil {
		t.Fatal("changed exact bytes admitted")
	}
	headers.EventType = "user.updated"
	if _, err := syncauth.Verify([]byte(secret), headers, raw, syncauth.Options{}); err == nil {
		t.Fatal("evidence converted to directory update")
	}
	if res := adminRequestWithStepUp(t, srv, "POST", path, cookie, body, grant); res.Code != 403 {
		t.Fatal("spent step-up reused", res.Code)
	}
	if n := countAudit(t, db, "admin.recovery_evidence_exported"); n != 1 {
		t.Fatal("audit count", n)
	}
}

func TestRecoveryEvidenceValidationAndUnavailableAuthority(t *testing.T) {
	t.Parallel()
	srv, db, engine, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	sys, _, err := engine.CreateSystem(&sync.CreateSystemRequest{Name: "mail", SystemType: "kypost", CallbackURL: "https://mail.example.test/api/sync/events"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	path := "/api/admin/systems/" + sys.ID + "/recovery-evidence"
	valid := `{"nonce":"` + strings.Repeat("a", 64) + `","subjects":["subject"]}`
	bodies := []string{`{}`, valid + `{}`, strings.Replace(valid, strings.Repeat("a", 64), "short", 1), strings.Replace(valid, "[\"subject\"]", "[]", 1), strings.Replace(valid, "[\"subject\"]", "[\"subject\",\"subject\"]", 1), strings.Replace(valid, "subject", "bad/id", 1), strings.Replace(valid, "a", "A", 1), strings.Replace(valid, "}", `,"extra":true}`, 1), `{"nonce":"` + strings.Repeat("a", 65536) + `"}`}
	ids := make([]string, 257)
	for i := range ids {
		ids[i] = "subject-" + strconv.Itoa(i)
	}
	b, _ := json.Marshal(map[string]any{"nonce": strings.Repeat("a", 64), "subjects": ids})
	bodies = append(bodies, string(b), strings.Replace(valid, `{`, `{"version":1,`, 1))
	const text = `{"error":"invalid_request","error_description":"Use a 64-character lowercase hex challenge and 1–256 unique subject identifiers"}` + "\n"
	for _, body := range bodies {
		if res := adminRequest(t, srv, "POST", path, cookie, body); res.Code != 400 || res.Body.String() != text || res.Header().Get(syncauth.HeaderSignature) != "" {
			t.Fatalf("invalid request: %d %s", res.Code, res.Body.String())
		}
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, change := range []string{`provisioning_hold=TRUE`, `status='disabled'`, `system_type='scim'`, `hmac_secret_encrypted='broken'`} {
		if _, err := raw.Exec(`UPDATE paired_systems SET `+change+` WHERE id=?`, sys.ID); err != nil {
			t.Fatal(err)
		}
		res := adminRequest(t, srv, "POST", path, cookie, valid)
		if res.Code != 409 || res.Header().Get(syncauth.HeaderSignature) != "" {
			t.Fatalf("unavailable %s: %d %s", change, res.Code, res.Body.String())
		}
		if _, err := raw.Exec(`UPDATE paired_systems SET provisioning_hold=FALSE,status='active',system_type='kypost',hmac_secret_encrypted=? WHERE id=?`, sys.HMACSecretEncrypted, sys.ID); err != nil {
			t.Fatal(err)
		}
	}
	if res := adminRequest(t, srv, "POST", "/api/admin/systems/missing/recovery-evidence", cookie, valid); res.Code != 404 {
		t.Fatal("missing system", res.Code)
	}
	if n := countAudit(t, db, "admin.recovery_evidence_exported"); n != 0 {
		t.Fatal("failed export success audited", n)
	}
	// Mint before breaking audit so step-up setup itself remains real and successful.
	grant := mintStepUp(t, srv, cookie, "POST "+path)
	if _, err := raw.Exec(dropAuditTable); err != nil {
		t.Fatal(err)
	}
	res := adminRequestWithStepUp(t, srv, "POST", path, cookie, valid, grant)
	if res.Code != 500 || res.Header().Get(syncauth.HeaderSignature) != "" || strings.Contains(res.Body.String(), "subjects") {
		t.Fatalf("unaudited evidence disclosed: %d %s", res.Code, res.Body.String())
	}
}

// The hash both sides build over the whole set. The vector is KyPost's too: change it only
// together with KyPost.
func TestRecoverySetHashVector(t *testing.T) {
	t.Parallel()
	ids := []string{"019b0000-0000-7000-8000-000000000001", "019b0000-0000-7000-8000-000000000002", "zed_9"}
	sum := sha256.Sum256([]byte("kypost-recovery-set/1\n" + strings.Join(ids, "\n") + "\n"))
	if got := hex.EncodeToString(sum[:]); got != recoverySetVector {
		t.Fatal(got)
	}
	if !recoverySubjectsValid(ids) || !ascending(ids) {
		t.Fatal("the vector's people are refused")
	}
}

const recoverySetVector = "cf503765bfa592149be21d2d61eab145d3442fd2fe30056f57e7208c6384b5c4"

func recoveryPartBody(part, parts, count any, ids ...string) string {
	b, _ := json.Marshal(map[string]any{"version": 2, "nonce": strings.Repeat("a", 64), "part": part, "parts": parts, "setCount": count, "setSha256": recoverySetVector, "subjects": ids})
	return string(b)
}

func TestRecoveryPartsAndReleaseOverHTTP(t *testing.T) {
	t.Parallel()
	srv, db, engine, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	sys, secret, err := engine.CreateSystem(&sync.CreateSystemRequest{Name: "mail", SystemType: "kypost", CallbackURL: "https://mail.example.test/api/sync/events"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	user := newUser(t, db, "user")
	apps, _, err := db.ListAppRecords("mail", 100, 0)
	if err != nil || len(apps) != 1 {
		t.Fatal("app", apps, err)
	}
	if err := db.DefaultOrg().SetAppAssignment(apps[0].ID, "users", user.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	nonce, base := strings.Repeat("a", 64), "/api/admin/systems/"+sys.ID
	for _, c := range []struct{ path, body, kind, id, audit, details, field string }{
		{base + "/recovery-evidence", recoveryPartBody(1, 2, 2, user.ID), "recovery.evidence.part", nonce + ".1", "admin.recovery_evidence_exported", `{"part":1,"parts":2,"subjectCount":1}`, `"part":1,"parts":2,"setCount":2,"setSha256":"` + recoverySetVector + `"|"subjects":[{"id":"` + user.ID + `","revision":`},
		{base + "/recovery-evidence", recoveryPartBody(2, 2, 2, "zed_9"), "recovery.evidence.part", nonce + ".2", "", "", `"subjects":[{"id":"zed_9","revision":null,`},
		{base + "/recovery-release", `{"version":2,"nonce":"` + nonce + `"}`, "recovery.release", nonce + ".release", "admin.recovery_release_exported", `{"openCount":1}`, `"resyncQueued":false,"openCount":1,"open":[{"id":"` + user.ID + `","state":"waiting"}]`},
	} {
		if res := adminRequestNoStepUp(t, srv, "POST", c.path, cookie, c.body); res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "step_up_required") {
			t.Fatalf("%s without step-up: %d %s", c.kind, res.Code, res.Body.String())
		}
		res := adminRequest(t, srv, "POST", c.path, cookie, c.body)
		h := syncauth.Headers{Signature: res.Header().Get(syncauth.HeaderSignature), Timestamp: res.Header().Get(syncauth.HeaderTimestamp), EventType: res.Header().Get(syncauth.HeaderEventType), EventID: res.Header().Get(syncauth.HeaderEventID)}
		ev, err := syncauth.Verify([]byte(secret), h, res.Body.Bytes(), syncauth.Options{})
		if res.Code != 200 || err != nil || ev.Type != c.kind || ev.ID != c.id || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s %+v %v", c.kind, res.Code, res.Body.String(), ev, err)
		}
		var envelope struct {
			Version                 int
			Issuer, SystemID, Nonce string
		}
		if err := json.Unmarshal(res.Body.Bytes(), &envelope); err != nil || envelope.Version != 2 || envelope.Issuer != srv.cfg.IssuerURL || envelope.SystemID != sys.ID || envelope.Nonce != nonce {
			t.Fatalf("%s: %s", c.kind, res.Body.String())
		}
		for field := range strings.SplitSeq(c.field, "|") {
			if !strings.Contains(res.Body.String(), field) {
				t.Fatalf("%s: %s\nwant %s", c.kind, res.Body.String(), field)
			}
		}
		if c.audit == "" {
			continue
		}
		rows, _, err := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: c.audit, Limit: 10})
		if err != nil || len(rows) != 1 || rows[0].DetailsJSON != c.details {
			t.Fatalf("%s: audit %+v %v, want %s", c.kind, rows, err, c.details)
		}
	}
}

func TestRecoveryResyncOverHTTP(t *testing.T) {
	t.Parallel()
	srv, db, engine, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	var bases []string
	for _, kind := range []string{"kypost", "suite_webhook"} {
		sys, _, err := engine.CreateSystem(&sync.CreateSystemRequest{Name: kind, SystemType: kind, CallbackURL: "https://mail.example.test/" + kind}, nil)
		if err != nil {
			t.Fatal(err)
		}
		bases = append(bases, "/api/admin/systems/"+sys.ID)
	}
	cookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	nonce := strings.Repeat("a", 64)
	queued := func() bool {
		t.Helper()
		res := adminRequest(t, srv, "POST", bases[0]+"/recovery-release", cookie, `{"version":2,"nonce":"`+nonce+`"}`)
		if res.Code != 200 {
			t.Fatalf("statement: %d %s", res.Code, res.Body.String())
		}
		return strings.Contains(res.Body.String(), `"resyncQueued":true`)
	}
	run := `{"nonce":"` + nonce + `"}`
	for _, c := range []struct {
		name, path, body string
		code             int
		queued           bool
	}{
		{"no body, as before", bases[0], "", 200, false},
		{"an empty object", bases[0], `{}`, 200, false},
		{"an upper-case nonce", bases[0], strings.ToUpper(run), 400, false},
		{"an empty nonce", bases[0], `{"nonce":""}`, 400, false},
		{"no value", bases[0], `{"nonce":null}`, 400, false},
		{"a number", bases[0], `{"nonce":1}`, 400, false},
		{"an unknown field", bases[0], `{"nonse":"` + nonce + `"}`, 400, false},
		{"another nonce", bases[0], `{"nonce":"` + strings.Repeat("b", 64) + `"}`, 200, false},
		{"another app", bases[1], run, 409, false},
		{"no system", "/api/admin/systems/missing", run, 404, false},
		{"the nonce", bases[0], run, 200, true},
		{"a resync without one leaves it", bases[0], "", 200, true},
	} {
		if res := adminRequest(t, srv, "POST", c.path+"/resync", cookie, c.body); res.Code != c.code {
			t.Errorf("%s: %d, want %d, %s", c.name, res.Code, c.code, res.Body.String())
		}
		if got := queued(); got != c.queued {
			t.Errorf("%s: queued %v", c.name, got)
		}
	}
}

func TestRecoveryPartAndReleaseValidation(t *testing.T) {
	t.Parallel()
	srv, db, engine, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	sys, _, err := engine.CreateSystem(&sync.CreateSystemRequest{Name: "mail", SystemType: "kypost", CallbackURL: "https://mail.example.test/api/sync/events"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	people := func(n int) []string {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("%0128d", i)
		}
		return ids
	}
	evidence, release := "/api/admin/systems/"+sys.ID+"/recovery-evidence", "/api/admin/systems/"+sys.ID+"/recovery-release"
	ok, nonce := recoveryPartBody(1, 1, 2, "a1", "b1"), strings.Repeat("a", 64)
	statement := `{"version":2,"nonce":"` + nonce + `"}`
	for name, c := range map[string]struct {
		path, body string
		code       int
	}{
		"one part":                       {evidence, ok, 200},
		"a full part, longest names":     {evidence, recoveryPartBody(10, 10, 10000, people(1000)...), 200},
		"the smallest other parts":       {evidence, recoveryPartBody(1, 10, 11, "a1", "b1"), 200},
		"fewer people than parts":        {evidence, recoveryPartBody(1, 10, 10, "a1", "b1"), 400},
		"more than the parts can hold":   {evidence, recoveryPartBody(1, 2, 1003, "a1", "b1"), 400},
		"other count in a single part":   {evidence, recoveryPartBody(1, 1, 3, "a1", "b1"), 400},
		"1,001 people":                   {evidence, recoveryPartBody(1, 2, 1002, people(1001)...), 400},
		"nobody":                         {evidence, recoveryPartBody(1, 2, 1), 400},
		"part 0":                         {evidence, recoveryPartBody(0, 2, 3, "a1", "b1"), 400},
		"part above parts":               {evidence, recoveryPartBody(3, 2, 3, "a1", "b1"), 400},
		"11 parts":                       {evidence, recoveryPartBody(1, 11, 20, "a1", "b1"), 400},
		"no part":                        {evidence, recoveryPartBody(nil, 1, 2, "a1", "b1"), 400},
		"no parts":                       {evidence, recoveryPartBody(1, nil, 2, "a1", "b1"), 400},
		"no count":                       {evidence, recoveryPartBody(1, 1, nil, "a1", "b1"), 400},
		"descending":                     {evidence, recoveryPartBody(1, 1, 2, "b1", "a1"), 400},
		"somebody twice":                 {evidence, recoveryPartBody(1, 1, 2, "a1", "a1"), 400},
		"a bad name":                     {evidence, recoveryPartBody(1, 1, 2, "a1", "b/1"), 400},
		"an upper-case hash":             {evidence, strings.Replace(ok, "cf50", "CF50", 1), 400},
		"a short hash":                   {evidence, strings.Replace(ok, "cf50", "cf", 1), 400},
		"no hash":                        {evidence, strings.Replace(ok, `"setSha256":"`+recoverySetVector+`"`, `"setSha256":null`, 1), 400},
		"an upper-case challenge":        {evidence, strings.Replace(ok, "aaaa", "AAAA", 1), 400},
		"version 1 named":                {evidence, strings.Replace(ok, `"version":2`, `"version":1`, 1), 400},
		"version 3":                      {evidence, strings.Replace(ok, `"version":2`, `"version":3`, 1), 400},
		"no version with version 2's":    {evidence, strings.Replace(ok, `,"version":2`, ``, 1), 400},
		"version 2 with version 1's":     {evidence, `{"version":2,"nonce":"` + nonce + `","subjects":["a1"]}`, 400},
		"version 1 over its size":        {evidence, `{"nonce":"` + nonce + `","subjects":["a1"]}` + strings.Repeat(" ", 64<<10), 400},
		"version 2 over its size":        {evidence, ok + strings.Repeat(" ", 256<<10), 413},
		"an unknown field":               {evidence, strings.Replace(ok, `{`, `{"extra":1,`, 1), 400},
		"statement":                      {release, statement, 200},
		"statement without version":      {release, `{"nonce":"` + nonce + `"}`, 400},
		"statement of version 1":         {release, strings.Replace(statement, "2", "1", 1), 400},
		"statement without a challenge":  {release, `{"version":2}`, 400},
		"statement with people":          {release, strings.Replace(statement, `{`, `{"subjects":["a1"],`, 1), 400},
		"statement with something after": {release, statement + `{}`, 400},
		"statement of no system":         {"/api/admin/systems/missing/recovery-release", statement, 404},
	} {
		res := adminRequest(t, srv, "POST", c.path, cookie, c.body)
		if signed := res.Header().Get(syncauth.HeaderSignature) != ""; res.Code != c.code || signed != (c.code == 200) {
			t.Errorf("%s: %d, want %d, %.300s", name, res.Code, c.code, res.Body.String())
		}
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	long := newUser(t, db, "user")
	apps, _, err := db.ListAppRecords("mail", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DefaultOrg().SetAppAssignment(apps[0].ID, "users", long.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE users SET username=? WHERE id=?`, strings.Repeat("x", store.MaxRecoveryPersonBytes), long.ID); err != nil {
		t.Fatal(err)
	}
	if res := adminRequest(t, srv, "POST", evidence, cookie, recoveryPartBody(1, 1, 1, long.ID)); res.Code != 413 || !strings.Contains(res.Body.String(), `"recovery_person_too_large"`) || !strings.Contains(res.Body.String(), long.ID) || strings.Contains(res.Body.String(), "xxx") {
		t.Fatalf("too large: %d %.300s", res.Code, res.Body.String())
	}
	if _, err := raw.Exec(`UPDATE paired_systems SET hmac_secret_encrypted='broken' WHERE id=?`, sys.ID); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{evidence: ok, release: statement} {
		if res := adminRequest(t, srv, "POST", path, cookie, body); res.Code != 409 || res.Header().Get(syncauth.HeaderSignature) != "" {
			t.Fatalf("%s without its secret: %d %s", path, res.Code, res.Body.String())
		}
	}
}

// Hosted, the evidence says whose org somebody is in. KyPost may not know: it had no record of
// them when its backup was made.
func TestHostedRecoveryPartNamesTheOrg(t *testing.T) {
	t.Parallel()
	srv, db, engine, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	sys, _, err := engine.CreateSystem(&sync.CreateSystemRequest{Name: "mail", SystemType: "kypost", CallbackURL: "https://mail.example.test/api/sync/events"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	staffOrg, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, newOrgUser(t, db, staffOrg, "admin"), time.Now().UTC().Add(time.Hour))
	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	user := newOrgUser(t, db, org, "user")
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision) VALUES(?,?,?,'user',FALSE,1)`, org.String(), sys.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	res := adminRequest(t, srv, "POST", "/api/admin/systems/"+sys.ID+"/recovery-evidence", cookie, recoveryPartBody(1, 1, 1, user.ID))
	if res.Code != 200 || !strings.Contains(res.Body.String(), `"org_id":"`+org.String()+`"`) {
		t.Fatalf("%d %s", res.Code, res.Body.String())
	}
}

// Hosted, KyPost is connected as a suite webhook and linked to its client. This connects it with
// the requests the hosted setup sends, and recovers over the same routes as the native type.
func TestRecoveryOfASuiteWebhook(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.Tenancy = "multi" })
	defer cleanup()
	staffOrg, err := store.CreateOrgForTest(db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, newOrgUser(t, db, staffOrg, "admin"), time.Now().UTC().Add(time.Hour))
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	record := func(column, id string) (app string, revision int) {
		t.Helper()
		if err := raw.QueryRow(`SELECT id,revision FROM app_registry WHERE `+column+`='`+id+`'`).Scan(&app, &revision); err != nil {
			t.Fatal(err)
		}
		return app, revision
	}
	connect := func(client, kind string, link bool) (id, secret string) {
		t.Helper()
		res := adminRequest(t, srv, "POST", "/api/admin/systems", cookie, `{"name":"`+client+`","systemType":"`+kind+`","callbackUrl":"https://`+client+`.example.test/api/sync/webhook"}`)
		var made struct {
			BearerToken string
			System      struct{ ID string }
		}
		if err := json.Unmarshal(res.Body.Bytes(), &made); err != nil || made.System.ID == "" || made.BearerToken == "" {
			t.Fatalf("connector: %d %s", res.Code, res.Body.String())
		}
		if link {
			res = adminRequest(t, srv, "POST", "/api/admin/clients", cookie, `{"clientId":"`+client+`","clientName":"`+client+`","clientType":"confidential","redirectUris":["https://`+client+`.example.test/cb"],"allowedScopes":["openid","profile","email"]}`)
			if res.Code/100 != 2 {
				t.Fatalf("client: %d %s", res.Code, res.Body.String())
			}
			source, sourceRevision := record("system_id", made.System.ID)
			target, targetRevision := record("client_id", client)
			res = adminRequest(t, srv, "POST", "/api/admin/app-registry/"+target+"/link", cookie, fmt.Sprintf(`{"sourceId":%q,"targetRevision":%d,"sourceRevision":%d}`, source, targetRevision, sourceRevision))
			if res.Code != 200 {
				t.Fatalf("link: %d %s", res.Code, res.Body.String())
			}
		}
		return made.System.ID, made.BearerToken
	}
	mail, secret := connect("kypost", "suite_webhook", true)
	drive, _ := connect("kydrive", "suite_webhook", true)
	unlinked, _ := connect("other", "suite_webhook", false)

	org, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	user := newOrgUser(t, db, org, "user")
	exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision) VALUES(?,?,?,'user',FALSE,1)`, org.String(), mail, user.ID)
	nonce := strings.Repeat("a", 64)
	routes := []struct{ route, body, kind, id, says string }{
		{"recovery-evidence", `{"nonce":"` + nonce + `","subjects":["` + user.ID + `"]}`, "recovery.evidence", nonce, `"version":1,`},
		{"recovery-evidence", recoveryPartBody(1, 1, 1, user.ID), "recovery.evidence.part", nonce + ".1", `"org_id":"` + org.String() + `"`},
		{"resync", `{"nonce":"` + nonce + `"}`, "", "", ""},
		{"recovery-release", `{"version":2,"nonce":"` + nonce + `"}`, "recovery.release", nonce + ".release", `"resyncQueued":true`},
	}
	for _, c := range routes {
		res := adminRequest(t, srv, "POST", "/api/admin/systems/"+mail+"/"+c.route, cookie, c.body)
		if res.Code != 200 || !strings.Contains(res.Body.String(), c.says) {
			t.Fatalf("%s: %d %s", c.route, res.Code, res.Body.String())
		}
		if c.kind == "" {
			continue
		}
		h := syncauth.Headers{Signature: res.Header().Get(syncauth.HeaderSignature), Timestamp: res.Header().Get(syncauth.HeaderTimestamp), EventType: res.Header().Get(syncauth.HeaderEventType), EventID: res.Header().Get(syncauth.HeaderEventID)}
		if ev, err := syncauth.Verify([]byte(secret), h, res.Body.Bytes(), syncauth.Options{}); err != nil || ev.Type != c.kind || ev.ID != c.id {
			t.Fatalf("%s: signature %+v %v", c.kind, ev, err)
		}
	}
	for _, c := range []struct {
		name, id, change string
		failing          bool // version 1 alone refuses a failing connector
	}{
		{"linked to another app", drive, ``, false},
		{"linked to none", unlinked, ``, false},
		{"held", mail, `provisioning_hold=TRUE`, false},
		{"disabled", mail, `status='disabled'`, false},
		{"another type", mail, `system_type='scim'`, false},
		{"failing", mail, `status='failing'`, true},
	} {
		if c.change != "" {
			exec(`UPDATE paired_systems SET `+c.change+` WHERE id=?`, c.id)
		}
		for i, r := range routes {
			want := http.StatusConflict
			if c.failing && i > 0 {
				want = 200
			}
			res := adminRequest(t, srv, "POST", "/api/admin/systems/"+c.id+"/"+r.route, cookie, r.body)
			if signed := res.Header().Get(syncauth.HeaderSignature) != ""; res.Code != want || signed != (want == 200 && r.kind != "") {
				t.Errorf("%s, %s: %d, want %d, %.200s", c.name, r.route, res.Code, want, res.Body.String())
			}
		}
		exec(`UPDATE paired_systems SET provisioning_hold=FALSE,status='active',system_type='suite_webhook' WHERE id=?`, c.id)
	}
}
