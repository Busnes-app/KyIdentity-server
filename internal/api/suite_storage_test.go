package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func suiteStoragePost(t *testing.T, srv *Server, user, pass, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/suite/storage", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	return rr.Code, strings.TrimSpace(rr.Body.String())
}

// POST /api/suite/storage: the caller's app reports per org and gets its grant; another
// app's org reads as unknown; one bad entry refuses the whole request.
func TestSuiteStorage(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	gib := int64(1) << 30
	for _, org := range []store.OrgID{orgA, orgB} {
		if err := db.Platform().SetOrgLimits(org, store.OrgLimits{MaxSeats: 1, StorageBytes: 20 * gib}, false, &store.AuditEvent{}); err != nil {
			t.Fatal(err)
		}
	}
	code, body := suiteStoragePost(t, srv, "kypost", "post-secret", fmt.Sprintf(`{"reports":[{"org_id":%q,"used_bytes":%d,"seq":1,"want_bytes":%d},{"org_id":%q,"used_bytes":1,"seq":1,"want_bytes":0}]}`, orgB, gib, gib, orgA))
	want := fmt.Sprintf(`{"results":[{"org_id":%q,"result":"ok","seq":1,"ceiling_bytes":%d,"ttl_seconds":900,"pool_bytes":%d,"org_used_bytes":%d,"over_since":null},{"org_id":%q,"result":"unknown_org"}]}`, orgB, 2*gib, 20*gib, gib, orgA)
	if code != http.StatusOK || body != want {
		t.Fatalf("report: %d %s\nwant %s", code, body, want)
	}
	// Noted for staff after the answer: what the directory doesn't have, not another app's org.
	// With too many notes waiting already the report is answered all the same, and the next one
	// leaves the note.
	lost := uuid.NewString()
	report := fmt.Sprintf(`{"reports":[{"org_id":%q,"used_bytes":3,"seq":1,"want_bytes":0},{"org_id":%q,"used_bytes":1,"seq":2,"want_bytes":0}]}`, lost, orgA)
	for range cap(srv.notes) {
		srv.notes <- struct{}{}
	}
	if code, _ := suiteStoragePost(t, srv, "kypost", "post-secret", report); code != http.StatusOK {
		t.Fatal(code)
	}
	srv.WaitResets(t.Context())
	if holds, err := db.Platform().RestoreHolds(); err != nil || holds.Unknown != 0 {
		t.Fatalf("noted beyond the places: %+v %v", holds, err)
	}
	for range cap(srv.notes) {
		<-srv.notes
	}
	if code, body := suiteStoragePost(t, srv, "kypost", "post-secret", report); code != http.StatusOK || strings.Count(body, `"result":"unknown_org"`) != 2 {
		t.Fatalf("unknown: %d %s", code, body)
	}
	if !srv.WaitResets(t.Context()) {
		t.Fatal("the note never ended")
	}
	if holds, err := db.Platform().RestoreHolds(); err != nil || holds.Unknown != 1 || holds.UnknownOrgs[0].ID != lost || holds.UnknownOrgs[0].UsedBytes != 3 {
		t.Fatalf("noted: %+v %v", holds, err)
	}
	// The listing carries the pool on the poll apps already make.
	if code, body := suiteBody(t, srv, "/api/suite/orgs", ""); code != http.StatusOK || !strings.Contains(body, fmt.Sprintf(`"storage":{"pool_bytes":%d,"over_since":null}`, 20*gib)) {
		t.Fatalf("orgs: %d %s", code, body)
	}
	entry := func(org string) string {
		return fmt.Sprintf(`{"org_id":%q,"used_bytes":0,"seq":1,"want_bytes":0}`, org)
	}
	many := make([]string, 501)
	for i := range many {
		many[i] = entry(uuid.NewString())
	}
	org := orgB.String()
	for name, b := range map[string]string{
		"empty":         `{"reports":[]}`,
		"no reports":    `{}`,
		"501 entries":   `{"reports":[` + strings.Join(many, ",") + `]}`,
		"repeated org":  `{"reports":[` + entry(org) + `,` + entry(org) + `]}`,
		"upper case id": `{"reports":[` + entry(strings.ToUpper(org)) + `]}`,
		"braced id":     `{"reports":[` + entry("{"+org+"}") + `]}`,
		"not a uuid":    `{"reports":[` + entry("org-1") + `]}`,
		"seq 0":         `{"reports":[{"org_id":"` + org + `","used_bytes":0,"seq":0,"want_bytes":0}]}`,
		"seq overflow":  `{"reports":[{"org_id":"` + org + `","used_bytes":0,"seq":9223372036854775808,"want_bytes":0}]}`,
		"negative used": `{"reports":[{"org_id":"` + org + `","used_bytes":-1,"seq":2,"want_bytes":0}]}`,
		"used > 2^53":   `{"reports":[{"org_id":"` + org + `","used_bytes":9007199254740993,"seq":2,"want_bytes":0}]}`,
		"want > 2^53":   `{"reports":[{"org_id":"` + org + `","used_bytes":0,"seq":2,"want_bytes":9007199254740993}]}`,
		"fractional":    `{"reports":[{"org_id":"` + org + `","used_bytes":1.5,"seq":2,"want_bytes":0}]}`,
		"app in body":   `{"reports":[{"org_id":"` + org + `","app_id":"kydrive","used_bytes":0,"seq":2,"want_bytes":0}]}`,
		"trailing":      `{"reports":[` + entry(org) + `]} {}`,
		"used missing":  `{"reports":[{"org_id":"` + org + `","seq":2,"want_bytes":0}]}`,
		"used null":     `{"reports":[{"org_id":"` + org + `","used_bytes":null,"seq":2,"want_bytes":0}]}`,
		"seq missing":   `{"reports":[{"org_id":"` + org + `","used_bytes":0,"want_bytes":0}]}`,
		"want null":     `{"reports":[{"org_id":"` + org + `","used_bytes":0,"seq":2,"want_bytes":null}]}`,
		"org missing":   `{"reports":[{"used_bytes":0,"seq":2,"want_bytes":0}]}`,
		"trailing junk": `{"reports":[` + entry(org) + `]}x`,
		"trailing ]":    `{"reports":[` + entry(org) + `]}]`,
		"trailing pad":  `{"reports":[` + entry(org) + `]}` + strings.Repeat(" ", 64<<10),
		"oversize":      `{"reports":[` + entry(org) + `],"pad":"` + strings.Repeat("x", 64<<10) + `"}`,
	} {
		if code, body := suiteStoragePost(t, srv, "kypost", "post-secret", b); code != http.StatusBadRequest || body != `{"error":"invalid_request"}` {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	// Nothing in a refused request was applied: seq 2 is still new.
	if code, body := suiteStoragePost(t, srv, "kypost", "post-secret", fmt.Sprintf(`{"reports":[{"org_id":%q,"used_bytes":%d,"seq":1,"want_bytes":%d}]}`, org, gib, gib)); code != http.StatusOK || !strings.Contains(body, fmt.Sprintf(`"result":"ok","seq":1,"ceiling_bytes":%d,`, 2*gib)) {
		t.Fatalf("stored usage changed by a refused request: %d %s", code, body)
	}
	// A release lowers the ceiling at once; the answer says the 2 GiB ceiling before it is
	// still reserved for this app until that grant has expired.
	if code, body := suiteStoragePost(t, srv, "kypost", "post-secret", fmt.Sprintf(`{"reports":[{"org_id":%q,"used_bytes":0,"seq":2,"want_bytes":0}]}`, org)); code != http.StatusOK ||
		!strings.Contains(body, `"result":"ok","seq":2,"ceiling_bytes":0,`) || !strings.HasSuffix(body, fmt.Sprintf(`"over_since":null,"shrunk":true,"previous_ceiling_bytes":%d}]}`, 2*gib)) {
		t.Fatalf("after refusals: %d %s", code, body)
	}
	if code, _ := suiteStoragePost(t, srv, "kypost", "wrong", `{"reports":[`+entry(org)+`]}`); code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d", code)
	}
	if code, _ := suiteStoragePost(t, srv, "", "", `{"reports":[`+entry(org)+`]}`); code != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", code)
	}
	var out struct {
		Results []json.RawMessage `json:"results"`
	}
	_, body = suiteStoragePost(t, srv, "kycalendar", "cal-secret", `{"reports":[`+entry(org)+`]}`)
	if json.Unmarshal([]byte(body), &out) != nil || len(out.Results) != 1 || !strings.Contains(string(out.Results[0]), `"result":"ok"`) {
		t.Fatalf("a second app keeps its own sequence: %s", body)
	}
}

func suiteStorageGet(t *testing.T, srv *Server, user, pass, query string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/suite/storage"+query, nil)
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)
	return rr.Code, strings.TrimSpace(rr.Body.String())
}

// GET /api/suite/storage?sub=: the pool of the sub's own org, computed per seat, and the
// bytes every app reports for it. The org comes from the user row; a sub the caller may
// not serve, or whose org the caller is not told about, reads as not found.
func TestSuiteStorageRead(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	gib := int64(1) << 30
	// orgA is a Business-style pool, 30 GiB per seat; orgB a flat 20 GiB.
	for org, l := range map[store.OrgID]store.OrgLimits{
		orgA: {MaxSeats: 3, StoragePerSeatBytes: 30 * gib},
		orgB: {MaxSeats: 2, StorageBytes: 20 * gib},
	} {
		if err := db.Platform().SetOrgLimits(org, l, false, &store.AuditEvent{}); err != nil {
			t.Fatal(err)
		}
	}
	meA, _, _ := suiteOrgFixture(t, db, db.Org(orgA), "a")
	meB, _, _ := suiteOrgFixture(t, db, db.Org(orgB), "b")
	gone := &store.User{ID: "b-gone", Username: "b-gone", Email: "b-gone@example.test", PasswordHash: "x", Role: "user", Status: "disabled"}
	if err := db.Org(orgB).CreateUser(gone); err != nil {
		t.Fatal(err)
	}
	for _, rep := range []struct {
		client, secret string
		org            store.OrgID
		used           int64
	}{{"kycalendar", "cal-secret", orgA, gib}, {"kycalendar", "cal-secret", orgB, 2 * gib}, {"kypost", "post-secret", orgB, 3 * gib}} {
		if code, body := suiteStoragePost(t, srv, rep.client, rep.secret, fmt.Sprintf(`{"reports":[{"org_id":%q,"used_bytes":%d,"seq":1,"want_bytes":0}]}`, rep.org, rep.used)); code != http.StatusOK {
			t.Fatalf("report: %d %s", code, body)
		}
	}
	notFound := `{"error":"not_found"}`
	for _, c := range []struct {
		name, client, secret, query string
		code                        int
		want                        string
	}{
		{"per-seat pool", "kycalendar", "cal-secret", "?sub=" + meA.ID, 200, fmt.Sprintf(`{"pool_bytes":%d,"used_bytes":%d}`, 90*gib, gib)},
		{"every app's usage", "kycalendar", "cal-secret", "?sub=" + meB.ID, 200, fmt.Sprintf(`{"pool_bytes":%d,"used_bytes":%d}`, 20*gib, 5*gib)},
		{"second app", "kypost", "post-secret", "?sub=" + meB.ID, 200, fmt.Sprintf(`{"pool_bytes":%d,"used_bytes":%d}`, 20*gib, 5*gib)},
		{"org the caller is not told about", "kypost", "post-secret", "?sub=" + meA.ID, 404, notFound},
		{"disabled sub", "kycalendar", "cal-secret", "?sub=" + gone.ID, 404, notFound},
		{"unknown sub", "kycalendar", "cal-secret", "?sub=nobody", 404, notFound},
		{"org id as sub", "kycalendar", "cal-secret", "?sub=" + orgB.String(), 404, notFound},
		{"no sub", "kycalendar", "cal-secret", "", 404, notFound},
		{"wrong secret", "kycalendar", "wrong", "?sub=" + meA.ID, 401, `{"error":"invalid_client"}`},
		{"no credentials", "", "", "?sub=" + meA.ID, 401, `{"error":"invalid_client"}`},
	} {
		if code, body := suiteStorageGet(t, srv, c.client, c.secret, c.query); code != c.code || body != c.want {
			t.Errorf("%s: %d %s, want %d %s", c.name, code, body, c.code, c.want)
		}
	}
}

// A single-tenant install has no pool: 404, the same as an unknown route.
func TestSingleTenantHasNoSuiteStorage(t *testing.T) {
	t.Parallel()
	srv, db, cleanup := suiteFixture(t)
	defer cleanup()
	code, body := suiteStoragePost(t, srv, "kycalendar", "cal-secret", `{"reports":[{"org_id":"`+store.DefaultOrgID+`","used_bytes":0,"seq":1,"want_bytes":0}]}`)
	if code != http.StatusNotFound || body != `{"error":"not_found"}` {
		t.Fatalf("storage: %d %s", code, body)
	}
	me := &store.User{ID: "st-me", Username: "st-me", Email: "st-me@example.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(me); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, "kycalendar")
	if code, body := suiteStorageGet(t, srv, "kycalendar", "cal-secret", "?sub="+me.ID); code != http.StatusNotFound || body != `{"error":"not_found"}` {
		t.Fatalf("storage read: %d %s", code, body)
	}
}
