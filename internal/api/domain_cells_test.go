package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The domain → cell table (owner, 18 Dec): verified domains of active orgs KyPost serves,
// each with its org's home cell, read live, so an org move changes it with no DNS change.
func TestDomainCells(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	ctx := context.Background()
	if err := db.SetSetting(store.CustomDomainsSetting, "true"); err != nil {
		t.Fatal(err)
	}
	cells := map[string]string{"local": "https://mail.example.test", "us-east-2": "https://mail.example.test", "eu-west-1": "https://mail.example.test"}
	if err := db.SetClientRegionOrigins("kypost", cells, regionAudit()); err != nil {
		t.Fatal(err)
	}
	records := map[string][]string{}
	lookup := func(_ context.Context, name string) ([]string, dnscheck.Result) {
		if v, ok := records[name]; ok {
			return v, dnscheck.Found
		}
		return nil, dnscheck.Absent
	}
	holders := map[store.OrgID]*store.User{}
	add := func(org store.OrgID, domain string) *store.OrgDomain {
		h := holders[org]
		if h == nil {
			h = newOrgUser(t, db, org, "user")
			holders[org] = h
			if err := store.SetAccountHolderForTest(db, org, h.ID); err != nil {
				t.Fatal(err)
			}
			if err := store.SetOrgPlanForTest(db, org, "business"); err != nil {
				t.Fatal(err)
			}
		}
		d, err := db.AddOrgDomain(ctx, org.String(), h.ID, domain, nil)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	bind := func(org store.OrgID, domain string) *store.OrgDomain {
		d := add(org, domain)
		records[d.RecordName] = []string{d.RecordText}
		if got, _, err := db.VerifyOrgDomain(ctx, org.String(), holders[org].ID, d.ID, lookup, nil); err != nil || got.State != store.DomainVerified {
			t.Fatalf("bind %s: %+v %v", domain, got, err)
		}
		return d
	}
	inCell := func(region string) store.OrgID {
		org, err := store.CreateOrgInRegionForTest(db, "customer", region)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.EnableOrgAppForTest(db, org, suiteAppRecord(t, db, "kypost"), `{}`); err != nil {
			t.Fatal(err)
		}
		return org
	}
	orgC, orgD, orgFar := inCell("us-east-2"), inCell("eu-west-1"), inCell("far-1")

	bind(orgA, "a-no-post.com") // org a has no KyPost
	bind(orgB, "b-post.com")    // local
	bind(orgC, "C-Mail.com")    // us-east-2, stored lowercase
	dMoved := bind(orgD, "d-mail.com")
	bind(orgFar, "far-away.com") // a cell not registered for KyPost
	add(orgC, "c-pending.com")   // never proved
	gone := bind(orgC, "c-gone.com")
	if err := db.RemoveOrgDomain(ctx, orgC.String(), holders[orgC].ID, gone.ID, nil); err != nil {
		t.Fatal(err)
	}
	lapsed := bind(orgD, "d-lapsed.com")
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE org_domains SET state='lapsed',lapsed_at=1 WHERE id=?`, lapsed.ID); err != nil {
		t.Fatal(err)
	}

	call := func(path, user, pass, etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}
	const path = "/api/suite/v1/domain-cells"
	for _, c := range []struct{ user, pass string }{{"", ""}, {"kypost", "wrong"}} {
		if rr := call(path, c.user, c.pass, ""); rr.Code != http.StatusUnauthorized || strings.Contains(rr.Body.String(), "mail.com") {
			t.Fatalf("credentials %q: %d %s", c.user, rr.Code, rr.Body)
		}
	}
	if rr := call(path, "kycalendar", "cal-secret", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("kycalendar read the table: %d", rr.Code)
	}
	if rr := call(path+"?cell=Bad_Cell", "kypost", "post-secret", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad cell: %d", rr.Code)
	}

	read := func(path string) (string, string) {
		t.Helper()
		rr := call(path, "kypost", "post-secret", "")
		if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("ETag") == "" {
			t.Fatalf("%s: %d %v %s", path, rr.Code, rr.Header(), rr.Body)
		}
		return strings.TrimSpace(rr.Body.String()), rr.Header().Get("ETag")
	}
	all, tag := read(path)
	want := `{"domains":[{"domain":"b-post.com","cell":"local"},{"domain":"c-mail.com","cell":"us-east-2"},{"domain":"d-mail.com","cell":"eu-west-1"}]}`
	if all != want {
		t.Fatalf("all cells:\n got %s\nwant %s", all, want)
	}
	if one, _ := read(path + "?cell=us-east-2"); one != `{"cell":"us-east-2","domains":["c-mail.com"]}` {
		t.Fatalf("per cell: %s", one)
	}
	if none, _ := read(path + "?cell=far-1"); none != `{"cell":"far-1","domains":[]}` {
		t.Fatalf("unregistered cell: %s", none)
	}

	// Only lowercase domains and cell slugs: no org, holder, token or state.
	var rows struct {
		Domains []map[string]string `json:"domains"`
	}
	if err := json.Unmarshal([]byte(all), &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows.Domains {
		if len(r) != 2 || r["domain"] != strings.ToLower(r["domain"]) || !store.ValidHomeRegion(r["cell"]) {
			t.Fatalf("row %v", r)
		}
	}
	for _, secret := range []string{orgA.String(), orgB.String(), orgC.String(), orgD.String(), holders[orgC].Email, holders[orgC].ID, dMoved.ID, dMoved.RecordText, "verified"} {
		if strings.Contains(all, secret) {
			t.Fatalf("response carries %q: %s", secret, all)
		}
	}

	if rr := call(path, "kypost", "post-secret", tag); rr.Code != http.StatusNotModified || rr.Body.Len() != 0 {
		t.Fatalf("unchanged table: %d %s", rr.Code, rr.Body)
	}

	// An org move (the later audited move flow; home_region is immutable until then):
	// only the table changes. The customer's record is untouched.
	before := slices.Clone(records[dMoved.RecordName])
	if _, err := raw.Exec(`DROP TRIGGER IF EXISTS orgs_home_region_immutable ON orgs`); err != nil {
		if _, err := raw.Exec(`DROP TRIGGER orgs_home_region_immutable`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`UPDATE orgs SET home_region='us-east-2' WHERE id=?`, orgD.String()); err != nil {
		t.Fatal(err)
	}
	if rr := call(path, "kypost", "post-secret", tag); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `{"domain":"d-mail.com","cell":"us-east-2"}`) {
		t.Fatalf("after the move: %d %s", rr.Code, rr.Body)
	}
	if one, _ := read(path + "?cell=us-east-2"); one != `{"cell":"us-east-2","domains":["c-mail.com","d-mail.com"]}` {
		t.Fatalf("per cell after the move: %s", one)
	}
	if one, _ := read(path + "?cell=eu-west-1"); one != `{"cell":"eu-west-1","domains":[]}` {
		t.Fatalf("old cell after the move: %s", one)
	}
	if !slices.Equal(records[dMoved.RecordName], before) || !strings.HasPrefix(dMoved.RecordName, "_kcdx.") {
		t.Fatalf("DNS changed: %v", records[dMoved.RecordName])
	}

	// An org whose KyPost is switched off leaves both views.
	if _, err := raw.Exec(`UPDATE org_apps SET enabled=FALSE WHERE org_id=?`, orgC.String()); err != nil {
		t.Fatal(err)
	}
	if all, _ := read(path); strings.Contains(all, "c-mail.com") || !strings.Contains(all, "d-mail.com") {
		t.Fatalf("KyPost disabled, still listed: %s", all)
	}
	if one, _ := read(path + "?cell=us-east-2"); one != `{"cell":"us-east-2","domains":["d-mail.com"]}` {
		t.Fatalf("KyPost disabled, per cell: %s", one)
	}

	// A suspended org's domains leave the table.
	if _, err := raw.Exec(`UPDATE orgs SET status='suspended' WHERE id=?`, orgB.String()); err != nil {
		t.Fatal(err)
	}
	if all, _ := read(path); strings.Contains(all, "b-post.com") {
		t.Fatalf("suspended org listed: %s", all)
	}
}
