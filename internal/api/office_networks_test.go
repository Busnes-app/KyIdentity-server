package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/officedeny"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// officeHTTP is a multi-tenant server with a Business customer org (an account holder with
// a second factor and two members), a second customer org, two D14-eligible staff
// administrators and one who is not, and a fresh deny list.
type officeHTTP struct {
	srv                  *Server
	db                   *store.Store
	customer, other      store.OrgID
	staff                store.OrgID
	holder               *store.User
	members              []*store.User
	outsider             *store.User
	staffA, staffB, nova string // session cookies
	holderCookie         string
	memberCookie         string
}

// officeTestSources gives every deny source one prefix, so the list is complete and fresh.
var officeTestSources = map[string]string{
	"aws": "52.95.110.0/24", "google_cloud": "34.1.0.0/24", "azure": "20.33.0.0/24", "oracle": "129.146.0.0/24",
	"digitalocean": "64.225.0.0/24", "linode": "45.33.0.0/24", "hetzner": "88.198.0.0/24", "ovh": "51.68.0.0/24",
	"scaleway": "51.15.0.0/24", "cloudflare": "104.28.0.0/24", "icloud_private_relay": "172.224.0.0/24", "tor_exits": "185.220.101.0/24",
}

func newOfficeHTTP(t *testing.T, opts ...func(*config.Config)) *officeHTTP {
	t.Helper()
	srv, db, customer, staff := staffCredentialOrgsWithMail(t, "", append([]func(*config.Config){func(c *config.Config) { c.OrgOfficeNetworks = true }}, opts...)...)
	f := &officeHTTP{srv: srv, db: db, customer: customer, staff: staff}
	exp := time.Now().Add(time.Hour)
	f.holder = officeFactorUser(t, db, customer)
	if err := store.SetAccountHolderForTest(db, customer, f.holder.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgPlanForTest(db, customer, "business"); err != nil {
		t.Fatal(err)
	}
	f.members = []*store.User{officeFactorUser(t, db, customer), officeFactorUser(t, db, customer)}
	other, err := store.CreateOrgForTest(db, "customer")
	if err != nil {
		t.Fatal(err)
	}
	f.other = other
	f.outsider = officeFactorUser(t, db, other)
	f.staffA = newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	f.staffB = newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	f.nova = newSession(t, db, newOrgUser(t, db, staff, "admin"), exp)
	f.holderCookie = newSession(t, db, f.holder, exp)
	f.memberCookie = newSession(t, db, f.members[0], exp)
	f.freshDenyList(t, time.Now().UTC())
	return f
}

func officeFactorUser(t *testing.T, db *store.Store, org store.OrgID) *store.User {
	t.Helper()
	u := newOrgUser(t, db, org, "user")
	if err := db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: u.ID, MethodType: "totp", EncryptedSecret: "x", IsPrimary: true}, nil); err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *officeHTTP) freshDenyList(t *testing.T, at time.Time) {
	t.Helper()
	for _, src := range officedeny.Sources {
		p := []netip.Prefix{netip.MustParsePrefix(officeTestSources[src.Name])}
		if err := f.db.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: src.Name, Prefixes: p, Digest: officedeny.Digest(p) + at.String()}, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.srv.office.reloadDeny(); err != nil {
		t.Fatal(err)
	}
}

// staff is a staff call with the customer org selected.
func (f *officeHTTP) staffCall(t *testing.T, method, path, cookie, body string) *httptest.ResponseRecorder {
	t.Helper()
	return staffCall(t, f.srv, method, path, cookie, f.customer.String(), body)
}

// holderCall is a user-route call from remote, with a step-up grant proving factor ("-" for
// none at all).
func (f *officeHTTP) holderCall(t *testing.T, method, path, cookie, remote, factor, body string) *httptest.ResponseRecorder {
	t.Helper()
	csrf := f.srv.middleware.IssueCSRFToken(cookie)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	if factor != "-" {
		req.Header.Set(StepUpHeader, mintFactorStepUp(t, f.srv, cookie, method+" "+path, factor))
	}
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	rr := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(rr, req)
	return rr
}

// signIn creates a session for u from remote after a proof of factor ("" is the password
// alone), through the same code a real sign-in ends in.
func (f *officeHTTP) signIn(t *testing.T, u *store.User, remote, factor string) {
	t.Helper()
	fresh, err := f.db.PrincipalByID(u.ID)
	if err != nil || fresh == nil {
		t.Fatalf("user: %v", err)
	}
	h := NewAuthHandler(f.db, f.srv.mfaEngine, f.srv.audit, f.srv.middleware, false)
	h.multiTenant, h.office = true, f.srv.office
	now := time.Now().UTC()
	ev := store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now}
	if factor != "" {
		ev.FactorAuthenticatedAt, ev.FactorMethod = &now, factor
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/mfa/verify", nil)
	req.RemoteAddr = remote
	rr := httptest.NewRecorder()
	h.respondWithSession(rr, req, fresh, ev, "", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", rr.Code, rr.Body.String())
	}
}

func (f *officeHTTP) network(t *testing.T, id string) *store.OfficeNetwork {
	t.Helper()
	n, err := f.db.Org(f.customer).OfficeNetwork(id)
	if err != nil {
		t.Fatalf("network %s: %v", id, err)
	}
	return n
}

func (f *officeHTTP) request(t *testing.T, prefix string) string {
	t.Helper()
	rr := f.staffCall(t, http.MethodPost, "/api/admin/office-networks", f.staffA, `{"prefix":"`+prefix+`","label":"HQ","supportRef":"TICKET-7"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("request %s: %d %s", prefix, rr.Code, rr.Body.String())
	}
	var out struct {
		Network store.OfficeNetwork `json:"network"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || out.Network.ID == "" {
		t.Fatalf("request body: %s", rr.Body.String())
	}
	return out.Network.ID
}

func (f *officeHTTP) raw(t *testing.T, query string, args ...any) {
	t.Helper()
	db, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

const (
	officeInside  = "81.2.69.10:40000"
	officeOutside = "81.2.70.10:40000"
)

// The interim path end to end (spec §2.5): staff enter a range, a second staff
// administrator approves it, the holder confirms it from inside with a real second factor,
// members' sign-ins from inside add evidence, and the range verifies.
func TestOfficeInterimPathOverHTTP(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	if n := f.network(t, id); n.State != store.OfficePending || n.Origin != store.OfficeOriginStaffInterim {
		t.Fatalf("requested = %+v", n)
	}
	if ev := staffAudit(t, f.db, f.customer, "staff.office_network_requested"); len(ev) != 1 || ev[0].Outcome != "success" {
		t.Fatalf("request audit: %+v", ev)
	}

	// The same administrator cannot approve; a different one can.
	if rr := f.staffCall(t, http.MethodPost, "/api/admin/office-networks/"+id+"/approve", f.staffA, ""); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "second_approver_required") {
		t.Fatalf("self-approval: %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.staffCall(t, http.MethodPost, "/api/admin/office-networks/"+id+"/approve", f.staffB, ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"verified":false`) {
		t.Fatalf("approval: %d %s", rr.Code, rr.Body.String())
	}

	// The holder sees the range but no staff identity; a member does not see the route.
	rr := f.holderCall(t, http.MethodGet, "/api/user/office-networks", f.holderCookie, officeOutside, "-", "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), id) || strings.Contains(rr.Body.String(), "staffActor") || strings.Contains(rr.Body.String(), "requestedBy") {
		t.Fatalf("holder list: %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.holderCall(t, http.MethodGet, "/api/user/office-networks", f.memberCookie, officeOutside, "-", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("member list: %d", rr.Code)
	}

	confirm := "/api/user/office-networks/" + id + "/confirm"
	// Outside the range and an unknown range answer alike.
	outside := f.holderCall(t, http.MethodPost, confirm, f.holderCookie, officeOutside, "totp", `{"attest":true}`)
	missing := f.holderCall(t, http.MethodPost, "/api/user/office-networks/"+uuid.NewString()+"/confirm", f.holderCookie, officeInside, "totp", `{"attest":true}`)
	if outside.Code != http.StatusConflict || missing.Code != outside.Code || missing.Body.String() != outside.Body.String() || !strings.Contains(outside.Body.String(), "not_inside_network") {
		t.Fatalf("outside %d %s / missing %d %s", outside.Code, outside.Body.String(), missing.Code, missing.Body.String())
	}
	// A member, even inside, is answered the same.
	if rr := f.holderCall(t, http.MethodPost, confirm, f.memberCookie, officeInside, "totp", `{"attest":true}`); rr.Code != http.StatusConflict || rr.Body.String() != outside.Body.String() {
		t.Fatalf("member confirm: %d %s", rr.Code, rr.Body.String())
	}
	// A password-only grant, no grant at all, and no attestation are refused.
	if rr := f.holderCall(t, http.MethodPost, confirm, f.holderCookie, officeInside, "", `{"attest":true}`); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("password-only grant: %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.holderCall(t, http.MethodPost, confirm, f.holderCookie, officeInside, "-", `{"attest":true}`); rr.Code != http.StatusForbidden {
		t.Fatalf("no grant: %d", rr.Code)
	}
	if rr := f.holderCall(t, http.MethodPost, confirm, f.holderCookie, officeInside, "totp", `{"attest":false}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("no attestation: %d %s", rr.Code, rr.Body.String())
	}
	rr = f.holderCall(t, http.MethodPost, confirm, f.holderCookie, officeInside, "totp", `{"attest":true}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"verified":false`) {
		t.Fatalf("confirm: %d %s", rr.Code, rr.Body.String())
	}
	if n := f.network(t, id); n.Evidence.Members != 1 || n.ConfirmedAt == nil {
		t.Fatalf("after confirm = %+v", n)
	}
	if denied := staffAudit(t, f.db, f.customer, "org.office_network_holder_confirmed"); len(denied) < 2 {
		t.Fatalf("confirm audits: %+v", denied)
	}

	// Sign-ins: password alone, outside, and another org's user add nothing.
	f.signIn(t, f.members[0], officeInside, "")
	f.signIn(t, f.members[0], officeOutside, "totp")
	f.signIn(t, f.outsider, officeInside, "totp")
	if n := f.network(t, id); n.Evidence.Members != 1 {
		t.Fatalf("evidence from a non-qualifying sign-in: %+v", n.Evidence)
	}
	// Yesterday's sign-in of the holder, then both members today: three members on two days.
	f.raw(t, `INSERT INTO org_office_network_evidence(network_id,user_id,day) VALUES(?,?,?)`, id, f.holder.ID, time.Now().UTC().Add(-24*time.Hour).Format(time.DateOnly))
	f.signIn(t, f.members[0], officeInside, "totp")
	if n := f.network(t, id); n.State != store.OfficePending || n.Evidence.Members != 2 {
		t.Fatalf("after one member = %+v", n)
	}
	f.signIn(t, f.members[1], officeInside, "webauthn")
	n := f.network(t, id)
	if n.State != store.OfficeVerified {
		t.Fatalf("not verified after complete evidence: %+v", n)
	}
	if v := staffAudit(t, f.db, f.customer, "system.office_network_verified"); len(v) != 1 {
		t.Fatalf("verified audit: %+v", v)
	}
	if a := staffAudit(t, f.db, f.customer, "system.office_network_activated"); len(a) != 1 {
		t.Fatalf("activated audit: %+v", a)
	}
	if got := f.srv.office.lookup(netip.MustParseAddr("81.2.69.200")); len(got) != 1 || got[0].State != store.OfficeVerified {
		t.Fatalf("index after verify: %+v", got)
	}

	// A verified range records last_seen_on at most once a day per replica.
	old := time.Now().UTC().Add(-5 * 24 * time.Hour).Format(time.DateOnly)
	f.raw(t, `UPDATE org_office_networks SET last_seen_on=? WHERE id=?`, old, id)
	f.signIn(t, f.members[0], officeInside, "totp")
	if got := f.network(t, id).LastSeenOn; got != time.Now().UTC().Format(time.DateOnly) {
		t.Fatalf("last_seen_on = %q", got)
	}
	f.raw(t, `UPDATE org_office_networks SET last_seen_on=? WHERE id=?`, old, id)
	f.signIn(t, f.members[1], officeInside, "totp")
	if got := f.network(t, id).LastSeenOn; got != old {
		t.Fatalf("a second sign-in the same day wrote last_seen_on again: %q", got)
	}

	// Hosted privacy rule: neither client address reached any table.
	f.assertNoValue(t, "81.2.69.10", "81.2.70.10")
}

// assertNoValue scans every text value of every table for the given strings (SQLite).
func (f *officeHTTP) assertNoValue(t *testing.T, values ...string) {
	t.Helper()
	if store.OnPostgresTest() {
		return
	}
	db, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	for _, table := range tables {
		rs, err := db.Query(`SELECT * FROM "` + table + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rs.Columns()
		for rs.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rs.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				var text string
				switch x := v.(type) {
				case string:
					text = x
				case []byte:
					text = string(x)
				}
				for _, want := range values {
					if strings.Contains(text, want) {
						t.Errorf("%s.%s holds %q", table, cols[i], want)
					}
				}
			}
		}
		rs.Close()
	}
}

// Every refusal of a staff declaration is answered and audited, and creates nothing.
func TestOfficeDeclarationRefusalsOverHTTP(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t, func(c *config.Config) { c.OfficeEdgeCIDRs = "81.2.90.0/28" })
	post := func(cookie, body string) *httptest.ResponseRecorder {
		return f.staffCall(t, http.MethodPost, "/api/admin/office-networks", cookie, body)
	}
	for _, tc := range []struct {
		prefix, reason string
		status         int
	}{
		{"81.2.0.0/16", "too_broad", http.StatusBadRequest},
		{"2a01:4b00::/32", "too_broad", http.StatusBadRequest},
		{"2a01:4b00::/80", "too_narrow", http.StatusBadRequest},
		{"office", "invalid", http.StatusBadRequest},
		{"10.1.2.0/24", "not_public", http.StatusConflict},
		{"52.95.110.0/24", "cloud", http.StatusConflict},
		{"104.28.0.128/25", "cloud", http.StatusConflict},
		{"185.220.101.0/24", "relay", http.StatusConflict},
		{"81.2.90.0/24", "proxy", http.StatusConflict},
	} {
		rr := post(f.staffA, `{"prefix":"`+tc.prefix+`","label":"HQ","supportRef":"T-1"}`)
		if rr.Code != tc.status || !strings.Contains(rr.Body.String(), "range_refused") {
			t.Errorf("%s: %d %s", tc.prefix, rr.Code, rr.Body.String())
		}
	}
	denied := staffAudit(t, f.db, f.customer, "staff.office_network_requested")
	if len(denied) != 9 {
		t.Fatalf("refusal audits = %d", len(denied))
	}
	for _, e := range denied {
		if e.Outcome != "denied" || !strings.Contains(e.DetailsJSON, `"reason"`) || strings.Contains(e.DetailsJSON, "81.2.") {
			t.Fatalf("refusal audit %+v", e)
		}
	}
	if rr := post(f.staffA, `{"prefix":"81.2.69.0/24","label":"H\tQ","supportRef":"T-1"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("label with a tab: %d", rr.Code)
	}
	if rr := post(f.staffA, `{"prefix":"81.2.69.0/24","label":"HQ","supportRef":"no spaces"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad support ref: %d", rr.Code)
	}
	if rr := post(f.nova, `{"prefix":"81.2.69.0/24","label":"HQ","supportRef":"T-1"}`); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "requester_not_eligible") {
		t.Fatalf("ineligible requester: %d %s", rr.Code, rr.Body.String())
	}
	if rr := staffRequest(t, f.srv, http.MethodPost, "/api/admin/office-networks", f.staffA, f.customer.String(), `{"prefix":"81.2.69.0/24","label":"HQ","supportRef":"T-1"}`, false); rr.Code != http.StatusForbidden {
		t.Fatalf("no step-up: %d", rr.Code)
	}
	if rr := f.holderCall(t, http.MethodPost, "/api/admin/office-networks", f.holderCookie, officeInside, "-", `{"prefix":"81.2.69.0/24","label":"HQ","supportRef":"T-1"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("customer holder on the staff route: %d", rr.Code)
	}

	// Another org's range is unavailable, without naming it, and raises the contested alert.
	if err := store.SetAccountHolderForTest(f.db, f.other, f.outsider.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgPlanForTest(f.db, f.other, "business"); err != nil {
		t.Fatal(err)
	}
	if rr := staffCall(t, f.srv, http.MethodPost, "/api/admin/office-networks", f.staffA, f.other.String(), `{"prefix":"81.2.69.0/24","label":"Other","supportRef":"T-2"}`); rr.Code != http.StatusOK {
		t.Fatalf("other org: %d %s", rr.Code, rr.Body.String())
	}
	rr := post(f.staffA, `{"prefix":"81.2.69.128/25","label":"HQ","supportRef":"T-1"}`)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "unavailable") || strings.Contains(rr.Body.String(), f.other.String()) {
		t.Fatalf("contested: %d %s", rr.Code, rr.Body.String())
	}
	if err := f.db.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if n := officeAlerts(t, f, "office_network_contested"); n != 1 {
		t.Fatalf("contested alerts = %d", n)
	}
	if list, _ := f.db.Org(f.customer).ListOfficeNetworks(); len(list) != 0 {
		t.Fatalf("refusals created ranges: %+v", list)
	}

}

func officeAlerts(t *testing.T, f *officeHTTP, rule string) int {
	t.Helper()
	db, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE rule=? AND org_id IS NULL`, rule).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A stale list blocks declarations until a refresh succeeds (spec §1.3): the request starts
// one, waits briefly, and answers 503 deny_list_unavailable when it fails.
func TestOfficeStaleListBlocksDeclarations(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusBadGateway) }))
	defer feeds.Close()
	f.srv.office.fetcher.AllowHTTP = true
	f.srv.office.sources = officeFeedSources(feeds.URL)
	f.srv.office.refreshWait = 5 * time.Second
	f.freshDenyList(t, time.Now().UTC().Add(-25*time.Hour))
	rr := f.staffCall(t, http.MethodPost, "/api/admin/office-networks", f.staffA, `{"prefix":"81.2.69.0/24","label":"HQ","supportRef":"T-1"}`)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "deny_list_unavailable") || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("stale list: %d %s", rr.Code, rr.Body.String())
	}
	// The failed refresh kept every last good copy.
	if f.srv.office.deny.Load().set.Fresh(time.Now().UTC(), officeDenyFresh) {
		t.Fatal("a failed refresh made the list fresh")
	}
	if m, hit := f.srv.office.deny.Load().set.Overlap(netip.MustParsePrefix("52.95.110.0/24")); !hit || m.Source != "aws" {
		t.Fatal("a failed refresh dropped stored prefixes")
	}
}

// No deny data ships in the binary. Until every source's first fetch is stored, approval,
// unsuspension and the holder's confirmation are refused with 503 deny_list_unavailable and
// Retry-After, and each refusal is audited; once a fetch succeeds approval works; a later
// failed fetch keeps the stored copy, so the list stays complete.
func TestOfficeNoDenyListYetFailsClosed(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	parked := f.request(t, "81.2.71.0/24")
	base := "/api/admin/office-networks/"
	if rr := f.staffCall(t, http.MethodPost, base+parked+"/suspend", f.staffA, `{"reason":"TICKET-9"}`); rr.Code != http.StatusOK {
		t.Fatalf("suspend: %d %s", rr.Code, rr.Body.String())
	}
	var up atomic.Bool
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(officeTestSources[strings.TrimPrefix(r.URL.Path, "/")] + "\n"))
	}))
	defer feeds.Close()
	f.srv.office.fetcher.AllowHTTP = true
	f.srv.office.sources = officeFeedSources(feeds.URL)
	f.srv.office.refreshWait = 5 * time.Second
	// A first start: nothing stored yet.
	f.raw(t, `DELETE FROM office_denylist`)
	f.raw(t, `DELETE FROM office_denylist_sources`)
	if err := f.srv.office.reloadDeny(); err != nil {
		t.Fatal(err)
	}

	unavailable := func(what string, rr *httptest.ResponseRecorder) {
		t.Helper()
		if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "deny_list_unavailable") || rr.Header().Get("Retry-After") == "" {
			t.Fatalf("%s with no list: %d %q %s", what, rr.Code, rr.Header().Get("Retry-After"), rr.Body.String())
		}
	}
	unavailable("approve", f.staffCall(t, http.MethodPost, base+id+"/approve", f.staffB, ""))
	unavailable("unsuspend", f.staffCall(t, http.MethodPost, base+parked+"/unsuspend", f.staffA, ""))
	unavailable("confirm", f.holderCall(t, http.MethodPost, "/api/user/office-networks/"+id+"/confirm", f.holderCookie, officeInside, "totp", `{"attest":true}`))
	unavailable("declare", f.staffCall(t, http.MethodPost, "/api/admin/office-networks", f.staffA, `{"prefix":"81.2.72.0/24","label":"HQ","supportRef":"T-2"}`))
	for _, action := range []string{"staff.office_network_approved", "staff.office_network_unsuspended", "org.office_network_holder_confirmed", "staff.office_network_requested"} {
		var denied int
		for _, ev := range staffAudit(t, f.db, f.customer, action) {
			if ev.Outcome == "denied" && strings.Contains(ev.DetailsJSON, `"reason":"deny_list_unavailable"`) {
				denied++
			}
		}
		if denied != 1 {
			t.Fatalf("%s: %d deny_list_unavailable refusals audited, want 1", action, denied)
		}
	}
	if n := f.network(t, id); n.ConfirmedAt != nil || n.Evidence.Members != 0 {
		t.Fatalf("a refused confirmation changed the range: %+v", n)
	}
	if n := f.network(t, parked); n.State != store.OfficeSuspended {
		t.Fatalf("a refused unsuspension changed the range: %+v", n)
	}
	rr := f.staffCall(t, http.MethodGet, "/api/admin/office-networks", f.staffA, "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"complete":false`) {
		t.Fatalf("list with no deny list: %d %s", rr.Code, rr.Body.String())
	}

	// The first fetch succeeds: approval works.
	up.Store(true)
	if err := f.srv.office.refreshDeny(context.Background(), officeDenyRefreshAfter); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if rr := f.staffCall(t, http.MethodPost, base+id+"/approve", f.staffB, ""); rr.Code != http.StatusOK {
		t.Fatalf("approval after the first fetch: %d %s", rr.Code, rr.Body.String())
	}

	// A later fetch fails: every source keeps its stored copy, so the list stays complete
	// and the holder can still confirm.
	up.Store(false)
	f.freshDenyList(t, time.Now().UTC().Add(-21*time.Hour))
	if err := f.srv.office.refreshDeny(context.Background(), officeDenyRefreshAfter); err == nil {
		t.Fatal("a failed fetch reported success")
	}
	d := f.srv.office.deny.Load()
	if missing := d.set.Missing(); len(missing) != 0 {
		t.Fatalf("a failed fetch dropped sources: %v", missing)
	}
	if m, hit := d.set.Overlap(netip.MustParsePrefix("52.95.110.0/24")); !hit || m.Source != "aws" {
		t.Fatal("a failed fetch dropped stored prefixes")
	}
	if rr := f.holderCall(t, http.MethodPost, "/api/user/office-networks/"+id+"/confirm", f.holderCookie, officeInside, "totp", `{"attest":true}`); rr.Code != http.StatusOK {
		t.Fatalf("confirm on the stored copy: %d %s", rr.Code, rr.Body.String())
	}
}

// officeFeedSources is every deny source, renamed onto a test feed server.
func officeFeedSources(base string) []officedeny.Source {
	var out []officedeny.Source
	for _, src := range officedeny.Sources {
		out = append(out, officedeny.Source{Name: src.Name, Category: src.Category, Feeds: []officedeny.Feed{{URL: base + "/" + src.Name, Format: officedeny.FormatLines}}})
	}
	return out
}

// A replica waiting on another's refresh does not wait out the lease when that refresh
// fails: once the peer gives the lease back with the list still incomplete, this replica
// tries its own refresh at once and ends its single flight, and the next request, after the
// feeds are back, gets a complete list.
func TestOfficeDenyRefreshRetriesAfterAFailedPeer(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	var up atomic.Bool
	var hits atomic.Int64
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !up.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(officeTestSources[strings.TrimPrefix(r.URL.Path, "/")] + "\n"))
	}))
	defer feeds.Close()
	f.srv.office.fetcher.AllowHTTP = true
	f.srv.office.sources = officeFeedSources(feeds.URL)
	f.srv.office.refreshWait = 5 * time.Second
	f.raw(t, `DELETE FROM office_denylist`)
	f.raw(t, `DELETE FROM office_denylist_sources`)
	if err := f.srv.office.reloadDeny(); err != nil {
		t.Fatal(err)
	}

	// The peer holds the lease, so this replica waits.
	release, ok, err := f.db.AcquireLease(officeRefreshLease, officeRefreshLeaseTTL)
	if err != nil || !ok {
		t.Fatalf("peer lease: %v %v", ok, err)
	}
	done := f.srv.office.refreshAsync()
	time.Sleep(3 * officePeerPollEvery)
	select {
	case <-done:
		t.Fatal("stopped waiting while the peer still held the lease")
	default:
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("fetched %d feeds while the peer held the lease", n)
	}
	// The peer's refresh fails (it stored nothing) and it gives the lease back.
	release()
	select {
	case <-done:
	case <-time.After(10 * officePeerPollEvery):
		t.Fatal("still waiting on a peer that gave the lease back")
	}
	if hits.Load() == 0 {
		t.Fatal("did not try its own refresh after the peer gave up")
	}
	f.srv.office.refreshMu.Lock()
	stuck := f.srv.office.refreshing != nil
	f.srv.office.refreshMu.Unlock()
	if stuck {
		t.Fatal("the single flight is still set after its own attempt")
	}
	// The feeds recover: the next request refreshes here and finds the list complete.
	up.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !f.srv.office.completeDeny(ctx) {
		t.Fatal("the list is still incomplete after the feeds recovered")
	}
	if f.srv.office.ensureFresh(ctx) == nil {
		t.Fatal("the list is not fresh after the feeds recovered")
	}
}

// A refresh stores what each feed answered, keeps the last good copy of a failing one, and
// suspends a stored range the new list covers; a stale source writes the daily stale row.
func TestOfficeDenyRefreshRechecksRanges(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "tor_exits":
			http.Error(w, "down", http.StatusBadGateway)
		case "ovh":
			_, _ = w.Write([]byte("<html>maintenance</html>\n")) // malformed: no range at all
		case "aws":
			_, _ = w.Write([]byte("52.95.110.0/24\n81.2.69.64/26\n"))
		default:
			_, _ = w.Write([]byte(officeTestSources[strings.TrimPrefix(r.URL.Path, "/")] + "\n"))
		}
	}))
	defer feeds.Close()
	f.srv.office.fetcher.AllowHTTP = true
	f.srv.office.sources = officeFeedSources(feeds.URL)
	f.freshDenyList(t, time.Now().UTC().Add(-4*24*time.Hour))

	err := f.srv.office.refreshDeny(context.Background(), officeDenyRefreshAfter)
	if err == nil || !strings.Contains(err.Error(), "tor_exits") || !strings.Contains(err.Error(), "ovh") {
		t.Fatalf("refresh error = %v, want the failing sources named", err)
	}
	// The malformed answer kept OVH's last good copy.
	if m, hit := f.srv.office.deny.Load().set.Overlap(netip.MustParsePrefix("51.68.0.0/24")); !hit || m.Source != "ovh" {
		t.Fatal("a malformed answer dropped the last good copy")
	}
	if n := f.network(t, id); n.State != store.OfficeSuspended || n.SuspendedReason != "denylisted" {
		t.Fatalf("covered range = %+v", n)
	}
	if ev := staffAudit(t, f.db, f.customer, "system.office_network_denylisted"); len(ev) != 1 || !strings.Contains(ev[0].DetailsJSON, `"category":"cloud"`) {
		t.Fatalf("denylisted audit: %+v", ev)
	}
	stale := f.srv.office.deny.Load().set.Stale(time.Now().UTC(), officeDenyFresh)
	if len(stale) != 2 || stale[0] != "ovh" || stale[1] != "tor_exits" {
		t.Fatalf("stale after refresh = %v", stale)
	}
	// Tor's copy is four days old: one stale row a day, platform alert.
	f.srv.office.staleAlert()
	f.srv.office.staleAlert()
	if err := f.db.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if n := officeAlerts(t, f, "office_denylist_stale"); n != 1 {
		t.Fatalf("stale alerts = %d", n)
	}
}

// Staff suspend, unsuspend, limit, remove and report.
func TestOfficeStaffManagementOverHTTP(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	base := "/api/admin/office-networks/"
	if rr := f.staffCall(t, http.MethodPost, base+id+"/suspend", f.staffA, `{"reason":"TICKET-9"}`); rr.Code != http.StatusOK {
		t.Fatalf("suspend: %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.staffCall(t, http.MethodPost, base+id+"/suspend", f.staffA, `{"reason":"TICKET-9"}`); rr.Code != http.StatusConflict {
		t.Fatalf("suspend twice: %d", rr.Code)
	}
	rr := staffCall(t, f.srv, http.MethodGet, base+"report", f.staffA, "", "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), id) {
		t.Fatalf("report: %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.staffCall(t, http.MethodPost, base+id+"/unsuspend", f.staffA, ""); rr.Code != http.StatusOK || f.network(t, id).State != store.OfficePending {
		t.Fatalf("unsuspend: %d", rr.Code)
	}
	if rr := f.staffCall(t, http.MethodPut, base+"limits", f.staffA, `{"ceiling":501}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("ceiling over the maximum: %d", rr.Code)
	}
	rr = f.staffCall(t, http.MethodPut, base+"limits", f.staffA, `{"ceiling":40,"maxRanges":12}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"maxRanges":12`) || !strings.Contains(rr.Body.String(), `"ceiling":40`) {
		t.Fatalf("limits: %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.staffCall(t, http.MethodDelete, base+id, f.staffA, ""); rr.Code != http.StatusOK {
		t.Fatalf("remove: %d", rr.Code)
	}
	if rr := f.staffCall(t, http.MethodDelete, base+id, f.staffA, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("remove twice: %d", rr.Code)
	}
	for _, action := range []string{"staff.office_network_suspended", "staff.office_network_unsuspended", "staff.office_budget_ceiling_changed", "staff.office_network_removed"} {
		if ev := staffAudit(t, f.db, f.customer, action); len(ev) == 0 {
			t.Errorf("no %s audit", action)
		}
	}
}

// The lapse pass expires a pending range past its window.
func TestOfficeLapsePassExpires(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	f.raw(t, `UPDATE org_office_networks SET verify_by=? WHERE id=?`, time.Now().UTC().Add(-time.Minute), id)
	f.srv.office.lapsePass(context.Background())
	if _, err := f.db.Org(f.customer).OfficeNetwork(id); err == nil {
		t.Fatal("an expired pending range survived the lapse pass")
	}
	if ev := staffAudit(t, f.db, f.customer, "system.office_network_expired"); len(ev) != 1 {
		t.Fatalf("expired audit: %+v", ev)
	}
}

// Turning the switch back on after three weeks off does not lapse a range last seen two
// weeks before it went off: the pass marks service first, and the time off is a pause. A
// range unseen for more than 30 days of service time still lapses at that pass.
func TestOfficeLapsePassSkipsSwitchOffTime(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	day := 24 * time.Hour
	now := time.Now().UTC()
	off := now.Add(-21 * day) // the last mark before the switch went off
	recent, stale := f.request(t, "81.2.69.0/24"), f.request(t, "81.2.70.0/24")
	f.raw(t, `UPDATE org_office_networks SET state='verified', verify_by=NULL, last_seen_on=? WHERE id=?`, off.Add(-14*day).Format(time.DateOnly), recent)
	f.raw(t, `UPDATE org_office_networks SET state='verified', verify_by=NULL, last_seen_on=? WHERE id=?`, off.Add(-31*day).Format(time.DateOnly), stale)
	if _, err := store.MarkOfficeServiceAtForTest(f.db, off); err != nil {
		t.Fatal(err)
	}
	f.srv.office.lapsePass(context.Background())
	if got := f.network(t, recent).State; got != store.OfficeVerified {
		t.Fatalf("a range last seen 14 days before three weeks off = %s, want verified", got)
	}
	if got := f.network(t, stale).State; got != store.OfficeLapsed {
		t.Fatalf("a range unseen for 31 days of service = %s, want lapsed", got)
	}
	if ev := staffAudit(t, f.db, f.customer, "system.office_network_lapsed"); len(ev) != 1 || ev[0].TargetID != stale {
		t.Fatalf("lapsed audit: %+v", ev)
	}
}

// A replica whose own clock runs 3 hours fast credits nothing: marks and lapse decisions
// read the database's clock, so it sees no gap after a correct replica's mark, records no
// pause and lapses nothing early or late.
func TestOfficeFastReplicaClockRecordsNoPause(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	day := 24 * time.Hour
	id := f.request(t, "81.2.69.0/24")
	// Seen 29 days ago: well inside 30 days, so nothing may lapse it either.
	f.raw(t, `UPDATE org_office_networks SET state='verified', verify_by=NULL, last_seen_on=? WHERE id=?`, time.Now().UTC().Add(-29*day).Format(time.DateOnly), id)
	f.srv.office.markService() // a correct replica
	f.srv.office.now = func() time.Time { return time.Now().UTC().Add(3 * time.Hour) }
	f.srv.office.markService()
	f.srv.office.lapsePass(context.Background())
	raw, err := f.db.GetSetting(store.OfficeServiceSetting)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "pauses") {
		t.Fatalf("a replica 3 h fast recorded a pause: %s", raw)
	}
	if got := f.network(t, id).State; got != store.OfficeVerified {
		t.Fatalf("state = %s, want verified", got)
	}
}

// Office-network routes do not exist on a single-tenant install.
func TestOfficeNetworksSingleTenant404(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newOrgUser(t, db, db.DefaultOrg().ID(), "admin")
	cookie := newSession(t, db, admin, time.Now().Add(time.Hour))
	for _, path := range []string{"/api/admin/office-networks", "/api/user/office-networks", "/api/admin/office-networks/report"} {
		if rr := staffRequest(t, srv, http.MethodGet, path, cookie, "", "", false); rr.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, rr.Code)
		}
	}
	if srv.office.signIn(httptest.NewRequest(http.MethodGet, "/", nil), admin, store.AuthenticationEvidence{FactorMethod: "totp"}) != nil {
		t.Fatal("single-tenant sign-in recorded an office network")
	}
}

// officeStaffRoutes is every interim staff operation, with a body each accepts.
func officeStaffRoutes(id string) [][3]string {
	return [][3]string{
		{http.MethodGet, "/api/admin/office-networks", ""},
		{http.MethodPost, "/api/admin/office-networks", `{"prefix":"81.2.71.0/24","label":"HQ","supportRef":"T-1"}`},
		{http.MethodPost, "/api/admin/office-networks/" + id + "/approve", ""},
		{http.MethodPost, "/api/admin/office-networks/" + id + "/suspend", `{"reason":"T-1"}`},
		{http.MethodPost, "/api/admin/office-networks/" + id + "/unsuspend", ""},
		{http.MethodDelete, "/api/admin/office-networks/" + id, ""},
		{http.MethodPut, "/api/admin/office-networks/limits", `{"ceiling":10}`},
		{http.MethodGet, "/api/admin/office-networks/report", ""},
	}
}

// A customer org's own administrator, a customer member and a staff member who is not an
// administrator get 403 on every interim staff route, whichever org they name, with a
// step-up grant, and change nothing.
func TestOfficeStaffRoutesRefuseCustomerAdmins(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	before := f.network(t, id)
	exp := time.Now().Add(time.Hour)
	// A customer org cannot hold role=admin (the tenancy trigger refuses it), so its most
	// privileged account is the holder, who has every customer right.
	customerAdmin := f.holderCookie
	staffMember := newSession(t, f.db, newOrgUser(t, f.db, f.staff, "user"), exp)
	for _, who := range []struct{ name, cookie string }{{"customer holder", customerAdmin}, {"customer member", f.memberCookie}, {"staff non-admin", staffMember}} {
		for _, org := range []string{f.customer.String(), f.staff.String(), ""} {
			for _, rt := range officeStaffRoutes(id) {
				rr := staffCall(t, f.srv, rt[0], rt[1], who.cookie, org, rt[2])
				if rr.Code != http.StatusForbidden {
					t.Errorf("%s, org %q: %s %s = %d %s", who.name, org, rt[0], rt[1], rr.Code, rr.Body.String())
				}
			}
		}
	}
	if after := f.network(t, id); after.State != before.State || after.Revision != before.Revision {
		t.Fatalf("refused calls changed the range: %+v", after)
	}
	if list, _ := f.db.Org(f.customer).ListOfficeNetworks(); len(list) != 1 {
		t.Fatalf("refused calls created ranges: %d", len(list))
	}
	// Staff aiming the interim path at the staff org itself is refused too.
	if rr := staffCall(t, f.srv, http.MethodPost, "/api/admin/office-networks", f.staffA, f.staff.String(), `{"prefix":"81.2.71.0/24","label":"HQ","supportRef":"T-1"}`); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "customer_org_required") {
		t.Fatalf("staff org target: %d %s", rr.Code, rr.Body.String())
	}
}

// With KYIDENTITY_ORG_OFFICE_NETWORKS off every office route answers 404 and sign-ins
// record nothing; only staff suspend and remove still work, on ranges stored while it was
// on.
func TestOfficeSwitchOffSurface(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	second := f.request(t, "81.2.72.0/24")
	f.srv.office.enabled = false
	for _, rt := range officeStaffRoutes(id) {
		if strings.HasSuffix(rt[1], "/suspend") || rt[0] == http.MethodDelete {
			continue
		}
		if rr := f.staffCall(t, rt[0], rt[1], f.staffA, rt[2]); rr.Code != http.StatusNotFound {
			t.Errorf("switch off: %s %s = %d", rt[0], rt[1], rr.Code)
		}
	}
	if rr := f.holderCall(t, http.MethodGet, "/api/user/office-networks", f.holderCookie, officeInside, "-", ""); rr.Code != http.StatusNotFound {
		t.Errorf("switch off: holder list = %d", rr.Code)
	}
	if rr := f.holderCall(t, http.MethodPost, "/api/user/office-networks/"+id+"/confirm", f.holderCookie, officeInside, "totp", `{"attest":true}`); rr.Code != http.StatusNotFound {
		t.Errorf("switch off: confirm = %d", rr.Code)
	}
	f.signIn(t, f.members[0], officeInside, "totp")
	if n := f.network(t, id); n.Evidence.Members != 0 || n.ConfirmedAt != nil {
		t.Fatalf("switch off recorded something: %+v", n)
	}
	if rr := f.staffCall(t, http.MethodPost, "/api/admin/office-networks/"+id+"/suspend", f.staffA, `{"reason":"T-1"}`); rr.Code != http.StatusOK {
		t.Fatalf("switch off: suspend an existing range = %d %s", rr.Code, rr.Body.String())
	}
	if rr := f.staffCall(t, http.MethodDelete, "/api/admin/office-networks/"+second, f.staffA, ""); rr.Code != http.StatusOK {
		t.Fatalf("switch off: remove an existing range = %d", rr.Code)
	}
	if rr := f.staffCall(t, http.MethodDelete, "/api/admin/office-networks/"+uuid.NewString(), f.staffA, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("switch off: remove a missing range = %d", rr.Code)
	}
	// Customers still get 403 on the two that stay.
	if rr := staffCall(t, f.srv, http.MethodPost, "/api/admin/office-networks/"+id+"/suspend", f.holderCookie, f.customer.String(), `{"reason":"T-1"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("switch off: customer suspend = %d", rr.Code)
	}
}

// Audit rows of office operations follow the hosted policy: no address on a success, the
// rotating iphash token on a refusal, never the raw address.
func TestOfficeAuditCarriesNoRawAddress(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	f.holderCall(t, http.MethodPost, "/api/user/office-networks/"+id+"/confirm", f.holderCookie, officeOutside, "totp", `{"attest":true}`)
	f.holderCall(t, http.MethodPost, "/api/user/office-networks/"+id+"/confirm", f.holderCookie, officeInside, "totp", `{"attest":true}`)
	f.staffCall(t, http.MethodPost, "/api/admin/office-networks/"+id+"/approve", f.staffA, "")
	var refusals int
	for _, action := range []string{"staff.office_network_requested", "staff.office_network_approved", "org.office_network_holder_confirmed"} {
		for _, e := range staffAudit(t, f.db, f.customer, action) {
			switch {
			case e.Outcome == "success" && e.IPAddress != "":
				t.Errorf("%s success stored an address field %q", action, e.IPAddress)
			case e.Outcome != "success" && !strings.HasPrefix(e.IPAddress, "iph_"):
				t.Errorf("%s %s stored %q, want an iphash token", action, e.Outcome, e.IPAddress)
			}
			if e.Outcome != "success" {
				refusals++
			}
		}
	}
	if refusals < 2 {
		t.Fatalf("refusals audited = %d", refusals)
	}
	f.assertNoValue(t, "81.2.69.10", "81.2.70.10", "192.0.2.1")
}

// otherOrgRange puts a range of the other customer org on prefix, seen today so the lapse
// pass leaves it alone.
func (f *officeHTTP) otherOrgRange(t *testing.T, prefix, state string) {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	f.raw(t, `INSERT INTO org_office_networks(id,org_id,prefix,family,bits,state,origin,created_by,created_at,last_seen_on,revision)
 VALUES(?,?,?,4,?,?,'org_admin','x',?,?,1)`, uuid.NewString(), f.other.String(), p.String(), p.Bits(), state, time.Now().UTC(), time.Now().UTC().Format(time.DateOnly))
}

// Unsuspending a range suspended while pending is refused, audited, while another org now
// holds an overlapping range; the answer never names that org.
func TestOfficeUnsuspendOverlapRefusedOverHTTP(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	base := "/api/admin/office-networks/"
	if rr := f.staffCall(t, http.MethodPost, base+id+"/suspend", f.staffA, `{"reason":"TICKET-9"}`); rr.Code != http.StatusOK {
		t.Fatalf("suspend: %d %s", rr.Code, rr.Body.String())
	}
	f.otherOrgRange(t, "81.2.69.128/25", store.OfficePending)
	rr := f.staffCall(t, http.MethodPost, base+id+"/unsuspend", f.staffA, "")
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"range_refused"`) || strings.Contains(rr.Body.String(), f.other.String()) {
		t.Fatalf("unsuspend over an overlap: %d %s", rr.Code, rr.Body.String())
	}
	if got := f.network(t, id).State; got != store.OfficeSuspended {
		t.Fatalf("state after a refused unsuspend = %s", got)
	}
	ev := staffAudit(t, f.db, f.customer, "staff.office_network_unsuspended")
	if len(ev) != 1 || ev[0].Outcome != "denied" || !strings.Contains(ev[0].DetailsJSON, `"reason":"unavailable"`) {
		t.Fatalf("unsuspend audit: %+v", ev)
	}
}

// The hourly lapse pass retries a range that is refused every time; the refusal is audited
// once, not once a pass.
func TestOfficeLapsePassAuditsARefusalOnce(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	now := time.Now().UTC()
	// A recently lapsed interim range the holder has confirmed again: only the overlap
	// check stands between it and verification.
	f.raw(t, `UPDATE org_office_networks SET state='lapsed', lapsed_at=?, verify_by=NULL, attested_by=?, attested_at=?, confirmed_by=?, confirmed_at=? WHERE id=?`,
		now.Add(-time.Hour), f.holder.ID, now, f.holder.ID, now, id)
	f.raw(t, `UPDATE org_office_network_requests SET staff_approver='x', holder_confirmed_at=? WHERE network_id=?`, now, id)
	f.otherOrgRange(t, "81.2.69.0/26", store.OfficeVerified)
	for range 3 {
		f.srv.office.lapsePass(context.Background())
	}
	ev := staffAudit(t, f.db, f.customer, "system.office_network_verified")
	if len(ev) != 1 || ev[0].Outcome != "denied" || !strings.Contains(ev[0].DetailsJSON, `"reason":"unavailable"`) {
		t.Fatalf("verify audits after three passes: %+v", ev)
	}
	if got := f.network(t, id).State; got != store.OfficeLapsed {
		t.Fatalf("state = %s", got)
	}
}

// A pass that fetches nothing still applies the stored list: here another replica stored a
// list covering a range and its suspension never ran. The next pass suspends the range
// without waiting for a source to go stale.
func TestOfficeDenyRecheckRunsWithoutAFetch(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	var hits atomic.Int64
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer feeds.Close()
	f.srv.office.fetcher.AllowHTTP = true
	f.srv.office.sources = officeFeedSources(feeds.URL)
	p := []netip.Prefix{netip.MustParsePrefix("52.95.110.0/24"), netip.MustParsePrefix("81.2.69.64/26")}
	if err := f.db.ReplaceOfficeDenySource(&officedeny.Fetched{Source: "aws", Prefixes: p, Digest: officedeny.Digest(p)}); err != nil {
		t.Fatal(err)
	}
	if n := f.network(t, id); n.State == store.OfficeSuspended {
		t.Fatalf("suspended before any pass: %+v", n)
	}
	if err := f.srv.office.refreshDeny(context.Background(), officeDenyRefreshAfter); err != nil {
		t.Fatalf("pass with every source fresh: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("a pass with every source fresh fetched %d feeds", hits.Load())
	}
	if n := f.network(t, id); n.State != store.OfficeSuspended || n.SuspendedReason != "denylisted" {
		t.Fatalf("covered range after a pass = %+v", n)
	}
	// Later passes find nothing more to do and audit nothing twice.
	if err := f.srv.office.refreshDeny(context.Background(), officeDenyRefreshAfter); err != nil {
		t.Fatal(err)
	}
	if ev := staffAudit(t, f.db, f.customer, "system.office_network_denylisted"); len(ev) != 1 {
		t.Fatalf("denylisted audits: %d", len(ev))
	}
}

// A replica whose clock runs two days fast dates sign-in evidence by the database's clock.
func TestOfficeSignInDayIsTheDatabases(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	f.srv.office.now = func() time.Time { return time.Now().UTC().Add(48 * time.Hour) }
	f.signIn(t, f.members[0], officeInside, "totp")
	db, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var day string
	if err := db.QueryRow(`SELECT day FROM org_office_network_evidence WHERE network_id=? AND user_id=?`, id, f.members[0].ID).Scan(&day); err != nil {
		t.Fatalf("evidence row: %v", err)
	}
	if today := time.Now().UTC().Format(time.DateOnly); day != today {
		t.Fatalf("evidence day = %s, want the database's %s", day, today)
	}
}

// Two replicas share the database and one's clock runs three days fast. A fetch is stamped
// with the database's clock and every age is judged on it, so the fast replica neither
// refetches a fresh list nor stores a future time that sends the other replica fetching.
func TestOfficeFastReplicaFetchesOnTheDatabaseClock(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	var hits atomic.Int64
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(officeTestSources[strings.TrimPrefix(r.URL.Path, "/")] + "\n"))
	}))
	defer feeds.Close()
	srv2, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	healthy, fast := f.srv.office, srv2.office
	fast.now = func() time.Time { return time.Now().UTC().Add(72 * time.Hour) }
	for _, o := range []*officeNetworks{healthy, fast} {
		o.fetcher.AllowHTTP = true
		o.sources = officeFeedSources(feeds.URL)
	}
	pass := func(o *officeNetworks) {
		t.Helper()
		o.poll()
		if err := o.refreshDeny(context.Background(), officeDenyRefreshAfter); err != nil {
			t.Fatal(err)
		}
	}

	// The list is fresh by the database's clock: the fast replica fetches nothing.
	pass(fast)
	if n := hits.Load(); n != 0 {
		t.Fatalf("the fast replica fetched %d sources of a fresh list", n)
	}
	if fast.freshCheck() == nil {
		t.Fatal("the fast replica reads a fresh list as stale")
	}

	// One source goes stale. The fast replica fetches it and the database dates the fetch.
	p := []netip.Prefix{netip.MustParsePrefix(officeTestSources["aws"])}
	if err := f.db.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: "aws", Prefixes: p, Digest: "old"}, time.Now().UTC().Add(-4*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	pass(fast)
	if n := hits.Load(); n != 1 {
		t.Fatalf("the fast replica fetched %d sources, want the stale one", n)
	}
	states, err := f.db.OfficeDenyStates()
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range states {
		if st.Source == "aws" && st.FetchedAt.Sub(time.Now().UTC()).Abs() > time.Minute {
			t.Fatalf("fetch stored at %s, want the database's time", st.FetchedAt)
		}
	}

	// The healthy replica finds every source fresh and fetches nothing again.
	pass(healthy)
	pass(healthy)
	if n := hits.Load(); n != 1 {
		t.Fatalf("after the fast replica's fetch the healthy one fetched %d more", n-1)
	}
	if healthy.freshCheck() == nil || fast.freshCheck() == nil {
		t.Fatal("a replica reads the list as stale")
	}
}

// A range an older replica's erasure left behind is swept by one replica, and another
// replica drops it from its index on its next poll.
func TestOfficeSweptRangeLeavesEveryReplica(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	f.request(t, "81.2.69.0/24")
	srv2, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	other := srv2.office
	inside := netip.MustParseAddrPort(officeInside).Addr()
	other.poll()
	if len(other.lookup(inside)) != 1 {
		t.Fatal("the other replica does not index the range")
	}
	// What an erasure by a replica that predates the office tables leaves: the org is
	// erased and its range is still stored.
	f.raw(t, `UPDATE orgs SET status='deletion_scheduled', delete_after=1 WHERE id=?`, f.customer.String())
	f.raw(t, `UPDATE orgs SET status='deleted' WHERE id=?`, f.customer.String())
	if err := f.db.DeleteErasedOrgOfficeNetworks(); err != nil {
		t.Fatal(err)
	}
	other.poll()
	if got := other.lookup(inside); len(got) != 0 {
		t.Fatalf("the other replica still indexes the swept range: %+v", got)
	}
}

// Staff cannot unsuspend a range the current list covers: the next deny pass would suspend
// it again with another audit row and notice. Once the list no longer covers it, they can.
func TestOfficeUnsuspendRefusedWhileListed(t *testing.T) {
	t.Parallel()
	f := newOfficeHTTP(t)
	id := f.request(t, "81.2.69.0/24")
	setAWS := func(prefixes ...string) {
		t.Helper()
		var p []netip.Prefix
		for _, s := range prefixes {
			p = append(p, netip.MustParsePrefix(s))
		}
		if err := f.db.ReplaceOfficeDenySource(&officedeny.Fetched{Source: "aws", Prefixes: p, Digest: officedeny.Digest(p)}); err != nil {
			t.Fatal(err)
		}
		if err := f.srv.office.reloadDeny(); err != nil {
			t.Fatal(err)
		}
	}
	setAWS("52.95.110.0/24", "81.2.69.64/26")
	f.srv.office.recheckRanges()
	if n := f.network(t, id); n.State != store.OfficeSuspended || n.SuspendedReason != "denylisted" {
		t.Fatalf("covered range = %+v", n)
	}
	unsuspend := "/api/admin/office-networks/" + id + "/unsuspend"
	rr := f.staffCall(t, http.MethodPost, unsuspend, f.staffA, "")
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"range_denylisted"`) || !strings.Contains(rr.Body.String(), "cloud or hosting provider") {
		t.Fatalf("unsuspend of a listed range: %d %s", rr.Code, rr.Body.String())
	}
	if got := f.network(t, id).State; got != store.OfficeSuspended {
		t.Fatalf("state after a refused unsuspend = %s", got)
	}
	ev := staffAudit(t, f.db, f.customer, "staff.office_network_unsuspended")
	if len(ev) != 1 || ev[0].Outcome != "denied" || !strings.Contains(ev[0].DetailsJSON, `"reason":"cloud"`) {
		t.Fatalf("unsuspend audit: %+v", ev)
	}
	// The next pass finds nothing to do: no second suspension.
	f.srv.office.recheckRanges()
	if ev := staffAudit(t, f.db, f.customer, "system.office_network_denylisted"); len(ev) != 1 {
		t.Fatalf("denylisted audits: %d", len(ev))
	}
	// The provider drops the range: staff may unsuspend it.
	setAWS("52.95.110.0/24")
	if rr := f.staffCall(t, http.MethodPost, unsuspend, f.staffA, ""); rr.Code != http.StatusOK {
		t.Fatalf("unsuspend once clear: %d %s", rr.Code, rr.Body.String())
	}
	f.srv.office.recheckRanges()
	if got := f.network(t, id).State; got == store.OfficeSuspended {
		t.Fatal("a cleared range was suspended again")
	}
}
