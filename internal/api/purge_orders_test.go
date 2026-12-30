package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/purgeorder"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Only KyPost's own client gets an order, and only for what this directory recorded as
// erased itself; every answer leaves an audit row with opaque IDs, every refusal an alert.
func TestPurgeOrders(t *testing.T) {
	t.Parallel()
	line, pub, err := purgeorder.NewKey(3, store.HomeRegionLocal)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := purgeorder.Parse([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	srv, db, orgA, orgB, cleanup := multiSuite(t, func(c *config.Config) { c.PurgeKeys = keys })
	defer cleanup()
	issuer := srv.cfg.IssuerURL
	post := func(client, secret string, req map[string]any) (int, string, purgeorder.Signed) {
		t.Helper()
		body, _ := json.Marshal(req)
		r := httptest.NewRequest("POST", purgeOrderPath, strings.NewReader(string(body)))
		r.SetBasicAuth(client, secret)
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, r)
		var out struct {
			Error string `json:"error"`
			purgeorder.Signed
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", rr.Code, rr.Body.String())
		}
		return rr.Code, out.Error, out.Signed
	}
	// The body of a caller that isn't known is never read.
	for _, secret := range []string{"", "wrong"} {
		sent := strings.NewReader(strings.Repeat(" ", maxPurgeOrderBody))
		r := httptest.NewRequest("POST", purgeOrderPath, sent)
		if secret != "" {
			r.SetBasicAuth("kypost", secret)
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, r)
		if rr.Code != http.StatusUnauthorized || sent.Len() != maxPurgeOrderBody {
			t.Errorf("secret %q: %d, %d bytes of the body read", secret, rr.Code, maxPurgeOrderBody-sent.Len())
		}
	}
	// list is the encoding of KyPost's database for these people, one mailbox and user each.
	list := func(subjects ...string) []byte {
		var lines []string
		for _, s := range subjects {
			lines = append(lines, "mailbox\t\tm-"+s+"\n", "subject\t"+issuer+"\t"+s+"\n", "user\t\tu-"+s+"\n")
		}
		slices.Sort(lines)
		return []byte(strings.Join(lines, ""))
	}
	request := func(org store.OrgID, subject string, list []byte) map[string]any {
		req := map[string]any{"org_id": org.String(), "issuer": "", "subject": subject, "database": strings.Repeat("0a", 16), "list": list}
		if subject != "" {
			req["issuer"] = issuer
		}
		return req
	}
	ask := func(req map[string]any) (int, string, purgeorder.Signed) { return post("kypost", "post-secret", req) }
	refused := func(name string, req map[string]any, code int, reason string) {
		t.Helper()
		if got, why, signed := ask(req); got != code || why != reason || signed.Order != nil {
			t.Errorf("%s: %d %q, want %d %q", name, got, why, code, reason)
		}
	}

	// org B: a holder, a member who erases themselves, one an administrator deletes.
	holder, holderCookie := eraseMember(t, srv, db, orgB, "b-holder")
	if err := store.SetAccountHolderForTest(db, orgB, holder.ID); err != nil {
		t.Fatal(err)
	}
	kid, kidCookie := eraseMember(t, srv, db, orgB, "b-kid")
	gone, _ := eraseMember(t, srv, db, orgB, "b-gone")
	other, _ := eraseMember(t, srv, db, orgA, "a-kid")
	// Deleted while no connector exists, so no delivery record keeps the ID.
	early, _ := eraseMember(t, srv, db, orgB, "b-early")
	if err := db.Org(orgB).DeleteUserAtOnceForTest(early.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.CreatePairedSystem(&store.PairedSystem{ID: "mail", Name: "Mail", SystemType: "kypost", CallbackURL: "https://mail.example.test/hook", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	refused("a current member", request(orgB, kid.ID, list(kid.ID)), 409, "current_account")
	refused("a current org", request(orgB, "", list()), 409, "not_erased")
	refused("an org KyPost does not serve", request(orgA, "", list()), 409, "unknown_org")
	if code, out := erasePost(t, srv, kidCookie, kid.Email, eraseGrant(t, srv, kidCookie, "totp")); code != 200 {
		t.Fatalf("erase: %d %v", code, out)
	}
	orgC, err := store.CreateOrgInRegionForTest(db, "customer", "elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnableOrgAppForTest(db, orgC, suiteAppRecord(t, db, "kypost"), `{}`); err != nil {
		t.Fatal(err)
	}
	far, farCookie := eraseMember(t, srv, db, orgC, "c-kid")
	if code, out := erasePost(t, srv, farCookie, far.Email, eraseGrant(t, srv, farCookie, "totp")); code != 200 {
		t.Fatalf("erase: %d %v", code, out)
	}
	refused("a cell without a key", request(orgC, far.ID, list(far.ID)), 409, "no_signing_key")

	code, why, signed := ask(request(orgB, kid.ID, list(kid.ID)))
	if code != 200 || !signed.Verify(pub) || signed.KeyID != 3 {
		t.Fatalf("a member: %d %s", code, why)
	}
	var order purgeorder.Order
	if err := json.Unmarshal([]byte(strings.SplitN(string(signed.Order), "\n", 2)[1]), &order); err != nil {
		t.Fatal(err)
	}
	sum, _ := purgeorder.ParseList(list(kid.ID))
	if want := (purgeorder.Order{Kind: "member", OrgID: orgB.String(), Issuer: issuer, Subject: kid.ID, Database: strings.Repeat("0a", 16), Cell: store.HomeRegionLocal,
		ListSHA256: sum.SHA256, ListCount: 3, Nonce: order.Nonce, IssuedAt: order.IssuedAt}); order != want || len(order.Nonce) < 16 || time.Since(time.Unix(order.IssuedAt, 0)).Abs() > time.Minute {
		t.Errorf("the order: %+v", order)
	}
	refused("a member and somebody else's current account", request(orgB, kid.ID, list(kid.ID, other.ID)), 409, "current_account")
	refused("a member and somebody unknown", request(orgB, kid.ID, list(kid.ID, "nobody")), 409, "other_members")
	refused("a member without their subject", request(orgB, kid.ID, []byte("user\t\tu\n")), 409, "other_members")
	refused("a member of another org", request(orgA, kid.ID, list(kid.ID)), 409, "unknown_org")
	foreign := request(orgB, kid.ID, []byte("subject\thttps://other.example\t"+kid.ID+"\n"))
	refused("another issuer in the list", foreign, 409, "other_issuer")
	foreign = request(orgB, kid.ID, list(kid.ID))
	foreign["issuer"] = "https://other.example"
	refused("another issuer", foreign, 409, "other_issuer")
	for name, change := range map[string]func(map[string]any){
		"no org":            func(m map[string]any) { m["org_id"] = "" },
		"an address as org": func(m map[string]any) { m["org_id"] = "somebody@example.test" },
		"no issuer":         func(m map[string]any) { m["issuer"] = "" },
		"no database":       func(m map[string]any) { m["database"] = "" },
		"an unsorted list":  func(m map[string]any) { m["list"] = []byte("user\t\tb\nuser\t\ta\n") },
		"another field":     func(m map[string]any) { m["cell"] = "elsewhere" },
	} {
		req := request(orgB, kid.ID, list(kid.ID))
		change(req)
		refused(name, req, 400, "invalid_request")
	}
	if code, why, _ := post("kycalendar", "cal-secret", request(orgB, kid.ID, list(kid.ID))); code != 404 || why != "not_found" {
		t.Errorf("another app: %d %s", code, why)
	}
	if code, _, _ := post("kypost", "wrong", request(orgB, kid.ID, list(kid.ID))); code != 401 {
		t.Errorf("a wrong secret: %d", code)
	}

	// The whole org, with everybody who was ever deleted from it.
	if _, err := db.Org(orgB).DeleteUser(gone.ID, nil); err != nil {
		t.Fatal(err)
	}
	refused("a deleted member who can still come back", request(orgB, gone.ID, list(gone.ID)), 409, "current_account")
	if err := db.Org(orgB).EraseDeletedUser(gone.ID, gone.Username, nil); err != nil {
		t.Fatal(err)
	}
	if code, out := erasePost(t, srv, holderCookie, holder.Email, eraseGrant(t, srv, holderCookie, "totp")); code != 200 || out["deleted"] != true {
		t.Fatalf("erase: %d %v", code, out)
	}
	refused("an unknown member", request(orgB, "", list(holder.ID, "nobody")), 409, "unknown_member")
	refused("a current account of another org", request(orgB, "", list(holder.ID, other.ID)), 409, "current_account")
	big := list(holder.ID, gone.ID, early.ID)
	for i := range 4000 { // more than the body limit of every other route
		big = append(big, fmt.Sprintf("user\t\tv%060d\n", i)...)
	}
	if code, why, signed := ask(request(orgB, "", big)); code != 200 || !signed.Verify(pub) || !strings.Contains(string(signed.Order), `{"kind":"org","org_id":"`+orgB.String()+`","issuer":"","subject":"",`) {
		t.Fatalf("the org: %d %s", code, why)
	}

	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows, err := raw.Query(`SELECT outcome,COALESCE(target_id,''),details_json,org_id IS NULL FROM audit_events WHERE action='suite.purge_order' ORDER BY created_at,id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	outcomes, last := map[string]int{}, ""
	for rows.Next() {
		var outcome, target, details string
		var platform bool
		if err := rows.Scan(&outcome, &target, &details, &platform); err != nil {
			t.Fatal(err)
		}
		outcomes[outcome]++
		last = outcome + target + details
		if strings.Contains(last, "@") || strings.Contains(last, "kycalendar") || !platform {
			t.Errorf("an audit row with an address or another app's client ID, or that goes with its org: %s", last)
		}
	}
	if err := rows.Err(); err != nil || outcomes["success"] != 2 || outcomes["denied"] != 20 {
		t.Errorf("audit rows: %v, %v", outcomes, err)
	}
	if !strings.HasPrefix(last, "success"+orgB.String()) || !strings.Contains(last, `"unlisted":1`) || !strings.Contains(last, `"order":"`) {
		t.Errorf("the last audit row: %s", last)
	}
	if err := db.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var alerts, count int
	if err := raw.QueryRow(`SELECT COUNT(*),COALESCE(SUM(count),0) FROM alerts WHERE rule='purge_refused' AND key=? AND org_id IS NULL AND severity='critical'`, orgB.String()).Scan(&alerts, &count); err != nil || alerts != 1 || count != 8 {
		t.Errorf("%d alerts for %d refusals, %v", alerts, count, err)
	}
	// Whatever org a request names, the ones nothing confirms share an alert.
	if err := raw.QueryRow(`SELECT COUNT(*),COALESCE(SUM(count),0) FROM alerts WHERE rule='purge_refused' AND key='invalid-requests'`).Scan(&alerts, &count); err != nil || alerts != 1 || count != 11 {
		t.Errorf("%d alerts for %d invalid requests, %v", alerts, count, err)
	}
}

// While one order signs, only KyPost waits behind it: callers that aren't KyPost are answered
// before the queue. What waits, signs or reads a slow body holds no general slot, and a slow
// body no signing place.
func TestPurgeOrdersQueueApart(t *testing.T) {
	t.Parallel()
	line, pub, err := purgeorder.NewKey(1, store.HomeRegionLocal)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := purgeorder.Parse([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	srv, db, _, org, cleanup := multiSuite(t, func(c *config.Config) { c.PurgeKeys, c.MaxInflightRequests = keys, 2 })
	defer cleanup()
	kid, cookie := eraseMember(t, srv, db, org, "kid")
	if code, out := erasePost(t, srv, cookie, kid.Email, eraseGrant(t, srv, cookie, "totp")); code != 200 {
		t.Fatalf("erase: %d %v", code, out)
	}
	body, _ := json.Marshal(map[string]any{"org_id": org.String(), "issuer": srv.cfg.IssuerURL, "subject": kid.ID, "database": strings.Repeat("0a", 16),
		"list": []byte("subject\t" + srv.cfg.IssuerURL + "\t" + kid.ID + "\n")})
	serve := func(method, path, client, secret string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, body)
		if client != "" {
			r.SetBasicAuth(client, secret)
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, r)
		return rr
	}
	order := func(body io.Reader) chan *httptest.ResponseRecorder {
		answer := make(chan *httptest.ResponseRecorder, 1)
		go func() { answer <- serve("POST", purgeOrderPath, "kypost", "post-secret", body) }()
		return answer
	}
	reaches := func(what string, queue chan struct{}, n int) {
		t.Helper()
		for deadline := time.Now().Add(8 * time.Second); len(queue) != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d, want %d", what, len(queue), n)
			}
		}
	}
	signed := func(what string, answer chan *httptest.ResponseRecorder) {
		t.Helper()
		rr := <-answer
		var out purgeorder.Signed
		if err := json.Unmarshal(rr.Body.Bytes(), &out); rr.Code != http.StatusOK || err != nil || !out.Verify(pub) {
			t.Errorf("%s: %d %.200s", what, rr.Code, rr.Body)
		}
	}

	srv.purge.signing.active <- struct{}{} // one order signs
	waits := order(bytes.NewReader(body))
	reaches("waiting orders", srv.purge.signing.waiting, 1)
	// A malformed order needs no signature, so it is refused, and audited, without waiting.
	// The answer is only sent once its audit row is stored.
	select {
	case rr := <-order(strings.NewReader(`{"org_id":1}`)):
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_request") {
			t.Errorf("a malformed order: %d %s", rr.Code, rr.Body)
		}
	case <-time.After(5 * time.Second):
		t.Error("a malformed order waits for a signature")
	}
	pipe, slowBody := io.Pipe()
	slow := order(pipe)
	reaches("orders past authentication", srv.purge.places.active, 2)
	reaches("general slots", srv.admission.active, 0)
	for range 10 {
		if rr := serve("POST", purgeOrderPath, "", "", bytes.NewReader(body)); rr.Code != http.StatusUnauthorized {
			t.Errorf("no credentials: %d", rr.Code)
		}
		if rr := serve("POST", purgeOrderPath, "kycalendar", "cal-secret", bytes.NewReader(body)); rr.Code != http.StatusNotFound {
			t.Errorf("another app: %d", rr.Code)
		}
	}
	if rr := serve("GET", "/api/suite/orgs", "kypost", "post-secret", nil); rr.Code != http.StatusOK {
		t.Errorf("another route: %d", rr.Code)
	}
	if n, m := len(srv.purge.signing.waiting), len(srv.purge.places.active); n != 1 || m != 2 {
		t.Errorf("%d orders wait and %d have a place, want 1 and 2", n, m)
	}
	<-srv.purge.signing.active
	signed("the order that waited, while a slow body is still coming", waits)
	if _, err := slowBody.Write(body); err != nil {
		t.Fatal(err)
	}
	slowBody.Close()
	signed("the slow one", slow)

	for range cap(srv.purge.places.active) {
		srv.purge.places.active <- struct{}{}
	}
	if rr := <-order(bytes.NewReader(body)); rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Errorf("one order too many: %d", rr.Code)
	}
}
