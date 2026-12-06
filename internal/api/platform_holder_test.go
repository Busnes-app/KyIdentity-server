package api

import (
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// A member write needs a live portal access token of that org's account holder, checked
// in the write (tenancy design, "The account holder's token on member writes"): the
// portal token alone, another org's holder, a member who is not the holder, another
// app's token, and an expired, revoked or signed-out one are all one refusal that
// changes nothing and mails nothing.
func TestPlatformMemberWritesNeedTheHolder(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	createClient(t, ps.db, "kycalendar", "confidential", "x", "", "https://cal.example.test/cb")
	allowTestAppAccess(t, ps.db, "kycalendar")
	a := ps.create("ha", "holder-ha@example.test")["id"].(string)
	holder := ps.activate("holder-ha@example.test")
	good, goodJTI, goodSession := ps.holderToken(a, holder)
	b := ps.create("hb", "holder-hb@example.test")["id"].(string)
	bToken, _, _ := ps.holderToken(b, ps.activate("holder-hb@example.test"))
	add := "/platform/v1/orgs/" + a + "/members"
	if code, _, raw := ps.call(ps.portal, "POST", add, "kid", `{"email":"kid-ha@example.test","name":"K"}`); code != 201 {
		t.Fatalf("add with the holder's token: %d %s", code, raw)
	}
	kid := ps.activate("kid-ha@example.test")
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// issued signs and records a token for user under client, in user's org.
	issued := func(user *store.User, client string) string {
		t.Helper()
		exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id=? ON CONFLICT DO NOTHING`, a, client)
		jti := uuid.NewString()
		exp := time.Now().UTC().Add(15 * time.Minute)
		if err := ps.db.RecordIssuedToken(&store.IssuedToken{JTI: jti, UserID: user.ID, ClientID: client, SessionID: goodSession, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
		return ps.signAccess(user.ID, client, jti, user.Org().String(), exp)
	}
	// A live portal token of an activated member who is not the holder.
	kidToken, _, _ := ps.holderToken(a, kid)
	ps.holders[a] = good
	// A token naming org a but signed for org b's holder: only the store can refuse it.
	bHolder, _ := ps.db.GetUserByEmail("holder-hb@example.test")
	var bJTI string
	if err := raw.QueryRow(`SELECT jti FROM issued_tokens WHERE user_id=?`, bHolder.ID).Scan(&bJTI); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, token string }{
		{"the portal token alone", ""},
		{"not a token", "not-a-jwt"},
		{"cross-org: org b's holder", bToken},
		{"cross-org: org b's holder, naming org a", ps.signAccess(bHolder.ID, "portal", bJTI, a, time.Now().UTC().Add(15*time.Minute))},
		{"wrong holder: an activated member", kidToken},
		{"another app's token", issued(holder, "kycalendar")},
		{"expired: the signed token", ps.signAccess(holder.ID, "portal", goodJTI, a, time.Now().UTC().Add(-time.Minute))},
		{"unregistered jti", ps.signAccess(holder.ID, "portal", uuid.NewString(), a, time.Now().UTC().Add(15*time.Minute))},
	}
	refused := func(name, token string) {
		t.Helper()
		holderMail := ps.mailsTo("holder-ha@example.test")
		code, out, _ := ps.callHolder(ps.portal, "POST", add, "k-"+name, `{"email":"new-ha@example.test","name":"N"}`, token)
		if code != 403 || out["error"] != "holder_token_invalid" || len(out) != 1 {
			t.Errorf("%s: %d %v", name, code, out)
		}
		if u, _ := ps.db.GetUserByEmail("new-ha@example.test"); u != nil {
			t.Fatalf("%s: the member was added", name)
		}
		if ps.mailsTo("holder-ha@example.test") != holderMail || ps.mailsTo("new-ha@example.test") != 0 {
			t.Fatalf("%s: mail was sent", name)
		}
	}
	for _, c := range cases {
		refused(c.name, c.token)
	}
	// Disable and remove are refused alike.
	for _, w := range []struct{ method, path string }{{"POST", add + "/" + kid.ID + "/disable"}, {"DELETE", add + "/" + kid.ID}} {
		if code, out, _ := ps.callHolder(ps.portal, w.method, w.path, "w"+w.method, "", ""); code != 403 || out["error"] != "holder_token_invalid" {
			t.Errorf("%s without the holder: %d %v", w.method, code, out)
		}
	}
	if u, _ := ps.db.GetUserByEmail("kid-ha@example.test"); u == nil || u.Status != "active" {
		t.Fatalf("the member after refused writes: %+v", u)
	}
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='platform.refused' AND details_json LIKE '%holder_token_invalid%'`, a).Scan(&n); err != nil || n != len(cases)+2 {
		t.Fatalf("refusals audited in the org's log: %d, want %d (%v)", n, len(cases)+2, err)
	}

	// Checked fresh: the good token stops passing when its row, session or holder changes,
	// although its signature stays valid.
	fresh := []struct{ name, sql string }{
		{"expired: the token row", `UPDATE issued_tokens SET expires_at=? WHERE jti=?`},
		{"revoked", `UPDATE issued_tokens SET revoked_at=? WHERE jti=?`},
		{"signed out: the session expired", `UPDATE sessions SET expires_at=? WHERE id=?`},
	}
	for i, f := range fresh {
		if code, _, raw := ps.callHolder(ps.portal, "POST", add, "ok-"+f.name, `{"email":"ok`+strconv.Itoa(i)+`@example.test","name":"N"}`, good); code != 201 {
			t.Fatalf("before %s: %d %s", f.name, code, raw)
		}
		past := time.Now().UTC().Add(-time.Minute)
		if i == 2 {
			exec(f.sql, past, goodSession)
		} else {
			exec(f.sql, past, goodJTI)
		}
		refused(f.name, good)
		// The next case starts from a fresh token on a fresh session.
		good, goodJTI, goodSession = ps.holderToken(a, holder)
	}
	// The holder moved by billing: the old holder's token is refused at once.
	if code, _, raw := ps.call(ps.billing, "PATCH", "/platform/v1/orgs/"+a, "move", `{"revision":2,"account_holder_user_id":"`+kid.ID+`"}`); code != 200 {
		t.Fatalf("move the holder: %d %s", code, raw)
	}
	refused("wrong holder: moved by billing", good)
}

// Without the portal's client configured, every member write is refused; reads are not.
func TestPlatformMemberWritesNeedThePortalClient(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	org := ps.create("pc", "holder-pc@example.test")["id"].(string)
	ps.holderToken(org, ps.activate("holder-pc@example.test"))
	api := newPlatformAPI(ps.srv)
	api.portalClient = ""
	ps.h = api.routes()
	if code, out, _ := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", "k", `{"email":"x-pc@example.test","name":"X"}`); code != 503 || out["error"] != "portal_client_not_configured" {
		t.Fatalf("add: %d %v", code, out)
	}
	if code, _, _ := ps.call(ps.portal, "GET", "/platform/v1/orgs/"+org+"/members", "", ""); code != 200 {
		t.Fatalf("list: %d", code)
	}
}
