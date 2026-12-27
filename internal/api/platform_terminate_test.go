package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func testTOTPCodeAt(t *testing.T, secret string, step int64) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 15
	code := (binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code)
}

// setHolderSessionAuth sets authentication evidence on a holder's session and optionally
// enrolls the corresponding factor so active-org termination step-up checks can be tested.
func setHolderSessionAuth(t *testing.T, dbPath, userID, sessionID, method string, primary, factor *time.Time, enroll bool) {
	t.Helper()
	raw, err := store.OpenRawForTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE sessions SET primary_authenticated_at=?, factor_authenticated_at=?, factor_method=? WHERE id=?`,
		primary, factor, method, sessionID); err != nil {
		t.Fatal(err)
	}
	if !enroll {
		return
	}
	now := time.Now().UTC()
	switch method {
	case "totp":
		if _, err := raw.Exec(`INSERT OR IGNORE INTO mfa_methods(id,user_id,method_type,encrypted_secret,created_at) VALUES('totp-'||?,?,'totp','enc',?)`, userID, userID, now); err != nil {
			t.Fatal(err)
		}
	case "webauthn":
		if _, err := raw.Exec(`INSERT OR IGNORE INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,name,created_at) VALUES('wa-'||?,?,'cred-'||?,'spki','passkey',?)`, userID, userID, userID, now); err != nil {
			t.Fatal(err)
		}
	case "push":
		if _, err := raw.Exec(`INSERT OR IGNORE INTO native_devices(id,user_id,device_name,platform,push_token,is_mfa_approver,public_key,created_at) VALUES('dev-'||?,?,'phone','android','tok',TRUE,'pk',?)`, userID, userID, now); err != nil {
			t.Fatal(err)
		}
	}
}

// Immediate termination (tenancy design, "Immediate termination"): billing deletes an org
// with members at once, but only with its holder's token backed by fresh real-factor MFA;
// a refusal changes nothing.
func TestPlatformTerminateDeletesTheOrgAtOnce(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	org := ps.create("tm", "holder-tm@example.test")["id"].(string)
	holder := ps.activate("holder-tm@example.test")
	good, _, holderSess := ps.holderToken(org, holder)
	members := "/platform/v1/orgs/" + org + "/members"
	for _, m := range []string{"kid-tm@example.test", "new-tm@example.test"} {
		if code, _, raw := ps.call(ps.portal, "POST", members, "add-"+m, `{"email":"`+m+`","name":"M"}`); code != 201 {
			t.Fatalf("add %s: %d %s", m, code, raw)
		}
	}
	kid := ps.activate("kid-tm@example.test") // new-tm stays pending
	other := ps.create("to", "holder-to@example.test")["id"].(string)
	otherToken, _, _ := ps.holderToken(other, ps.activate("holder-to@example.test"))
	path := "/platform/v1/orgs/" + org + "/terminate"

	refusals := []struct {
		name, token, holder, want string
		code                      int
	}{
		{"billing alone", ps.billing, "", "holder_token_invalid", 403},
		{"another org's holder", ps.billing, otherToken, "holder_token_invalid", 403},
		{"a member's token", ps.billing, func() string { tok, _, _ := ps.holderToken(org, kid); return tok }(), "holder_token_invalid", 403},
		{"the portal token", ps.portal, good, "insufficient_scope", 403},
		{"plain holder token without fresh MFA", ps.billing, good, "fresh_mfa_required", 403},
	}
	ps.holders[org] = good
	for _, c := range refusals {
		if code, out, _ := ps.callHolder(c.token, "POST", path, "r-"+c.name, "", c.holder); code != c.code || out["error"] != c.want {
			t.Errorf("%s: %d %v", c.name, code, out)
		}
	}
	if o, err := ps.db.Platform().PlatformOrg(org); err != nil || o.Status != "active" {
		t.Fatalf("after refusals: %+v %v", o, err)
	}

	now := time.Now().UTC()
	setHolderSessionAuth(t, ps.srv.cfg.DBPath, holder.ID, holderSess, "totp", &now, &now, true)
	// The token minted before the session gained fresh MFA stays refused.
	if code, out, body := ps.callHolder(ps.billing, "POST", path, "t1-pre-mfa", "", good); code != 403 || out["error"] != "fresh_mfa_required" {
		t.Fatalf("pre-mfa token after session upgrade: %d %s", code, body)
	}
	// A fresh token issued on the upgraded session succeeds.
	freshJTI := "fresh-terminate-" + org
	freshExp := time.Now().UTC().Add(15 * time.Minute)
	if err := ps.db.RecordIssuedToken(&store.IssuedToken{JTI: freshJTI, UserID: holder.ID, ClientID: "portal", SessionID: holderSess, ExpiresAt: freshExp}); err != nil {
		t.Fatal(err)
	}
	ps.holders[org] = ps.signAccess(holder.ID, "portal", freshJTI, org, freshExp)
	// Nobody else could still export: one member left, the other never activated.
	db, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE users SET status='disabled' WHERE id=?`, kid.ID); err != nil {
		t.Fatal(err)
	}
	code, out, body := ps.call(ps.billing, "POST", path, "t1", "")
	if code != 200 || out["status"] != "deleted" {
		t.Fatalf("terminate: %d %s", code, body)
	}
	for _, addr := range []string{"holder-tm@example.test", "kid-tm@example.test", "new-tm@example.test"} {
		if u, _ := ps.db.GetUserByEmail(addr); u != nil {
			t.Errorf("%s survived", addr)
		}
	}
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := raw.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT COUNT(*) FROM erased_subjects WHERE org_id=?`, org); n != 3 {
		t.Errorf("tombstones: %d, want 3", n)
	}
	if n := count(`SELECT COUNT(*) FROM org_erasures WHERE org_id=? AND holder_user_id=? AND immediate`, org, holder.ID); n != 1 {
		t.Errorf("erasure record: %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM audit_events WHERE org_id IS NULL AND action='platform.org_terminated' AND target_id=?`, org); n != 1 {
		t.Errorf("platform audit rows: %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM audit_events WHERE org_id=?`, org); n != 0 {
		t.Errorf("the org's own log survived: %d rows", n)
	}
	events := ps.events(org)
	if last := events[len(events)-1]; last["type"] != "org.deleted" || last["status"] != "deleted" {
		t.Errorf("last event: %v", last)
	}

	// The same key replays the answer; the other org is untouched.
	if code, _, again := ps.call(ps.billing, "POST", path, "t1", ""); code != 200 || again != body {
		t.Errorf("replay: %d %s", code, again)
	}
	if o, err := ps.db.Platform().PlatformOrg(other); err != nil || o.Status != "active" {
		t.Errorf("other org: %+v %v", o, err)
	}
}

// With another activated member, a termination is Delete everything with members: the holder is
// out at once, the member is told and has 7 days to export, and nobody can take it back.
func TestPlatformTerminateGivesMembersSevenDays(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	org := ps.create("tw", "holder-tw@example.test")["id"].(string)
	holder := ps.activate("holder-tw@example.test")
	token, _, sess := ps.holderToken(org, holder)
	ps.holders[org] = token
	if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", "add", `{"email":"kid-tw@example.test","name":"M"}`); code != 201 {
		t.Fatalf("add: %d %s", code, raw)
	}
	kid := ps.activate("kid-tw@example.test")
	at := time.Now().UTC()
	setHolderSessionAuth(t, ps.srv.cfg.DBPath, holder.ID, sess, "totp", &at, &at, true)
	expires := at.Add(15 * time.Minute)
	if err := ps.db.RecordIssuedToken(&store.IssuedToken{JTI: "fresh-tw", UserID: holder.ID, ClientID: "portal", SessionID: sess, ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	ps.holders[org] = ps.signAccess(holder.ID, "portal", "fresh-tw", org, expires)
	path := "/platform/v1/orgs/" + org
	code, out, body := ps.call(ps.billing, "POST", path+"/terminate", "t", "")
	after, _ := out["delete_after"].(float64)
	if left := time.Until(time.Unix(int64(after), 0)); code != 200 || out["status"] != "deletion_scheduled" || left < 7*24*time.Hour-time.Minute || left > 7*24*time.Hour {
		t.Fatalf("terminate: %d %s", code, body)
	}
	if code, _, again := ps.call(ps.billing, "POST", path+"/terminate", "t", ""); code != 200 || again != body {
		t.Errorf("replay: %d %s", code, again)
	}
	events := ps.events(org)
	if last := events[len(events)-1]; last["type"] != "org.deletion_scheduled" || last["status"] != "deletion_scheduled" {
		t.Errorf("last event: %v", last)
	}
	var told []store.EraseNotice
	if _, err := ps.db.Platform().SendEraseNotices(context.Background(), time.Now().UTC(), func(n store.EraseNotice) error { told = append(told, n); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(told) != 1 || told[0].Email != kid.Email || told[0].Reason != store.EndReasonHolder || told[0].DeleteAfter.Unix() != int64(after) {
		t.Errorf("told %+v", told)
	}
	session := func(user string) error {
		now := time.Now().UTC()
		return ps.db.CreateSession(&store.Session{ID: uuid.NewString(), UserID: user, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(time.Hour)})
	}
	if err := session(holder.ID); !errors.Is(err, store.ErrOrgSuspended) {
		t.Errorf("the holder signs in again: %v", err)
	}
	if err := session(kid.ID); err != nil {
		t.Errorf("the member can't export: %v", err)
	}
	if code, _, raw := ps.call(ps.billing, "POST", path+"/resume", "back", `{"revision":99}`); code != 409 {
		t.Errorf("billing takes it back: %d %s", code, raw)
	}
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='platform.org_terminated' AND target_id=?`, org, org).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d audit rows, %v", n, err)
	}
}

// A suspended org's holder has no live token (suspension revokes every grant), so a
// terminate is refused and the org stays as it is.
func TestPlatformTerminateRefusesASuspendedOrg(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	org := ps.create("ts", "holder-ts@example.test")["id"].(string)
	ps.holderToken(org, ps.activate("holder-ts@example.test"))
	if code, _, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/suspend", "s", `{"reason":"payment","revision":2}`); code != 200 {
		t.Fatalf("suspend: %d %s", code, raw)
	}
	if code, out, _ := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/terminate", "t", ""); code != 403 || out["error"] != "holder_token_invalid" {
		t.Fatalf("terminate a suspended org: %d %v", code, out)
	}
	if o, err := ps.db.Platform().PlatformOrg(org); err != nil || o.Status != "suspended" {
		t.Fatalf("after: %+v %v", o, err)
	}
}

func TestPlatformTerminateRefusesWithoutFreshFactorStepUp(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	org := ps.create("stepup", "holder-stepup@example.test")["id"].(string)
	holder := ps.activate("holder-stepup@example.test")
	tok, _, sessID := ps.holderToken(org, holder)
	path := "/platform/v1/orgs/" + org + "/terminate"

	now := time.Now().UTC()
	fresh := now.Add(-1 * time.Minute)
	stale := now.Add(-6 * time.Minute)
	future := now.Add(2 * time.Minute)
	earlier := now.Add(-2 * time.Minute)

	refusedCases := []struct {
		name            string
		method          string
		primary, factor *time.Time
		enroll          bool
		workstation     string
	}{
		{"plain session without factor", "", nil, nil, false, ""},
		{"password only fresh", "", &fresh, nil, false, ""},
		{"recovery code fresh", "recovery", &fresh, &fresh, false, ""},
		{"unenrolled totp fresh", "totp", &fresh, &fresh, false, ""},
		{"stale mfa over 5m", "totp", &stale, &stale, true, ""},
		{"stale primary with fresh factor", "totp", &stale, &fresh, true, ""},
		{"future factor timestamp", "totp", &fresh, &future, true, ""},
		{"factor before primary", "totp", &fresh, &earlier, true, ""},
		{"workstation session", "totp", &fresh, &fresh, true, "ws-client"},
	}

	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	for _, tc := range refusedCases {
		setHolderSessionAuth(t, ps.srv.cfg.DBPath, holder.ID, sessID, tc.method, tc.primary, tc.factor, tc.enroll)
		if tc.workstation != "" {
			if _, err := raw.Exec(`UPDATE sessions SET workstation_client_id=? WHERE id=?`, tc.workstation, sessID); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := raw.Exec(`UPDATE sessions SET workstation_client_id=NULL WHERE id=?`, sessID); err != nil {
				t.Fatal(err)
			}
		}
		code, out, body := ps.callHolder(ps.billing, "POST", path, "k-"+tc.name, "", tok)
		if code != 403 || out["error"] != "fresh_mfa_required" || out["prompt"] != "login" || out["required_acr"] != oauth.MFAACR || out["max_age"] != float64(300) {
			t.Errorf("%s: got %d %s, want 403 fresh_mfa_required with prompt=login, required_acr=%s, max_age=300", tc.name, code, body, oauth.MFAACR)
		}
		if o, err := ps.db.Platform().PlatformOrg(org); err != nil || o.Status != "active" {
			t.Fatalf("%s: org status=%+v err=%v", tc.name, o, err)
		}
	}

	// Fresh passkey-only sign-in (webauthn with primary == factor within 5 minutes) succeeds.
	if _, err := raw.Exec(`UPDATE sessions SET workstation_client_id=NULL WHERE id=?`, sessID); err != nil {
		t.Fatal(err)
	}
	setHolderSessionAuth(t, ps.srv.cfg.DBPath, holder.ID, sessID, "webauthn", &fresh, &fresh, true)
	code, out, body := ps.callHolder(ps.billing, "POST", path, "k-passkey-ok", "", tok)
	if code != 200 || out["status"] != "deleted" {
		t.Fatalf("fresh passkey step-up terminate: got %d %s, want 200 deleted", code, body)
	}
}

// TestPlatformTerminateRecoversViaFreshOIDCReauth exercises the real authentication and
// OIDC authorization-code flow end-to-end: an older portal session gets 403
// fresh_mfa_required, and completing OIDC fresh re-authentication (prompt=login,
// max_age=0, acr_values=urn:kysignon:acr:mfa) without signing out yields a fresh portal
// access token that terminates the active org.
func TestPlatformTerminateRecoversViaFreshOIDCReauth(t *testing.T) {
	t.Parallel()
	ps := planSuite(t)
	const email = "reauth-holder@example.test"
	org := ps.create("reauth", email)["id"].(string)
	ps.activate(email)
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,TRUE FROM app_registry WHERE client_id='portal' ON CONFLICT DO NOTHING`, org); err != nil {
		t.Fatal(err)
	}

	browser := interactionBrowser(t, ps.srv)
	// First sign-in enters restricted enrollment session; enroll real TOTP and complete MFA login.
	r := browser("POST", "/api/auth/login", map[string]string{"username": email, "password": "correct-horse-battery"})
	if r.Code != 200 {
		t.Fatalf("initial sign-in: %d %s", r.Code, r.Body.String())
	}
	totpCode := enrollTOTP(t, ps.srv, browser, sessionCookie(r).Value)
	r = browser("POST", "/api/auth/login", map[string]string{"username": email, "password": "correct-horse-battery"})
	var step LoginResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &step) != nil || !step.MFARequired {
		t.Fatalf("mfa login start: %d %s", r.Code, r.Body.String())
	}
	r = browser("POST", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": step.MFAToken, "code": totpCode})
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"restricted":false`) {
		t.Fatalf("mfa login finish: %d %s", r.Code, r.Body.String())
	}
	reauthCode := testTOTPCodeAt(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Now().Unix()/30+1)

	exchangePortalToken := func(verifier string, extra url.Values) string {
		t.Helper()
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{
			"client_id":             {"portal"},
			"redirect_uri":          {"https://billing.example.test/cb"},
			"response_type":         {"code"},
			"scope":                 {"openid email"},
			"state":                 {"st-" + verifier},
			"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
			"code_challenge_method": {"S256"},
		}
		for k, vs := range extra {
			q[k] = vs
		}
		rr := browser("GET", "/oauth/authorize?"+q.Encode(), nil)
		if rr.Code != http.StatusFound {
			t.Fatalf("authorize: %d %s", rr.Code, rr.Body.String())
		}
		loc, _ := url.Parse(rr.Header().Get("Location"))
		if inter := loc.Query().Get("interaction"); inter != "" {
			// Fresh re-auth prompted without signing out: complete OPAQUE + TOTP under interaction.
			r1 := browser("POST", "/api/auth/login", map[string]string{"username": email, "password": "correct-horse-battery", "interaction": inter})
			var s2 LoginResponse
			if r1.Code != 200 || json.Unmarshal(r1.Body.Bytes(), &s2) != nil || !s2.MFARequired {
				t.Fatalf("reauth login start: %d %s", r1.Code, r1.Body.String())
			}
			r2 := browser("POST", "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": s2.MFAToken, "code": reauthCode})
			if r2.Code != 200 {
				t.Fatalf("reauth totp finish: %d %s", r2.Code, r2.Body.String())
			}
			rr = browser("GET", "/oauth/authorize?interaction="+url.QueryEscape(inter), nil)
			if rr.Code != http.StatusFound {
				t.Fatalf("authorize resume: %d %s", rr.Code, rr.Body.String())
			}
			loc, _ = url.Parse(rr.Header().Get("Location"))
		}
		code := loc.Query().Get("code")
		if code == "" {
			t.Fatalf("missing auth code in redirect: %s", rr.Header().Get("Location"))
		}
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://billing.example.test/cb"},
			"client_id":     {"portal"},
			"client_secret": {"portal-secret"},
			"code_verifier": {verifier},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tr := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(tr, req)
		var tokResp struct {
			AccessToken string `json:"access_token"`
		}
		if tr.Code != http.StatusOK || json.Unmarshal(tr.Body.Bytes(), &tokResp) != nil || tokResp.AccessToken == "" {
			t.Fatalf("/oauth/token: %d %s", tr.Code, tr.Body.String())
		}
		return tokResp.AccessToken
	}

	// Obtain an initial portal token, then age its login session past the 5-minute freshness window.
	staleTok := exchangePortalToken("verifier-initial-portal-session-0123456789abcdef", nil)
	staleAt := time.Now().UTC().Add(-6 * time.Minute)
	if _, err := raw.Exec(`UPDATE sessions SET primary_authenticated_at=?, factor_authenticated_at=? WHERE user_id=(SELECT id FROM users WHERE email=?)`,
		staleAt, staleAt, email); err != nil {
		t.Fatal(err)
	}

	path := "/platform/v1/orgs/" + org + "/terminate"
	if code, out, body := ps.callHolder(ps.billing, "POST", path, "stale-reauth", "", staleTok); code != 403 || out["error"] != "fresh_mfa_required" || out["prompt"] != "login" || out["required_acr"] != oauth.MFAACR {
		t.Fatalf("stale portal token: got %d %s, want 403 fresh_mfa_required", code, body)
	}

	// Without signing out, complete OIDC fresh MFA re-authentication and terminate the org.
	freshTok := exchangePortalToken("verifier-fresh-reauth-session-0123456789abcdef", url.Values{
		"prompt":     {"login"},
		"max_age":    {"0"},
		"acr_values": {oauth.MFAACR},
	})
	// The earlier token from before re-authentication must stay rejected even though the
	// underlying browser session was renewed in place.
	if code, out, body := ps.callHolder(ps.billing, "POST", path, "stale-after-reauth", "", staleTok); code != 403 || out["error"] != "fresh_mfa_required" {
		t.Fatalf("stale portal token after reauth: got %d %s, want 403 fresh_mfa_required", code, body)
	}
	if code, out, body := ps.callHolder(ps.billing, "POST", path, "fresh-reauth", "", freshTok); code != 200 || out["status"] != "deleted" {
		t.Fatalf("fresh OIDC reauth terminate: got %d %s, want 200 deleted", code, body)
	}
}
