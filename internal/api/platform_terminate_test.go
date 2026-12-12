package api

import (
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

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
		{"plain holder token without step-up", ps.billing, good, "step_up_required", 403},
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
		if code != 403 || out["error"] != "step_up_required" {
			t.Errorf("%s: got %d %s, want 403 step_up_required", tc.name, code, body)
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
