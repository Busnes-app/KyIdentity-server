package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

func TestGuidedCompletionRequiresEveryStep(t *testing.T) {
	t.Parallel()
	for _, contact := range []string{"email", "sms"} {
		t.Run(contact, testGuidedCompletion)
	}
}

func testGuidedCompletion(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	apps := holderAppsFixture(t, s)
	if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	now := rowTime()
	grant := strings.Repeat("a", 64)
	org, err := lifecycle(s, "create", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		_, o, err := s.Platform().CreateGuidedOrg(tx, at, testCaller, NewGuidedOrg{
			NewOrg: NewOrg{
				Name: "Guided setup", HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
				HolderEmail: "holder@mail.example.test", HolderName: "Test Holder", HolderMailboxAddress: "holder@mail.example.test",
				BillingRef: "guided", Revision: 1, Apps: holderRequestedApps(),
			}, OnboardingGrantHash: crypto.HashSHA256(grant), OnboardingDeadline: now.Add(20 * time.Minute).Unix(),
		}, "guided")
		return o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	user := org.AccountHolderUserID
	assertHolderAccess(t, s, user, apps, false)
	ctx := context.Background()
	if grace := count(t, s, `SELECT grace_seconds FROM enrollment_policies WHERE scope=?`, "org:"+org.ID); grace != 0 {
		t.Fatalf("guided MFA grace = %d", grace)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM account_tokens WHERE user_id=?`, user); n != 0 {
		t.Fatalf("issued %d legacy account links", n)
	}
	var session string // the setup credential, once the credential step completes
	check := func(t *testing.T, at time.Time, want bool) {
		t.Helper()
		err := s.inTx(func(tx *sql.Tx) error {
			got, err := tryCompleteGuidedTx(tx, at, org.ID, user, crypto.HashSHA256(session))
			if err == nil && got != want {
				t.Errorf("completion = %v, want %v", got, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	update := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	check(t, now, false)
	credential := func(user, grantHash string) (setup string, err error) {
		err = s.UserWrite(user, func(tx *sql.Tx) error {
			setup, err = s.CompleteGuidedCredential(ctx, tx, user, grantHash)
			return err
		})
		return setup, err
	}
	session, err = credential(user, crypto.HashSHA256(grant))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credential(user, crypto.HashSHA256(grant)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("grant replay: %v", err)
	}
	if _, err := newSessionFor(s, user); err == nil {
		t.Fatal("pending holder obtained a normal session")
	}
	check(t, now, false)

	// Only fixtures stand in for recovery delivery, factor proof and client-side kit setup in Build A.
	update(`UPDATE users SET guided_recovery_verified_at=? WHERE org_id=? AND id=?`, now.Unix(), org.ID, user)
	check(t, now, false)
	update(`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES('fixture-factor',?,'fixture-credential','fixture-key',0,'fixture',?,?)`, user, now, now)
	update(`UPDATE users SET guided_factor_id='fixture-factor',guided_factor_bit=4 WHERE org_id=? AND id=?`, org.ID, user)
	check(t, now, false)
	update(`INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'fixture')`, org.ID, user)
	update(`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'device','device',?,?,'')`, org.ID, user, strings.Repeat("a", 80), strings.Repeat("a", 64))
	check(t, now, false)
	update(`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'recovery','recovery',?,'','')`, org.ID, user, strings.Repeat("b", 80))

	now = rowTime()
	for _, proof := range []struct {
		name, clear, restore string
		args                 []any
	}{
		{"credential", "guided_credential_at=NULL", "guided_credential_at=?", []any{now.Unix()}},
		{"verified contact", "guided_recovery_verified_at=NULL", "guided_recovery_verified_at=?", []any{now.Unix()}},
		{"proved factor", "guided_factor_id=NULL", "guided_factor_id='fixture-factor'", nil},
	} {
		t.Run(proof.name, func(t *testing.T) {
			update(`UPDATE users SET `+proof.clear+` WHERE org_id=? AND id=?`, org.ID, user)
			check(t, now, false)
			update(`UPDATE users SET `+proof.restore+` WHERE org_id=? AND id=?`, append(proof.args, org.ID, user)...)
		})
	}
	deadlineTime := time.Unix(*org.onboardingDeadline, 0).UTC()
	update(`UPDATE webauthn_challenges SET expires_at=? WHERE user_id=? AND purpose=?`, deadlineTime.Add(time.Second), user, guidedSessionPurpose)
	check(t, deadlineTime, false)
	update(`UPDATE orgs SET status='suspended',status_reason='restore_reconciliation' WHERE id=?`, org.ID)
	check(t, now, false)
	update(`UPDATE orgs SET status='active',status_reason='' WHERE id=?`, org.ID)
	// Drift in another org stays that org's work: completion reconciles only its own org.
	app := provisioningFixture(t, s, "elsewhere")
	other := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", other.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	update(`DELETE FROM account_sync_events WHERE user_id=?`, other.ID)
	update(`DELETE FROM sync_resource_state WHERE resource_id=?`, other.ID)

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := s.inTx(func(tx *sql.Tx) error {
				_, err := tryCompleteGuidedTx(tx, now, org.ID, user, crypto.HashSHA256(session))
				return err
			}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	assertHolderAccess(t, s, user, apps, true)
	checked, err := s.Platform().PlatformOrg(org.ID)
	if err != nil || checked.HostedSignupMode != "guided" || !checked.HolderActivated || checked.HostedHolderActivatedAt != nil || checked.OnboardingCompletedAt == nil || *checked.OnboardingCompletedAt != now.Unix() {
		t.Fatalf("completion not authoritative: %+v, %v", checked, err)
	}
	if live, err := s.GuidedSetupLive(ctx, session); err != nil || live {
		t.Fatalf("setup session after completion: %v, %v", live, err)
	}
	if got := pendingFor(t, s, "elsewhere", other.ID); len(got) != 0 {
		t.Fatalf("completion reconciled another org: %v", got)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM platform_events WHERE org_id=? AND type=?`, org.ID, guidedCompleted); n != 1 {
		t.Fatalf("queued %d completion events", n)
	}
	var payload string
	if err := s.db.QueryRow(`SELECT payload_json FROM platform_events WHERE org_id=? AND type=?`, org.ID, guidedCompleted).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(payload), &body); err != nil || len(body) != 11 || body["seats_used"] != float64(1) || body["at"] != float64(now.Unix()) || body["onboarding_completed_at"] != body["at"] ||
		body["revision"] != float64(checked.OrgRevision) || body["status"] != "active" || body["billing_ref"] != "guided" || body["home_region"] != "us-east-2" || body["user_id"] != user || body["org_id"] != org.ID || body["type"] != guidedCompleted || body["event_id"] == "" {
		t.Fatalf("unexpected completion payload: %s (%v)", payload, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action=? AND actor_id=?`, org.ID, guidedCompleted, user); n != 1 {
		t.Fatalf("committed %d completion audits", n)
	}
	if _, err := lifecycle(s, "stale-abandonment", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		return s.Platform().ExpireHostedOrg(tx, at, testCaller, org.ID, 2, nil, nil, now.Add(time.Hour).Unix())
	}); !errors.Is(err, ErrOrgState) {
		t.Fatalf("abandonment after completion: %v", err)
	}
	deadline := now.Add(30 * 24 * time.Hour).Unix()
	if _, err := lifecycle(s, "expiry", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		return s.Platform().ExpireHostedOrg(tx, at, testCaller, org.ID, 2, nil, checked.OnboardingCompletedAt, deadline)
	}); err != nil {
		t.Fatalf("valid expiry: %v", err)
	}
	if _, err := lifecycle(s, "wrong-resume", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		return s.Platform().ResumeHostedOrg(tx, at, testCaller, org.ID, 3, deadline+1)
	}); !errors.Is(err, ErrOrgState) {
		t.Fatalf("wrong resume deadline: %v", err)
	}
	if resumed, err := lifecycle(s, "resume", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		return s.Platform().ResumeHostedOrg(tx, at, testCaller, org.ID, 3, deadline)
	}); err != nil || resumed.OnboardingCompletedAt == nil || *resumed.OnboardingCompletedAt != now.Unix() {
		t.Fatalf("resume changed completion fact: %+v, %v", resumed, err)
	}
}

func TestCompleteGuidedCredentialRefusals(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	newGuided := func(name, grant string) string {
		t.Helper()
		org, err := lifecycle(s, "create-"+name, func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
			_, o, err := s.Platform().CreateGuidedOrg(tx, at, testCaller, NewGuidedOrg{
				NewOrg: NewOrg{
					Name: "Guided " + name, HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
					HolderEmail: name + "@mail.example.test", HolderName: "Test Holder", HolderMailboxAddress: name + "@mail.example.test",
					BillingRef: "guided-" + name, Revision: 1,
				}, OnboardingGrantHash: crypto.HashSHA256(grant), OnboardingDeadline: rowTime().Add(20 * time.Minute).Unix(),
			}, "guided-"+name)
			return o, err
		})
		if err != nil {
			t.Fatal(err)
		}
		return org.AccountHolderUserID
	}
	grantA, grantB := strings.Repeat("a", 64), strings.Repeat("c", 64)
	userA, userB := newGuided("alpha", grantA), newGuided("bravo", grantB)
	complete := func(user, grantHash string, commit bool) error {
		errRollback := errors.New("rollback")
		err := s.UserWrite(user, func(tx *sql.Tx) error {
			if _, err := s.CompleteGuidedCredential(ctx, tx, user, grantHash); err != nil || commit {
				return err
			}
			return errRollback
		})
		if errors.Is(err, errRollback) {
			return nil
		}
		return err
	}
	if got, err := s.GuidedGrantUser(ctx, grantA); err != nil || got != userA {
		t.Fatalf("grant user = %q, %v", got, err)
	}
	for name, try := range map[string]func() error{
		"another holder's grant": func() error { return complete(userA, crypto.HashSHA256(grantB), true) },
		"raw grant not its hash": func() error { return complete(userA, grantA, true) },
		"malformed hash":         func() error { return complete(userA, "x", true) },
	} {
		if err := try(); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The caller's rollback leaves the grant unspent and the step undone.
	if err := complete(userA, crypto.HashSHA256(grantA), false); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id=? AND guided_credential_at IS NULL`, userA); n != 1 {
		t.Fatal("rolled-back credential step persisted")
	}
	// register/finish: a stale registration context fails the record write, and the same
	// transaction leaves the grant unspent; then the right one spends it with the record.
	if _, err := s.RegisterGuidedCredential(ctx, userA, grantA, 1, 7, []byte("record"), nil); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("stale registration: %v", err)
	}
	if got, err := s.GuidedGrantUser(ctx, grantA); err != nil || got != userA {
		t.Fatalf("a failed record write spent the grant: %q %v", got, err)
	}
	if setup, err := s.RegisterGuidedCredential(ctx, userA, grantA, 1, 1, []byte("record"), nil); err != nil || setup == "" {
		t.Fatalf("guided registration: %v", err)
	}
	if record, version, err := s.OpaqueRecord(userA); err != nil || string(record) != "record" || version != 1 {
		t.Fatalf("record %q v%d: %v", record, version, err)
	}
	if _, err := s.RegisterGuidedCredential(ctx, userA, grantA, 1, 2, []byte("again"), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("grant replay: %v", err)
	}
	// Past onboarding_deadline the grant authorizes nothing.
	if _, err := s.db.Exec(`UPDATE webauthn_challenges SET expires_at=? WHERE user_id=?`, rowTime().Add(-time.Second), userB); err != nil {
		t.Fatal(err)
	}
	if err := complete(userB, crypto.HashSHA256(grantB), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired grant: %v", err)
	}
	// Only the guided lane: a guided-purpose grant held by any other account is refused.
	other := "not-guided"
	if err := s.DefaultOrg().CreateUser(&User{ID: other, Username: "plain", DisplayName: "Plain", Email: "plain@example.test", Role: "user", Status: "disabled", Pending: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.inTx(func(tx *sql.Tx) error {
		return putGuidedCredential(tx, other, crypto.HashSHA256(strings.Repeat("d", 64)), guidedGrantPurpose, rowTime(), rowTime().Add(time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	if err := complete(other, crypto.HashSHA256(strings.Repeat("d", 64)), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("non-guided user: %v", err)
	}
	// A guided account never holds a server-verifiable password.
	if _, err := s.db.Exec(`UPDATE users SET password_hash='fixture-hash' WHERE id=?`, userB); err == nil {
		t.Fatal("guided account accepted a password hash")
	}
}
