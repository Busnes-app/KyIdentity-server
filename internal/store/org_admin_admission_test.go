package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

func TestOrgPlanPrepareRetryAfterDeadline(t *testing.T) {
	for _, state := range []string{"prepared", "provider_ready", "compensating", "cancelled", "admitted"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			s, o, user := oaLegacy(t)
			ctx := context.Background()
			deadline := rowTime().Add(time.Hour)
			transition, err := o.PrepareOrgPlan(ctx, user, "family", "test-admission", deadline)
			if err != nil {
				t.Fatal(err)
			}
			switch state {
			case "provider_ready":
				err = o.RecordOrgPlanReady(ctx, transition.ID, "ready", 1)
			case "compensating", "cancelled":
				err = o.CancelOrgPlan(ctx, transition.ID)
				if err == nil && state == "cancelled" {
					err = o.ConfirmOrgPlanCancelled(ctx, transition.ID)
				}
			case "admitted":
				oaAdmit(t, s, o, user)
			}
			if err != nil {
				t.Fatal(err)
			}
			beforeAudits := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=?`, o.org)
			if err := s.inTx(func(tx *sql.Tx) error {
				retained, err := orgPlanTransitionTx(tx, o.org, transition.ID)
				if err != nil {
					return err
				}
				if retained.State != state {
					t.Fatalf("state = %s, want %s", retained.State, state)
				}
				// Advance only the preparation clock: use the original arguments,
				// with its original deadline now in the past, without housekeeping.
				now := deadline.Add(time.Hour)
				retry, err := prepareOrgPlanTx(tx, o.org, user, "family", "test-admission", deadline, now, nil)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(retry, retained) {
					t.Fatalf("retry changed retained outcome: %+v -> %+v", retained, retry)
				}
				for _, args := range []struct{ user, plan, key string }{{"another-user", "family", "test-admission"}, {user, "business", "test-admission"}, {user, "family", "new-request"}} {
					if _, err := prepareOrgPlanTx(tx, o.org, args.user, args.plan, args.key, deadline, now, nil); !errors.Is(err, ErrOrgAdminState) {
						t.Fatalf("invalid retry/new expired request: %v", err)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=?`, o.org) != 1 || count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=?`, o.org) != beforeAudits {
				t.Fatal("retry wrote a transition or audit")
			}
		})
	}
}

func TestOrgPlanPrepareReplacesExpiredReservationWithoutWorker(t *testing.T) {
	for _, failAudit := range []bool{false, true} {
		t.Run(fmt.Sprintf("audit-failure=%t", failAudit), func(t *testing.T) {
			t.Parallel()
			s, o, user := oaLegacy(t)
			// Reserve through the real legacy path in the past. The immutable
			// deadline is already due and no expiry worker runs in this test.
			if err := s.inTx(func(tx *sql.Tx) error {
				if _, err := tx.Exec(`UPDATE org_member_roles SET state='cancelled',grant_revision=grant_revision+1 WHERE org_id=?`, o.org); err != nil {
					return err
				}
				if _, err := tx.Exec(`DELETE FROM org_member_roles WHERE org_id=?`, o.org); err != nil {
					return err
				}
				return reserveLegacyOrgAdminTx(tx, o.org, user, rowTime().Add(-25*time.Hour))
			}); err != nil {
				t.Fatal(err)
			}
			var oldGrant string
			if err := s.db.QueryRow(`SELECT grant_id FROM org_member_roles WHERE org_id=?`, o.org).Scan(&oldGrant); err != nil {
				t.Fatal(err)
			}
			deadline := rowTime().Add(time.Hour)
			if failAudit {
				tr := tenancyTrigger{"oa_expiry_audit_failure", "BEFORE INSERT", "audit_events", `NEW.action='org_admin.expired'`, "injected expiry audit failure"}
				ddl := sqliteTriggerSQL(tr, tr.refusal)
				if s.postgres {
					ddl = pgTriggerSQL(tr, tr.refusal)
				}
				oaExec(t, s, ddl)
				if _, err := o.PrepareOrgPlan(context.Background(), user, "family", "replace", deadline); err == nil {
					t.Fatal("preparation ignored expiry audit failure")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND grant_id=? AND state='pending' AND grant_revision=1`, o.org, oldGrant) != 1 || count(t, s, `SELECT COUNT(*) FROM org_admin_grant_history WHERE grant_id=?`, oldGrant) != 0 || count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=?`, o.org) != 0 {
					t.Fatal("failed preparation retained retirement or replacement")
				}
				drop := `DROP TRIGGER oa_expiry_audit_failure`
				if s.postgres {
					drop += ` ON audit_events`
				}
				oaExec(t, s, drop)
			}
			transition, err := o.PrepareOrgPlan(context.Background(), user, "family", "replace", deadline)
			if err != nil {
				t.Fatal(err)
			}
			if transition.GrantID == oldGrant || count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND grant_id=? AND state='pending' AND grant_revision=1 AND expires_at=?`, o.org, transition.GrantID, deadline.Unix()) != 1 {
				t.Fatal("replacement did not create a fresh reservation")
			}
			if count(t, s, `SELECT COUNT(*) FROM org_admin_grant_history WHERE org_id=? AND grant_id=? AND state='expired' AND grant_revision=2`, o.org, oldGrant) != 1 {
				t.Fatal("expired reservation lost its terminal history")
			}
			if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND target_id=? AND action='org_admin.expired' AND actor_id='expiry' AND outcome='success'`, o.org, oldGrant) != 1 || count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND target_id=? AND action='org_admin.lifecycle_removed' AND outcome='success'`, o.org, user) != 2 {
				t.Fatal("replacement bypassed audited expiry lifecycle")
			}
			if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, o.org) != 0 {
				t.Fatal("preparation conferred an appointment")
			}
		})
	}
}

func TestOrgPlanSharedSignupGateOff(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	org, h := platformOrg(t, s, "gate-off")
	if org.Status != "active" || org.Plan != "family" || !h.Pending {
		t.Fatal("default signup changed", org, h)
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND org_admin_admission='legacy_pending'`, org.ID) != 1 {
		t.Fatal("signup not grandfathered")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=?`, org.ID) != 0 {
		t.Fatal("default signup began admission saga")
	}
	var raw string
	if err := s.db.QueryRow(`SELECT token_hash FROM account_tokens WHERE user_id=?`, h.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	// Existing activation remains the same mailed-link/OPAQUE operation.
	raw, err := s.Org(h.Org()).IssueAccountToken(h.ID, "activation", "email", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-opaque-record"), nil); err != nil {
		t.Fatal("legacy signup activation:", err)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, org.ID) != 0 {
		t.Fatal("activation admitted Org Admin")
	}
}

func TestOrgPlanExistingHolderVerification(t *testing.T) {
	for _, marker := range []string{"email", "passkey-activation", "guided-completion", "none", "passkey-flag-only", "guided-recovery-only"} {
		t.Run(marker, func(t *testing.T) {
			t.Parallel()
			s, o, user := oaLegacy(t)
			if marker != "email" {
				oaExec(t, s, `UPDATE users SET email_verified_at=NULL WHERE org_id=? AND id=?`, o.org, user)
			}
			switch marker {
			case "passkey-activation":
				// Begin at the existing verified ceremony boundary, then let the
				// production activation operation record its durable marker.
				oaExec(t, s, `UPDATE users SET pending=TRUE,status='disabled' WHERE org_id=? AND id=?`, o.org, user)
				grant := strings.Repeat("c", 64)
				if err := s.inTx(func(tx *sql.Tx) error {
					return stageHostedPasskey(tx, o.org, user, crypto.HashSHA256(grant), rowTime())
				}); err != nil {
					t.Fatal(err)
				}
				if err := o.ActivateHostedPasskey(grant, &WebAuthnCredential{ID: "verified-passkey", UserID: user, CredentialID: "verified-credential", PublicKeySPKI: "fixture-key"}, nil); err != nil {
					t.Fatal(err)
				}
			case "passkey-flag-only":
				oaExec(t, s, `UPDATE users SET hosted_passkey=TRUE WHERE org_id=? AND id=?`, o.org, user)
			case "guided-completion", "guided-recovery-only":
				now := rowTime().Unix()
				if marker == "guided-completion" {
					oaExec(t, s, `UPDATE orgs SET onboarding_deadline=?,onboarding_completed_at=? WHERE id=?`, now+3600, now, o.org)
				}
				oaExec(t, s, `UPDATE users SET hosted_guided=TRUE,guided_recovery_verified_at=? WHERE org_id=? AND id=?`, now, o.org, user)
			}
			ctx := context.Background()
			transition, err := o.PrepareOrgPlan(ctx, user, "family", "verify-holder", rowTime().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if err := o.RecordOrgPlanReady(ctx, transition.ID, "provider-result", 1); err != nil {
				t.Fatal(err)
			}
			a := oaActor(t, s, user, orgAdminOperation("admit", transition.ID, transition.AdminRevision)+":"+transition.GrantID)
			proof, err := o.StageOrgPlanAcceptance(ctx, transition.ID, a, "")
			if err != nil {
				t.Fatal(err)
			}
			_, err = o.AdmitOrgPlan(ctx, transition.ID, user, a.SessionID, proof)
			allowed := marker == "email" || marker == "passkey-activation" || marker == "guided-completion"
			if allowed {
				if err != nil {
					t.Fatal(err)
				}
				oaPermanent(t, s, o.org)
			} else if err == nil {
				t.Fatal("unverified holder admitted")
			} else if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='accepted'`, o.org) != 0 {
				t.Fatal("refused admission left an accepted grant")
			}
		})
	}
}

func oaGuided(t *testing.T) (*Store, *OrgStore, string, string, *OrgPlanTransition) {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	platformTestTokenRow(t, s)
	oaSetAdmission(t, s, true)
	if _, _, err := s.SetSuiteEmailDomains([]string{"mail.example.test"}, &AuditEvent{Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	now := rowTime()
	grant := strings.Repeat("a", 64)
	on := true
	if err := s.CreateOAuthClient(&OAuthClient{ID: "signup-app", ClientName: "Signup app", ClientType: "public", RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	org, err := lifecycle(s, "create", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		_, o, err := s.Platform().CreateGuidedOrg(tx, at, testCaller, NewGuidedOrg{NewOrg: NewOrg{Name: "Shared onboarding", HomeRegion: "us-east-2", Plan: "family", MaxSeats: 5, StorageBytes: 10 << 30, HolderEmail: "holder@mail.example.test", HolderName: "Holder", HolderMailboxAddress: "holder@mail.example.test", BillingRef: "guided", Revision: 1, Apps: map[string]OrgApp{"signup-app": {Enabled: &on}}}, OnboardingGrantHash: crypto.HashSHA256(grant), OnboardingDeadline: now.Add(20 * time.Minute).Unix()}, "guided")
		return o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	user := org.AccountHolderUserID
	o := s.Org(OrgID{org.ID})
	if org.Status != "provisioning" || org.Plan != "" {
		t.Fatal("shared entitlement exposed", org)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND enabled`, o.org) != 0 {
		t.Fatal("apps enabled before admission")
	}
	var id string
	if err := s.db.QueryRow(`SELECT id FROM org_plan_transitions WHERE org_id=?`, o.org).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var setup string
	if err := s.UserWrite(user, func(tx *sql.Tx) error {
		var err error
		setup, err = s.CompleteGuidedCredential(context.Background(), tx, user, crypto.HashSHA256(grant))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// These are the existing onboarding verifier's persisted facts; no request
	// supplies a factor method, enrollment flag or account activation assertion.
	oaExec(t, s, `UPDATE users SET guided_recovery_verified_at=? WHERE org_id=? AND id=?`, now.Unix(), o.org, user)
	oaExec(t, s, `INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES('factor',?,'credential','fixture-key',0,'fixture',?,?)`, user, now, now)
	if err := s.inTx(func(tx *sql.Tx) error { return setGuidedFactorTx(tx, now, OrgID{o.org}, user, "factor", 4) }); err != nil {
		t.Fatal(err)
	}
	oaExec(t, s, `INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'fixture')`, o.org, user)
	for _, kind := range []string{"device", "recovery"} {
		hash := ""
		if kind == "device" {
			hash = strings.Repeat("b", 64)
		}
		oaExec(t, s, `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,?,?,?,?,'')`, o.org, user, kind, kind, strings.Repeat("a", 80), hash)
	}
	var transition *OrgPlanTransition
	if err := s.inTx(func(tx *sql.Tx) error {
		var err error
		transition, err = orgPlanTransitionTx(tx, o.org, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s, o, user, setup, transition
}

func TestOrgPlanSharedSignup(t *testing.T) {
	t.Parallel()
	s, o, user, setup, tx := oaGuided(t)
	ctx := context.Background()
	if err := s.inTx(func(dbtx *sql.Tx) error {
		done, err := tryCompleteGuidedTx(dbtx, rowTime(), o.org, user, crypto.HashSHA256(setup))
		if done {
			t.Fatal("onboarding activated without acceptance")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := newSessionFor(s, user); err == nil {
		t.Fatal("pending purchaser obtained ordinary session")
	}
	if _, err := o.StageOrgPlanAcceptance(ctx, tx.ID, OrgAdminActor{UserID: user}, setup); err == nil {
		t.Fatal("accepted before provider readiness")
	}
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err != nil {
		t.Fatal(err)
	}
	proof, err := o.StageOrgPlanAcceptance(ctx, tx.ID, OrgAdminActor{UserID: user}, setup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.AdmitOrgPlan(ctx, tx.ID, user, "wrong-session", proof); err == nil {
		t.Fatal("onboarding proof escaped session binding")
	}
	if _, err := o.AdmitOrgPlan(ctx, tx.ID, user, setup, proof); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM users WHERE org_id=? AND id=? AND status='active' AND NOT pending`, o.org, user) != 1 {
		t.Fatal("admission did not activate")
	}
	oaPermanent(t, s, o.org)
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan='family' AND status='active' AND org_admin_admission='admitted'`, o.org) != 1 {
		t.Fatal("admission not atomic")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND enabled`, o.org) != 1 {
		t.Fatal("admission lost requested apps")
	}
}

func TestOrgPlanRecipientNeverAccepts(t *testing.T) {
	t.Parallel()
	s, o, user, setup, tx := oaGuided(t)
	ctx := context.Background()
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err != nil {
		t.Fatal(err)
	}
	proof, err := o.StageOrgPlanAcceptance(ctx, tx.ID, OrgAdminActor{UserID: user}, setup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Platform().RunDueExpiries(rowTime().Add(25 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.AdmitOrgPlan(ctx, tx.ID, user, setup, proof); err == nil {
		t.Fatal("expired admission revived")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=? AND state='compensating'`, o.org) != 1 {
		t.Fatal("deadline released compensation slot")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, o.org) != 0 {
		t.Fatal("deadline created authority")
	}
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "late-success", 2); err == nil {
		t.Fatal("late readiness revived cancelled transition")
	}
	if err := o.ConfirmOrgPlanCancelled(ctx, tx.ID); err != nil {
		t.Fatal(err)
	}
}

func TestOrgAdminConcurrentAcceptRevoke(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	g := oaGrant(t, s, o, user, "recipient", false)
	rev := oaRevision(t, s, o.org)
	accept := oaActor(t, s, "recipient", orgAdminOperation("accept", g.ID, rev)+":1")
	end := oaActor(t, s, user, orgAdminOperation("end", g.ID, rev)+":1")
	stores := replicasOf(t, s, 2)
	for _, db := range stores {
		oaSetAdmission(t, db, true)
	}
	results := race(stores, 1, func(i int, db *Store) error {
		oo := db.Org(OrgID{o.org})
		if i == 0 {
			return oo.AcceptOrgAdminGrant(context.Background(), accept, g.ID, 1, rev)
		}
		return oo.EndOrgAdminGrant(context.Background(), end, g.ID, 1, rev)
	})
	success := 0
	for _, err := range results {
		if err == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("accept/revoke winners=%d: %v", success, results)
	}
	oaPermanent(t, s, o.org)
	if results[0] == nil { // A newer revision requires a new confirmation to demote.
		rev = oaRevision(t, s, o.org)
		a := oaActor(t, s, user, orgAdminOperation("end", g.ID, rev)+":2")
		if err := o.EndOrgAdminGrant(context.Background(), a, g.ID, 2, rev); err != nil {
			t.Fatal(err)
		}
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=? AND user_id='recipient'`, o.org) != 0 {
		t.Fatal("cancelled or demoted recipient retained appointment")
	}
}

func TestOrgAdminSharedToPersonalDowngrade(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	ctx := context.Background()
	var pr int64
	if err := s.db.QueryRow(`SELECT plan_revision FROM orgs WHERE id=?`, o.org).Scan(&pr); err != nil {
		t.Fatal(err)
	}
	rev := oaRevision(t, s, o.org)
	confirm := func(retirement string) OrgAdminActor {
		return oaActor(t, s, user, orgAdminOperation("personal", user, rev)+fmt.Sprintf(":%d:%s", pr, retirement))
	}
	if err := o.DowngradeOrgToPersonal(ctx, confirm(""), user, OrgSigningRetirement{}, pr, rev); err == nil {
		t.Fatal("unresolved signing retirement accepted")
	}
	oaMember(t, s, o, "other")
	if err := o.DowngradeOrgToPersonal(ctx, confirm("retired"), user, OrgSigningRetirement{id: "retired", org: o.org, user: user, planRevision: pr, adminRevision: rev}, pr, rev); err == nil {
		t.Fatal("unresolved offboarding accepted")
	}
	oaExec(t, s, `DELETE FROM users WHERE org_id=? AND id='other'`, o.org)
	if err := o.DowngradeOrgToPersonal(ctx, confirm("retired"), user, OrgSigningRetirement{id: "retired", org: o.org, user: user, planRevision: pr, adminRevision: rev}, pr, rev); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, o.org) != 0 {
		t.Fatal("Personal retained Org Admin")
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan='personal' AND account_holder_user_id=?`, o.org, user) != 1 {
		t.Fatal("sole holder not preserved")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='revoked'`, o.org) != 1 {
		t.Fatal("grants not revoked")
	}
	next, err := o.PrepareOrgPlan(ctx, user, "family", "later-upgrade", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND grant_id=? AND state='pending'`, o.org, next.GrantID) != 1 {
		t.Fatal("upgrade revived old acceptance")
	}
}

func TestOrgAdminHolderErasure(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "replacement")
	oaGrant(t, s, o, user, "replacement", true)
	oaExec(t, s, `INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'holder-keys'),(?,'replacement','replacement-keys')`, o.org, user, o.org)
	var grant string
	if err := s.db.QueryRow(`SELECT grant_id FROM org_member_roles WHERE org_id=? AND user_id=?`, o.org, user).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, "replacement", orgAdminOperation("end", grant, rev)+":2")
	if err := o.EndOrgAdminGrant(context.Background(), a, grant, 2, rev); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM keyrings WHERE org_id=?`, o.org) != 2 {
		t.Fatal("demotion removed personal keys")
	}
	scope, err := o.ErasureScope(user)
	if err != nil || scope.Holder || scope.OtherMembers != 0 {
		t.Fatalf("admitted holder erasure scope=%+v error=%v", scope, err)
	}
	// Erasing the contact is ordinary self-erasure, with last-admin protection.
	result, err := erase(t, s, o.org, user, "totp")
	if err != nil {
		t.Fatal(err)
	}
	if result.Holder || !result.Deleted {
		t.Fatalf("contact erased organization: %+v", result)
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND status='active'`, o.org) != 1 {
		t.Fatal("organization lost")
	}
	oaPermanent(t, s, o.org)
	if count(t, s, `SELECT COUNT(*) FROM keyrings WHERE org_id=? AND user_id='replacement' AND version='replacement-keys'`, o.org) != 1 {
		t.Fatal("holder erasure changed another member's keys")
	}
}

func oaFailAudit(t *testing.T, s *Store, action string) func() {
	t.Helper()
	tr := tenancyTrigger{"oa_fail_audit", "BEFORE INSERT", "audit_events", `NEW.action='` + action + `'`, "injected write failure"}
	ddl := sqliteTriggerSQL(tr, tr.refusal)
	if s.postgres {
		ddl = pgTriggerSQL(tr, tr.refusal)
	}
	oaExec(t, s, ddl)
	return func() {
		drop := `DROP TRIGGER oa_fail_audit`
		if s.postgres {
			drop += ` ON audit_events; DROP FUNCTION oa_fail_audit();`
		}
		oaExec(t, s, drop)
	}
}

func TestOrgPlanIdentityWriteCrashPoints(t *testing.T) {
	for _, phase := range []string{"prepare", "readiness", "proof", "cancel", "cancel-ack"} {
		t.Run(phase, func(t *testing.T) {
			s, o, user := oaLegacy(t)
			ctx := context.Background()
			deadline := rowTime().Add(time.Hour)
			if phase == "prepare" {
				restore := oaFailAudit(t, s, "org_admin.plan_prepared")
				if _, err := o.PrepareOrgPlan(ctx, user, "family", "crash", deadline); err == nil {
					t.Fatal("prepare survived failed audit")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=?`, o.org) != 0 {
					t.Fatal("partial preparation")
				}
				restore()
				if _, err := o.PrepareOrgPlan(ctx, user, "family", "crash", deadline); err != nil {
					t.Fatal(err)
				}
				return
			}
			tx, err := o.PrepareOrgPlan(ctx, user, "family", "crash", deadline)
			if err != nil {
				t.Fatal(err)
			}
			if phase == "readiness" {
				restore := oaFailAudit(t, s, "org_admin.provider_ready")
				if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err == nil {
					t.Fatal("readiness survived failed audit")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=? AND state='prepared' AND provider_revision=0`, o.org) != 1 {
					t.Fatal("partial readiness")
				}
				restore()
				if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err != nil {
				t.Fatal(err)
			}
			if phase == "proof" {
				a := oaActor(t, s, user, orgAdminOperation("admit", tx.ID, tx.AdminRevision)+":"+tx.GrantID)
				restore := oaFailAudit(t, s, "org_admin.acceptance_staged")
				if _, err := o.StageOrgPlanAcceptance(ctx, tx.ID, a, ""); err == nil {
					t.Fatal("proof staging survived failed audit")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_admin_acceptances WHERE org_id=?`, o.org) != 0 {
					t.Fatal("partial proof")
				}
				if count(t, s, `SELECT COUNT(*) FROM step_up_tokens WHERE token_hash=? AND used_at IS NULL`, a.ProofHash) != 1 {
					t.Fatal("proof source was consumed on rollback")
				}
				restore()
				if _, err := o.StageOrgPlanAcceptance(ctx, tx.ID, a, ""); err != nil {
					t.Fatal(err)
				}
				return
			}
			if phase == "cancel" {
				restore := oaFailAudit(t, s, "org_admin.plan_compensating")
				if err := o.CancelOrgPlan(ctx, tx.ID); err == nil {
					t.Fatal("cancellation survived failed audit")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=? AND state='provider_ready'`, o.org) != 1 {
					t.Fatal("partial cancellation")
				}
				restore()
			}
			if err := o.CancelOrgPlan(ctx, tx.ID); err != nil {
				t.Fatal(err)
			}
			if phase == "cancel-ack" {
				restore := oaFailAudit(t, s, "org_admin.plan_cancelled")
				if err := o.ConfirmOrgPlanCancelled(ctx, tx.ID); err == nil {
					t.Fatal("ack survived failed audit")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=? AND state='compensating'`, o.org) != 1 {
					t.Fatal("failed ack released compensation slot")
				}
				restore()
			}
			if err := o.ConfirmOrgPlanCancelled(ctx, tx.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOrgPlanConcurrentAdmissionCancel(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	ctx := context.Background()
	tx, err := o.PrepareOrgPlan(ctx, user, "family", "race-cancel", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err != nil {
		t.Fatal(err)
	}
	a := oaActor(t, s, user, orgAdminOperation("admit", tx.ID, tx.AdminRevision)+":"+tx.GrantID)
	proof, err := o.StageOrgPlanAcceptance(ctx, tx.ID, a, "")
	if err != nil {
		t.Fatal(err)
	}
	stores := replicasOf(t, s, 2)
	for _, db := range stores {
		oaSetAdmission(t, db, true)
	}
	results := race(stores, 1, func(i int, db *Store) error {
		oo := db.Org(OrgID{o.org})
		if i == 0 {
			_, err := oo.AdmitOrgPlan(ctx, tx.ID, user, a.SessionID, proof)
			return err
		}
		return oo.CancelOrgPlan(ctx, tx.ID)
	})
	winners := 0
	for _, err := range results {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("admission/cancel winners=%d: %v", winners, results)
	}
	if results[0] == nil {
		oaPermanent(t, s, o.org)
	} else if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, o.org) != 0 {
		t.Fatal("cancelled admission acquired authority")
	}
}

func TestOrgPlanProofNeverExtendsFactorEvidence(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	ctx := context.Background()
	tx, err := o.PrepareOrgPlan(ctx, user, "family", "proof-life", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "ready", 1); err != nil {
		t.Fatal(err)
	}
	a := oaActor(t, s, user, orgAdminOperation("admit", tx.ID, tx.AdminRevision)+":"+tx.GrantID)
	created := rowTime().Add(-4 * time.Minute)
	oaExec(t, s, `UPDATE step_up_tokens SET created_at=?,expires_at=? WHERE token_hash=?`, created, rowTime().Add(time.Hour), a.ProofHash)
	proof, err := o.StageOrgPlanAcceptance(ctx, tx.ID, a, "")
	if err != nil {
		t.Fatal(err)
	}
	var expires int64
	if err := s.db.QueryRow(`SELECT expires_at FROM org_admin_acceptances WHERE org_id=? AND proof_hash=?`, o.org, crypto.HashSHA256(proof)).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if expires > created.Add(5*time.Minute).Unix() {
		t.Fatal("acceptance extended the factor proof")
	}
}

func TestOrgAdminExpiryBatchBound(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	newTestOrg(t, s, "bulk", "active")
	oaExec(t, s, `UPDATE orgs SET plan='family' WHERE id='bulk'`)
	now := rowTime()
	for i := range 65 {
		id := fmt.Sprintf("bulk-%d", i)
		newOrgUser(t, s, id, "bulk", "active", false)
		oaExec(t, s, `INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at)
 VALUES('bulk',?,'org_admin',?,'purchaser','pending',1,0,?)`, id, id, now.Add(-time.Minute).Unix())
	}
	if err := s.Platform().expireOrgAdminPending(now); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id='bulk' AND state='pending'`) != 1 {
		t.Fatal("expiry pass exceeded its batch")
	}
	if err := s.Platform().expireOrgAdminPending(now); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id='bulk' AND state='pending'`) != 0 {
		t.Fatal("expiry pass did not resume")
	}
}

func TestOrgPlanWebhookReorder(t *testing.T) {
	t.Parallel()
	s, o, user, _, transition := oaGuided(t)
	ctx := context.Background()
	if err := o.RecordOrgPlanReady(ctx, transition.ID, "revision-three", 3); err != nil {
		t.Fatal(err)
	}
	if err := o.RecordOrgPlanReady(ctx, transition.ID, "revision-one", 1); err == nil {
		t.Fatal("old readiness replaced newer result")
	}
	if err := o.RecordOrgPlanReady(ctx, transition.ID, "revision-three", 3); err != nil {
		t.Fatal("duplicate readiness:", err)
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.provider_ready'`, o.org) != 1 {
		t.Fatal("readiness duplicate changed state")
	}
	if err := o.CancelOrgPlan(ctx, transition.ID); err != nil {
		t.Fatal(err)
	}
	if err := o.RecordOrgPlanReady(ctx, transition.ID, "late-success", 4); err == nil {
		t.Fatal("late readiness revived compensation")
	}
	if err := o.ConfirmOrgPlanCancelled(ctx, transition.ID); err != nil {
		t.Fatal(err)
	}
	retry, err := o.PrepareOrgPlan(ctx, user, "family", "signup", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if retry.ID != transition.ID || retry.State != "cancelled" || retry.Deadline != transition.Deadline {
		t.Fatal("terminal request restarted")
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND status='provisioning' AND plan=''`, o.org) != 1 {
		t.Fatal("reordered readiness exposed shared plan")
	}
}

func TestOrgAdminAcceptRevokeBothOrders(t *testing.T) {
	for _, acceptFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("accept-first-%v", acceptFirst), func(t *testing.T) {
			s, o, user := oaLegacy(t)
			oaAdmit(t, s, o, user)
			oaMember(t, s, o, "recipient")
			g := oaGrant(t, s, o, user, "recipient", false)
			stores := replicasOf(t, s, 2)
			oaSetAdmission(t, stores[1], true)
			other := stores[1].Org(OrgID{o.org})
			rev := oaRevision(t, s, o.org)
			accept := oaActor(t, s, "recipient", orgAdminOperation("accept", g.ID, rev)+":1")
			end := oaActor(t, s, user, orgAdminOperation("end", g.ID, rev)+":1")
			if acceptFirst {
				if err := other.AcceptOrgAdminGrant(context.Background(), accept, g.ID, 1, rev); err != nil {
					t.Fatal(err)
				}
				if err := o.EndOrgAdminGrant(context.Background(), end, g.ID, 1, rev); err == nil {
					t.Fatal("old demotion confirmation survived acceptance")
				}
				rev = oaRevision(t, s, o.org)
				end = oaActor(t, s, user, orgAdminOperation("end", g.ID, rev)+":2")
				if err := o.EndOrgAdminGrant(context.Background(), end, g.ID, 2, rev); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := o.EndOrgAdminGrant(context.Background(), end, g.ID, 1, rev); err != nil {
					t.Fatal(err)
				}
				if err := other.AcceptOrgAdminGrant(context.Background(), accept, g.ID, 1, rev); err == nil {
					t.Fatal("acceptance survived cancellation")
				}
			}
			oaPermanent(t, s, o.org)
		})
	}
}

func TestOrgAdminAcceptanceRacesPersonalDowngrade(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	g := oaGrant(t, s, o, user, "recipient", false)
	rev := oaRevision(t, s, o.org)
	var pr int64
	if err := s.db.QueryRow(`SELECT plan_revision FROM orgs WHERE id=?`, o.org).Scan(&pr); err != nil {
		t.Fatal(err)
	}
	accept := oaActor(t, s, "recipient", orgAdminOperation("accept", g.ID, rev)+":1")
	personal := oaActor(t, s, user, orgAdminOperation("personal", user, rev)+fmt.Sprintf(":%d:retired", pr))
	retirement := OrgSigningRetirement{id: "retired", org: o.org, user: user, planRevision: pr, adminRevision: rev}
	stores := replicasOf(t, s, 2)
	for _, db := range stores {
		oaSetAdmission(t, db, true)
	}
	results := race(stores, 1, func(i int, db *Store) error {
		oo := db.Org(OrgID{o.org})
		if i == 0 {
			return oo.AcceptOrgAdminGrant(context.Background(), accept, g.ID, 1, rev)
		}
		return oo.DowngradeOrgToPersonal(context.Background(), personal, user, retirement, pr, rev)
	})
	if results[0] != nil || results[1] == nil {
		t.Fatalf("accept/downgrade=%v", results)
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan='family' AND org_admin_admission='admitted'`, o.org) != 1 {
		t.Fatal("unresolved downgrade committed")
	}
	oaPermanent(t, s, o.org)
}
