package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func oaExec(t *testing.T, s *Store, q string, args ...any) {
	t.Helper()
	if _, err := s.db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func oaRevision(t *testing.T, s *Store, org string) int64 {
	t.Helper()
	var n int64
	if err := s.db.QueryRow(`SELECT admin_revision FROM orgs WHERE id=?`, org).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func oaActor(t *testing.T, s *Store, user, op string) OrgAdminActor {
	t.Helper()
	now := rowTime()
	if err := s.SetMFAMethod(&MFAMethod{ID: uuid.NewString(), UserID: user, MethodType: "totp", EncryptedSecret: "fixture-enrolled-factor"}, nil); err != nil {
		t.Fatal(err)
	}
	a := OrgAdminActor{UserID: user, SessionID: uuid.NewString(), ProofHash: uuid.NewString()}
	if err := s.CreateSession(&Session{ID: a.SessionID, UserID: user, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "totp"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: user, SessionID: a.SessionID, TokenHash: a.ProofHash, Operation: op, FactorMethod: "totp", ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	return a
}

// Factor verification itself is covered by the existing MFA/step-up HTTP tests.
// These fixtures begin at that verifier's committed evidence boundary.
func oaLegacy(t *testing.T) (*Store, *OrgStore, string) {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	platformTestTokenRow(t, s)
	org, h := platformOrg(t, s, "oa")
	s.SetOrgAdminAdmission(true)
	oaExec(t, s, `UPDATE users SET pending=FALSE,status='active',email_verified_at=? WHERE org_id=? AND id=?`, rowTime(), org.ID, h.ID)
	return s, s.Org(h.Org()), h.ID
}

func oaAdmit(t *testing.T, s *Store, o *OrgStore, user string) *OrgPlanTransition {
	t.Helper()
	ctx := context.Background()
	tx, err := o.PrepareOrgPlan(ctx, user, "family", "test-admission", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "provider-result", 1); err != nil {
		t.Fatal(err)
	}
	a := oaActor(t, s, user, orgAdminOperation("admit", tx.ID, tx.AdminRevision)+":"+tx.GrantID)
	proof, err := o.StageOrgPlanAcceptance(ctx, tx.ID, a, "")
	if err != nil {
		t.Fatal(err)
	}
	tx, err = o.AdmitOrgPlan(ctx, tx.ID, user, a.SessionID, proof)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func oaMember(t *testing.T, s *Store, o *OrgStore, id string) {
	t.Helper()
	newOrgUser(t, s, id, o.org, "active", false)
}

func oaGrant(t *testing.T, s *Store, o *OrgStore, actor, target string, accept bool) *OrgAdminGrant {
	t.Helper()
	ctx := context.Background()
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, actor, orgAdminOperation("grant", target, rev))
	g, err := o.IssueOrgAdminGrant(ctx, a, target, rev, rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if accept {
		rev = oaRevision(t, s, o.org)
		a = oaActor(t, s, target, orgAdminOperation("accept", g.ID, rev)+fmt.Sprintf(":%d", g.Revision))
		if err := o.AcceptOrgAdminGrant(ctx, a, g.ID, g.Revision, rev); err != nil {
			t.Fatal(err)
		}
		g.Revision++
		g.State = "accepted"
	}
	return g
}

func oaPermanent(t *testing.T, s *Store, org string) {
	t.Helper()
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=? AND ends_at IS NULL`, org) < 1 {
		t.Fatal("committed a shared plan without a permanent appointment")
	}
}

func TestOrgAdminPreAcceptanceDenied(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, o.org) != 0 {
		t.Fatal("reservation is authoritative")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='pending' AND accepted_at IS NULL AND accepted_admin_revision IS NULL`, o.org) != 1 {
		t.Fatal("missing pending reservation")
	}
	if err := s.Org(OrgID{o.org}).AcceptOrgAdminGrant(context.Background(), OrgAdminActor{UserID: user}, "foreign", 1, 0); err == nil {
		t.Fatal("unbound acceptance succeeded")
	}
	oaAdmit(t, s, o, user)
	oaPermanent(t, s, o.org)
	if count(t, s, `SELECT COUNT(*) FROM users WHERE org_id=? AND role='admin'`, o.org) != 0 {
		t.Fatal("customer was promoted to staff")
	}
	if count(t, s, `SELECT COUNT(*) FROM admin_delegations d JOIN users u ON u.id=d.user_id WHERE u.org_id=?`, o.org) != 0 {
		t.Fatal("customer gained instance delegation")
	}
}

func TestOrgAdminAcceptanceReplay(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	g := oaGrant(t, s, o, user, "recipient", false)
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, "recipient", orgAdminOperation("accept", g.ID, rev)+":1")
	for _, bad := range []OrgAdminActor{{UserID: user, SessionID: a.SessionID, ProofHash: a.ProofHash}, {UserID: a.UserID, SessionID: "foreign", ProofHash: a.ProofHash}, {UserID: a.UserID, SessionID: a.SessionID, ProofHash: "foreign"}} {
		if err := o.AcceptOrgAdminGrant(context.Background(), bad, g.ID, 1, rev); err == nil {
			t.Fatal("foreign proof accepted")
		}
	}
	if err := o.AcceptOrgAdminGrant(context.Background(), a, g.ID, 2, rev); err == nil {
		t.Fatal("wrong grant revision accepted")
	}
	future := oaActor(t, s, "recipient", orgAdminOperation("accept", g.ID, rev+1)+":1")
	if err := o.AcceptOrgAdminGrant(context.Background(), future, g.ID, 1, rev+1); err == nil {
		t.Fatal("unconfirmed admin revision accepted")
	}
	if err := o.AcceptOrgAdminGrant(context.Background(), a, g.ID, 1, rev); err != nil {
		t.Fatal(err)
	}
	if err := o.AcceptOrgAdminGrant(context.Background(), a, g.ID, 1, rev); err == nil {
		t.Fatal("acceptance replayed")
	}
	if got := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.accepted'`, o.org); got != 1 {
		t.Fatalf("accepted audits=%d", got)
	}
}

func TestOrgAdminGrantCancellation(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	g := oaGrant(t, s, o, user, "recipient", false)
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, user, orgAdminOperation("end", g.ID, rev)+":1")
	if err := o.EndOrgAdminGrant(context.Background(), a, g.ID, 1, rev); err != nil {
		t.Fatal(err)
	}
	rev = oaRevision(t, s, o.org)
	a = oaActor(t, s, "recipient", orgAdminOperation("accept", g.ID, rev)+":1")
	if err := o.AcceptOrgAdminGrant(context.Background(), a, g.ID, 1, rev); err == nil {
		t.Fatal("cancelled grant accepted")
	}
	refused(t, s, msgOrgAdminGrant, `UPDATE org_member_roles SET state='pending',grant_revision=grant_revision+1 WHERE org_id='`+o.org+`' AND grant_id='`+g.ID+`'`)
}

func TestOrgAdminGrantDemotion(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	g := oaGrant(t, s, o, user, "recipient", true)
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, user, orgAdminOperation("end", g.ID, rev)+":2")
	if err := o.EndOrgAdminGrant(context.Background(), a, g.ID, 2, rev); err != nil {
		t.Fatal(err)
	}
	next := oaGrant(t, s, o, user, "recipient", false)
	if next.ID == g.ID {
		t.Fatal("grant ID reused")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_grant_history WHERE org_id=? AND grant_id=? AND state='revoked'`, o.org, g.ID) != 1 {
		t.Fatal("missing replay tombstone")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=? AND user_id='recipient'`, o.org) != 0 {
		t.Fatal("regrant revived appointment")
	}
	oaExec(t, s, `DELETE FROM org_member_roles WHERE org_id=? AND grant_id=?`, o.org, next.ID)
	_, err := s.db.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at)
 VALUES(?,'recipient','org_admin',?,?,'pending',1,0,?)`, o.org, g.ID, user, rowTime().Add(time.Hour).Unix())
	if err == nil {
		t.Fatal("retired grant ID reused")
	}
}

func TestOrgAdminEqualExpiries(t *testing.T)     { testOrgAdminExpiries(t, false) }
func TestOrgAdminStaggeredExpiries(t *testing.T) { testOrgAdminExpiries(t, true) }

func testOrgAdminExpiries(t *testing.T, staggered bool) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	oaGrant(t, s, o, user, "recipient", true)
	stores := replicasOf(t, s, 2)
	future := rowTime().Add(time.Hour).Unix()
	results := race(stores, 1, func(i int, db *Store) error {
		id, expiry := user, future
		if i == 1 {
			id = "recipient"
			if staggered {
				expiry += 3600
			}
		}
		_, err := db.db.Exec(`UPDATE users SET ends_at=? WHERE org_id=? AND id=?`, expiry, o.org, id)
		return err
	})
	ok := 0
	for _, err := range results {
		if err == nil {
			ok++
		} else if !strings.Contains(err.Error(), msgOrgAdminInvariant) && !strings.Contains(err.Error(), msgHolder) {
			t.Fatal(err)
		}
	}
	if ok != 1 {
		t.Fatalf("end dates committed=%d, want one: %v", ok, results)
	}
	oaPermanent(t, s, o.org)
	for _, delta := range []time.Duration{2 * time.Hour, 4 * time.Hour, 24 * time.Hour} {
		if _, err := s.Platform().RunDueExpiries(rowTime().Add(delta)); err != nil {
			t.Fatal(err)
		}
		oaPermanent(t, s, o.org)
	}
}

func TestOrgAdminLifecycleWriters(t *testing.T) {
	for _, change := range []string{"status='disabled'", "pending=TRUE", "ends_at=9999999999", "role='admin'"} {
		t.Run(change, func(t *testing.T) {
			s, o, user := oaLegacy(t)
			oaAdmit(t, s, o, user)
			_, err := s.db.Exec(`UPDATE users SET `+change+` WHERE org_id=? AND id=?`, o.org, user)
			if err == nil {
				t.Fatalf("last admin changed: %s", change)
			}
			oaPermanent(t, s, o.org)
		})
	}
	t.Run("raw demotion", func(t *testing.T) {
		s, o, user := oaLegacy(t)
		oaAdmit(t, s, o, user)
		_, err := s.db.Exec(`UPDATE org_member_roles SET state='revoked',grant_revision=grant_revision+1 WHERE org_id=? AND user_id=?`, o.org, user)
		if err == nil {
			t.Fatal("last appointment revoked")
		}
		oaPermanent(t, s, o.org)
	})
}

func TestOrgAdminPersonalPlanDenied(t *testing.T) { testOrgAdminUnsupportedPlan(t, "personal") }
func TestOrgAdminUnknownPlanDenied(t *testing.T)  { testOrgAdminUnsupportedPlan(t, "future-plan") }

func testOrgAdminUnsupportedPlan(t *testing.T, plan string) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	// Model an old/imported accepted row independently of today's plan writer.
	drop := `DROP TRIGGER orgs_org_admin_admission`
	if s.postgres {
		drop += ` ON orgs`
	}
	oaExec(t, s, drop)
	oaExec(t, s, `UPDATE orgs SET plan=? WHERE id=?`, plan, o.org)
	oaMember(t, s, o, "unsupported-target")
	_, writeErr := s.db.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at) VALUES(?,'unsupported-target','org_admin','unsupported-grant',?,'pending',1,0,?)`, o.org, user, rowTime().Add(time.Hour).Unix())
	if writeErr == nil {
		t.Fatal("unsupported plan accepted a role write")
	}
	err := s.inTx(func(tx *sql.Tx) error { return reserveLegacyOrgAdminTx(tx, o.org, "nonmember", rowTime()) })
	if !errors.Is(err, ErrOrgAdminState) {
		t.Fatalf("unsupported backfill: %v", err)
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=?`, o.org) != 0 {
		t.Fatal("unsupported plan has authority")
	}
	if _, err := o.PrepareOrgPlan(context.Background(), user, plan, "unsupported", rowTime().Add(time.Hour)); err == nil {
		t.Fatal("unsupported admission prepared")
	}
	_, err = s.db.Exec(`UPDATE org_member_roles SET state='accepted',grant_revision=grant_revision+1,accepted_at=?,accepted_admin_revision=1 WHERE org_id=? AND user_id=?`, rowTime().Unix(), o.org, user)
	if err == nil {
		t.Fatal("stale reservation accepted on unsupported plan")
	}
}

func TestOrgPlanPersonalToShared(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaExec(t, s, `UPDATE org_member_roles SET state='cancelled',grant_revision=grant_revision+1 WHERE org_id=?`, o.org)
	oaExec(t, s, `UPDATE orgs SET plan='personal' WHERE id=?`, o.org)
	tx, err := o.PrepareOrgPlan(context.Background(), user, "family", "upgrade", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan='personal' AND status='active'`, o.org) != 1 {
		t.Fatal("preparation changed Personal rights")
	}
	if _, err := o.AdmitOrgPlan(context.Background(), tx.ID, user, "", "none"); err == nil {
		t.Fatal("admission before readiness and proof")
	}
	if err := o.RecordOrgPlanReady(context.Background(), tx.ID, "ready", 1); err != nil {
		t.Fatal(err)
	}
	a := oaActor(t, s, user, orgAdminOperation("admit", tx.ID, tx.AdminRevision)+":"+tx.GrantID)
	p, err := o.StageOrgPlanAcceptance(context.Background(), tx.ID, a, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.AdmitOrgPlan(context.Background(), tx.ID, user, a.SessionID, p); err != nil {
		t.Fatal(err)
	}
	oaPermanent(t, s, o.org)
}

func TestOrgPlanAdmissionCrashPoints(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	ctx := context.Background()
	tx, err := o.PrepareOrgPlan(ctx, user, "family", "same", rowTime().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	replicas := replicasOf(t, s, 2)
	other := replicas[1].Org(OrgID{o.org})
	replicas[1].SetOrgAdminAdmission(true)
	retry, err := other.PrepareOrgPlan(ctx, user, "family", "same", rowTime().Add(time.Hour))
	if err != nil || retry.ID != tx.ID {
		t.Fatalf("prepare retry: %+v %v", retry, err)
	}
	if err := other.RecordOrgPlanReady(ctx, tx.ID, "ready", 2); err != nil {
		t.Fatal(err)
	}
	if err := o.RecordOrgPlanReady(ctx, tx.ID, "stale", 1); err == nil {
		t.Fatal("readiness regressed")
	}
	a := oaActor(t, s, user, orgAdminOperation("admit", tx.ID, tx.AdminRevision)+":"+tx.GrantID)
	p, err := o.StageOrgPlanAcceptance(ctx, tx.ID, a, "")
	if err != nil {
		t.Fatal(err)
	}
	// A crash/failure at the last durable write must roll back activation, grant,
	// plan, revisions, proof consumption, invalidation and outbox together.
	tr := tenancyTrigger{"oa_crash", "BEFORE INSERT", "audit_events", `NEW.action='org_admin.admitted'`, "injected admission crash"}
	create := sqliteTriggerSQL(tr, tr.refusal)
	if s.postgres {
		create = pgTriggerSQL(tr, tr.refusal)
	}
	oaExec(t, s, create)
	if _, err := other.AdmitOrgPlan(ctx, tx.ID, user, a.SessionID, p); err == nil {
		t.Fatal("admission survived failed audit")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='accepted'`, o.org) != 0 {
		t.Fatal("partial admission committed")
	}
	drop := `DROP TRIGGER oa_crash`
	if s.postgres {
		drop += ` ON audit_events`
	}
	oaExec(t, s, drop)
	if _, err := o.AdmitOrgPlan(ctx, tx.ID, user, a.SessionID, p); err != nil {
		t.Fatal("retry after rollback:", err)
	}
	if _, err := other.AdmitOrgPlan(ctx, tx.ID, user, a.SessionID, p); err != nil {
		t.Fatal("lost acknowledgment:", err)
	}
	if err := other.CancelOrgPlan(ctx, tx.ID); !errors.Is(err, ErrOrgAdminState) {
		t.Fatal("compensated admitted outcome:", err)
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.admitted'`, o.org) != 1 {
		t.Fatal("duplicate admission")
	}
}

func TestOrgAdminInvalidation(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	a := oaActor(t, s, user, "fixture")
	jti, code, step := seedGrants(t, s, user, a.SessionID, "orgadmin-app")
	oaExec(t, s, `UPDATE oauth_clients SET backchannel_logout_uri='https://app.test/logout' WHERE id='orgadmin-app'`)
	if _, err := s.EnsureClientSession("orgadmin-app", a.SessionID, user); err != nil {
		t.Fatal(err)
	}
	before := oaRevision(t, s, o.org)
	oaGrant(t, s, o, user, "recipient", false)
	assertGrantsRevoked(t, s, jti, code, step, true)
	if oaRevision(t, s, o.org) <= before {
		t.Fatal("role mutation did not advance revision")
	}
	if count(t, s, `SELECT COUNT(*) FROM logout_deliveries WHERE org_id=? AND user_id=?`, o.org, user) < 1 {
		t.Fatal("logout not queued")
	}
}

func TestOrgAdminDisableNeverRevivesAppointment(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	oaGrant(t, s, o, user, "recipient", true)
	oaExec(t, s, `UPDATE users SET status='disabled' WHERE org_id=? AND id='recipient'`, o.org)
	oaExec(t, s, `UPDATE users SET status='active' WHERE org_id=? AND id='recipient'`, o.org)
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=? AND user_id='recipient'`, o.org) != 0 {
		t.Fatal("reenablement revived old grant")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND user_id='recipient' AND state='revoked'`, o.org) != 1 {
		t.Fatal("eligibility loss did not retire grant")
	}
	oaPermanent(t, s, o.org)
}

func TestOrgAdminLastDemotionIsAudited(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	tx := oaAdmit(t, s, o, user)
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, user, orgAdminOperation("end", tx.GrantID, rev)+":2")
	if err := o.EndOrgAdminGrant(context.Background(), a, tx.GrantID, 2, rev); !errors.Is(err, ErrLastOrgAdmin) {
		t.Fatalf("last demotion: %v", err)
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.end_refused' AND outcome='denied'`, o.org) != 1 {
		t.Fatal("last-admin refusal not audited")
	}
	oaPermanent(t, s, o.org)
}

func TestOrgAdminMembershipAndD8(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	newTestOrg(t, s, "foreign", "active")
	newOrgUser(t, s, "foreign-user", "foreign", "active", false)
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, user, orgAdminOperation("grant", "foreign-user", rev))
	if _, err := o.IssueOrgAdminGrant(context.Background(), a, "foreign-user", rev, rowTime().Add(time.Hour)); err == nil {
		t.Fatal("foreign member received grant")
	}
	_, err := s.db.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at) VALUES(?,?,'org_admin','cross-org',?,'pending',1,0,?)`, o.org, "foreign-user", user, rowTime().Add(time.Hour).Unix())
	if err == nil {
		t.Fatal("cross-org role write accepted")
	}
	oaMember(t, s, o, "ordinary")
	_, err = s.db.Exec(`UPDATE users SET role='admin' WHERE org_id=? AND id='ordinary'`, o.org)
	if err == nil {
		t.Fatal("D8 bypassed")
	}
}

func TestOrgAdminConcurrentLifecycleWriters(t *testing.T) {
	for _, kind := range []string{"disable", "delete", "SCIM", "HR", "plan"} {
		t.Run(kind, func(t *testing.T) {
			s, o, user := oaLegacy(t)
			oaAdmit(t, s, o, user)
			oaMember(t, s, o, "recipient")
			oaGrant(t, s, o, user, "recipient", true)
			var source string
			if kind == "SCIM" || kind == "HR" {
				c, err := o.CreateSCIMConnector("lifecycle source", nil)
				if err != nil {
					t.Fatal(err)
				}
				source = c.ID
				if kind == "HR" {
					if err := s.CreatePairedSystem(&PairedSystem{ID: "post", Name: "Post", SystemType: "kypost", CallbackURL: "https://post.example/api/sync/webhook", Status: "active"}, nil); err != nil {
						t.Fatal(err)
					}
					if err := o.ConfigureHR(HRConnection{ConnectorID: source, SystemID: "post", Domain: "example.test", WritebackURL: "https://hr.example/writeback", WritebackSecret: "sealed"}, nil); err != nil {
						t.Fatal(err)
					}
					oaExec(t, s, `INSERT INTO hr_workers(id,connector_id,source_uid,preferred_name,display_name,source_active,source_version,email,state,next_attempt) VALUES('recipient',?,'source-id','recipient','Recipient',TRUE,1,'recipient@test.invalid','complete',?)`, source, rowTime())
				}
				oaExec(t, s, `UPDATE users SET source_connector_id=?,external_id='source-id',source_active=TRUE WHERE org_id=? AND id='recipient'`, source, o.org)
			}
			stores := replicasOf(t, s, 2)
			results := race(stores, 1, func(i int, db *Store) error {
				if i == 0 {
					_, err := db.db.Exec(`UPDATE users SET ends_at=? WHERE org_id=? AND id=?`, rowTime().Add(time.Hour).Unix(), o.org, user)
					return err
				}
				oo := db.Org(OrgID{o.org})
				switch kind {
				case "disable":
					_, err := oo.EditUser("recipient", nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil })
					return err
				case "delete":
					return oo.DeleteUserWithSyncEvents("recipient", nil)
				case "SCIM":
					_, err := db.UpdateUpstreamUser(source, "recipient", nil, func(u *User) error { u.SourceActive = false; return nil })
					return err
				case "HR":
					_, err := db.ImportHR(source, HRInput{SourceUID: "source-id", PreferredName: "recipient", DisplayName: "Recipient", Active: false, SourceVersion: 2}, nil)
					return err
				default:
					_, err := db.db.Exec(`UPDATE orgs SET plan='personal' WHERE id=?`, o.org)
					return err
				}
			})
			winners := 0
			for _, err := range results {
				if err == nil {
					winners++
				} else if !strings.Contains(err.Error(), msgOrgAdminInvariant) {
					t.Fatalf("unexpected %s error: %v", kind, err)
				}
			}
			if winners != 1 {
				t.Fatalf("%s winners=%d: %v", kind, winners, results)
			}
			oaPermanent(t, s, o.org)
		})
	}
}

func TestOrgAdminCompositeFK(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	newTestOrg(t, s, "foreign", "active")
	newOrgUser(t, s, "foreign-user", "foreign", "active", false)
	// Remove the eligibility trigger in this disposable database to prove that
	// same-org referential integrity is independently enforced by the FK.
	drop := `DROP TRIGGER org_member_roles_eligible_insert`
	if s.postgres {
		drop += ` ON org_member_roles`
	}
	oaExec(t, s, drop)
	_, err := s.db.Exec(`INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at)
 VALUES(?,'foreign-user','org_admin','cross-org-fk',?,'pending',1,0,?)`, o.org, user, rowTime().Add(time.Hour).Unix())
	if err == nil {
		t.Fatal("composite membership FK absent")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "foreign key") {
		t.Fatal("unexpected refusal, FK unproven:", err)
	}
}

func TestOrgAdminGrantExpiryWithoutWorker(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "expired-target")
	// Persist the state a stopped expiry worker leaves behind after the deadline.
	oaExec(t, s, `INSERT INTO org_member_roles(org_id,user_id,role,grant_id,grantor_id,state,grant_revision,issued_admin_revision,expires_at)
 VALUES(?,'expired-target','org_admin','expired-pending',?,'pending',1,?,?)`, o.org, user, oaRevision(t, s, o.org), rowTime().Add(-time.Minute).Unix())
	rev := oaRevision(t, s, o.org)
	a := oaActor(t, s, "expired-target", orgAdminOperation("accept", "expired-pending", rev)+":1")
	if err := o.AcceptOrgAdminGrant(context.Background(), a, "expired-pending", 1, rev); err == nil {
		t.Fatal("expired grant accepted without worker")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_admin_appointments WHERE org_id=? AND user_id='expired-target'`, o.org) != 0 {
		t.Fatal("expired pending grant became authoritative")
	}
}
