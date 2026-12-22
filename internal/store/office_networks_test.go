package store

import (
	"errors"
	"net/netip"
	"slices"

	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/officedeny"
	"github.com/google/uuid"
)

// officeFixture is a Business customer org with a holder who has a second factor, a few
// members, and two staff administrators who meet the D14 rules.
type officeFixture struct {
	s           *Store
	org         string
	holder      string
	members     []string
	staffA      string
	staffB      string
	staffNovice string
	orgStore    *OrgStore
	clear       OfficeDenyCheck
}

func newOfficeFixture(t *testing.T, s *Store, org string, members int) *officeFixture {
	t.Helper()
	f := &officeFixture{s: s, org: org, holder: org + "-holder", clear: func(netip.Prefix) string { return "" }}
	newTestOrg(t, s, org, "active")
	newOrgUser(t, s, f.holder, org, "active", false)
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='`+f.holder+`', plan='business' WHERE id='`+org+`'`)
	if err := s.SetMFAMethod(&MFAMethod{ID: uuid.NewString(), UserID: f.holder, MethodType: "totp", EncryptedSecret: "x", IsPrimary: true}, nil); err != nil {
		t.Fatal(err)
	}
	for i := range members {
		id := org + "-m" + string(rune('a'+i))
		newOrgUser(t, s, id, org, "active", false)
		f.members = append(f.members, id)
	}
	staff, err := s.EnsureStaffOrg()
	if err != nil {
		t.Fatal(err)
	}
	f.staffA, f.staffB = officeStaffAdmin(t, s, staff, true), officeStaffAdmin(t, s, staff, true)
	f.staffNovice = officeStaffAdmin(t, s, staff, false)
	f.orgStore = s.Org(OrgID{org})
	return f
}

// officeStaffAdmin is a staff administrator; eligible ones hold an aged passkey they enrolled
// and signed in with, and an aged role (D14).
func officeStaffAdmin(t *testing.T, s *Store, staff OrgID, eligible bool) string {
	t.Helper()
	id := "staff-" + uuid.NewString()[:8]
	if _, err := s.db.Exec(`INSERT INTO users(id,username,display_name,email,password_hash,role,status,pending,org_id,admin_since) VALUES(?,?,?,?,'','admin','active',FALSE,?,?)`,
		id, id, id, id+"@test.invalid", staff.String(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if !eligible {
		return id
	}
	c := &WebAuthnCredential{ID: uuid.NewString(), UserID: id, CredentialID: uuid.NewString(), PublicKeySPKI: "x", Name: "key"}
	if err := s.CreateWebAuthnCredential(c, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordWebAuthnUse(c.ID, 1, false, true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-ApproverMinAge - time.Hour)
	if _, err := s.db.Exec(`UPDATE users SET admin_since=? WHERE id=?`, old, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE webauthn_credentials SET created_at=? WHERE user_id=?`, old, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *officeFixture) request(t *testing.T, prefix string) (*OfficeNetwork, error) {
	t.Helper()
	return f.orgStore.StaffRequestOfficeNetwork(OfficeNetworkInput{Prefix: netip.MustParsePrefix(prefix), Label: "HQ", SupportRef: "TICKET-1", StaffActor: f.staffA}, f.clear,
		&AuditEvent{ID: uuid.NewString(), ActorID: f.staffA, Action: "staff.office_network_requested", Outcome: "success"})
}

func (f *officeFixture) grant(t *testing.T, user, op, factor string) (session, hash string) {
	t.Helper()
	session, hash = uuid.NewString(), uuid.NewString()
	if err := f.s.CreateSession(&Session{ID: session, UserID: user, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: user, SessionID: session, TokenHash: hash,
		Operation: op, FactorMethod: factor, ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	return session, hash
}

func (f *officeFixture) confirm(t *testing.T, id, from string) error {
	t.Helper()
	op := "POST /api/user/office-networks/" + id + "/confirm"
	session, hash := f.grant(t, f.holder, op, "totp")
	return f.orgStore.HolderConfirmOfficeNetwork(OfficeConfirmation{NetworkID: id, HolderID: f.holder, SessionID: session, GrantHash: hash, Operation: op,
		From: netip.MustParseAddr(from), Attest: true}, &AuditEvent{ID: uuid.NewString(), ActorID: f.holder, Action: "org.office_network_holder_confirmed", Outcome: "success"})
}

func (f *officeFixture) approve(t *testing.T, id, approver string) error {
	t.Helper()
	return f.orgStore.StaffApproveOfficeNetwork(id, approver, &AuditEvent{ID: uuid.NewString(), ActorID: approver, Action: "staff.office_network_approved", Outcome: "success"})
}

func (f *officeFixture) evidence(t *testing.T, id, user string, day time.Time) {
	t.Helper()
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := recordOfficeSignInTx(tx, user, &OfficeSignIn{EvidenceFor: id, Day: officeDay(day)}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (f *officeFixture) verify(t *testing.T, id string, now time.Time) (OfficeVerifyResult, error) {
	t.Helper()
	return f.orgStore.TryVerifyOfficeNetwork(id, f.clear, now, &AuditEvent{ID: uuid.NewString(), Action: "system.office_network_verified", Outcome: "success"})
}

func refusalReason(err error) string {
	var r *OfficeRefusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// The interim path end to end (spec §2.5): staff entry, a second staff administrator,
// the holder's confirmation from inside, member evidence on two days, then verification.
func TestOfficeInterimPathVerifies(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-office", 3)
	n, err := f.request(t, "198.51.100.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if n.State != OfficePending || n.Request.RequestedBy != f.holder || n.VerifyBy == nil {
		t.Fatalf("requested = %+v", n)
	}
	// One staff administrator alone never approves.
	if err := f.approve(t, n.ID, f.staffA); !errors.Is(err, ErrOfficeSecondApprover) {
		t.Fatalf("self approval: %v", err)
	}
	if err := f.approve(t, n.ID, f.staffNovice); !errors.Is(err, ErrApproverNotEligible) {
		t.Fatalf("ineligible approver: %v", err)
	}
	// The holder cannot confirm before the second staff approval.
	if err := f.confirm(t, n.ID, "198.51.100.5"); !errors.Is(err, ErrOfficeState) {
		t.Fatalf("confirm before approval: %v", err)
	}
	if err := f.approve(t, n.ID, f.staffB); err != nil {
		t.Fatal(err)
	}
	if err := f.approve(t, n.ID, f.staffB); !errors.Is(err, ErrOfficeState) {
		t.Fatalf("second approval: %v", err)
	}
	// From outside, and for a range that does not exist, the answer is the same.
	if err := f.confirm(t, n.ID, "198.51.100.200"); !errors.Is(err, ErrOfficeNotInside) {
		t.Fatalf("outside: %v", err)
	}
	if err := f.confirm(t, uuid.NewString(), "198.51.100.5"); !errors.Is(err, ErrOfficeNotInside) {
		t.Fatalf("missing: %v", err)
	}
	// A password-only grant never confirms.
	op := "POST /api/user/office-networks/" + n.ID + "/confirm"
	session, hash := f.grant(t, f.holder, op, "")
	if err := f.orgStore.HolderConfirmOfficeNetwork(OfficeConfirmation{NetworkID: n.ID, HolderID: f.holder, SessionID: session, GrantHash: hash, Operation: op,
		From: netip.MustParseAddr("198.51.100.5"), Attest: true}, nil); !errors.Is(err, ErrOfficeStepUp) {
		t.Fatalf("password grant: %v", err)
	}
	// A member is not the holder.
	session, hash = f.grant(t, f.members[0], op, "totp")
	if err := f.orgStore.HolderConfirmOfficeNetwork(OfficeConfirmation{NetworkID: n.ID, HolderID: f.members[0], SessionID: session, GrantHash: hash, Operation: op,
		From: netip.MustParseAddr("198.51.100.5"), Attest: true}, nil); !errors.Is(err, ErrOfficeNotHolder) {
		t.Fatalf("member confirm: %v", err)
	}
	if err := f.confirm(t, n.ID, "198.51.100.5"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// Confirmation alone stays pending: the holder is one member on one day.
	res, err := f.verify(t, n.ID, now)
	if err != nil || res.Verified || res.Evidence.Members != 1 || res.Evidence.MembersNeeded != 3 {
		t.Fatalf("confirmation alone = %+v, %v", res, err)
	}
	// Three members on one day stay pending.
	f.evidence(t, n.ID, f.members[0], now)
	f.evidence(t, n.ID, f.members[1], now)
	if res, err := f.verify(t, n.ID, now); err != nil || res.Verified || res.Evidence.Days != 1 {
		t.Fatalf("one day = %+v, %v", res, err)
	}
	// A second day verifies.
	f.evidence(t, n.ID, f.members[0], now.Add(-24*time.Hour))
	res, err = f.verify(t, n.ID, now)
	if err != nil || !res.Verified {
		t.Fatalf("two days = %+v, %v", res, err)
	}
	if got := rowCount(t, s, `SELECT count(*) FROM org_office_network_evidence`); got != 0 {
		t.Fatalf("evidence left after verification: %d", got)
	}
	got, err := f.orgStore.OfficeNetwork(n.ID)
	if err != nil || got.State != OfficeVerified || got.VerifiedBy != f.holder || got.LastSeenOn == "" {
		t.Fatalf("verified = %+v, %v", got, err)
	}
	// Every interim audit row was written, none with the prefix or an address.
	for _, action := range []string{"staff.office_network_requested", "staff.office_network_approved", "org.office_network_holder_confirmed", "system.office_network_verified", "system.office_network_activated"} {
		if n := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action=? AND org_id=?`, action, f.org); n != 1 {
			t.Errorf("%s rows = %d", action, n)
		}
	}
	if n := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE details_json LIKE '%198.51.100%' OR ip_address LIKE '%198.51.100%'`); n != 0 {
		t.Fatalf("%d audit rows carry the range", n)
	}
}

func TestOfficeOneMemberOrgVerifiesOnTwoDays(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-solo", 0)
	n, err := f.request(t, "198.51.100.7/32")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.approve(t, n.ID, f.staffB); err != nil {
		t.Fatal(err)
	}
	if err := f.confirm(t, n.ID, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if res, _ := f.verify(t, n.ID, now); res.Verified || res.Evidence.MembersNeeded != 1 {
		t.Fatalf("one day = %+v", res)
	}
	f.evidence(t, n.ID, f.holder, now.Add(-48*time.Hour))
	if res, err := f.verify(t, n.ID, now); err != nil || !res.Verified {
		t.Fatalf("two days = %+v, %v", res, err)
	}
}

func TestOfficeDeclarationRefusals(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	a := newOfficeFixture(t, s, "org-a", 0)
	b := newOfficeFixture(t, s, "org-b", 0)
	if _, err := a.request(t, "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	// Overlap with another org's pending range is "unavailable" and names nobody.
	if _, err := b.request(t, "198.51.100.128/25"); refusalReason(err) != OfficeRefusedUnavailable {
		t.Fatalf("overlap: %v", err)
	}
	// Overlap within the org, or the same prefix, is a duplicate.
	if _, err := a.request(t, "198.51.100.9/32"); refusalReason(err) != OfficeRefusedDuplicate {
		t.Fatalf("own overlap: %v", err)
	}
	// A deny hit carries its category; a stale list refuses everything.
	b.clear = func(netip.Prefix) string { return string(officedeny.Cloud) }
	if _, err := b.request(t, "203.0.113.0/24"); refusalReason(err) != "cloud" {
		t.Fatalf("deny: %v", err)
	}
	b.clear = nil
	if _, err := b.request(t, "203.0.113.0/24"); !errors.Is(err, ErrOfficeDenyUnavailable) {
		t.Fatalf("stale: %v", err)
	}
	b.clear = func(netip.Prefix) string { return "" }
	// At most four pending, at most eight in all.
	for i := 1; i <= 3; i++ {
		if _, err := a.request(t, "192.0.2."+itoa(i)+"/32"); err != nil {
			t.Fatalf("pending %d: %v", i, err)
		}
	}
	if _, err := a.request(t, "192.0.2.9/32"); refusalReason(err) != OfficeRefusedLimit {
		t.Fatalf("fifth pending: %v", err)
	}
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified' WHERE org_id='org-a'`)
	for i := 10; i < 14; i++ {
		if _, err := a.request(t, "192.0.2."+itoa(i)+"/32"); err != nil {
			t.Fatalf("range %d: %v", i, err)
		}
	}
	if _, err := a.request(t, "192.0.2.20/32"); refusalReason(err) != OfficeRefusedLimit {
		t.Fatalf("ninth: %v", err)
	}
	// The platform may raise the count to 32, never past it.
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified' WHERE org_id='org-a'`)
	if err := a.orgStore.SetOfficeLimits(nil, ptrInt(9), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.request(t, "192.0.2.20/32"); err != nil {
		t.Fatalf("raised limit: %v", err)
	}
	if err := a.orgStore.SetOfficeLimits(nil, ptrInt(33), nil); err == nil {
		t.Fatal("a 33-range limit must be refused")
	}
	if err := a.orgStore.SetOfficeLimits(ptrInt64(501), nil, nil); err == nil {
		t.Fatal("a ceiling over 500 must be refused")
	}
	// Labels are display text, bounded.
	if _, err := b.orgStore.StaffRequestOfficeNetwork(OfficeNetworkInput{Prefix: netip.MustParsePrefix("192.0.2.200/32"), Label: strings.Repeat("x", 49), SupportRef: "T-1", StaffActor: b.staffA}, b.clear, nil); refusalReason(err) != OfficeRefusedLabel {
		t.Fatalf("long label: %v", err)
	}
	if _, err := b.orgStore.StaffRequestOfficeNetwork(OfficeNetworkInput{Prefix: netip.MustParsePrefix("192.0.2.200/32"), Label: "ok", SupportRef: "free text here", StaffActor: b.staffA}, b.clear, nil); refusalReason(err) != "support_ref" {
		t.Fatalf("free-text support ref: %v", err)
	}
	// An ineligible staff requester, and an org that is not Business, are refused.
	if _, err := b.orgStore.StaffRequestOfficeNetwork(OfficeNetworkInput{Prefix: netip.MustParsePrefix("192.0.2.200/32"), SupportRef: "T-1", StaffActor: b.staffNovice}, b.clear, nil); !errors.Is(err, ErrRequesterNotEligible) {
		t.Fatalf("novice requester: %v", err)
	}
	tenancyExec(t, s, `UPDATE orgs SET plan='family' WHERE id='org-b'`)
	if _, err := b.request(t, "192.0.2.200/32"); !errors.Is(err, ErrOfficeNotEligible) {
		t.Fatalf("not business: %v", err)
	}
}

func ptrInt(v int) *int       { return &v }
func ptrInt64(v int64) *int64 { return &v }

// Lapse, deletion and expiry (spec §2.4), and re-verification of a lapsed range.
func TestOfficeLifecycle(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-life", 0)
	verified, err := f.request(t, "198.51.100.1/32")
	if err != nil {
		t.Fatal(err)
	}
	expiring, err := f.request(t, "198.51.100.2/32")
	if err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified', verify_by=NULL WHERE id='`+verified.ID+`'`)
	now := time.Now().UTC()
	apply := func(id string, at time.Time) string {
		t.Helper()
		action, err := f.orgStore.applyOfficeLapse(id, fixedOfficeClock(at), &AuditEvent{ID: uuid.NewString(), Outcome: "success"})
		if err != nil {
			t.Fatal(err)
		}
		return action
	}
	if _, err := s.db.Exec(`UPDATE org_office_networks SET last_seen_on=? WHERE id=?`, officeDay(now), verified.ID); err != nil {
		t.Fatal(err)
	}
	if a := apply(verified.ID, now.Add(29*24*time.Hour)); a != "" {
		t.Fatalf("29 days unseen: %s", a)
	}
	cands, err := s.officeLapseCandidates(fixedOfficeClock(now.Add(31 * 24 * time.Hour)))
	if err != nil || len(cands) != 2 {
		t.Fatalf("candidates at 31 days = %v, %v", cands, err)
	}
	if a := apply(verified.ID, now.Add(31*24*time.Hour)); a != "system.office_network_lapsed" {
		t.Fatalf("31 days unseen: %q", a)
	}
	if a := apply(expiring.ID, now.Add(15*24*time.Hour)); a != "system.office_network_expired" {
		t.Fatalf("expired pending: %q", a)
	}
	// Re-verifying a lapsed range needs a new confirmation from inside, and no fresh
	// evidence while it has been lapsed for 30 days or less.
	tenancyExec(t, s, `UPDATE org_office_network_requests SET staff_approver='`+f.staffB+`' WHERE network_id='`+verified.ID+`'`)
	lapsedAt := now.Add(31 * 24 * time.Hour)
	if _, err := s.db.Exec(`UPDATE org_office_networks SET lapsed_at=?, attested_by=?, confirmed_at=? WHERE id=?`, now, f.holder, now.Add(-time.Hour), verified.ID); err != nil {
		t.Fatal(err)
	}
	if res, err := f.verify(t, verified.ID, lapsedAt); err != nil || res.Verified || res.Missing[0] != "confirmation" {
		t.Fatalf("lapsed without confirmation = %+v, %v", res, err)
	}
	if err := f.confirm(t, verified.ID, "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE org_office_networks SET lapsed_at=? WHERE id=?`, now.Add(-time.Hour), verified.ID); err != nil {
		t.Fatal(err)
	}
	if res, err := f.verify(t, verified.ID, now); err != nil || !res.Verified {
		t.Fatalf("re-verify = %+v, %v", res, err)
	}
	// Lapsed for 90 days: deleted, audit kept.
	tenancyExec(t, s, `UPDATE org_office_networks SET state='lapsed' WHERE id='`+verified.ID+`'`)
	if _, err := s.db.Exec(`UPDATE org_office_networks SET lapsed_at=? WHERE id=?`, now.Add(-91*24*time.Hour), verified.ID); err != nil {
		t.Fatal(err)
	}
	if a := apply(verified.ID, now); a != "system.office_network_deleted" {
		t.Fatalf("90 days lapsed: %q", a)
	}
	if n := rowCount(t, s, `SELECT count(*) FROM org_office_networks WHERE org_id='org-life'`); n != 0 {
		t.Fatalf("%d ranges left", n)
	}
	if n := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE target_id=?`, verified.ID); n < 3 {
		t.Fatalf("audit history of a deleted range: %d rows", n)
	}
}

func TestOfficeSuspendAndDeny(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-sus", 0)
	n, err := f.request(t, "198.51.100.1/32")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.orgStore.SuspendOfficeNetwork(n.ID, f.staffA, "free text", nil); err == nil {
		t.Fatal("a free-text reason must be refused")
	}
	if err := f.orgStore.SuspendOfficeNetwork(n.ID, f.staffA, "abuse-123", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.orgStore.UnsuspendOfficeNetwork(n.ID, f.clear, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.orgStore.OfficeNetwork(n.ID); got.State != OfficePending {
		t.Fatalf("unsuspended pending = %s", got.State)
	}
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified' WHERE id='`+n.ID+`'`)
	if ok, err := f.orgStore.SuspendDenylistedOfficeNetwork(n.ID, &AuditEvent{ID: uuid.NewString(), Action: "system.office_network_denylisted", Outcome: "success"}); err != nil || !ok {
		t.Fatal(err)
	}
	got, _ := f.orgStore.OfficeNetwork(n.ID)
	if got.State != OfficeSuspended || got.SuspendedReason != "denylisted" {
		t.Fatalf("denylisted = %+v", got)
	}
	if err := f.orgStore.UnsuspendOfficeNetwork(n.ID, f.clear, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.orgStore.OfficeNetwork(n.ID); got.State != OfficeLapsed {
		t.Fatalf("unsuspended verified = %s, want lapsed", got.State)
	}
}

// Evidence comes only from members of the range's org, once per user and day, and only
// while the range is pending; last_seen_on moves only for a verified range of the org.
func TestOfficeSignInEvidence(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-ev", 1)
	other := newOfficeFixture(t, s, "org-ev2", 1)
	n, err := f.request(t, "198.51.100.1/32")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC()
	f.evidence(t, n.ID, f.members[0], day)
	f.evidence(t, n.ID, f.members[0], day)
	f.evidence(t, n.ID, other.members[0], day)
	if got := rowCount(t, s, `SELECT count(*) FROM org_office_network_evidence`); got != 1 {
		t.Fatalf("evidence rows = %d", got)
	}
	// Through session creation, a restricted or export-only session adds nothing; an
	// ordinary one does.
	sess := &Session{ID: uuid.NewString(), UserID: f.holder, SessionTokenHash: uuid.NewString(), ExpiresAt: day.Add(time.Hour),
		Office: &OfficeSignIn{EvidenceFor: n.ID, Day: officeDay(day.Add(-24 * time.Hour))}}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	if got := rowCount(t, s, `SELECT count(*) FROM org_office_network_evidence WHERE user_id=?`, f.holder); got != 1 {
		t.Fatalf("session evidence rows = %d", got)
	}
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified' WHERE id='`+n.ID+`'`)
	sess = &Session{ID: uuid.NewString(), UserID: f.members[0], SessionTokenHash: uuid.NewString(), ExpiresAt: day.Add(time.Hour), Office: &OfficeSignIn{SeenFor: n.ID, Day: officeDay(day)}}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.orgStore.OfficeNetwork(n.ID); got.LastSeenOn != officeDay(day) {
		t.Fatalf("last_seen_on = %q", got.LastSeenOn)
	}
}

func TestOfficeIndexAndRevision(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-ix", 0)
	r0, err := s.OfficeNetworksRevision()
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.request(t, "198.51.100.1/32")
	if err != nil {
		t.Fatal(err)
	}
	ranges, rev, err := s.OfficeIndexRanges()
	if err != nil || rev <= r0 || len(ranges) != 1 || ranges[0].ID != n.ID || ranges[0].Budget.PerMinute != 300 {
		t.Fatalf("index = %+v rev %d (was %d), %v", ranges, rev, r0, err)
	}
	if err := f.orgStore.SetOfficeLimits(ptrInt64(120), nil, nil); err != nil {
		t.Fatal(err)
	}
	ranges, _, _ = s.OfficeIndexRanges()
	if ranges[0].Budget.PerMinute != 120 {
		t.Fatalf("ceiling not applied: %+v", ranges[0].Budget)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='suspended', status_reason='operator' WHERE id='org-ix'`)
	if ranges, _, _ := s.OfficeIndexRanges(); len(ranges) != 0 {
		t.Fatalf("a suspended org's ranges must not match: %+v", ranges)
	}
	if got := DefaultOfficeBudget(10); got != 25 {
		t.Fatalf("default for 10 seats = %d", got)
	}
	if got := DefaultOfficeBudget(150); got != 225 {
		t.Fatalf("default for 150 seats = %d", got)
	}
	if got := DefaultOfficeBudget(1000); got != 300 {
		t.Fatalf("default for 1000 seats = %d", got)
	}
}

func TestOfficeDenyStore(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	old := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := officedeny.Normalize([]netip.Prefix{netip.MustParsePrefix("3.0.0.0/15")}, false)
	// Nothing is stored until the first fetch: no list at all.
	if list, err := s.OfficeDenyList(); err != nil || len(list) != 0 {
		t.Fatalf("empty table = %+v, %v", list, err)
	}
	if err := s.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: "aws", Prefixes: p, Digest: officedeny.Digest(p)}, old); err != nil {
		t.Fatal(err)
	}
	// A changed digest replaces the prefixes and the age together.
	fresh := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	q := officedeny.Normalize([]netip.Prefix{netip.MustParsePrefix("3.0.0.0/15"), netip.MustParsePrefix("52.0.0.0/11")}, false)
	if err := s.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: "aws", Prefixes: q, Digest: officedeny.Digest(q)}, fresh); err != nil {
		t.Fatal(err)
	}
	list, err := s.OfficeDenyList()
	if err != nil || len(list) != 1 || len(list[0].Prefixes) != 2 || !list[0].FetchedAt.Equal(fresh) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	// An unchanged digest only moves fetched_at.
	later := fresh.Add(24 * time.Hour)
	if err := s.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: "aws", Prefixes: q, Digest: officedeny.Digest(q)}, later); err != nil {
		t.Fatal(err)
	}
	states, err := s.OfficeDenyStates()
	if err != nil || len(states) != 1 || !states[0].FetchedAt.Equal(later) {
		t.Fatalf("states = %+v, %v", states, err)
	}
	if err := s.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: "aws"}, later); err == nil {
		t.Fatal("an empty source must never replace a good one")
	}
	// A large source is batched.
	var big []netip.Prefix
	for i := range 1200 {
		big = append(big, netip.PrefixFrom(netip.AddrFrom4([4]byte{17, byte(i >> 8), byte(i), 0}), 24))
	}
	big = officedeny.Normalize(big, false)
	if err := s.ReplaceOfficeDenySourceAtForTest(&officedeny.Fetched{Source: "icloud_private_relay", Prefixes: big, Digest: officedeny.Digest(big)}, later); err != nil {
		t.Fatal(err)
	}
	if n := rowCount(t, s, `SELECT count(*) FROM office_denylist WHERE source='icloud_private_relay'`); n != 1200 {
		t.Fatalf("stored %d of 1200", n)
	}
}

// One member definition (officeMemberSQL) for recording and counting: a disabled, a
// pending and an ended account of the org, and another org's member, never add evidence,
// never move last_seen_on, and never count; an administrator role cannot occur.
func TestOfficeEvidenceOnlyFromMembers(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-mem", 2)
	other := newOfficeFixture(t, s, "org-mem2", 1)
	n, err := f.request(t, "198.51.100.1/32")
	if err != nil {
		t.Fatal(err)
	}
	newOrgUser(t, s, "org-mem-disabled", "org-mem", "disabled", false)
	newOrgUser(t, s, "org-mem-pending", "org-mem", "active", true)
	// An administrator-role account cannot exist in a customer org (a tenancy trigger refuses
	// it); officeMemberSQL still names role user, so a wrong role could never count.
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, f.holder); err == nil {
		t.Fatal("a customer org accepted an administrator-role account")
	}
	if !strings.Contains(officeMemberSQL("u"), "u.role='user'") {
		t.Fatal("the member definition does not name the member role")
	}
	newOrgUser(t, s, "org-mem-ended", "org-mem", "active", false)
	if _, err := s.db.Exec(`UPDATE users SET ends_at=? WHERE id='org-mem-ended'`, time.Now().Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC()
	for _, u := range []string{"org-mem-disabled", "org-mem-pending", "org-mem-ended", other.members[0]} {
		f.evidence(t, n.ID, u, day)
		f.evidence(t, n.ID, u, day.Add(-24*time.Hour))
	}
	if got := rowCount(t, s, `SELECT count(*) FROM org_office_network_evidence`); got != 0 {
		t.Fatalf("ineligible accounts added %d evidence rows", got)
	}
	// Rows written before an account stopped being a member never count either.
	f.evidence(t, n.ID, f.members[0], day)
	f.evidence(t, n.ID, f.members[1], day.Add(-24*time.Hour))
	got, err := f.orgStore.OfficeNetwork(n.ID)
	if err != nil || got.Evidence.Members != 2 || got.Evidence.MembersNeeded != 3 {
		t.Fatalf("evidence = %+v, %v", got.Evidence, err)
	}
	tenancyExec(t, s, `UPDATE users SET status='disabled' WHERE id='`+f.members[1]+`'`)
	got, _ = f.orgStore.OfficeNetwork(n.ID)
	if got.Evidence.Members != 1 || got.Evidence.MembersNeeded != 2 {
		t.Fatalf("a disabled member still counts: %+v", got.Evidence)
	}
	// last_seen_on follows the same rule.
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified', last_seen_on='2020-01-01' WHERE id='`+n.ID+`'`)
	for _, u := range []string{"org-mem-disabled", "org-mem-pending", "org-mem-ended", other.members[0]} {
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := recordOfficeSignInTx(tx, u, &OfficeSignIn{SeenFor: n.ID, Day: officeDay(day)}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := f.orgStore.OfficeNetwork(n.ID); got.LastSeenOn != "2020-01-01" {
		t.Fatalf("an ineligible account moved last_seen_on to %q", got.LastSeenOn)
	}
}

// ready takes an interim range of a fixture with no other members to the point where only
// the deny-list and overlap checks stand between it and verification.
func (f *officeFixture) ready(t *testing.T, id, inside string) {
	t.Helper()
	if err := f.approve(t, id, f.staffB); err != nil {
		t.Fatal(err)
	}
	if err := f.confirm(t, id, inside); err != nil {
		t.Fatal(err)
	}
	f.evidence(t, id, f.holder, time.Now().UTC().Add(-24*time.Hour))
}

// A member's evidence names them and a day, so it leaves with their account on every path
// that deletes it: a member's own erasure, an administrator's deletion, and the org's
// deletion (the holder alone at once, or with members after the window).
func TestOfficeEvidenceLeavesWithTheUser(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	evidenceOf := func(user string) int {
		return rowCount(t, s, `SELECT count(*) FROM org_office_network_evidence WHERE user_id=?`, user)
	}
	f := newOfficeFixture(t, s, "org-gone", 3)
	n, err := f.request(t, "198.51.100.0/28")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC()
	for _, m := range append([]string{f.holder}, f.members...) {
		f.evidence(t, n.ID, m, day)
	}
	if got := evidenceOf(f.members[0]); got != 1 {
		t.Fatalf("recorded evidence = %d", got)
	}
	if _, err := erase(t, s, f.org, f.members[0], "totp"); err != nil {
		t.Fatal(err)
	}
	if got := evidenceOf(f.members[0]); got != 0 {
		t.Fatalf("an erased member keeps %d evidence rows", got)
	}
	if err := f.orgStore.DeleteUserWithSyncEvents(f.members[1], &AuditEvent{ID: uuid.NewString(), ActorID: f.holder, Action: "admin.user_deleted", TargetID: f.members[1], TargetType: "user", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	if got := evidenceOf(f.members[1]); got != 0 {
		t.Fatalf("a deleted member keeps %d evidence rows", got)
	}
	if got := evidenceOf(f.members[2]) + evidenceOf(f.holder); got != 2 {
		t.Fatalf("other members' evidence = %d, want 2", got)
	}

	// The holder alone: the org is deleted at once.
	solo := newOfficeFixture(t, s, "org-solo", 0)
	sn, err := solo.request(t, "198.51.101.0/28")
	if err != nil {
		t.Fatal(err)
	}
	solo.evidence(t, sn.ID, solo.holder, day)
	if out, err := erase(t, s, solo.org, solo.holder, "webauthn"); err != nil || !out.Deleted {
		t.Fatalf("holder alone = %+v, %v", out, err)
	}
	if got := evidenceOf(solo.holder); got != 0 {
		t.Fatalf("an erased holder keeps %d evidence rows", got)
	}

	// The holder with members: the sweep deletes the org after the window.
	erasureGrace = -time.Minute
	defer func() { erasureGrace = 7 * 24 * time.Hour }()
	home := newOfficeFixture(t, s, "org-home", 1)
	hn, err := home.request(t, "198.51.102.0/28")
	if err != nil {
		t.Fatal(err)
	}
	home.evidence(t, hn.ID, home.holder, day)
	home.evidence(t, hn.ID, home.members[0], day)
	if _, err := erase(t, s, home.org, home.holder, "push"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Platform().FinishDueErasures(); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if got := evidenceOf(home.holder) + evidenceOf(home.members[0]); got != 0 {
		t.Fatalf("%d evidence rows survive the org's deletion", got)
	}
}

// A range suspended while pending is invisible to other orgs' declarations, so lifting the
// suspension re-runs the overlap check: it is refused, audited by the caller, and the range
// stays suspended while another org holds an overlapping pending or verified range.
func TestOfficeUnsuspendRechecksOverlap(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	a := newOfficeFixture(t, s, "org-una", 0)
	b := newOfficeFixture(t, s, "org-unb", 0)
	an, err := a.request(t, "198.51.100.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.orgStore.SuspendOfficeNetwork(an.ID, a.staffA, "abuse-1", nil); err != nil {
		t.Fatal(err)
	}
	bn, err := b.request(t, "198.51.100.0/24")
	if err != nil {
		t.Fatalf("an overlap with a suspended range is allowed: %v", err)
	}
	before := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action='staff.office_network_unsuspended'`)
	err = a.orgStore.UnsuspendOfficeNetwork(an.ID, a.clear, time.Now(), &AuditEvent{ID: uuid.NewString(), ActorID: a.staffA, Action: "staff.office_network_unsuspended", Outcome: "success"})
	if refusalReason(err) != OfficeRefusedUnavailable {
		t.Fatalf("unsuspend over another org's pending range: %v", err)
	}
	if got, _ := a.orgStore.OfficeNetwork(an.ID); got.State != OfficeSuspended {
		t.Fatalf("refused unsuspend left the range %s", got.State)
	}
	if after := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action='staff.office_network_unsuspended'`); after != before {
		t.Fatal("a refused unsuspend committed its success row")
	}
	// Verified holds it off too.
	tenancyExec(t, s, `UPDATE org_office_networks SET state='verified' WHERE id='`+bn.ID+`'`)
	if err := a.orgStore.UnsuspendOfficeNetwork(an.ID, a.clear, time.Now(), nil); refusalReason(err) != OfficeRefusedUnavailable {
		t.Fatalf("unsuspend over another org's verified range: %v", err)
	}
	// Lapsed or gone, it does not.
	tenancyExec(t, s, `UPDATE org_office_networks SET state='lapsed' WHERE id='`+bn.ID+`'`)
	if err := a.orgStore.UnsuspendOfficeNetwork(an.ID, a.clear, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := a.orgStore.OfficeNetwork(an.ID); got.State != OfficePending {
		t.Fatalf("unsuspended = %s", got.State)
	}
}

// A refused verification is audited once per reason: the hourly retry of a stuck range
// writes nothing new, a new reason writes one row, and verification still writes its own.
func TestOfficeVerifyRefusalAuditedOncePerReason(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	f := newOfficeFixture(t, s, "org-ref", 0)
	n, err := f.request(t, "198.51.100.0/28")
	if err != nil {
		t.Fatal(err)
	}
	f.ready(t, n.ID, "198.51.100.5")
	denied := func() int {
		return rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action='system.office_network_verified' AND outcome='denied' AND target_id=?`, n.ID)
	}
	try := func(deny OfficeDenyCheck) (OfficeVerifyResult, error) {
		return f.orgStore.TryVerifyOfficeNetwork(n.ID, deny, time.Now().UTC(), &AuditEvent{ID: uuid.NewString(), Action: "system.office_network_verified", Outcome: "success"})
	}
	hosting := func(netip.Prefix) string { return "hosting" }
	for i := range 3 {
		res, err := try(hosting)
		if refusalReason(err) != "hosting" || res.RefusalAudited != (i == 0) {
			t.Fatalf("pass %d: %+v, %v", i, res, err)
		}
		if got := denied(); got != 1 {
			t.Fatalf("pass %d: %d denied rows", i, got)
		}
	}
	if got := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE target_id=? AND details_json LIKE '%"reason":"hosting"%'`, n.ID); got != 1 {
		t.Fatalf("the denied row's reason: %d", got)
	}
	// Another org's overlapping verified range: a new reason, one more row, then quiet.
	other := newOfficeFixture(t, s, "org-ref2", 0)
	on, err := other.request(t, "198.51.100.0/24")
	if err == nil {
		t.Fatalf("declared over a pending range: %+v", on)
	}
	tenancyExec(t, s, `INSERT INTO org_office_networks(id,org_id,prefix,family,bits,state,origin,created_by,created_at,revision)
 VALUES('ref2-net','org-ref2','198.51.100.0/24',4,24,'verified','org_admin','x',CURRENT_TIMESTAMP,1)`)
	for i := range 2 {
		res, err := try(f.clear)
		if refusalReason(err) != OfficeRefusedUnavailable || res.RefusalAudited != (i == 0) {
			t.Fatalf("overlap pass %d: %+v, %v", i, res, err)
		}
	}
	if got := denied(); got != 2 {
		t.Fatalf("%d denied rows after a new reason", got)
	}
	// Clear, it verifies with its success row, and the marker is gone.
	tenancyExec(t, s, `DELETE FROM org_office_networks WHERE id='ref2-net'`)
	if res, err := try(f.clear); err != nil || !res.Verified {
		t.Fatalf("verify: %+v, %v", res, err)
	}
	if got := rowCount(t, s, `SELECT count(*) FROM audit_events WHERE action='system.office_network_verified' AND outcome='success' AND target_id=?`, n.ID); got != 1 {
		t.Fatalf("success rows = %d", got)
	}
	if got := rowCount(t, s, `SELECT count(*) FROM org_office_networks WHERE id=? AND verify_refused IS NULL`, n.ID); got != 1 {
		t.Fatal("verification kept the refusal marker")
	}
}

// An org erased by a replica from before the office tables (its deleteOrgTx list has no
// org_office_networks) leaves its ranges and their requests behind; the housekeeping sweep
// removes them and leaves live orgs' ranges alone. Not parallel: it swaps orgRowTables.
func TestErasedOrgOfficeNetworksAreSwept(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	gone, kept := newOfficeFixture(t, s, "gone", 0), newOfficeFixture(t, s, "kept", 0)
	goneNet, err := gone.request(t, "192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	keptNet, err := kept.request(t, "198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	current := orgRowTables
	orgRowTables = slices.DeleteFunc(slices.Clone(current), func(table string) bool { return table == "org_office_networks" })
	_, err = erase(t, s, "gone", gone.holder, "totp")
	orgRowTables = current
	if err != nil {
		t.Fatalf("erase: %v", err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM orgs WHERE id='gone' AND status='deleted'`); n != 1 {
		t.Fatalf("org not erased")
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM org_office_networks WHERE org_id='gone'`); n != 1 {
		t.Fatalf("the old erasure left %d ranges, want the 1 this test models", n)
	}
	before, err := s.OfficeNetworksRevision()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.DeleteErasedOrgOfficeNetworks(); err != nil {
			t.Fatal(err)
		}
	}
	// One sweep that deleted something raises the revision once; the idle one does not.
	if after, err := s.OfficeNetworksRevision(); err != nil || after != before+1 {
		t.Fatalf("revision %d -> %d (%v), want one step", before, after, err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM org_office_networks WHERE org_id='gone'`); n != 0 {
		t.Fatalf("%d ranges of the erased org left", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM org_office_network_requests WHERE network_id=?`, goneNet.ID); n != 0 {
		t.Fatalf("%d requests of the erased org left", n)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM org_office_networks WHERE id=?`, keptNet.ID); n != 1 {
		t.Fatal("the sweep removed a live org's range")
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM org_office_network_requests WHERE network_id=?`, keptNet.ID); n != 1 {
		t.Fatal("the sweep removed a live org's request")
	}
}

// An empty label is a range with no label (the column defaults to ”); whitespace alone is
// not a label.
func TestOfficeLabelEmptyAndBlank(t *testing.T) {
	t.Parallel()
	for label, ok := range map[string]bool{"": true, "HQ": true, "Head office": true, " ": false, "   ": false, "\t": false, " HQ": false} {
		if got := ValidOfficeLabel(label); got != ok {
			t.Errorf("ValidOfficeLabel(%q) = %v, want %v", label, got, ok)
		}
	}
}
