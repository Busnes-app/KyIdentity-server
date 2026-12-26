package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// bound adds and proves domain for the org; the fixture's DNS answers with its token.
func (f *domainFixture) bound(org string, h *User, domain string) *OrgDomain {
	f.t.Helper()
	d := f.mustAdd(org, h, domain)
	f.publish(d)
	got, err := f.verify(org, h, d)
	if err != nil || got.State != DomainVerified {
		f.t.Fatalf("bind %s: %+v %v", domain, got, err)
	}
	return got
}

func (f *domainFixture) policy(org string) namePolicy {
	f.t.Helper()
	tx, err := f.s.db.Begin()
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	p, err := loadNamePolicy(tx, org)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// Native addresses on the org's own verified domain are its namespace: roles allowed,
// the platform brand list not applied, its own additions applied. Any other custom
// domain stays outside the hosted namespace.
func TestCustomDomainNativeNamespace(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("ns-a")
	b, _ := f.org("ns-b")
	f.bound(a, ah, "acme.com")
	if _, err := f.s.Platform().EditNameRule(context.Background(), f.staff, a, "", "Secret Project", &AuditEvent{ActorID: f.admin.ID}); err != nil {
		t.Fatal(err)
	}
	pa, pb := f.policy(a), f.policy(b)
	for _, local := range []string{"support", "postmaster", "billing", "microsoft", "alice+news"} {
		if ids, op, err := pa.matches(NameClaim{Field: nameNative, Value: local + "@acme.com"}); err != nil || len(ids) != 0 || op {
			t.Errorf("own domain %s: %v %v %v", local, ids, op, err)
		}
	}
	if ids, _, err := pa.matches(NameClaim{Field: nameNative, Value: "secret.project@acme.com"}); err != nil || len(ids) == 0 {
		t.Errorf("org addition on own domain: %v %v", ids, err)
	}
	if _, _, err := pb.matches(NameClaim{Field: nameNative, Value: "support@acme.com"}); !errors.Is(err, ErrMailboxDomain) {
		t.Errorf("another org's domain admitted: %v", err)
	}
	if _, _, err := pa.matches(NameClaim{Field: nameMailbox, Value: "alice@acme.com"}); !errors.Is(err, ErrMailboxDomain) {
		t.Errorf("custom domain as mailbox address (owner answer 4): %v", err)
	}
	// The staff prefix is nobody's there either, with an underscore or its look-alikes.
	for _, field := range []string{nameNative, nameLogin, nameSendAs} {
		for local, refused := range map[string]bool{"adm_smith": true, "ADM_": true, "\u0430dm_smith": true, "adm.smith": false, "adm-office": false, "admiral": false} {
			if field == nameNative && local != "adm_smith" && refused {
				continue // never a canonical address
			}
			ids, op, err := pa.matches(NameClaim{Field: field, Value: local + "@acme.com"})
			if err != nil || op != refused || (len(ids) != 0) != refused {
				t.Errorf("%s %q on own domain: %v %v %v", field, local, ids, op, err)
			}
		}
	}
	if ids, _, err := pb.matches(NameClaim{Field: nameSendAs, Value: "adm_smith@acme.com"}); err != nil || len(ids) != 0 {
		t.Errorf("a send-as address elsewhere: %v %v", ids, err)
	}
	// Sender labels keep the brand checks on every domain.
	if ids, _, err := pa.matches(NameClaim{Field: nameSender, Value: "PayPal Support", Address: "help@acme.com"}); err != nil || len(ids) == 0 {
		t.Errorf("brand label on own domain: %v %v", ids, err)
	}
}

func TestCustomDomainHostedAddresses(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("host-a")
	b, bh := f.org("host-b")
	d := f.bound(a, ah, "acme.com")
	f.mustAdd(b, bh, "pending-only.com")
	// A challenge that was never proved and then ended blocks nothing either.
	never := f.mustAdd(b, bh, "never-proved.com")
	if err := f.s.RemoveOrgDomain(context.Background(), b, bh.ID, never.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := f.s.EmailOnCustomDomain("x@never-proved.com"); err != nil || got {
		t.Fatalf("an unproved, removed challenge blocked its domain: %v %v", got, err)
	}
	for addr, want := range map[string]bool{"x@acme.com": true, "x@eu.acme.com": true, "x@ACME.com": true, "x@other.com": false, "x@pending-only.com": false, "x@acme.com.evil.net": false, "alice@localhost": false} {
		if got, err := f.s.EmailOnCustomDomain(addr); err != nil || got != want {
			t.Errorf("%s: got %v %v, want %v", addr, got, err, want)
		}
	}
	// A sign-in email on it is refused like an occupied one, and preflight says unavailable.
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	err = f.s.checkNamesTx(tx, b, provisionalName("member-create", "bob@acme.com"), nil, NameClaim{Field: nameLogin, Value: "bob@acme.com"})
	tx.Rollback()
	if !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("sign-in email on a bound domain: %v", err)
	}
	for _, a := range []string{"bob@acme.com", "bob+tag@acme.com"} {
		if ok, err := f.s.Platform().EmailAvailable(a); err != nil || ok {
			t.Fatalf("preflight of %s: %v %v", a, ok, err)
		}
	}
	// Removal keeps the address out of reset and sign-in: whoever held the binding hosted it.
	if err := f.s.RemoveOrgDomain(context.Background(), a, ah.ID, d.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.s.EmailOnCustomDomain("x@acme.com"); !got {
		t.Fatal("a removed binding freed its addresses for reset")
	}
}

func TestCustomDomainSendAsBlocked(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("sendas-a")
	f.bound(a, ah, "acme.com")
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for addr, want := range map[string]bool{"ceo@acme.com": true, "ceo@mail.acme.com": true, "ceo@outside.example": false, "ceo@localhost": false} {
		if got, err := sendAsBlockedTx(tx, addr); err != nil || got != want {
			t.Errorf("%s: got %v %v, want %v", addr, got, err, want)
		}
	}
}

func TestCustomDomainFeedRevisions(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("feed-a")
	d := f.mustAdd(a, ah, "feed.com")
	rev := func() int64 {
		var r int64
		if err := f.s.db.QueryRow(`SELECT revision FROM org_domains WHERE org_id=? AND id=?`, a, d.ID).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r0 := rev()
	f.publish(d)
	f.verify(a, ah, d)
	r1 := rev()
	if r1 <= r0 {
		t.Fatalf("bind did not raise the revision: %d -> %d", r0, r1)
	}
	f.backdate(a, d.ID, "checked_at", 0)
	f.verify(a, ah, d)
	if rev() != r1 {
		t.Fatal("an unchanged recheck raised the revision")
	}
	if _, err := f.s.Platform().SuiteDomains("kycalendar", "", 0, "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another app read the feed: %v", err)
	}
	if err := f.s.RemoveOrgDomain(context.Background(), a, ah.ID, d.ID, nil); err != nil || rev() <= r1 {
		t.Fatalf("removal did not raise the revision: %v", err)
	}
	var states []string
	rows, _ := f.s.db.Query(`SELECT state FROM org_domains WHERE org_id=? ORDER BY revision`, a)
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		states = append(states, s)
	}
	rows.Close()
	if !slices.Equal(states, []string{DomainRemoved}) {
		t.Fatalf("states %v", states)
	}
}

// Revisions come from a counter that outlives deleted rows: erasing the org with the
// highest revisions never lets a later change reuse one.
func TestCustomDomainFeedRevisionSurvivesErasure(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("erase-a")
	b, bh := f.org("erase-b")
	f.bound(a, ah, "first.com")
	f.bound(b, bh, "highest.com")
	var top int64
	if err := f.s.db.QueryRow(`SELECT MAX(revision) FROM org_domains`).Scan(&top); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`DELETE FROM org_domains WHERE org_id=?`, b); err != nil { // as org erasure does
		t.Fatal(err)
	}
	d := f.mustAdd(a, ah, "after.com")
	var rev int64
	if err := f.s.db.QueryRow(`SELECT revision FROM org_domains WHERE id=?`, d.ID).Scan(&rev); err != nil || rev <= top {
		t.Fatalf("revision %d reused after erasure (top was %d): %v", rev, top, err)
	}
}

// Erasing the org that proved a domain keeps its addresses out of reset and sign-in for
// accounts in every other org.
func TestCustomDomainProvedSurvivesErasure(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("proved-a")
	f.bound(a, ah, "acme.com")
	if _, err := f.s.db.Exec(`DELETE FROM org_domains WHERE org_id=?`, a); err != nil { // as org erasure does
		t.Fatal(err)
	}
	if got, err := f.s.EmailOnCustomDomain("bob@acme.com"); err != nil || !got {
		t.Fatalf("erasure restored reset eligibility: %v %v", got, err)
	}
}

// Cancelling a release is a state change KyPost must see.
func TestCustomDomainReleaseCancelRaisesRevision(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("cancel-a")
	b, bh := f.org("cancel-b")
	da := f.bound(a, ah, "cancel.com")
	db := f.mustAdd(b, bh, "cancel.com")
	f.dns.set(db.RecordName, db.RecordText)
	f.verify(b, bh, db)
	var before, after int64
	f.s.db.QueryRow(`SELECT revision FROM org_domains WHERE id=?`, da.ID).Scan(&before)
	f.dns.set(db.RecordName, db.RecordText, da.RecordText)
	f.backdate(a, da.ID, "checked_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(context.Background(), f.dns.lookup, 10); err != nil || f.state(a, da.ID) != DomainVerified {
		t.Fatalf("release not cancelled: %s %v", f.state(a, da.ID), err)
	}
	f.s.db.QueryRow(`SELECT revision FROM org_domains WHERE id=?`, da.ID).Scan(&after)
	if after <= before {
		t.Fatalf("cancelled release did not raise the revision: %d -> %d", before, after)
	}
}

// SuiteDomains carries proof tokens only for verified bindings, omits contested pending
// reclaim rows while another org holds the domain, and mail-status reports refuse pending rows.
func TestCustomDomainFeedOmitsPendingProofsAndContestedClaims(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("feed-pend-a")
	b, bh := f.org("feed-pend-b")
	appID := "kypost-app-" + a
	if err := f.s.CreateOAuthClient(&OAuthClient{
		ID: "kypost", ClientName: "KyPost", ClientType: "confidential",
		RedirectURIsJSON: `["https://mail.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='kypost'`).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{a, b} {
		if err := EnableOrgAppForTest(f.s, OrgID{id: org}, appID, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.SetClientRegionOrigins("kypost", map[string]string{"local": "https://mail.test"}, &AuditEvent{
		ID: "region-audit-1", ActorID: f.admin.ID, ActorUsername: f.admin.Username, Action: "admin.client_updated", Outcome: "success", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Unbound pending claim appears for RCPT deferral, but carries no proof token and cannot take mail status.
	da := f.mustAdd(a, ah, "acme.com")
	rows, err := f.s.Platform().SuiteDomains("kypost", "", 0, "", 50)
	if err != nil || len(rows) != 1 || rows[0].ID != da.ID || rows[0].State != DomainPending {
		t.Fatalf("unbound pending feed: %+v %v", rows, err)
	}
	if rows[0].Proof != "" || rows[0].ProofName != "" {
		t.Fatalf("pending row exposed proof: %+v", rows[0])
	}
	st := DomainMailStatus{DKIMTokens: []string{"abc"}, Identity: "pending", DKIM: "pending", MailFrom: "not_started"}
	if err := f.s.SetDomainMailStatus(ctx, "kypost", da.ID, st); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mail status on pending claim: %v, want ErrNotFound", err)
	}

	// Once A binds, A's verified row carries its proof, and B's contested pending reclaim is omitted.
	f.publish(da)
	if got, err := f.verify(a, ah, da); err != nil || got.State != DomainVerified {
		t.Fatalf("bind A: %+v %v", got, err)
	}
	db := f.mustAdd(b, bh, "acme.com")
	rows, err = f.s.Platform().SuiteDomains("kypost", "", 0, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != da.ID || rows[0].State != DomainVerified || rows[0].Proof == "" || rows[0].ProofName == "" {
		t.Fatalf("verified + contested pending feed: %+v", rows)
	}
	if err := f.s.SetDomainMailStatus(ctx, "kypost", db.ID, st); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mail status on contested pending claim: %v, want ErrNotFound", err)
	}

	// Releasing advances A's revision past B's hidden pending claim; when A is removed, B's
	// pending claim becomes visible with a higher revision so an incremental cursor sees it.
	f.dns.set(db.RecordName, db.RecordText)
	if _, err := f.verify(b, bh, db); err != nil {
		t.Fatal(err)
	}
	rows, err = f.s.Platform().SuiteDomains("kypost", a, 0, "", 50)
	if err != nil || len(rows) != 1 || rows[0].State != DomainReleasing || rows[0].Proof != "" || rows[0].ProofName != "" {
		t.Fatalf("releasing feed row: %+v %v", rows, err)
	}
	cursorAfterReleasing := rows[0].Revision
	if err := f.s.RemoveOrgDomain(ctx, a, ah.ID, da.ID, nil); err != nil {
		t.Fatal(err)
	}
	inc, err := f.s.Platform().SuiteDomains("kypost", "", cursorAfterReleasing, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	var sawRemovedA, sawPendingB bool
	for _, r := range inc {
		if r.ID == da.ID && r.State == DomainRemoved && r.Proof == "" && r.ProofName == "" {
			sawRemovedA = true
		}
		if r.ID == db.ID && r.State == DomainPending && r.Proof == "" && r.ProofName == "" && r.Revision > cursorAfterReleasing {
			sawPendingB = true
		}
	}
	if !sawRemovedA || !sawPendingB {
		t.Fatalf("incremental poll after A removal missed update (cursor=%d): %+v", cursorAfterReleasing, inc)
	}
	rows, err = f.s.Platform().SuiteDomains("kypost", a, 0, "", 50)
	if err != nil || len(rows) != 1 || rows[0].State != DomainRemoved || rows[0].Proof != "" || rows[0].ProofName != "" {
		t.Fatalf("removed feed row: %+v %v", rows, err)
	}

	// Erasing the org holding a verified domain also advances any hidden pending claim's revision.
	c, ch := f.org("feed-pend-c")
	if err := EnableOrgAppForTest(f.s, OrgID{id: c}, appID, `{}`); err != nil {
		t.Fatal(err)
	}
	dc := f.bound(c, ch, "erase-reveal.com")
	db2 := f.mustAdd(b, bh, "erase-reveal.com")
	f.dns.set(db2.RecordName, db2.RecordText)
	if _, err := f.verify(b, bh, db2); err != nil {
		t.Fatal(err)
	}
	rows, err = f.s.Platform().SuiteDomains("kypost", c, 0, "", 50)
	if err != nil || len(rows) != 1 || rows[0].ID != dc.ID {
		t.Fatalf("org c feed before erasure: %+v %v", rows, err)
	}
	cursorBeforeErase := rows[0].Revision
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE orgs SET status='deletion_scheduled',delete_after=0 WHERE id=?`, c); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := f.s.deleteOrgTx(tx, c, &AuditEvent{ID: "erase-c-audit", ActorID: ch.ID, Action: "org.erased", TargetID: c, TargetType: "org", Outcome: "success", CreatedAt: time.Now().UTC()}, time.Now().UTC()); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	inc2, err := f.s.Platform().SuiteDomains("kypost", "", cursorBeforeErase, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	sawPendingB2 := false
	for _, r := range inc2 {
		if r.ID == db2.ID && r.State == DomainPending && r.Proof == "" && r.ProofName == "" && r.Revision > cursorBeforeErase {
			sawPendingB2 = true
		}
	}
	if !sawPendingB2 {
		t.Fatalf("incremental poll after org erasure missed revealed pending row (cursor=%d): %+v", cursorBeforeErase, inc2)
	}
}
