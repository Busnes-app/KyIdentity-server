package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
)

// setupDNS adds MX and CNAME answers to the TXT fake.
type setupDNS struct {
	*fakeDNS
	mx    map[string][]dnscheck.MX
	cname map[string]string
}

func (d setupDNS) TXT(ctx context.Context, name string) ([]string, dnscheck.Result) {
	return d.lookup(ctx, name)
}

func (d setupDNS) MX(_ context.Context, name string) ([]dnscheck.MX, dnscheck.Result) {
	if v, ok := d.mx[name]; ok {
		return v, dnscheck.Found
	}
	return nil, dnscheck.Absent
}

func (d setupDNS) CNAME(_ context.Context, name string) (string, dnscheck.Result) {
	if v, ok := d.cname[name]; ok {
		return v, dnscheck.Found
	}
	return "", dnscheck.Absent
}

func (f *domainFixture) listed(org string, h *User) *OrgDomain {
	f.t.Helper()
	list, err := f.s.ListOrgDomains(context.Background(), org, h.ID)
	if err != nil || len(list) != 1 {
		f.t.Fatalf("list: %v %v", list, err)
	}
	return &list[0]
}

func setupKinds(d *OrgDomain) string {
	var out []string
	for _, r := range d.Setup {
		out = append(out, r.Kind)
	}
	return strings.Join(out, " ")
}

func TestCustomDomainSetupRecords(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("setup")
	d := f.mustAdd(org, h, "acme.com")
	if got := setupKinds(f.listed(org, h)); got != "" {
		t.Fatalf("an unproved domain names records: %q", got)
	}
	f.publish(d)
	if _, err := f.verify(org, h, d); err != nil {
		t.Fatal(err)
	}
	// Without a configured cell the page gets no guess about where mail goes.
	if got := setupKinds(f.listed(org, h)); got != "dmarc" {
		t.Fatalf("without a cell: %q", got)
	}
	var region string
	if err := f.s.db.QueryRow(`SELECT home_region FROM orgs WHERE id=?`, org).Scan(&region); err != nil {
		t.Fatal(err)
	}
	f.s.SetMailCells(map[string]config.MailCell{region: {MX: "mx.one.example", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}})
	got := f.listed(org, h)
	if setupKinds(got) != "mx spf dmarc" || got.Setup[0].Value != "10 mx.one.example." || got.Setup[1].Value != "v=spf1 ip4:192.0.2.7 -all" || got.Setup[2].Name != "_dmarc.acme.com" {
		t.Fatalf("with a cell: %+v", got.Setup)
	}
	f.s.SetMailCells(map[string]config.MailCell{region + "-other": {MX: "mx.two.example"}})
	if got := setupKinds(f.listed(org, h)); got != "dmarc" {
		t.Fatalf("another region's cell was named: %q", got)
	}
}

func TestCheckDomainRecords(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	dns := setupDNS{fakeDNS: f.dns, mx: map[string][]dnscheck.MX{}, cname: map[string]string{}}
	org, h := f.org("check")
	other, oh := f.org("check-other")
	var region string
	if err := f.s.db.QueryRow(`SELECT home_region FROM orgs WHERE id=?`, org).Scan(&region); err != nil {
		t.Fatal(err)
	}
	f.s.SetMailCells(map[string]config.MailCell{region: {MX: "mx.one.example", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}})
	d := f.mustAdd(org, h, "acme.com")
	if _, err := f.s.CheckDomainRecords(ctx, org, h.ID, d.ID, dns); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unproved domain was checked: %v", err)
	}
	f.publish(d)
	if _, err := f.verify(org, h, d); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CheckDomainRecords(ctx, other, oh.ID, d.ID, dns); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation's domain was checked: %v", err)
	}
	if _, err := f.s.CheckDomainRecords(ctx, org, oh.ID, d.ID, dns); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDomainsUnavailable) {
		t.Fatalf("somebody who is not the holder checked: %v", err)
	}
	check := func() map[string]DomainRecordCheck {
		t.Helper()
		list, err := f.s.CheckDomainRecords(ctx, org, h.ID, d.ID, dns)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]DomainRecordCheck{}
		for _, c := range list {
			out[c.Kind] = c
		}
		return out
	}
	got := check()
	for kind, want := range map[string]dnscheck.Status{"ownership": dnscheck.StatusOK, "mx": dnscheck.StatusMissing, "spf": dnscheck.StatusMissing, "dmarc": dnscheck.StatusMissing} {
		if got[kind].Status != want {
			t.Fatalf("%s: %+v", kind, got[kind])
		}
	}
	dns.mx["acme.com"] = []dnscheck.MX{{Host: "mx.one.example", Pref: 10}}
	f.dns.set("acme.com", "v=spf1 ip4:192.0.2.7 -all")
	f.dns.set("_dmarc.acme.com", "v=DMARC1; p=none")
	// Someone else's proof at the name is never shown back.
	f.dns.set(d.RecordName, "kcdx-v1=somebody-elses-proof")
	got = check()
	if got["mx"].Status != dnscheck.StatusOK || got["spf"].Status != dnscheck.StatusOK || got["dmarc"].Status != dnscheck.StatusWeak || got["ownership"].Status != dnscheck.StatusMissing {
		t.Fatalf("published: %+v", got)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "kcdx") {
		t.Fatalf("a proof was echoed: %+v", got)
	}
	f.dns.fail(d.RecordName, dnscheck.Temporary)
	if s := check()["ownership"].Status; s != dnscheck.StatusUnknown {
		t.Fatalf("a failed read is %s", s)
	}
	if f.state(org, d.ID) != DomainVerified {
		t.Fatal("a check changed the binding")
	}
	if err := f.s.SetSetting(CustomDomainsSetting, "false"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CheckDomainRecords(ctx, org, h.ID, d.ID, dns); !errors.Is(err, ErrDomainsUnavailable) {
		t.Fatalf("switched off: %v", err)
	}
}

func (f *domainFixture) work() ([]DomainReview, []StaffDomainOverride) {
	f.t.Helper()
	r, o, err := f.s.Platform().StaffDomainWork(context.Background(), f.staff, &AuditEvent{ActorID: f.admin.ID})
	if err != nil {
		f.t.Fatal(err)
	}
	return r, o
}

func TestStaffDomainReviews(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("review-a")
	b, bh := f.org("review-b")
	if _, _, err := f.s.Platform().StaffDomainWork(ctx, f.staff, &AuditEvent{ActorID: ah.ID}); err == nil {
		t.Fatal("a customer read the review queue")
	}
	child := f.mustAdd(a, ah, "eu.acme.com")
	f.publish(child)
	f.verify(a, ah, child)
	// Ends in the same letters, but is no subdomain: never a holder.
	n, nh := f.org("review-n")
	near := f.mustAdd(n, nh, "notacme.com")
	f.publish(near)
	if got, err := f.verify(n, nh, near); err != nil || got.State != DomainVerified {
		t.Fatalf("neighbour: %+v %v", got, err)
	}
	parent := f.mustAdd(b, bh, "acme.com")
	if r, _ := f.work(); len(r) != 0 {
		t.Fatalf("an unproved challenge is a case: %+v", r)
	}
	f.publish(parent)
	f.verify(b, bh, parent)
	r, _ := f.work()
	if len(r) != 1 || r[0].ID != parent.ID || r[0].Reason != "subdomain_held" || r[0].ExpiresAt == 0 || r[0].SeenAt == 0 || len(r[0].Holders) != 1 || r[0].Holders[0].ID != child.ID || r[0].Holders[0].OrgName == "" {
		t.Fatalf("subdomain case: %+v", r)
	}
	// Ending the holder's side settles it: nothing is left to decide.
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, child.ID, DomainVerified, "case-1", &AuditEvent{ActorID: f.admin.ID}); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.work(); len(r) != 0 {
		t.Fatalf("settled case is still listed: %+v", r)
	}
	if got, err := f.verify(b, bh, parent); err != nil || got.State != DomainVerified {
		t.Fatalf("the claimant did not bind: %+v %v", got, err)
	}

	// Both proofs in public DNS.
	c, ch := f.org("review-c")
	claim := f.mustAdd(c, ch, "acme.com")
	f.publish(claim)
	if got, err := f.verify(c, ch, claim); err != nil || got.State != DomainPending {
		t.Fatalf("claim over a proved holder: %+v %v", got, err)
	}
	r, _ = f.work()
	if len(r) != 1 || r[0].ID != claim.ID || r[0].Reason != "both_proofs_present" || len(r[0].Holders) != 1 || r[0].Holders[0].ID != parent.ID {
		t.Fatalf("both-proofs case: %+v", r)
	}
	// Ending the claimant's side settles it too, and leaves the holder alone.
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, claim.ID, DomainPending, "case-2", &AuditEvent{ActorID: f.admin.ID}); err != nil {
		t.Fatal(err)
	}
	// A decision about a claim never ends the domain the claim has become.
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, parent.ID, DomainPending, "case-3", &AuditEvent{ActorID: f.admin.ID}); !errors.Is(err, ErrDomainChanged) {
		t.Fatalf("ended from a stale state: %v", err)
	}
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, parent.ID, "", "case-3", &AuditEvent{ActorID: f.admin.ID}); !isInput(err) {
		t.Fatalf("ended without a state: %v", err)
	}
	if r, _ := f.work(); len(r) != 0 || f.state(b, parent.ID) != DomainVerified {
		t.Fatalf("after refusing the claim: %+v, holder %s", r, f.state(b, parent.ID))
	}
	// A challenge that ran out is no case.
	again := f.mustAdd(c, ch, "acme.com")
	f.publish(again)
	f.verify(c, ch, again)
	if r, _ := f.work(); len(r) != 1 {
		t.Fatalf("second claim: %+v", r)
	}
	f.backdate(c, again.ID, "expires_at", time.Hour)
	if r, _ := f.work(); len(r) != 0 {
		t.Fatalf("an expired challenge is a case: %+v", r)
	}
	// Once the holder's record is gone the release runs by itself: no case any more.
	d, dh := f.org("review-d")
	last := f.mustAdd(d, dh, "acme.com")
	f.publish(last)
	f.verify(d, dh, last)
	if r, _ := f.work(); len(r) != 1 || r[0].ID != last.ID {
		t.Fatalf("third claim: %+v", r)
	}
	f.dns.set(last.RecordName, last.RecordText)
	if _, err := f.verify(d, dh, last); err != nil || f.state(b, parent.ID) != DomainReleasing {
		t.Fatalf("holder is %s: %v", f.state(b, parent.ID), err)
	}
	if r, _ := f.work(); len(r) != 0 {
		t.Fatalf("a running release is a case: %+v", r)
	}
	// That claim is still pending and older, and must not use up the list's limit.
	e, eh := f.org("review-e")
	held := f.mustAdd(e, eh, "later-case.com")
	f.publish(held)
	f.verify(e, eh, held)
	g, gh := f.org("review-g")
	later := f.mustAdd(g, gh, "later-case.com")
	f.publish(later)
	f.verify(g, gh, later)
	f.backdate(d, last.ID, "created_at", time.Hour)
	tx, err := f.s.nameReadTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if r, err := openReviewsTx(tx, time.Now().Unix(), 1); err != nil || len(r) != 1 || r[0].ID != later.ID {
		t.Fatalf("a settled claim hides a later case: %+v %v", r, err)
	}
}

func TestStaffDomainOverrideList(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	p, actor := f.s.Platform(), &AuditEvent{ActorID: f.admin.ID}
	org, h := f.org("override-list")
	if _, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: org, Domain: "paypal-billing.com", Case: "case-2"}, actor); err != nil {
		t.Fatal(err)
	}
	if _, o := f.work(); len(o) != 1 || o[0].InUse || o[0].Org != org || o[0].OrgName == "" || o[0].Domain != "paypal-billing.com" {
		t.Fatalf("waiting: %+v", o)
	}
	d := f.mustAdd(org, h, "paypal-billing.com")
	f.publish(d)
	if got, err := f.verify(org, h, d); err != nil || got.State != DomainVerified {
		t.Fatalf("bind: %+v %v", got, err)
	}
	expire := func(domain string) {
		if _, err := f.s.db.Exec(`UPDATE org_domain_overrides SET expires_at=? WHERE domain=?`, time.Now().Add(-time.Hour).Unix(), domain); err != nil {
			t.Fatal(err)
		}
	}
	// One in use stays revocable after its week; one never used is gone.
	expire("paypal-billing.com")
	_, o := f.work()
	if len(o) != 1 || !o[0].InUse {
		t.Fatalf("in use: %+v", o)
	}
	// Staff who saw it unused do not stop the domain it has admitted since.
	if err := p.RevokeDomainOverride(ctx, f.staff, o[0].ID, false, actor); !errors.Is(err, ErrDomainChanged) || f.state(org, d.ID) != DomainVerified {
		t.Fatalf("withdrawn from a stale state: %v, domain %s", err, f.state(org, d.ID))
	}
	if _, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: org, Domain: "g00gle-shop.com", Case: "case-3"}, actor); err != nil {
		t.Fatal(err)
	}
	expire("g00gle-shop.com")
	if _, o := f.work(); len(o) != 1 {
		t.Fatalf("expired: %+v", o)
	}
}

// The account's own facts say who sees the domains page: the active holder of a customer
// organisation, while the switch is on, and only in a hosted session.
func TestAccountFactsCustomDomains(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("facts")
	other, _ := f.org("facts-other")
	facts := func(o, user, session string) bool {
		t.Helper()
		got, err := f.s.Org(OrgID{o}).AccountFacts(user, session)
		if err != nil {
			t.Fatal(err)
		}
		return got.CustomDomains
	}
	if !facts(org, h.ID, "s") || facts(org, h.ID, "") || facts(other, h.ID, "s") {
		t.Fatal("holder, single-tenant or other organisation")
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET status='suspended' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	if facts(org, h.ID, "s") {
		t.Fatal("a suspended organisation")
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET status='active' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetSetting(CustomDomainsSetting, "false"); err != nil {
		t.Fatal(err)
	}
	if facts(org, h.ID, "s") {
		t.Fatal("switched off")
	}
}
