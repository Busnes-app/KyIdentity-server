package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
)

// fakeDNS answers TXT reads from a map the test edits; an absent name is NXDOMAIN.
type fakeDNS struct {
	mu     sync.Mutex
	values map[string][]string
	result map[string]dnscheck.Result
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{values: map[string][]string{}, result: map[string]dnscheck.Result{}}
}

func (f *fakeDNS) set(name string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.values[name], f.result[name] = values, dnscheck.Found
	if len(values) == 0 {
		f.result[name] = dnscheck.Absent
	}
}

func (f *fakeDNS) fail(name string, r dnscheck.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.values[name], f.result[name] = nil, r
}

func (f *fakeDNS) lookup(_ context.Context, name string) ([]string, dnscheck.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.result[name]
	if !ok {
		return nil, dnscheck.Absent
	}
	return slices.Clone(f.values[name]), r
}

type domainFixture struct {
	t     *testing.T
	s     *Store
	dns   *fakeDNS
	staff OrgID
	admin *User
}

func newDomainFixture(t *testing.T) *domainFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	if err := s.SetSetting(CustomDomainsSetting, "true"); err != nil {
		t.Fatal(err)
	}
	staff, admin := nameTestOrg(t, s, "staff", "domain-staff")
	platformTestTokenRow(t, s)
	return &domainFixture{t: t, s: s, dns: newFakeDNS(), staff: staff, admin: admin}
}

func (f *domainFixture) org(ref string) (string, *User) {
	f.t.Helper()
	o, h := platformOrg(f.t, f.s, ref)
	if _, err := f.s.db.Exec(`UPDATE users SET pending=FALSE, status='active' WHERE org_id=? AND id=?`, o.ID, h.ID); err != nil {
		f.t.Fatal(err)
	}
	return o.ID, h
}

func (f *domainFixture) add(org string, h *User, domain string) (*OrgDomain, error) {
	return f.s.AddOrgDomain(context.Background(), org, h.ID, domain, &AuditEvent{ActorID: h.ID})
}

func (f *domainFixture) mustAdd(org string, h *User, domain string) *OrgDomain {
	f.t.Helper()
	d, err := f.add(org, h, domain)
	if err != nil {
		f.t.Fatalf("add %s: %v", domain, err)
	}
	return d
}

// publish puts each binding's record at its name, alongside any already there.
func (f *domainFixture) publish(ds ...*OrgDomain) {
	for _, d := range ds {
		f.dns.mu.Lock()
		vals := append(f.dns.values[d.RecordName], d.RecordText)
		f.dns.mu.Unlock()
		f.dns.set(d.RecordName, vals...)
	}
}

func (f *domainFixture) verify(org string, h *User, d *OrgDomain) (*OrgDomain, error) {
	got, _, err := f.s.VerifyOrgDomain(context.Background(), org, h.ID, d.ID, f.dns.lookup, nil)
	return got, err
}

func (f *domainFixture) state(org, id string) string {
	f.t.Helper()
	var state string
	if err := f.s.db.QueryRow(`SELECT state FROM org_domains WHERE org_id=? AND id=?`, org, id).Scan(&state); err != nil {
		f.t.Fatal(err)
	}
	return state
}

func (f *domainFixture) backdate(org, id, column string, by time.Duration) {
	f.t.Helper()
	if _, err := f.s.db.Exec(`UPDATE org_domains SET `+column+`=? WHERE org_id=? AND id=?`, time.Now().Add(-by).Unix(), org, id); err != nil {
		f.t.Fatal(err)
	}
}

func TestNormalizeCustomDomain(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "co.uk", "github.io", "com", "localhost", "mail.local", "foo.test", "example.com", "a.example.org",
		"x.internal", "10.0.0.1", "https://acme.example.net", "*.acme.co", "x.alt", "acme.onion"} {
		if d, err := NormalizeCustomDomain(bad); err == nil {
			t.Errorf("%q normalised to %q", bad, d)
		}
	}
	long := strings.Repeat(strings.Repeat("a", 60)+".", 3) + strings.Repeat("b", 55) + ".com" // 242 octets
	if _, err := NormalizeCustomDomain(long); err == nil {
		t.Errorf("a %d-octet domain leaves no room for its proof record", len(long))
	}
	for raw, want := range map[string]string{"Acme.CO.uk.": "acme.co.uk", "bücher.de": "xn--bcher-kva.de", " mail.acme.com ": "mail.acme.com", "me.github.io": "me.github.io"} {
		if got, err := NormalizeCustomDomain(raw); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", raw, got, err, want)
		}
	}
}

func TestCustomDomainsNeedSwitchAndHolder(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("switch")
	if err := f.s.SetSetting(CustomDomainsSetting, "false"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(org, h, "acme.com"); !errors.Is(err, ErrDomainsUnavailable) {
		t.Fatalf("switch off: %v", err)
	}
	if err := f.s.Platform().SetCustomDomainsEnabled(context.Background(), f.staff, true, &AuditEvent{ActorID: f.admin.ID}); err != nil {
		t.Fatal(err)
	}
	member := &User{ID: uuid.NewString(), Username: "member-switch", Email: "member-switch@outside.example", DisplayName: "M", Role: "user", Status: "active"}
	if err := f.s.Org(OrgID{org}).CreateUser(member); err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(org, member, "acme.com"); !errors.Is(err, ErrDomainsUnavailable) {
		t.Fatalf("non-holder: %v", err)
	}
	other, _ := f.org("switch-other")
	if _, err := f.add(other, h, "acme.com"); !errors.Is(err, ErrDomainsUnavailable) {
		t.Fatalf("holder of another org: %v", err)
	}
	if _, err := f.s.ListOrgDomains(context.Background(), org, member.ID); !errors.Is(err, ErrDomainsUnavailable) {
		t.Fatalf("non-holder list: %v", err)
	}
	if err := f.s.Platform().SetCustomDomainsEnabled(context.Background(), OrgID{org}, false, &AuditEvent{ActorID: h.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a customer flipped the staff switch: %v", err)
	}
	f.mustAdd(org, h, "acme.com")
}

func TestCustomDomainRefusals(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	if err := f.s.SetSetting(SuiteEmailDomainsSetting, `["suite.example.net","hostedmail.net"]`); err != nil {
		t.Fatal(err)
	}
	org, h := f.org("refuse")
	// A suite domain with no brand in it is refused by the platform list alone.
	for _, d := range []string{"hostedmail.net", "eu.hostedmail.net"} {
		if _, err := f.add(org, h, d); !errors.Is(err, ErrDomainUnavailable) {
			t.Errorf("suite domain %s: %v", d, err)
		}
	}
	for _, d := range []string{"krotrimail.com", "mail.krotrimail.com", "krotri.com", "suite.example.net", "eu.suite.example.net",
		"krotri-mail.com", "krotrimai1.net", "paypal-billing.com", "micr0soft.org", "mіcrosoft.com", "zentri-support.co.uk",
		"pаypal.com" /* Cyrillic а */, "аcme.com" /* Cyrillic а beside Latin */, "mail.ups.com", "ups.co.uk"} {
		if _, err := f.add(org, h, d); !errors.Is(err, ErrDomainUnavailable) && !isInput(err) {
			t.Errorf("%s: %v", d, err)
		}
	}
	for _, d := range []string{"acme-support.com", "metcalfe.co.uk", "groups.com"} {
		f.mustAdd(org, h, d)
	}
	// A staff addition is exact, and still matches one label of a longer name.
	if _, err := f.s.Platform().EditNameRule(context.Background(), f.staff, "", "", "Acmecorp", &AuditEvent{ActorID: f.admin.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(org, h, "shop.acmecorp.net"); !errors.Is(err, ErrDomainUnavailable) {
		t.Errorf("addition on one label: %v", err)
	}
}

func isInput(err error) bool {
	var in InputError
	return errors.As(err, &in)
}

func TestCustomDomainMixedScript(t *testing.T) {
	t.Parallel()
	for label, want := range map[string]bool{"acme": true, "bücher": true, "東京": true, "東京tokyo": true, "とうきょう東京": true,
		"한국abc": true, "παράδειγμα": true, "acmeπ": false, "аcme": false, "aβγ": false, "مثال": true, "مثالabc": true} {
		if got := scriptsAllowed(label); got != want {
			t.Errorf("%q: got %v, want %v", label, got, want)
		}
	}
}

func TestCustomDomainOverride(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	p := f.s.Platform()
	actor := &AuditEvent{ActorID: f.admin.ID}
	org, h := f.org("override")
	other, oh := f.org("override-other")
	grant := func(o, domain string) (string, error) {
		return p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: o, Domain: domain, Reason: "Registered trading name", Case: "case-1"}, actor)
	}
	if _, err := grant(org, "acme.com"); !isInput(err) {
		t.Fatalf("override for a non-lookalike: %v", err)
	}
	for _, d := range []string{"mail.krotrimail.com", "krotri.app", "mail.staging.krotri.app"} {
		if _, err := grant(org, d); !isInput(err) {
			t.Fatalf("override for platform domain %s: %v", d, err)
		}
	}
	if _, err := p.GrantDomainOverride(ctx, OrgID{org}, DomainOverride{Org: org, Domain: "paypal-billing.com", Reason: "x", Case: "y"}, &AuditEvent{ActorID: h.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("customer granted an override: %v", err)
	}
	id, err := grant(org, "paypal-billing.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(other, oh, "paypal-billing.com"); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("override crossed orgs: %v", err)
	}
	d := f.mustAdd(org, h, "paypal-billing.com")
	// Spent: removing and adding again needs a fresh grant.
	if err := f.s.RemoveOrgDomain(ctx, org, h.ID, d.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(org, h, "paypal-billing.com"); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("spent override reused: %v", err)
	}
	// A revoked override fails the binding at proof time.
	id, err = grant(org, "paypal-billing.com")
	if err != nil {
		t.Fatal(err)
	}
	d = f.mustAdd(org, h, "paypal-billing.com")
	if err := p.RevokeDomainOverride(ctx, f.staff, id, actor); err != nil {
		t.Fatal(err)
	}
	f.publish(d)
	if _, err := f.verify(org, h, d); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("revoked override still bound: %v", err)
	}
	// An expired grant admits nothing.
	if _, err := grant(org, "g00gle-mail.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`UPDATE org_domain_overrides SET expires_at=? WHERE org_id=? AND domain='g00gle-mail.com'`, time.Now().Add(-time.Second).Unix(), org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(org, h, "g00gle-mail.com"); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("expired override: %v", err)
	}
	var audits int
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='custom_domain.override_granted'`, f.staff.id).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("staff audit rows %d %v", audits, err)
	}
}

func TestCustomDomainBindAndReclaim(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("bind-a")
	b, bh := f.org("bind-b")
	da := f.mustAdd(a, ah, "Acme.com")
	if da.State != DomainPending || da.RecordName != "_krotri-domain.acme.com" || len(da.RecordText) != len("krotri-domain-verify=")+52 {
		t.Fatalf("challenge %+v", da)
	}
	db := f.mustAdd(b, bh, "acme.com") // a squatter's challenge blocks nobody
	if got, err := f.verify(a, ah, da); err != nil || got.State != DomainPending {
		t.Fatalf("unpublished proof bound: %+v %v", got, err)
	}
	f.dns.set(da.RecordName, db.RecordText)
	if got, _ := f.verify(a, ah, da); got.State != DomainPending {
		t.Fatal("another org's token bound org a")
	}
	f.dns.set(da.RecordName, da.RecordText)
	if got, err := f.verify(a, ah, da); err != nil || got.State != DomainVerified {
		t.Fatalf("bind: %+v %v", got, err)
	}
	if st := f.state(b, db.ID); st != DomainRemoved {
		t.Fatalf("other org's challenge is %s", st)
	}
	// The database itself refuses a second binding of one name.
	if _, err := f.s.db.Exec(`INSERT INTO org_domains(id,org_id,domain,state,token,created_at,expires_at) VALUES('dup',?,'acme.com','verified','dup-token',1,1)`, b); err == nil {
		t.Fatal("a second binding of acme.com was stored")
	}
	if _, err := f.add(b, bh, "mail.acme.com"); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("subdomain of another org's domain: %v", err)
	}

	// Reclaim: org b proves while a's record is still there, so staff decide.
	db = f.mustAdd(b, bh, "acme.com")
	f.publish(db)
	if got, _ := f.verify(b, bh, db); got.State != DomainPending || f.state(a, da.ID) != DomainVerified {
		t.Fatal("both proofs present moved a binding")
	}
	// a's record is gone: a stops at once and ends after 72 hours; b binds then.
	f.dns.set(db.RecordName, db.RecordText)
	got, notices, err := f.s.VerifyOrgDomain(ctx, b, bh.ID, db.ID, f.dns.lookup, &AuditEvent{ActorID: bh.ID, ActorUsername: "claimant", IPAddress: "203.0.113.7", UserAgent: "ua"})
	if err != nil || got.State != DomainPending || f.state(a, da.ID) != DomainReleasing || len(notices) != 1 || notices[0].Email != ah.Email {
		t.Fatalf("reclaim start: %+v %v %v", got, notices, err)
	}
	// The previous holder's log does not say who at the claiming org took the domain.
	var actorID, actorName, ip, agent string
	if err := f.s.db.QueryRow(`SELECT actor_id,actor_username,ip_address,user_agent FROM audit_events WHERE org_id=? AND action='custom_domain.releasing'`, a).
		Scan(&actorID, &actorName, &ip, &agent); err != nil || actorID+actorName+ip+agent != "" {
		t.Fatalf("claimant identity in the previous holder's log: %q %q %q %q %v", actorID, actorName, ip, agent, err)
	}
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(b, db.ID) != DomainPending {
		t.Fatalf("released early: %v", err)
	}
	if _, err := f.s.db.Exec(`UPDATE org_domains SET release_at=? WHERE org_id=? AND id=?`, time.Now().Add(-time.Second).Unix(), a, da.ID); err != nil {
		t.Fatal(err)
	}
	// A temporary DNS failure in the pass that ends the old binding does not stall the transfer.
	f.dns.fail(db.RecordName, dnscheck.Temporary)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil {
		t.Fatal(err)
	}
	if f.state(a, da.ID) != DomainRemoved || f.state(b, db.ID) != DomainPending {
		t.Fatalf("after release with DNS down: a %s, b %s", f.state(a, da.ID), f.state(b, db.ID))
	}
	f.dns.set(db.RecordName, db.RecordText)
	f.backdate(b, db.ID, "checked_at", 2*time.Hour) // retried hourly
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil {
		t.Fatal(err)
	}
	if f.state(a, da.ID) != DomainRemoved || f.state(b, db.ID) != DomainVerified {
		t.Fatalf("after release: a %s, b %s", f.state(a, da.ID), f.state(b, db.ID))
	}
}

func TestCustomDomainParentNeedsReview(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("parent-a")
	b, bh := f.org("parent-b")
	child := f.mustAdd(a, ah, "eu.acme.com")
	f.publish(child)
	if got, err := f.verify(a, ah, child); err != nil || got.State != DomainVerified {
		t.Fatalf("child bind: %+v %v", got, err)
	}
	parent := f.mustAdd(b, bh, "acme.com")
	f.publish(parent)
	if got, err := f.verify(b, bh, parent); err != nil || got.State != DomainPending {
		t.Fatalf("parent over another org's child bound: %+v %v", got, err)
	}
	var n int
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='custom_domain.review_needed'`, b).Scan(&n); err != nil || n != 1 {
		t.Fatalf("review rows %d %v", n, err)
	}
}

func TestCustomDomainLapse(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("lapse")
	d := f.mustAdd(org, h, "lapse.com")
	f.publish(d)
	if _, err := f.verify(org, h, d); err != nil {
		t.Fatal(err)
	}
	// Temporary failures alone change nothing for seven days.
	f.dns.fail(d.RecordName, dnscheck.Temporary)
	f.verify(org, h, d)
	f.backdate(org, d.ID, "temp_since", 6*24*time.Hour)
	f.verify(org, h, d)
	if st := f.state(org, d.ID); st != DomainVerified {
		t.Fatalf("temporary errors lapsed the binding: %s", st)
	}
	// One definitive miss is not enough; a second an hour later lapses it.
	f.dns.fail(d.RecordName, dnscheck.Bogus)
	f.verify(org, h, d)
	f.verify(org, h, d)
	if st := f.state(org, d.ID); st != DomainVerified {
		t.Fatalf("lapsed within the hour: %s", st)
	}
	f.backdate(org, d.ID, "miss_at", 2*time.Hour)
	if _, notices, err := f.s.VerifyOrgDomain(ctx, org, h.ID, d.ID, f.dns.lookup, nil); err != nil || f.state(org, d.ID) != DomainLapsed || len(notices) != 1 {
		t.Fatalf("lapse: %v %v", notices, err)
	}
	f.dns.set(d.RecordName, d.RecordText)
	if got, _ := f.verify(org, h, d); got.State != DomainVerified {
		t.Fatal("good proof did not restore the binding")
	}
	// Seven days of temporary errors count as a miss.
	f.dns.fail(d.RecordName, dnscheck.Temporary)
	f.verify(org, h, d)
	f.backdate(org, d.ID, "temp_since", 8*24*time.Hour)
	f.verify(org, h, d)
	f.backdate(org, d.ID, "miss_at", 2*time.Hour)
	f.backdate(org, d.ID, "temp_since", 8*24*time.Hour)
	f.verify(org, h, d)
	if st := f.state(org, d.ID); st != DomainLapsed {
		t.Fatalf("a week of temporary errors: %s", st)
	}
	// Thirty days lapsed ends the binding.
	f.backdate(org, d.ID, "lapsed_at", 31*24*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(org, d.ID) != DomainRemoved {
		t.Fatalf("lapsed binding not ended: %s %v", f.state(org, d.ID), err)
	}
}

func TestCustomDomainScheduledRecheck(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("recheck")
	d := f.mustAdd(org, h, "recheck.com")
	f.publish(d)
	if _, err := f.verify(org, h, d); err != nil {
		t.Fatal(err)
	}
	f.dns.set(d.RecordName)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil {
		t.Fatal(err)
	}
	var missAt *int64
	if err := f.s.db.QueryRow(`SELECT miss_at FROM org_domains WHERE id=?`, d.ID).Scan(&missAt); err != nil || missAt != nil {
		t.Fatalf("checked before it was due: %v %v", missAt, err)
	}
	f.backdate(org, d.ID, "checked_at", 25*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil {
		t.Fatal(err)
	}
	f.backdate(org, d.ID, "checked_at", 2*time.Hour)
	f.backdate(org, d.ID, "miss_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(org, d.ID) != DomainLapsed {
		t.Fatalf("scheduler did not lapse: %s %v", f.state(org, d.ID), err)
	}
	// Switched off, the scheduler does nothing.
	if err := f.s.SetSetting(CustomDomainsSetting, "false"); err != nil {
		t.Fatal(err)
	}
	f.backdate(org, d.ID, "lapsed_at", 31*24*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(org, d.ID) != DomainLapsed {
		t.Fatalf("scheduler ran while off: %v", err)
	}
}

func TestCustomDomainLimits(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("limits") // family: two domains
	for _, name := range []string{"one.com", "two.com"} {
		d := f.mustAdd(org, h, name)
		f.publish(d)
		if got, err := f.verify(org, h, d); err != nil || got.State != DomainVerified {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	if _, err := f.add(org, h, "three.com"); !errors.Is(err, ErrDomainLimit) {
		t.Fatalf("plan cap: %v", err)
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET plan='business' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"three.com", "four.com", "five.com"} {
		f.mustAdd(org, h, name)
	}
	// Five adds in a day: the sixth waits.
	if _, err := f.add(org, h, "six.com"); !errors.Is(err, ErrDomainLimit) {
		t.Fatalf("daily adds: %v", err)
	}
	if _, err := f.add(org, h, "one.com"); !isInput(err) {
		t.Fatalf("duplicate add: %v", err)
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET plan='unknown' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`UPDATE org_domains SET created_at=0 WHERE org_id=?`, org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.add(org, h, "six.com"); !errors.Is(err, ErrDomainLimit) {
		t.Fatalf("unknown plan: %v", err)
	}
}

func TestCustomDomainRemovalAndErasure(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("remove")
	d := f.mustAdd(org, h, "remove.com")
	f.publish(d)
	if _, err := f.verify(org, h, d); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RemoveOrgDomain(ctx, org, h.ID, d.ID, nil); err != nil || f.state(org, d.ID) != DomainRemoved {
		t.Fatal(err)
	}
	if err := f.s.RemoveOrgDomain(ctx, org, h.ID, d.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second removal: %v", err)
	}
	list, err := f.s.ListOrgDomains(ctx, org, h.ID)
	if err != nil || len(list) != 0 {
		t.Fatalf("removed domain listed: %v %v", list, err)
	}
	// Staff end a binding with a reason and case.
	d2 := f.mustAdd(org, h, "staff-end.com")
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, d2.ID, "", "", &AuditEvent{ActorID: f.admin.ID}); !isInput(err) {
		t.Fatalf("end without reason: %v", err)
	}
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, d2.ID, "abuse", "case-9", &AuditEvent{ActorID: f.admin.ID}); err != nil || f.state(org, d2.ID) != DomainRemoved {
		t.Fatal(err)
	}
	staffList, err := f.s.Platform().StaffListDomains(ctx, f.staff, "", &AuditEvent{ActorID: f.admin.ID})
	if err != nil || len(staffList) != 0 {
		t.Fatalf("staff list: %v %v", staffList, err)
	}
}

// Revoking the override that admitted a lookalike stops its binding at once, and no later
// proof, by the holder or the scheduler, restores it.
func TestCustomDomainOverrideRevokedAfterBinding(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	p := f.s.Platform()
	actor := &AuditEvent{ActorID: f.admin.ID}
	org, h := f.org("revoked")
	id, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: org, Domain: "paypal-billing.com", Reason: "Registered trading name", Case: "case-2"}, actor)
	if err != nil {
		t.Fatal(err)
	}
	d := f.mustAdd(org, h, "paypal-billing.com")
	f.publish(d)
	if got, err := f.verify(org, h, d); err != nil || got.State != DomainVerified {
		t.Fatalf("bind with override: %+v %v", got, err)
	}
	if err := p.RevokeDomainOverride(ctx, f.staff, id, actor); err != nil {
		t.Fatal(err)
	}
	if st := f.state(org, d.ID); st != DomainLapsed {
		t.Fatalf("revocation left the binding %s", st)
	}
	if got, err := f.verify(org, h, d); err != nil || got.State != DomainLapsed {
		t.Fatalf("manual proof restored it: %+v %v", got, err)
	}
	f.backdate(org, d.ID, "checked_at", 25*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(org, d.ID) != DomainLapsed {
		t.Fatalf("scheduled proof restored it: %s %v", f.state(org, d.ID), err)
	}
	// A fresh grant attaches to the existing binding at its next proof.
	if _, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: org, Domain: "paypal-billing.com", Reason: "Re-verified", Case: "case-2b"}, actor); err != nil {
		t.Fatal(err)
	}
	if got, err := f.verify(org, h, d); err != nil || got.State != DomainVerified {
		t.Fatalf("a fresh override did not restore the binding: %+v %v", got, err)
	}
	// The same holds when the override row goes some other way: a verified binding whose
	// admission fails at its next proof lapses then.
	other, oh := f.org("revoked-other")
	if _, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: other, Domain: "g00gle-shop.com", Reason: "Trading name", Case: "case-3"}, actor); err != nil {
		t.Fatal(err)
	}
	d2 := f.mustAdd(other, oh, "g00gle-shop.com")
	f.publish(d2)
	f.verify(other, oh, d2)
	if _, err := f.s.db.Exec(`DELETE FROM org_domain_overrides WHERE org_id=?`, other); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.verify(other, oh, d2); got.State != DomainLapsed {
		t.Fatalf("proof without its override kept the binding %s", got.State)
	}
}

// The scheduler takes the oldest checks first, so a backlog never starves a binding.
func TestCustomDomainRecheckOldestFirst(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("oldest")
	if _, err := f.s.db.Exec(`UPDATE orgs SET plan='business' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	var ds []*OrgDomain
	for _, name := range []string{"one.com", "two.com", "three.com"} {
		d := f.mustAdd(org, h, name)
		f.publish(d)
		f.verify(org, h, d)
		ds = append(ds, d)
	}
	// Each due; the one checked longest ago is the one with the highest ID, so an order by
	// ID alone would pick another.
	slices.SortFunc(ds, func(a, b *OrgDomain) int { return strings.Compare(a.ID, b.ID) })
	for i, d := range ds {
		f.backdate(org, d.ID, "checked_at", time.Duration(30+i)*time.Hour)
	}
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 1); err != nil {
		t.Fatal(err)
	}
	var checked int64
	if err := f.s.db.QueryRow(`SELECT checked_at FROM org_domains WHERE id=?`, ds[2].ID).Scan(&checked); err != nil || time.Since(time.Unix(checked, 0)) > time.Minute {
		t.Fatalf("oldest binding not checked first: %v %v", checked, err)
	}
}

// A claimant that is no longer eligible (its override revoked) never moves the
// incumbent's binding.
func TestCustomDomainIneligibleReclaimLeavesIncumbent(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	p := f.s.Platform()
	actor := &AuditEvent{ActorID: f.admin.ID}
	a, ah := f.org("incumbent")
	b, bh := f.org("claimant")
	for _, o := range []string{a, b} {
		if _, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: o, Domain: "paypal-billing.com", Reason: "Trading name", Case: "case-4"}, actor); err != nil {
			t.Fatal(err)
		}
	}
	da := f.mustAdd(a, ah, "paypal-billing.com")
	f.publish(da)
	f.verify(a, ah, da)
	db := f.mustAdd(b, bh, "paypal-billing.com")
	var grant string
	if err := f.s.db.QueryRow(`SELECT id FROM org_domain_overrides WHERE org_id=?`, b).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	if err := p.RevokeDomainOverride(ctx, f.staff, grant, actor); err != nil {
		t.Fatal(err)
	}
	f.dns.set(db.RecordName, db.RecordText) // a's record gone, b's present
	if _, err := f.verify(b, bh, db); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("ineligible claimant: %v", err)
	}
	var release *int64
	if err := f.s.db.QueryRow(`SELECT release_at FROM org_domains WHERE id=?`, da.ID).Scan(&release); err != nil || release != nil || f.state(a, da.ID) != DomainVerified {
		t.Fatalf("incumbent moved: %s %v %v", f.state(a, da.ID), release, err)
	}
}

// After a downgrade, the newest bindings past the cap lapse on their next proof, and a
// proof never restores them; the 30-day end then follows.
func TestCustomDomainDowngradeLapsesExcess(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("downgrade")
	if _, err := f.s.db.Exec(`UPDATE orgs SET plan='business' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	var ds []*OrgDomain
	for i, name := range []string{"first.com", "second.com", "third.com"} {
		d := f.mustAdd(org, h, name)
		f.publish(d)
		f.verify(org, h, d)
		// The same second for all three: their verification order alone decides.
		if _, err := f.s.db.Exec(`UPDATE org_domains SET verified_at=1000 WHERE id=?`, d.ID); err != nil {
			t.Fatal(err)
		}
		_ = i
		ds = append(ds, d)
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET plan='personal' WHERE id=?`, org); err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		f.verify(org, h, d)
	}
	if got := []string{f.state(org, ds[0].ID), f.state(org, ds[1].ID), f.state(org, ds[2].ID)}; !slices.Equal(got, []string{DomainVerified, DomainLapsed, DomainLapsed}) {
		t.Fatalf("after downgrade: %v", got)
	}
	for _, d := range ds[1:] {
		if got, _ := f.verify(org, h, d); got.State != DomainLapsed {
			t.Fatalf("a proof restored an excess binding: %s", got.Domain)
		}
	}
	f.backdate(org, ds[1].ID, "lapsed_at", 31*24*time.Hour)
	if _, err := f.s.RecheckDomains(context.Background(), f.dns.lookup, 10); err != nil || f.state(org, ds[1].ID) != DomainRemoved {
		t.Fatalf("excess binding not ended: %s %v", f.state(org, ds[1].ID), err)
	}
}

// A reclaim refused by the claimant's plan still advances, so it cannot hold a pass of
// one in place ahead of another org's due binding.
func TestCustomDomainRefusedReclaimYields(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("yield-a")
	b, bh := f.org("yield-b")
	c, ch := f.org("yield-c")
	da := f.mustAdd(a, ah, "contested.com")
	f.publish(da)
	f.verify(a, ah, da)
	// b starts a reclaim, then fills its plan with two other domains.
	db := f.mustAdd(b, bh, "contested.com")
	f.dns.set(db.RecordName, db.RecordText)
	f.verify(b, bh, db)
	for _, name := range []string{"b-one.com", "b-two.com"} {
		d := f.mustAdd(b, bh, name)
		f.publish(d)
		f.verify(b, bh, d)
	}
	if _, err := f.s.db.Exec(`UPDATE org_domains SET release_at=? WHERE id=?`, time.Now().Add(-time.Second).Unix(), da.ID); err != nil {
		t.Fatal(err)
	}
	dc := f.mustAdd(c, ch, "other-due.com")
	f.publish(dc)
	f.verify(c, ch, dc)
	// b-one and b-two were checked a moment ago; make the reclaim the oldest and c next.
	f.backdate(b, db.ID, "checked_at", 50*time.Hour)
	f.backdate(c, dc.ID, "checked_at", 40*time.Hour)
	for i := 0; i < 2; i++ {
		if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 1); err != nil {
			t.Fatal(err)
		}
	}
	var checked int64
	if err := f.s.db.QueryRow(`SELECT checked_at FROM org_domains WHERE id=?`, dc.ID).Scan(&checked); err != nil || time.Since(time.Unix(checked, 0)) > time.Minute {
		t.Fatalf("a refused reclaim starved another org's binding: %v %v", checked, err)
	}
	if f.state(b, db.ID) != DomainPending {
		t.Fatalf("refused reclaim is %s", f.state(b, db.ID))
	}
}

// A holder that puts its record back during a release keeps the domain, and a reclaim that
// completes with the released holder's record present goes to staff instead of binding.
func TestCustomDomainReclaimRestoredRecord(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("restored-a")
	b, bh := f.org("restored-b")
	start := func(domain string) (*OrgDomain, *OrgDomain) {
		da := f.mustAdd(a, ah, domain)
		f.publish(da)
		f.verify(a, ah, da)
		db := f.mustAdd(b, bh, domain)
		f.dns.set(db.RecordName, db.RecordText)
		if got, _ := f.verify(b, bh, db); got.State != DomainPending || f.state(a, da.ID) != DomainReleasing {
			t.Fatalf("%s: reclaim did not start", domain)
		}
		f.dns.set(db.RecordName, db.RecordText, da.RecordText) // the holder puts its record back
		return da, db
	}
	// Noticed during the release: the release is cancelled.
	da, db := start("restored.com")
	f.backdate(a, da.ID, "checked_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(a, da.ID) != DomainVerified || f.state(b, db.ID) != DomainPending {
		t.Fatalf("restored record: a %s, b %s, %v", f.state(a, da.ID), f.state(b, db.ID), err)
	}
	// Not noticed before the release ended: the completing claim goes to staff.
	da2, db2 := start("restored-late.com")
	if _, err := f.s.db.Exec(`UPDATE org_domains SET release_at=? WHERE id=?`, time.Now().Add(-time.Second).Unix(), da2.ID); err != nil {
		t.Fatal(err)
	}
	f.backdate(b, db2.ID, "checked_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(b, db2.ID) != DomainPending {
		t.Fatalf("claim bound with the released holder's record present: %s %v", f.state(b, db2.ID), err)
	}
	var n int
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='custom_domain.review_needed' AND details_json LIKE '%restored-late.com%'`, b).Scan(&n); err != nil || n == 0 {
		t.Fatalf("no staff case: %d %v", n, err)
	}
	// A replacement challenge from a third org meets the same conflict.
	c, ch := f.org("restored-c")
	dc := f.mustAdd(c, ch, "restored-late.com")
	f.dns.set(dc.RecordName, dc.RecordText, da2.RecordText)
	if got, err := f.verify(c, ch, dc); err != nil || got.State != DomainPending {
		t.Fatalf("a fresh challenge took the disputed domain: %+v %v", got, err)
	}
	// Staff settle the dispute: the claim then binds even while the old record is published.
	if err := f.s.Platform().EndDomainBinding(ctx, f.staff, da2.ID, "transfer approved", "case-7", &AuditEvent{ActorID: f.admin.ID}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.verify(c, ch, dc); err != nil || got.State != DomainVerified {
		t.Fatalf("claim after staff settled: %+v %v", got, err)
	}
}

// Without a resolver the scheduler still keeps every deadline that needs no DNS.
func TestCustomDomainDeadlinesWithoutResolver(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("no-resolver")
	pending := f.mustAdd(org, h, "pending.com")
	lapsed := f.mustAdd(org, h, "lapsed.com")
	f.publish(lapsed)
	f.verify(org, h, lapsed)
	if _, err := f.s.db.Exec(`UPDATE org_domains SET state='lapsed',lapsed_at=? WHERE id=?`, time.Now().Add(-31*24*time.Hour).Unix(), lapsed.ID); err != nil {
		t.Fatal(err)
	}
	f.backdate(org, pending.ID, "expires_at", time.Second)
	if _, err := f.s.RecheckDomains(context.Background(), nil, 10); err != nil {
		t.Fatal(err)
	}
	if f.state(org, pending.ID) != DomainRemoved || f.state(org, lapsed.ID) != DomainRemoved {
		t.Fatalf("deadlines kept without a resolver: %s %s", f.state(org, pending.ID), f.state(org, lapsed.ID))
	}
}

// A releasing binding whose override was revoked cannot come back by restoring its record.
func TestCustomDomainRestoreNeedsAdmission(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	p := f.s.Platform()
	actor := &AuditEvent{ActorID: f.admin.ID}
	a, ah := f.org("restore-a")
	b, bh := f.org("restore-b")
	grant, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: a, Domain: "paypal-shop.com", Reason: "Trading name", Case: "case-5"}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GrantDomainOverride(ctx, f.staff, DomainOverride{Org: b, Domain: "paypal-shop.com", Reason: "Trading name", Case: "case-6"}, actor); err != nil {
		t.Fatal(err)
	}
	da := f.mustAdd(a, ah, "paypal-shop.com")
	f.publish(da)
	f.verify(a, ah, da)
	db := f.mustAdd(b, bh, "paypal-shop.com")
	f.dns.set(db.RecordName, db.RecordText)
	f.verify(b, bh, db)
	if f.state(a, da.ID) != DomainReleasing {
		t.Fatal("reclaim did not start")
	}
	if err := p.RevokeDomainOverride(ctx, f.staff, grant, actor); err != nil {
		t.Fatal(err)
	}
	f.dns.set(db.RecordName, db.RecordText, da.RecordText)
	f.backdate(a, da.ID, "checked_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(a, da.ID) != DomainReleasing {
		t.Fatalf("scheduled restore without admission: %s %v", f.state(a, da.ID), err)
	}
	if _, _, err := f.s.VerifyOrgDomain(ctx, a, ah.ID, da.ID, f.dns.lookup, nil); err != nil || f.state(a, da.ID) != DomainReleasing {
		t.Fatalf("manual restore without admission: %s %v", f.state(a, da.ID), err)
	}
}

// A pending reclaim binds only while the claimant org and its account holder remain active.
func TestCustomDomainReclaimRequiresActiveClaimant(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("reclaim-act-a")
	b, bh := f.org("reclaim-act-b")
	da := f.mustAdd(a, ah, "reclaim-active.com")
	f.publish(da)
	if got, err := f.verify(a, ah, da); err != nil || got.State != DomainVerified {
		t.Fatalf("bind a: %+v %v", got, err)
	}
	db := f.mustAdd(b, bh, "reclaim-active.com")
	f.dns.set(db.RecordName, db.RecordText)
	if _, err := f.verify(b, bh, db); err != nil || f.state(a, da.ID) != DomainReleasing {
		t.Fatalf("start reclaim: %s %v", f.state(a, da.ID), err)
	}
	// Release deadline passes; suspend claimant B before the scheduler runs.
	if _, err := f.s.db.Exec(`UPDATE org_domains SET release_at=? WHERE org_id=? AND id=?`, time.Now().Add(-time.Second).Unix(), a, da.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET status='suspended' WHERE id=?`, b); err != nil {
		t.Fatal(err)
	}
	f.backdate(b, db.ID, "checked_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil {
		t.Fatal(err)
	}
	if f.state(a, da.ID) != DomainRemoved {
		t.Fatalf("released domain stayed %s", f.state(a, da.ID))
	}
	if st := f.state(b, db.ID); st != DomainPending {
		t.Fatalf("suspended claimant bound via scheduler: %s", st)
	}
	// Direct recheckOne (binding transaction) also refuses a suspended claimant.
	if _, err := f.s.recheckOne(ctx, b, db.ID, f.dns.lookup); err != nil {
		t.Fatalf("recheckOne suspended: %v", err)
	}
	if st := f.state(b, db.ID); st != DomainPending {
		t.Fatalf("suspended claimant bound via recheckOne: %s", st)
	}
	// Scheduled deletion and disabled holder also prevent binding.
	if _, err := f.s.db.Exec(`UPDATE orgs SET status='deletion_scheduled' WHERE id=?`, b); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.recheckOne(ctx, b, db.ID, f.dns.lookup); err != nil || f.state(b, db.ID) != DomainPending {
		t.Fatalf("deletion_scheduled claimant bound: %s %v", f.state(b, db.ID), err)
	}
	if _, err := f.s.db.Exec(`UPDATE orgs SET status='active' WHERE id=?`, b); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`UPDATE users SET pending=TRUE WHERE org_id=? AND id=?`, b, bh.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.recheckOne(ctx, b, db.ID, f.dns.lookup); err != nil || f.state(b, db.ID) != DomainPending {
		t.Fatalf("pending holder claimant bound: %s %v", f.state(b, db.ID), err)
	}
	// Once claimant org and holder are active again, the scheduler binds it.
	if _, err := f.s.db.Exec(`UPDATE users SET pending=FALSE WHERE org_id=? AND id=?`, b, bh.ID); err != nil {
		t.Fatal(err)
	}
	f.backdate(b, db.ID, "checked_at", 2*time.Hour)
	if _, err := f.s.RecheckDomains(ctx, f.dns.lookup, 10); err != nil || f.state(b, db.ID) != DomainVerified {
		t.Fatalf("active claimant failed to bind: %s %v", f.state(b, db.ID), err)
	}
}
