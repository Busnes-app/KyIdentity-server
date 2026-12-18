package store

import (
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
)

// The proof is a random per-binding token at _kcdx.<domain> (owner, 18 Dec). It names no
// org or cell. The first label, _krotri-domain., still proves during the transition.
func TestCustomDomainKcdxProof(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	a, ah := f.org("kcdx-a")
	b, bh := f.org("kcdx-b")
	da, db := f.mustAdd(a, ah, "kcdx.com"), f.mustAdd(b, bh, "kcdx.com")
	token, ok := strings.CutPrefix(da.RecordText, "kcdx-v1=")
	if da.RecordName != "_kcdx.kcdx.com" || !ok || len(token) != 52 || strings.Trim(token, "abcdefghijklmnopqrstuvwxyz234567") != "" {
		t.Fatalf("challenge %s %s", da.RecordName, da.RecordText)
	}
	if da.RecordText == db.RecordText {
		t.Fatal("two bindings share a token")
	}
	var region string
	if err := f.s.db.QueryRow(`SELECT home_region FROM orgs WHERE id=?`, a).Scan(&region); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{a, region, ah.ID} {
		if strings.Contains(da.RecordText, s) {
			t.Fatalf("record carries %q", s)
		}
	}
	// The old value at the new label, or the new value at the old label, proves nothing.
	f.dns.set("_kcdx.kcdx.com", "krotri-domain-verify="+token)
	f.dns.set("_krotri-domain.kcdx.com", da.RecordText)
	if got, err := f.verify(a, ah, da); err != nil || got.State != DomainPending {
		t.Fatalf("crossed forms bound: %+v %v", got, err)
	}
	f.dns.set("_krotri-domain.kcdx.com")
	f.dns.set("_kcdx.kcdx.com", da.RecordText)
	if got, err := f.verify(a, ah, da); err != nil || got.State != DomainVerified {
		t.Fatalf("kcdx proof: %+v %v", got, err)
	}

	// Transition: a binding proved at the old label with the old value, while the new
	// label fails only temporarily or is bogus.
	dl := f.mustAdd(b, bh, "legacy.com")
	legacy := "krotri-domain-verify=" + strings.TrimPrefix(dl.RecordText, "kcdx-v1=")
	f.dns.fail("_kcdx.legacy.com", dnscheck.Bogus)
	f.dns.set("_krotri-domain.legacy.com", "unrelated", legacy)
	if got, err := f.verify(b, bh, dl); err != nil || got.State != DomainVerified || got.RecordName != "_kcdx.legacy.com" {
		t.Fatalf("legacy proof: %+v %v", got, err)
	}
}

func TestLookupProofPrecedence(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		cur, old   dnscheck.Result
		curV, oldV []string
		want       dnscheck.Result
		wantV      []string
	}{
		{"both absent", dnscheck.Absent, dnscheck.Absent, nil, nil, dnscheck.Absent, nil},
		{"temporary beats absent", dnscheck.Temporary, dnscheck.Absent, nil, nil, dnscheck.Temporary, nil},
		{"temporary beats bogus", dnscheck.Bogus, dnscheck.Temporary, nil, nil, dnscheck.Temporary, nil},
		{"bogus beats absent", dnscheck.Absent, dnscheck.Bogus, nil, nil, dnscheck.Bogus, nil},
		{"found old only", dnscheck.Absent, dnscheck.Found, nil, []string{"krotri-domain-verify=x", "kcdx-v1=y"}, dnscheck.Found, []string{"kcdx-v1=x"}},
		{"found both", dnscheck.Found, dnscheck.Found, []string{"kcdx-v1=a"}, []string{"krotri-domain-verify=b"}, dnscheck.Found, []string{"kcdx-v1=a", "kcdx-v1=b"}},
		{"found new, old temporary", dnscheck.Found, dnscheck.Temporary, []string{"kcdx-v1=a"}, nil, dnscheck.Found, []string{"kcdx-v1=a"}},
	} {
		dns := newFakeDNS()
		for name, r := range map[string]dnscheck.Result{"_kcdx.p.com": c.cur, "_krotri-domain.p.com": c.old} {
			if r == dnscheck.Found {
				dns.set(name, map[string][]string{"_kcdx.p.com": c.curV, "_krotri-domain.p.com": c.oldV}[name]...)
			} else {
				dns.fail(name, r)
			}
		}
		v, r := lookupProof(t.Context(), dns.lookup, "p.com")
		if r != c.want || strings.Join(v, ",") != strings.Join(c.wantV, ",") {
			t.Errorf("%s: %v %v", c.name, r, v)
		}
	}
}

// A domain whose legacy name is too long for DNS is judged on _kcdx alone: the legacy
// name is never asked, so a resolver's error for it cannot hold off a lapse.
func TestCustomDomainLongNameSkipsLegacyLabel(t *testing.T) {
	t.Parallel()
	f := newDomainFixture(t)
	org, h := f.org("kcdx-long")
	long := strings.Repeat(strings.Repeat("a", 60)+".", 3) + strings.Repeat("b", 60) + ".com" // 247 octets
	d := f.mustAdd(org, h, long)
	if len(d.RecordName) > 253 || len(legacyProofPrefix+long) <= 253 {
		t.Fatalf("boundary: %d %d", len(d.RecordName), len(legacyProofPrefix+long))
	}
	f.dns.fail(legacyProofPrefix+long, dnscheck.Temporary) // what a resolver says for it
	f.publish(d)
	if got, err := f.verify(org, h, d); err != nil || got.State != DomainVerified {
		t.Fatalf("bind: %+v %v", got, err)
	}
	f.dns.set(d.RecordName)
	f.verify(org, h, d)
	f.backdate(org, d.ID, "miss_at", 2*time.Hour)
	f.verify(org, h, d)
	if st := f.state(org, d.ID); st != DomainLapsed {
		t.Fatalf("record gone, binding %s", st)
	}
}
