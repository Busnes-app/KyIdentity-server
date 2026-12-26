package dnscheck

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

type fakeReader struct {
	txt   map[string][]string
	mx    []MX
	cname map[string]string
	fail  map[string]Result
}

func (f fakeReader) TXT(_ context.Context, name string) ([]string, Result) {
	if res, ok := f.fail["TXT "+name]; ok {
		return nil, res
	}
	if v := f.txt[name]; len(v) > 0 {
		return v, Found
	}
	return nil, Absent
}

func (f fakeReader) MX(_ context.Context, name string) ([]MX, Result) {
	if res, ok := f.fail["MX "+name]; ok {
		return nil, res
	}
	if len(f.mx) == 0 {
		return nil, Absent
	}
	return f.mx, Found
}

func (f fakeReader) CNAME(_ context.Context, name string) (string, Result) {
	if res, ok := f.fail["CNAME "+name]; ok {
		return "", res
	}
	if v := f.cname[name]; v != "" {
		return v, Found
	}
	return "", Absent
}

func TestCheckMX(t *testing.T) {
	const ours = "mx.fsn1.example.net"
	for name, tc := range map[string]struct {
		mx   []MX
		fail Result
		want Status
		warn string
	}{
		"ours":               {mx: []MX{{"MX.fsn1.example.net.", 10}}, want: StatusOK},
		"absent":             {want: StatusMissing},
		"null":               {mx: []MX{{".", 0}}, want: StatusWrong},
		"other only":         {mx: []MX{{"old.example.com.", 10}}, want: StatusWrong},
		"other first":        {mx: []MX{{ours + ".", 10}, {"old.example.com.", 5}}, want: StatusConflict},
		"other equal":        {mx: []MX{{"old.example.com.", 10}, {ours + ".", 10}}, want: StatusConflict},
		"later, then equal":  {mx: []MX{{"b.example.com.", 20}, {ours + ".", 10}, {"a.example.com.", 10}}, want: StatusConflict},
		"other later":        {mx: []MX{{"old.example.com.", 20}, {ours + ".", 10}}, want: StatusOK, warn: WarnOtherMX},
		"name that contains": {mx: []MX{{"x" + ours + ".", 10}}, want: StatusWrong},
		"bogus":              {fail: Bogus, want: StatusInvalid},
	} {
		r := fakeReader{mx: tc.mx}
		if tc.fail != Temporary {
			r.fail = map[string]Result{"MX a.example": tc.fail}
		}
		got := CheckMX(context.Background(), r, "a.example", ours)
		if got.Status != tc.want || got.Warning != tc.warn {
			t.Errorf("%s: %+v, want %s %q", name, got, tc.want, tc.warn)
		}
	}
	r := fakeReader{fail: map[string]Result{"MX a.example": Temporary}}
	if got := CheckMX(context.Background(), r, "a.example", ours); got.Status != StatusUnknown {
		t.Errorf("temporary: %+v", got)
	}
}

func TestCheckCNAME(t *testing.T) {
	const name, target = "k1._domainkey.a.example", "k1.abc.dkim.example.net."
	check := func(r fakeReader) Check { return CheckCNAME(context.Background(), r, name, target) }
	if got := check(fakeReader{cname: map[string]string{name: "K1.ABC.dkim.example.net"}}); got.Status != StatusOK {
		t.Errorf("same target: %+v", got)
	}
	if got := check(fakeReader{cname: map[string]string{name: "k2.abc.dkim.example.net."}}); got.Status != StatusWrong || len(got.Found) != 1 {
		t.Errorf("other target: %+v", got)
	}
	if got := check(fakeReader{}); got.Status != StatusMissing {
		t.Errorf("absent: %+v", got)
	}
	if got := check(fakeReader{txt: map[string][]string{name: {"v=DKIM1; p=x"}}}); got.Status != StatusConflict {
		t.Errorf("TXT at the name: %+v", got)
	}
	for res, want := range map[Result]Status{Temporary: StatusUnknown, Bogus: StatusInvalid} {
		if got := check(fakeReader{fail: map[string]Result{"CNAME " + name: res}}); got.Status != want {
			t.Errorf("%v: %+v", res, got)
		}
		if got := check(fakeReader{fail: map[string]Result{"TXT " + name: res}}); got.Status != want {
			t.Errorf("TXT %v: %+v", res, got)
		}
	}
}

func TestCheckSPF(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}
	fresh := "v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all"
	for name, tc := range map[string]struct {
		txt     []string
		want    Status
		suggest string
	}{
		"none":            {txt: []string{"other text"}, want: StatusMissing, suggest: fresh},
		"exact":           {txt: []string{fresh}, want: StatusOK},
		"upper case, net": {txt: []string{"V=SPF1 +IP4:192.0.2.0/24 ip6:2001:DB8::/32 ~all"}, want: StatusOK},
		"one missing": {txt: []string{"v=spf1 ip4:192.0.2.10 include:_spf.example.com ~all"}, want: StatusWrong,
			suggest: "v=spf1 ip6:2001:db8::10 ip4:192.0.2.10 include:_spf.example.com ~all"},
		"refused first": {txt: []string{"v=spf1 -ip4:192.0.2.0/24 ip4:192.0.2.10 ip6:2001:db8::10 -all"}, want: StatusWrong,
			suggest: "v=spf1 ip4:192.0.2.10 -ip4:192.0.2.0/24 ip4:192.0.2.10 ip6:2001:db8::10 -all"},
		"after all": {txt: []string{"v=spf1 -all ip4:192.0.2.10 ip6:2001:db8::10"}, want: StatusWrong,
			suggest: "v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all ip4:192.0.2.10 ip6:2001:db8::10"},
		"two":          {txt: []string{fresh, "v=spf1 -all"}, want: StatusConflict},
		"v=spf10":      {txt: []string{"v=spf10 -all"}, want: StatusMissing, suggest: fresh},
		"too long":     {txt: []string{"v=spf1 " + strings.Repeat("a ", 600) + "-all"}, want: StatusWrong},
		"not printing": {txt: []string{"v=spf1 a\x01 -all"}, want: StatusWrong},
	} {
		got := CheckSPF(context.Background(), fakeReader{txt: map[string][]string{"a.example": tc.txt}}, "a.example", ips)
		if got.Status != tc.want || got.Suggest != tc.suggest {
			t.Errorf("%s: %+v, want %s %q", name, got, tc.want, tc.suggest)
		}
	}
	for res, want := range map[Result]Status{Temporary: StatusUnknown, Bogus: StatusInvalid} {
		got := CheckSPF(context.Background(), fakeReader{fail: map[string]Result{"TXT a.example": res}}, "a.example", ips)
		if got.Status != want || got.Suggest != "" {
			t.Errorf("%v: %+v", res, got)
		}
	}
}

func TestCheckDMARC(t *testing.T) {
	const own, parent = "_dmarc.mail.a.co.uk", "_dmarc.a.co.uk"
	for name, tc := range map[string]struct {
		own, parent string
		want        Status
		suggest     string
	}{
		"none":              {want: StatusMissing, suggest: DefaultDMARC},
		"quarantine":        {own: DefaultDMARC, want: StatusOK},
		"reject":            {own: "v=DMARC1;p=REJECT", want: StatusOK},
		"own none":          {own: "v=DMARC1; p=none; rua=mailto:r@a.co.uk; pct=50", want: StatusWeak, suggest: "v=DMARC1; p=quarantine; rua=mailto:r@a.co.uk"},
		"own beats parent":  {own: "v=DMARC1; p=none", parent: "v=DMARC1; p=reject", want: StatusWeak, suggest: "v=DMARC1; p=quarantine"},
		"part of mail":      {own: "v=DMARC1; p=reject; pct=99", want: StatusWeak, suggest: "v=DMARC1; p=quarantine"},
		"all mail":          {own: "v=DMARC1; p=reject; pct=100", want: StatusOK},
		"testing":           {own: "v=DMARC1; p=reject; t=y", want: StatusWeak, suggest: "v=DMARC1; p=quarantine"},
		"bad pct":           {own: "v=DMARC1; p=reject; pct=x", want: StatusInvalid, suggest: "v=DMARC1; p=quarantine"},
		"no p":              {own: "v=DMARC1; rua=mailto:r@a.co.uk", want: StatusInvalid, suggest: "v=DMARC1; p=quarantine; rua=mailto:r@a.co.uk"},
		"p twice":           {own: "v=DMARC1; p=reject; p=none", want: StatusInvalid, suggest: "v=DMARC1; p=quarantine"},
		"parent p":          {parent: "v=DMARC1; p=reject", want: StatusOK},
		"parent sp":         {parent: "v=DMARC1; p=reject; sp=none", want: StatusWeak, suggest: DefaultDMARC},
		"parent sp strong":  {parent: "v=DMARC1; p=none; sp=reject", want: StatusOK},
		"own sp is not own": {own: "v=DMARC1; p=reject; sp=none", want: StatusOK},
	} {
		txt := map[string][]string{}
		if tc.own != "" {
			txt[own] = []string{tc.own}
		}
		if tc.parent != "" {
			txt[parent] = []string{tc.parent}
		}
		got := CheckDMARC(context.Background(), fakeReader{txt: txt}, "mail.a.co.uk")
		if got.Status != tc.want || got.Suggest != tc.suggest {
			t.Errorf("%s: %+v, want %s %q", name, got, tc.want, tc.suggest)
		}
	}
	two := fakeReader{txt: map[string][]string{own: {DefaultDMARC, "v=DMARC1; p=none"}}}
	if got := CheckDMARC(context.Background(), two, "mail.a.co.uk"); got.Status != StatusConflict {
		t.Errorf("two records: %+v", got)
	}
	for _, name := range []string{own, parent} {
		for res, want := range map[Result]Status{Temporary: StatusUnknown, Bogus: StatusInvalid} {
			if got := CheckDMARC(context.Background(), fakeReader{fail: map[string]Result{"TXT " + name: res}}, "mail.a.co.uk"); got.Status != want {
				t.Errorf("%s %v: %+v", name, res, got)
			}
		}
	}
}

func TestShownIsBoundedAndPrintable(t *testing.T) {
	got := shown([]string{"a\u202eb\n", strings.Repeat("x", 900), "c", "d"})
	if want := []string{"a?b?", strings.Repeat("x", 255), "c"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("shown: %q", got)
	}
}
