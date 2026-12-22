package officedeny

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseRangeBounds(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"198.51.100.7":       "198.51.100.7/32",
		"203.0.113.9/24":     "203.0.113.0/24",
		" 8.8.8.0/25 ":       "8.8.8.0/25",
		"2001:db8:1::/48":    "2001:db8:1::/48",
		"2001:db8:1:2::9/64": "2001:db8:1:2::/64",
	} {
		p, err := ParseRange(in)
		if err != nil || p.String() != want {
			t.Errorf("ParseRange(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for in, reason := range map[string]string{
		"8.8.0.0/23":         ReasonTooBroad,
		"8.0.0.0/8":          ReasonTooBroad,
		"2001:db8::/47":      ReasonTooBroad,
		"2001:db8::/32":      ReasonTooBroad,
		"2001:db8::1/128":    ReasonTooNarrow,
		"2001:db8:1:2::/65":  ReasonTooNarrow,
		"":                   ReasonInvalid,
		"8.8.8.0/24,1.1.1.1": ReasonInvalid,
		"not a range":        ReasonInvalid,
		"fe80::1%eth0":       ReasonInvalid,
		"::ffff:8.8.8.8/128": ReasonInvalid,
		"127.0.0.1":          ReasonInvalid,
	} {
		if _, err := ParseRange(in); ReasonOf(err) != reason {
			t.Errorf("ParseRange(%q) = %v; want reason %s", in, err, reason)
		}
	}
}

func TestSourceCount(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int{"8.8.8.8/32": 1, "8.8.8.0/28": 16, "8.8.8.0/24": 256, "2001:db8::/64": 1, "2001:db8::/60": 16, "2001:db8::/48": 1 << 16} {
		if got := SourceCount(netip.MustParsePrefix(in)); got != want {
			t.Errorf("SourceCount(%s) = %d, want %d", in, got, want)
		}
	}
}

func TestStaticCategories(t *testing.T) {
	t.Parallel()
	edge := []netip.Prefix{netip.MustParsePrefix("192.0.2.200/32"), netip.MustParsePrefix("8.8.4.4/32")}
	s := NewSet(nil, edge)
	for in, want := range map[string]Category{
		"10.1.2.0/24":        NotPublic,
		"172.20.0.0/24":      NotPublic,
		"192.168.1.0/24":     NotPublic,
		"100.64.5.0/24":      NotPublic, // CGNAT
		"100.127.255.0/24":   NotPublic,
		"169.254.1.0/24":     NotPublic,
		"192.88.99.0/24":     NotPublic, // 6to4 relay
		"64:ff9b::/96":       NotPublic, // NAT64 (narrower than allowed, still classified)
		"64:ff9b:1::/48":     NotPublic,
		"2001:0:1::/48":      NotPublic, // Teredo
		"2002:c000:204::/48": NotPublic, // 6to4
		"fd00:1::/48":        NotPublic, // ULA
		"fe80::/64":          NotPublic,
		"3fff:1::/48":        NotPublic,
		"::/64":              NotPublic, // outside 2000::/3
		"8.8.4.0/24":         Proxy,     // contains an edge address
	} {
		m, ok := s.Overlap(netip.MustParsePrefix(in))
		if !ok || m.Category != want {
			t.Errorf("Overlap(%s) = %+v, %v; want %s", in, m, ok, want)
		}
	}
	for _, in := range []string{"8.8.8.0/24", "2a01:4f8:1::/48", "100.128.0.0/24", "203.0.114.0/24"} {
		if m, ok := s.Overlap(netip.MustParsePrefix(in)); ok {
			t.Errorf("Overlap(%s) = %+v; want clear", in, m)
		}
	}
	// The zero set still refuses code-defined categories.
	var none *Set
	if _, ok := none.Overlap(netip.MustParsePrefix("10.0.0.0/24")); !ok {
		t.Error("a nil set must still refuse private space")
	}
}

func TestSetOverlapPartial(t *testing.T) {
	t.Parallel()
	s := NewSet([]SourceData{
		{Name: "aws", Prefixes: []netip.Prefix{netip.MustParsePrefix("3.0.0.0/15")}},
		{Name: "tor_exits", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.200.7/32")}},
		{Name: "icloud_private_relay", Prefixes: []netip.Prefix{netip.MustParsePrefix("2a02:26f7:1::/48")}},
	}, nil)
	cases := map[string]Match{
		"3.1.200.0/24":       {Cloud, "aws"},       // inside a broader deny entry
		"3.0.0.0/32":         {Cloud, "aws"},       // a single address of it
		"198.51.200.0/24":    {Relay, "tor_exits"}, // contains a deny entry
		"198.51.200.7/32":    {Relay, "tor_exits"}, // equal
		"2a02:26f7:1::/64":   {Relay, "icloud_private_relay"},
		"2a02:26f7:1:5::/64": {Relay, "icloud_private_relay"},
	}
	for in, want := range cases {
		if m, ok := s.Overlap(netip.MustParsePrefix(in)); !ok || m != want {
			t.Errorf("Overlap(%s) = %+v, %v; want %+v", in, m, ok, want)
		}
	}
	for _, in := range []string{"3.2.0.0/24", "198.51.201.0/24", "198.51.200.8/32", "2a02:26f7:2::/48"} {
		if m, ok := s.Overlap(netip.MustParsePrefix(in)); ok {
			t.Errorf("Overlap(%s) = %+v; want clear", in, m)
		}
	}
}

func TestNormalizeAndDigest(t *testing.T) {
	t.Parallel()
	in := []netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/16"), netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("9.9.9.9/32"),
		netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("::ffff:1.2.3.0/120"),
	}
	got := Normalize(in, false)
	want := "1.2.3.0/24,9.9.9.9/32,10.1.0.0/16"
	if s := strings.Join(Strings(got), ","); s != want {
		t.Fatalf("Normalize = %s, want %s", s, want)
	}
	rev := []netip.Prefix{in[4], in[3], in[2], in[1], in[0]}
	if Digest(Normalize(rev, false)) != Digest(got) {
		t.Fatal("the digest must not depend on feed order")
	}
	c := Normalize([]netip.Prefix{netip.MustParsePrefix("17.1.2.32/27"), netip.MustParsePrefix("17.1.2.64/31"), netip.MustParsePrefix("2a02:1:2:3::/64")}, true)
	if s := strings.Join(Strings(c), ","); s != "17.1.2.0/24,2a02:1:2::/48" {
		t.Fatalf("coarsened = %s", s)
	}
}

func TestParseFeedFormats(t *testing.T) {
	t.Parallel()
	cases := []struct {
		f    Format
		body string
		want string
	}{
		{FormatAWS, `{"prefixes":[{"ip_prefix":"3.5.140.0/22"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f14::/35"}]}`, "3.5.140.0/22,2600:1f14::/35"},
		{FormatGCP, `{"prefixes":[{"ipv4Prefix":"34.1.208.0/20"},{"ipv6Prefix":"2600:1900::/35"}]}`, "34.1.208.0/20,2600:1900::/35"},
		{FormatOracle, `{"regions":[{"cidrs":[{"cidr":"40.233.0.0/19"}]}]}`, "40.233.0.0/19"},
		{FormatRIPEStat, `{"status":"ok","data":{"prefixes":[{"prefix":"94.130.0.0/16"}]}}`, "94.130.0.0/16"},
		{FormatLines, "# geofeed\n2600:3c00::/32,US,US-TX,Richardson,\n\n5.101.96.0/21,NL\n", "2600:3c00::/32,5.101.96.0/21"},
		{FormatLines, "185.220.101.1\n185.220.101.2\nnot-an-address\n", "185.220.101.1/32,185.220.101.2/32"},
	}
	for _, c := range cases {
		got, err := ParseFeed(c.f, []byte(c.body))
		if err != nil || strings.Join(Strings(got), ",") != c.want {
			t.Errorf("ParseFeed(%s) = %v, %v; want %s", c.f, got, err, c.want)
		}
	}
	for _, f := range []Format{FormatAWS, FormatGCP, FormatOracle, FormatRIPEStat, FormatLines} {
		if _, err := ParseFeed(f, []byte(`{}`)); err == nil {
			t.Errorf("ParseFeed(%s, {}) must fail: an empty list never replaces a good one", f)
		}
	}
	if _, err := ParseFeed(FormatAWS, []byte(`not json`)); err == nil {
		t.Error("a malformed body must fail")
	}
}

func testFetcher(c *http.Client) *Fetcher {
	f := NewFetcher()
	f.Client.Transport = c.Transport
	f.AllowHTTP = true
	return f
}

func TestFetchRefusals(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("8.8.8.0/24\n")) })
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("8.8.8.0/24\n", 100)))
	})
	mux.HandleFunc("/empty", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/fail", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f := testFetcher(srv.Client())
	f.MaxBytes = 200
	src := func(paths ...string) Source {
		s := Source{Name: "test", Category: Cloud}
		for _, p := range paths {
			s.Feeds = append(s.Feeds, Feed{URL: srv.URL + p, Format: FormatLines})
		}
		return s
	}
	got, err := f.Fetch(context.Background(), src("/ok"))
	if err != nil || len(got.Prefixes) != 1 || got.Digest != Digest(got.Prefixes) {
		t.Fatalf("Fetch(/ok) = %+v, %v", got, err)
	}
	if _, err := f.Fetch(context.Background(), src("/redirect")); !errors.Is(err, ErrRedirect) {
		t.Errorf("a redirect must be refused, got %v", err)
	}
	for _, p := range []string{"/big", "/empty", "/fail"} {
		if _, err := f.Fetch(context.Background(), src(p)); err == nil {
			t.Errorf("Fetch(%s) must fail", p)
		}
	}
	// One failing feed fails the whole source.
	if _, err := f.Fetch(context.Background(), src("/ok", "/fail")); err == nil {
		t.Error("a partial source must fail")
	}
	// Production refuses plain HTTP.
	prod := NewFetcher()
	if _, err := prod.Fetch(context.Background(), src("/ok")); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain http must be refused, got %v", err)
	}
}

func TestSourcesAreHTTPSAndUnique(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, s := range Sources {
		if seen[s.Name] || s.Name == "" || len(s.Feeds) == 0 {
			t.Errorf("source %q duplicated or empty", s.Name)
		}
		seen[s.Name] = true
		if s.Category != Cloud && s.Category != Relay {
			t.Errorf("source %s: fetched sources are cloud or relay, got %s", s.Name, s.Category)
		}
		for _, f := range s.Feeds {
			if !strings.HasPrefix(f.URL, "https://") {
				t.Errorf("source %s: %s is not https", s.Name, f.URL)
			}
		}
	}
}

// Nothing ships in the binary: until each source's first fetch is stored the list is
// incomplete, and Missing names exactly the sources without a copy.
func TestMissingSources(t *testing.T) {
	t.Parallel()
	var none *Set
	if got := none.Missing(); len(got) != len(Sources) {
		t.Fatalf("no list: missing %v", got)
	}
	if got := NewSet(nil, nil).Missing(); len(got) != len(Sources) {
		t.Fatalf("empty list: missing %v", got)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	var all []SourceData
	for _, s := range Sources {
		// Any age counts as a copy: staleness is Fresh's question, not Missing's.
		all = append(all, SourceData{Name: s.Name, FetchedAt: now.Add(-30 * 24 * time.Hour)})
	}
	if got := NewSet(all, nil).Missing(); len(got) != 0 {
		t.Fatalf("complete list: missing %v", got)
	}
	if got := NewSet(all[1:], nil).Missing(); len(got) != 1 || got[0] != Sources[0].Name {
		t.Fatalf("one source short: missing %v", got)
	}
}

// Cloudflare WARP egress is refused: the cloudflare source carries AS13335's announced
// prefixes besides the published lists.
func TestCloudflareCoversWARP(t *testing.T) {
	t.Parallel()
	src, ok := SourceByName("cloudflare")
	if !ok {
		t.Fatal("no cloudflare source")
	}
	for _, f := range src.Feeds {
		if f.Resource == "13335" {
			return
		}
	}
	t.Fatal("the cloudflare source must include AS13335 (WARP)")
}

func TestFreshness(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	var all []SourceData
	for _, s := range Sources {
		all = append(all, SourceData{Name: s.Name, FetchedAt: now.Add(-23 * time.Hour)})
	}
	if s := NewSet(all, nil); !s.Fresh(now, 24*time.Hour) || len(s.Stale(now, 24*time.Hour)) != 0 {
		t.Fatal("23-hour-old sources are fresh")
	}
	all[0].FetchedAt = now.Add(-25 * time.Hour)
	s := NewSet(all, nil)
	if s.Fresh(now, 24*time.Hour) {
		t.Fatal("a 25-hour-old source is stale")
	}
	if st := s.Stale(now, 24*time.Hour); len(st) != 1 || st[0] != Sources[0].Name {
		t.Fatalf("Stale = %v", st)
	}
	if NewSet(all[1:], nil).Fresh(now, 24*time.Hour) {
		t.Fatal("a missing source is not fresh")
	}
}

// RIPEstat answers are checked: malformed JSON, a missing status or one other than ok, an answer for
// another ASN, no prefixes, or only entries that are not ranges each fail the whole source,
// so its last good copy stays. Every RIPEstat feed is a fixed ASN in Sources.
func TestRIPEStatAnswersAreValidated(t *testing.T) {
	t.Parallel()
	bodies := map[string]string{
		"/good":      `{"status":"ok","data":{"resource":"12876","prefixes":[{"prefix":"51.15.0.0/16"},{"prefix":"2001:bc8::/32"}]}}`,
		"/malformed": `{"status":"ok","data":{"resource":"12876","prefixes":[{"prefix":`,
		"/html":      `<html>maintenance</html>`,
		"/error":     `{"status":"error","data":{"resource":"12876","prefixes":[{"prefix":"51.15.0.0/16"}]}}`,
		"/other":     `{"status":"ok","data":{"resource":"8075","prefixes":[{"prefix":"20.33.0.0/16"}]}}`,
		"/empty":     `{"status":"ok","data":{"resource":"12876","prefixes":[]}}`,
		"/junk":      `{"status":"ok","data":{"resource":"12876","prefixes":[{"prefix":"not-a-range"},{"prefix":7}]}}`,
		"/nostatus":  `{"data":{"resource":"12876","prefixes":[{"prefix":"51.15.0.0/16"}]}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(bodies[r.URL.Path]))
	}))
	defer srv.Close()
	f := testFetcher(srv.Client())
	src := func(path string) Source {
		feed := ripe("AS12876")
		feed.URL = srv.URL + path
		return Source{Name: "scaleway", Category: Cloud, Feeds: []Feed{feed}}
	}
	got, err := f.Fetch(context.Background(), src("/good"))
	if err != nil || strings.Join(Strings(got.Prefixes), ",") != "51.15.0.0/16,2001:bc8::/32" {
		t.Fatalf("good answer = %+v, %v", got, err)
	}
	for _, p := range []string{"/malformed", "/html", "/error", "/other", "/empty", "/junk", "/nostatus"} {
		if got, err := f.Fetch(context.Background(), src(p)); err == nil {
			t.Errorf("%s accepted: %+v", p, got)
		}
	}
	for _, s := range Sources {
		for _, feed := range s.Feeds {
			if feed.Format == FormatRIPEStat && (feed.Resource == "" || !strings.HasSuffix(feed.URL, "resource=AS"+feed.Resource)) {
				t.Errorf("source %s: RIPEstat feed %s does not pin its ASN", s.Name, feed.URL)
			}
		}
	}
}

// A fetch time a few minutes ahead of the reader is clock noise; one further ahead came from
// a replica whose clock runs fast and is stale, so the source is fetched again.
func TestFutureFetchTimesAreStale(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *Set {
		var all []SourceData
		for _, s := range Sources {
			all = append(all, SourceData{Name: s.Name, FetchedAt: now.Add(d)})
		}
		return NewSet(all, nil)
	}
	for _, c := range []struct {
		ahead time.Duration
		fresh bool
	}{{-time.Hour, true}, {time.Minute, true}, {FutureSkew, true}, {FutureSkew + time.Second, false}, {48 * time.Hour, false}} {
		s := at(c.ahead)
		if got := s.Fresh(now, 24*time.Hour); got != c.fresh {
			t.Errorf("fetched %v from now: Fresh = %v, want %v", c.ahead, got, c.fresh)
		}
		if got := len(s.Stale(now, 24*time.Hour)) == 0; got != c.fresh {
			t.Errorf("fetched %v from now: Stale = %v", c.ahead, s.Stale(now, 24*time.Hour))
		}
		if got := Expired(now, now.Add(c.ahead), 24*time.Hour); got == c.fresh {
			t.Errorf("fetched %v from now: Expired = %v", c.ahead, got)
		}
	}
}
