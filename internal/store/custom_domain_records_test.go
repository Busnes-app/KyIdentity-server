package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

var testDKIMKeys = sync.OnceValue(func() (out [2]string) {
	for i := range out {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			panic(err)
		}
		out[i] = dkimKeyPrefix + base64.StdEncoding.EncodeToString(der)
	}
	return out
})

func testLabel(c string) string { return strings.Repeat(c, 51) + "a" }

func ptr[T any](v T) *T { return &v }

// readyReport is a valid report that shows domain ready, checked at now.
func readyReport(domain, label string, revision, seq int64, now time.Time) DomainMailStatus {
	t := now.Unix()
	m := DomainMailStatus{Version: 2, BindingRevision: revision, ReportSeq: seq, KeyGeneration: ptr(int64(1)), CheckedAt: t, Signing: "ready", ReceivingReady: ptr(true)}
	for _, sel := range dkimSelectors {
		r := DomainRecord{Selector: sel, State: "removable", KeyGeneration: ptr(int64(0)), RecordType: "CNAME", DelegationCheck: "ok", KeyCheck: "standby", CheckedAt: t}
		r.RecordName, r.RecordValue = dkimCNAME(sel, domain, label, config.DefaultDKIMSuffix)
		m.Records = append(m.Records, r)
	}
	a := &m.Records[0]
	a.State, a.KeyCheck, a.KeyGeneration, a.PublicKey, a.CreatedAt, a.ActivatedAt = "active", "ok", ptr(int64(1)), ptr(testDKIMKeys()[0]), t-100, t-50
	return m
}

func (f *domainFixture) revision(id string) (n int64) {
	f.t.Helper()
	if err := f.s.db.QueryRow(`SELECT revision FROM org_domains WHERE id=?`, id).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *domainFixture) mail(org string, h *User, id string) *DomainMail {
	f.t.Helper()
	ds, err := f.s.ListOrgDomains(context.Background(), org, h.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, d := range ds {
		if d.ID == id {
			return d.Mail
		}
	}
	f.t.Fatalf("domain %s is not listed", id)
	return nil
}

// served makes KyPost serve the fixture's orgs.
func (f *domainFixture) served() {
	f.t.Helper()
	mustExec(f.t, f.s, `UPDATE orgs SET all_apps=TRUE WHERE kind='customer'`)
	if err := f.s.CreateOAuthClient(&OAuthClient{ID: "kypost", ClientName: "KyPost", ClientType: "confidential",
		RedirectURIsJSON: `["https://mail.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.SetClientRegionOrigins("kypost", map[string]string{"local": "https://mail.test", "us-east-2": "https://mail.test"}, &AuditEvent{ID: "region-audit", Action: "admin.client_updated", Outcome: "success", CreatedAt: time.Now().UTC()}); err != nil {
		f.t.Fatal(err)
	}
}

func TestDomainDKIMLabel(t *testing.T) {
	f := newDomainFixture(t)
	ctx := context.Background()
	a, ah := f.org("cust_label_a")
	b, bh := f.org("cust_label_b")
	f.served()
	da, db := f.bound(a, ah, "acme.com"), f.bound(b, bh, "other.com")
	rev := f.revision(da.ID)
	set := func(id string, rev int64, label string) error {
		return f.s.SetDomainDKIMLabel(ctx, "kypost", id, rev, label)
	}
	var input InputError
	if err := set(da.ID, rev, "short"); !errors.As(err, &input) {
		t.Fatalf("malformed label: %v", err)
	}
	if err := f.s.SetDomainDKIMLabel(ctx, "kycalendar", da.ID, rev, testLabel("a")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another app: %v", err)
	}
	if err := set(da.ID, rev+1, testLabel("a")); !errors.Is(err, ErrStaleBinding) {
		t.Fatalf("stale revision: %v", err)
	}
	if f.mail(a, ah, da.ID) != nil {
		t.Fatal("records shown before a label exists")
	}
	for range 2 {
		if err := set(da.ID, rev, testLabel("a")); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action=?`, "custom_domain.dkim_label_assigned"); n != 1 {
		t.Fatalf("audits: %d", n)
	}
	if err := set(da.ID, rev, testLabel("b")); !errors.Is(err, ErrLabelConflict) {
		t.Fatalf("second label: %v", err)
	}
	if err := set(db.ID, f.revision(db.ID), testLabel("a")); !errors.Is(err, ErrLabelConflict) {
		t.Fatalf("another binding's label: %v", err)
	}
	if got := f.revision(da.ID); got != rev {
		t.Fatalf("the label moved the feed revision: %d", got)
	}
	m := f.mail(a, ah, da.ID)
	if m == nil || m.Signing != "not_reported" || m.SigningReady || m.Receiving != "unknown" || len(m.Records) != 3 ||
		m.Records[1].RecordName != "k2._domainkey.acme.com" || m.Records[1].RecordValue != "k2."+testLabel("a")+".dkim.krotrimail.com" || m.Records[1].DelegationCheck != "not_checked" {
		t.Fatalf("records before a report: %+v", m)
	}
	rows, err := f.s.Platform().SuiteDomains("kypost", a, 0, "", 50)
	if err != nil || len(rows) != 1 || rows[0].DKIMLabel != testLabel("a") {
		t.Fatalf("feed label: %+v %v", rows, err)
	}
	// The label stays taken when the binding's row is gone.
	if _, err := f.s.db.Exec(`DELETE FROM org_domains WHERE id=?`, da.ID); err != nil {
		t.Fatal(err)
	}
	if err := set(db.ID, f.revision(db.ID), testLabel("a")); !errors.Is(err, ErrLabelConflict) {
		t.Fatalf("an erased binding's label was reused: %v", err)
	}
	// A first label needs a verified binding; a lapsed one may only repeat its own.
	if _, err := f.s.db.Exec(`UPDATE org_domains SET state='lapsed',lapsed_at=1 WHERE id=?`, db.ID); err != nil {
		t.Fatal(err)
	}
	if err := set(db.ID, f.revision(db.ID), testLabel("c")); !errors.Is(err, ErrStaleBinding) {
		t.Fatalf("first label on a lapsed binding: %v", err)
	}
}

// No malformed, contradictory, foreign, replayed or future report is stored.
func TestDomainMailStatusRefusals(t *testing.T) {
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("cust_report")
	f.served()
	d := f.bound(org, h, "acme.com")
	rev, label, now := f.revision(d.ID), testLabel("a"), time.Now()
	send := func(m DomainMailStatus) error { return f.s.SetDomainMailStatus(ctx, "kypost", d.ID, m) }
	good := func(seq int64) DomainMailStatus { return readyReport("acme.com", label, rev, seq, now) }
	if err := send(good(1)); !errors.Is(err, ErrLabelMissing) {
		t.Fatalf("report before the label: %v", err)
	}
	if err := f.s.SetDomainDKIMLabel(ctx, "kypost", d.ID, rev, label); err != nil {
		t.Fatal(err)
	}
	keys, future := testDKIMKeys(), now.Add(2*time.Minute).Unix()
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	next := func(m *DomainMailStatus) *DomainRecord {
		r := &m.Records[1]
		r.State, r.KeyCheck, r.KeyGeneration, r.PublicKey, r.CreatedAt = "next", "ok", ptr(int64(2)), ptr(keys[1]), now.Unix()-10
		return r
	}
	for name, change := range map[string]func(m *DomainMailStatus){
		"version 1":               func(m *DomainMailStatus) { m.Version = 1 },
		"version 3":               func(m *DomainMailStatus) { m.Version = 3 },
		"no sequence":             func(m *DomainMailStatus) { m.ReportSeq = 0 },
		"huge sequence":           func(m *DomainMailStatus) { m.ReportSeq = 1 << 53 },
		"no receiving_ready":      func(m *DomainMailStatus) { m.ReceivingReady = nil },
		"no key_generation":       func(m *DomainMailStatus) { m.KeyGeneration = nil },
		"wrong key_generation":    func(m *DomainMailStatus) { m.KeyGeneration = ptr(int64(2)) },
		"future report":           func(m *DomainMailStatus) { m.CheckedAt = future },
		"no report time":          func(m *DomainMailStatus) { m.CheckedAt = 0 },
		"future record":           func(m *DomainMailStatus) { m.Records[0].CheckedAt = future },
		"future activation":       func(m *DomainMailStatus) { m.Records[0].ActivatedAt = future },
		"unknown signing":         func(m *DomainMailStatus) { m.Signing = "success" },
		"no records":              func(m *DomainMailStatus) { m.Records = nil },
		"two records":             func(m *DomainMailStatus) { m.Records = m.Records[:2] },
		"a selector twice":        func(m *DomainMailStatus) { m.Records[2] = m.Records[1] },
		"another domain's record": func(m *DomainMailStatus) { m.Records[0].RecordName = "k1._domainkey.other.com" },
		"another label":           func(m *DomainMailStatus) { m.Records[0].RecordValue = "k1." + testLabel("b") + ".dkim.krotrimail.com" },
		"a TXT record":            func(m *DomainMailStatus) { m.Records[0].RecordType = "TXT" },
		"unknown state":           func(m *DomainMailStatus) { m.Records[0].State = "ready" },
		"unknown check":           func(m *DomainMailStatus) { m.Records[1].DelegationCheck = "success" },
		"ready, CNAME missing":    func(m *DomainMailStatus) { m.Records[0].DelegationCheck = "missing" },
		"ready, idle CNAME wrong": func(m *DomainMailStatus) { m.Records[2].DelegationCheck = "wrong" },
		"ready, key missing":      func(m *DomainMailStatus) { m.Records[0].KeyCheck = "missing" },
		"ready, none active": func(m *DomainMailStatus) {
			m.Records[0], m.KeyGeneration = m.Records[1], ptr(int64(0))
			m.Records[0].Selector = "k1"
			m.Records[0].RecordName, m.Records[0].RecordValue = dkimCNAME("k1", "acme.com", label, config.DefaultDKIMSuffix)
		},
		"ok without a key":    func(m *DomainMailStatus) { m.Records[0].PublicKey = nil },
		"active on standby":   func(m *DomainMailStatus) { m.Records[0].KeyCheck = "standby" },
		"idle with a key":     func(m *DomainMailStatus) { m.Records[1].PublicKey = ptr(keys[1]) },
		"idle key check":      func(m *DomainMailStatus) { m.Records[1].KeyCheck = "ok" },
		"key with a tag more": func(m *DomainMailStatus) { *m.Records[0].PublicKey += "; t=y" },
		"key not base64":      func(m *DomainMailStatus) { m.Records[0].PublicKey = ptr(dkimKeyPrefix + "!!") },
		"RSA-1024 key": func(m *DomainMailStatus) {
			m.Records[0].PublicKey = ptr(dkimKeyPrefix + base64.StdEncoding.EncodeToString(der))
		},
		"active without a date":     func(m *DomainMailStatus) { m.Records[0].ActivatedAt = 0 },
		"key without a date":        func(m *DomainMailStatus) { m.Records[0].CreatedAt = 0 },
		"unused with a date":        func(m *DomainMailStatus) { m.Records[1].CreatedAt = 5 },
		"active kept until":         func(m *DomainMailStatus) { m.Records[0].KeepPublishedUntil = future },
		"active switch time":        func(m *DomainMailStatus) { m.Records[0].SwitchNotBefore = future },
		"next already activated":    func(m *DomainMailStatus) { next(m).ActivatedAt = now.Unix() },
		"two active":                func(m *DomainMailStatus) { r := next(m); r.State, r.ActivatedAt = "active", now.Unix() },
		"one generation twice":      func(m *DomainMailStatus) { next(m).KeyGeneration = ptr(int64(1)) },
		"one key twice":             func(m *DomainMailStatus) { next(m).PublicKey = ptr(keys[0]) },
		"next without generation":   func(m *DomainMailStatus) { next(m).KeyGeneration = ptr(int64(0)) },
		"retiring without an end":   func(m *DomainMailStatus) { r := next(m); r.State, r.ActivatedAt = "retiring", now.Unix() },
		"switch in a hundred years": func(m *DomainMailStatus) { next(m).SwitchNotBefore = now.AddDate(100, 0, 0).Unix() },
	} {
		m := good(5)
		change(&m)
		var input InputError
		if err := send(m); !errors.As(err, &input) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	m := good(5)
	m.BindingRevision++
	if err := send(m); !errors.Is(err, ErrStaleBinding) {
		t.Fatalf("another revision: %v", err)
	}
	if got := f.mail(org, h, d.ID); got.SigningReady || got.Signing != "not_reported" {
		t.Fatalf("a refused report shows: %+v", got)
	}
	// A rotation in flight, records in any order.
	m = good(5)
	next(&m).SwitchNotBefore = now.Add(time.Hour).Unix()
	m.Records[0], m.Records[2] = m.Records[2], m.Records[0]
	repeat := m
	repeat.Records = append([]DomainRecord{}, m.Records...)
	if err := send(m); err != nil {
		t.Fatal(err)
	}
	if err := send(repeat); err != nil {
		t.Fatalf("exact repeat: %v", err)
	}
	if got := f.mail(org, h, d.ID); !got.SigningReady || got.Receiving != "ready" || got.Records[1].State != "next" {
		t.Fatalf("ready report: %+v", got)
	}
	var stale StaleReportError
	for _, seq := range []int64{5, 4} {
		if err := send(good(seq)); !errors.As(err, &stale) || stale != 5 {
			t.Fatalf("sequence %d replayed: %v", seq, err)
		}
	}
	if got := f.mail(org, h, d.ID); got.Records[1].State != "next" {
		t.Fatal("a replayed report replaced the newer one")
	}
	if f.state(org, d.ID) != DomainVerified || f.revision(d.ID) != rev {
		t.Fatal("a report changed the binding")
	}
}

// What the holder sees never shows readiness from an old, incompatible or foreign report.
func TestDomainMailReadModel(t *testing.T) {
	t.Parallel()
	now, label := time.Now(), testLabel("a")
	view := func(change func(m *DomainMailStatus, d *OrgDomain)) *DomainMail {
		m, d := readyReport("acme.com", label, 7, 1, now), &OrgDomain{Domain: "acme.com", State: DomainVerified}
		change(&m, d)
		raw, _ := json.Marshal(m)
		return domainMail(d, 7, label, config.DefaultDKIMSuffix, string(raw), domainRotation{}, now)
	}
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	for name, c := range map[string]struct {
		change             func(m *DomainMailStatus, d *OrgDomain)
		signing, receiving string
	}{
		"fresh":             {func(*DomainMailStatus, *OrgDomain) {}, "ready", "ready"},
		"old signer":        {func(m *DomainMailStatus, _ *OrgDomain) { m.CheckedAt = ago(6 * time.Minute) }, "unknown", "ready"},
		"old active record": {func(m *DomainMailStatus, _ *OrgDomain) { m.Records[0].CheckedAt = ago(6 * time.Minute) }, "unknown", "ready"},
		"old idle record":   {func(m *DomainMailStatus, _ *OrgDomain) { m.Records[2].CheckedAt = ago(6 * time.Minute) }, "unknown", "ready"},
		"old report":        {func(m *DomainMailStatus, _ *OrgDomain) { m.CheckedAt = ago(11 * time.Minute) }, "unknown", "unknown"},
		"another revision":  {func(m *DomainMailStatus, _ *OrgDomain) { m.BindingRevision = 6 }, "not_reported", "unknown"},
		"another version":   {func(m *DomainMailStatus, _ *OrgDomain) { m.Version = 1 }, "not_reported", "unknown"},
		"lapsed 6 days ago": {func(_ *DomainMailStatus, d *OrgDomain) { d.State, d.LapsedAt = DomainLapsed, ago(6*24*time.Hour) }, "held", "ready"},
		"lapsed 8 days ago": {func(_ *DomainMailStatus, d *OrgDomain) { d.State, d.LapsedAt = DomainLapsed, ago(8*24*time.Hour) }, "held", "not_ready"},
		"releasing":         {func(_ *DomainMailStatus, d *OrgDomain) { d.State = DomainReleasing }, "held", "not_ready"},
		"not receiving":     {func(m *DomainMailStatus, _ *OrgDomain) { m.ReceivingReady = ptr(false) }, "ready", "not_ready"},
	} {
		got := view(c.change)
		if got.Signing != c.signing || got.SigningReady != (c.signing == "ready") || got.Receiving != c.receiving || len(got.Records) != 3 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := view(func(m *DomainMailStatus, _ *OrgDomain) { m.Records[0].CheckedAt = ago(6 * time.Minute) }); got.Records[0].KeyCheck != "unknown" || got.Records[1].KeyCheck != "standby" {
		t.Errorf("record checks: %+v", got.Records)
	}
	old := `{"dkim_tokens":["a","b","c"],"identity":"success","dkim":"success","mail_from":"success","receiving_ready":true}`
	if got := domainMail(&OrgDomain{Domain: "acme.com", State: DomainVerified}, 7, label, config.DefaultDKIMSuffix, old, domainRotation{}, now); got.SigningReady || got.Signing != "not_reported" || got.Receiving != "unknown" {
		t.Errorf("version 1 report: %+v", got)
	}
}

func TestDomainRotationRequests(t *testing.T) {
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("cust_rotate")
	other, oh := f.org("cust_rotate_other")
	f.served()
	d := f.bound(org, h, "acme.com")
	rev := f.revision(d.ID)
	ask := func() error { return f.s.RequestDomainRotation(ctx, org, h.ID, d.ID, &AuditEvent{ActorID: h.ID}) }
	open := func() []DomainRotation {
		t.Helper()
		rows, err := f.s.Platform().DomainRotations("kypost", "")
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if err := ask(); !errors.Is(err, ErrRotationUnavailable) {
		t.Fatalf("without a label: %v", err)
	}
	if err := f.s.SetDomainDKIMLabel(ctx, "kypost", d.ID, rev, testLabel("a")); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RequestDomainRotation(ctx, other, oh.ID, d.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another org's domain: %v", err)
	}
	if err := f.s.RequestDomainRotation(ctx, org, oh.ID, d.ID, nil); err == nil {
		t.Fatal("somebody who is not the holder asked")
	}
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	if err := ask(); !errors.Is(err, ErrRotationOpen) {
		t.Fatalf("second request: %v", err)
	}
	rows := open()
	if len(rows) != 1 || rows[0].Domain != d.ID || rows[0].Org != org || rows[0].Revision != rev || rows[0].HomeRegion != "us-east-2" {
		t.Fatalf("open requests: %+v", rows)
	}
	if got, err := f.s.Platform().DomainRotations("kypost", "far-1"); err != nil || len(got) != 0 {
		t.Fatalf("another cell: %+v %v", got, err)
	}
	if _, err := f.s.Platform().DomainRotations("kycalendar", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another app: %v", err)
	}
	answer := func(req, outcome string) error { return f.s.AnswerDomainRotation(ctx, "kypost", d.ID, req, outcome) }
	var input InputError
	if err := answer(rows[0].Request, "done"); !errors.As(err, &input) {
		t.Fatalf("unknown outcome: %v", err)
	}
	if err := answer("another", "started"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown request: %v", err)
	}
	for range 2 {
		if err := answer(rows[0].Request, "started"); err != nil {
			t.Fatal(err)
		}
	}
	if err := answer(rows[0].Request, "refused"); !errors.Is(err, ErrRotationClosed) {
		t.Fatalf("another outcome: %v", err)
	}
	if len(open()) != 0 {
		t.Fatal("an answered request is still open")
	}
	if m := f.mail(org, h, d.ID); m.Rotation == nil || m.Rotation.Status != "started" || m.Rotation.EndedAt == 0 {
		t.Fatalf("holder view: %+v", m.Rotation)
	}
	if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action=?`, "custom_domain.rotation_answered"); n != 1 {
		t.Fatalf("answer audits: %d", n)
	}
	// A change of the binding ends an open request.
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	again := open()
	if len(again) != 1 || again[0].Request == rows[0].Request {
		t.Fatalf("second request: %+v", again)
	}
	if _, err := f.s.db.Exec(`UPDATE org_domains SET revision=revision+1 WHERE id=?`, d.ID); err != nil {
		t.Fatal(err)
	}
	if len(open()) != 0 {
		t.Fatal("a request outlived its binding revision")
	}
	if err := answer(again[0].Request, "started"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("answer after the binding changed: %v", err)
	}
	if m := f.mail(org, h, d.ID); m.Rotation.Status != "ended" {
		t.Fatalf("holder view after the change: %+v", m.Rotation)
	}
	if err := ask(); err != nil {
		t.Fatalf("a new request after the change: %v", err)
	}
}

// Reports and requests that arrive together, as from several replicas, are decided one after
// the other: the highest report_seq stays, and one request opens.
func TestDomainRecordsConcurrentWrites(t *testing.T) {
	f := newDomainFixture(t)
	ctx := context.Background()
	org, h := f.org("cust_race")
	f.served()
	d := f.bound(org, h, "acme.com")
	rev, label := f.revision(d.ID), testLabel("a")
	if err := f.s.SetDomainDKIMLabel(ctx, "kypost", d.ID, rev, label); err != nil {
		t.Fatal(err)
	}
	const writers = 8
	together := func(write func(i int) error) []error {
		errs, start := make([]error, writers), make(chan struct{})
		var wg sync.WaitGroup
		for i := range writers {
			wg.Go(func() {
				<-start
				errs[i] = write(i)
			})
		}
		close(start)
		wg.Wait()
		return errs
	}
	now := time.Now()
	for round := range int64(10) {
		seq := func(i int) int64 { return round*writers + int64(writers-i) }
		for i, err := range together(func(i int) error {
			return f.s.SetDomainMailStatus(ctx, "kypost", d.ID, readyReport("acme.com", label, rev, seq(i), now))
		}) {
			var stale StaleReportError
			if err != nil && (!errors.As(err, &stale) || int64(stale) <= seq(i)) {
				t.Fatalf("round %d, report %d: %v", round, seq(i), err)
			}
		}
		var raw string
		if err := f.s.rdb.QueryRow(`SELECT mail_status FROM org_domains WHERE id=?`, d.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if m, ok := parseMailStatus(raw); !ok || m.ReportSeq != (round+1)*writers {
			t.Fatalf("round %d stored %s", round, raw)
		}

		opened := 0
		for _, err := range together(func(int) error {
			return f.s.RequestDomainRotation(ctx, org, h.ID, d.ID, &AuditEvent{ActorID: h.ID})
		}) {
			if err == nil {
				opened++
			} else if !errors.Is(err, ErrRotationOpen) {
				t.Fatal(err)
			}
		}
		rows, err := f.s.Platform().DomainRotations("kypost", "")
		if err != nil || opened != 1 || len(rows) != 1 {
			t.Fatalf("round %d: %d requests opened, listed %+v (%v)", round, opened, rows, err)
		}
		outcomes := []string{"started", "refused"}
		answered := 0
		for _, err := range together(func(i int) error {
			return f.s.AnswerDomainRotation(ctx, "kypost", d.ID, rows[0].Request, outcomes[i%2])
		}) {
			if err == nil {
				answered++
			} else if !errors.Is(err, ErrRotationClosed) {
				t.Fatal(err)
			}
		}
		if answered != writers/2 {
			t.Fatalf("round %d: %d answers accepted", round, answered)
		}
		if n := count(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action=?`, "custom_domain.rotation_answered"); n != int(round)+1 {
			t.Fatalf("round %d: %d answers recorded", round, n)
		}
	}
}

// Migration 72 changes a table that the feeds and the holder's page read.
func TestPostgresDomainDKIMRecordsMigrationDoesNotHoldUpReads(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 72, "org_domains")
}

// The migration drops version 1 reports, and running it again changes nothing else.
func TestDomainDKIMRecordsMigrationClearsOldReports(t *testing.T) {
	f := newDomainFixture(t)
	org, h := f.org("cust_migrate")
	d := f.bound(org, h, "acme.com")
	mustExec(t, f.s, `UPDATE org_domains SET mail_status='{"identity":"success","dkim":"success","receiving_ready":true}' WHERE id=?`, d.ID)
	tx, err := f.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	up := migrateDomainDKIMRecords
	if f.s.postgres {
		up = migrateDomainDKIMRecordsPostgres
	}
	if err := up(tx); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := tx.QueryRow(`SELECT mail_status FROM org_domains WHERE id=?`, d.ID).Scan(&raw); err != nil || raw != "{}" {
		t.Fatalf("old report kept: %q %v", raw, err)
	}
}

// With KyPost off for the org, KyPost writes nothing on its domains.
func TestDomainWritesNeedTheAppOn(t *testing.T) {
	f := newDomainFixture(t)
	org, h := f.org("cust_app_off")
	f.served()
	d := f.bound(org, h, "acme.com")
	mustExec(t, f.s, `UPDATE orgs SET all_apps=FALSE WHERE id=?`, org)
	mustExec(t, f.s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT ?,id,FALSE FROM app_registry WHERE client_id='kypost'`, org)
	if err := f.s.SetDomainDKIMLabel(context.Background(), "kypost", d.ID, f.revision(d.ID), testLabel("a")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("app off: %v", err)
	}
	mustExec(t, f.s, `UPDATE org_apps SET enabled=TRUE WHERE org_id=?`, org)
	if err := f.s.SetDomainDKIMLabel(context.Background(), "kypost", d.ID, f.revision(d.ID), testLabel("a")); err != nil {
		t.Fatalf("app on: %v", err)
	}
}

// Staging's reports and pages name staging's zone only, and a report from before a change of
// the suffix never shows as ready.
func TestDomainDKIMSuffix(t *testing.T) {
	f := newDomainFixture(t)
	org, h := f.org("cust_suffix")
	f.served()
	id, label := f.bound(org, h, "acme.com").ID, testLabel("a")
	f.s.SetDKIMSuffix("dkim.staging.example")
	if err := f.s.SetDomainDKIMLabel(context.Background(), "kypost", id, f.revision(id), label); err != nil {
		t.Fatal(err)
	}
	ends := func(suffix string) {
		t.Helper()
		for _, r := range f.mail(org, h, id).Records {
			if r.RecordValue != r.Selector+"."+label+"."+suffix {
				t.Errorf("shown record: %s", r.RecordValue)
			}
		}
	}
	ends("dkim.staging.example")
	m := readyReport("acme.com", label, f.revision(id), 1, time.Now())
	if err := f.s.SetDomainMailStatus(context.Background(), "kypost", id, m); !errors.Is(err, errMailStatus) {
		t.Fatalf("a report about production's zone: %v", err)
	}
	for i := range m.Records {
		m.Records[i].RecordName, m.Records[i].RecordValue = dkimCNAME(m.Records[i].Selector, "acme.com", label, "dkim.staging.example")
	}
	if err := f.s.SetDomainMailStatus(context.Background(), "kypost", id, m); err != nil {
		t.Fatal(err)
	}
	if got := f.mail(org, h, id); !got.SigningReady {
		t.Fatalf("staging report: %+v", got)
	}
	ends("dkim.staging.example")
	f.s.SetDKIMSuffix("")
	if got := f.mail(org, h, id); got.SigningReady || got.Signing != "not_reported" {
		t.Fatalf("report about an earlier zone: %+v", got)
	}
	ends("dkim.krotrimail.com")
}
