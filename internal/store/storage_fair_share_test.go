package store

import (
	"context"
	"testing"
	"time"
)

const mib = int64(1) << 20

func TestGrantBytesFairShare(t *testing.T) {
	t.Parallel()
	pool := 10 * gib // limit 1.25 GiB
	for _, c := range []struct {
		name                         string
		want, used, held, apps, wish int64
	}{
		{"alone", 2 * gib, 0, 0, 1, pool / 8},
		{"share of six", gib, 0, 0, 6, pool / 8 / 6},
		{"want below share", mib, 0, 0, 6, mib},
		{"others hold the limit", gib, 0, pool / 8, 6, 0},
		{"others hold all but a little", gib, 0, pool/8 - mib, 6, mib},
		{"pool nearly full", gib, pool - mib, 0, 6, mib},
		{"over the pool", gib, pool + 1, 0, 6, 0},
		{"no apps counted", 2 * gib, 0, 0, 0, pool / 8},
		{"negative want", -1, 0, 0, 6, 0},
	} {
		if got := grantBytes(c.want, pool, c.used, c.held, c.apps); got != c.wish {
			t.Errorf("%s: got %d, want %d", c.name, got, c.wish)
		}
	}
}

var sixApps = []string{"kydrive", "kynotes", "kymessages", "kycalendar", "kypost", "kyvault"}

// reportAt is report with KyIdentity's clock at at.
func reportAt(t *testing.T, s *Store, client string, at time.Time, r ...StorageReport) []StorageResult {
	t.Helper()
	out, err := s.Platform().ReportStorage(context.Background(), client, r, at)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// grantLedger is what the apps hold, as the apps see it: every ceiling each was handed and
// when that grant expires by the app's own clock (sent + ttl_seconds; the tests send at the
// time they pass KyIdentity). It knows nothing of how KyIdentity reserves, so it checks
// the bytes the apps can actually write, not the rows.
type grantLedger struct {
	issued map[string][]issuedGrant
	used   map[string]int64
}

type issuedGrant struct{ ceiling, from, expires int64 }

func newLedger() *grantLedger {
	return &grantLedger{issued: map[string][]issuedGrant{}, used: map[string]int64{}}
}

// hold records a grant an app got at at (one stored by holdForTest).
func (l *grantLedger) hold(client string, used, ceiling int64, at time.Time) {
	l.issued[client] = append(l.issued[client], issuedGrant{ceiling, at.Unix(), at.Unix() + StorageGrantTTL})
	l.used[client] = used
}

// report sends r for client at at and records the grant the app now holds.
func (l *grantLedger) report(t *testing.T, s *Store, client string, at time.Time, r StorageReport) StorageResult {
	t.Helper()
	res := reportAt(t, s, client, at, r)[0]
	if res.Result != "ok" || res.StorageGrant == nil {
		t.Fatalf("%s at %d: %+v", client, at.Unix(), res)
	}
	l.issued[client] = append(l.issued[client], issuedGrant{res.CeilingBytes, at.Unix(), at.Unix() + int64(res.TTLSeconds)})
	l.used[client] = r.UsedBytes
	return res
}

// usable is, at Unix time at, every app's ceiling (the largest grant it had been given by
// then and may still write against, else its usage) summed, and the headroom those
// ceilings leave over usage.
func (l *grantLedger) usable(at int64) (ceilings, headroom int64) {
	for client, used := range l.used {
		best := used
		for _, g := range l.issued[client] {
			if g.from <= at && g.expires > at && g.ceiling > best {
				best = g.ceiling
			}
		}
		ceilings, headroom = ceilings+best, headroom+best-used
	}
	return ceilings, headroom
}

// check fails if, at at, the grants the apps can still use sum past the grant limit or
// their ceilings past the pool.
func (l *grantLedger) check(t *testing.T, at time.Time, pool int64) {
	t.Helper()
	if ceilings, headroom := l.usable(at.Unix()); headroom > pool/8 || ceilings > pool {
		t.Fatalf("at %d usable grants %d past the limit %d, or ceilings %d past the pool %d", at.Unix(), headroom, pool/8, ceilings, pool)
	}
}

// holdForTest stores a grant made before fair shares existed.
func holdForTest(t *testing.T, s *Store, org OrgID, app string, used, held int64) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO org_storage(org_id,app_id,used_bytes,seq,ceiling_bytes,reported_at) VALUES(?,?,?,1,?,?)`,
		org.id, app, used, used+held, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

// checkPool fails if the org's grants sum past the grant limit or its ceilings past the pool.
func checkPool(t *testing.T, s *Store, org OrgID, pool int64) {
	t.Helper()
	var used, ceiling int64
	if err := s.db.QueryRow(`SELECT CAST(COALESCE(SUM(used_bytes),0) AS BIGINT),CAST(COALESCE(SUM(ceiling_bytes),0) AS BIGINT) FROM org_storage WHERE org_id=?`, org.id).Scan(&used, &ceiling); err != nil {
		t.Fatal(err)
	}
	if ceiling-used > pool/8 || ceiling > pool {
		t.Fatalf("grants %d past the limit %d, or ceilings %d past the pool %d", ceiling-used, pool/8, ceiling, pool)
	}
}

// The UAT case: in a 10 GiB org, Drive, Notes and Messages hold the whole 1.25 GiB grant
// limit. Calendar, Mail and Vault report first, then the three renew. The three shrink to
// their share at once, but the bytes they gave back stay reserved while their old grants
// can still be used; once those have expired, Calendar, Mail and Vault each get at least
// their share. The grants the apps can use never pass the limit or the pool.
func TestStorageFairShareUAT(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pool := 10 * gib
	org, apps := poolFixtureApps(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool}, sixApps...)
	share, used := pool/8/6, 100*mib
	t0 := time.Now()
	l := newLedger()
	for c, held := range map[string]int64{"kydrive": 768 * mib, "kynotes": 256 * mib, "kymessages": 256 * mib} {
		holdForTest(t, s, org, apps[c], used, held)
		l.hold(c, used, used+held, t0)
	}
	checkPool(t, s, org, pool)
	seq := int64(1)
	round := func(at time.Time, clients ...string) map[string]int64 {
		seq++
		grants := map[string]int64{}
		for _, c := range clients {
			r := l.report(t, s, c, at, StorageReport{OrgID: org.id, UsedBytes: used, Seq: seq, WantBytes: gib})
			grants[c] = r.CeilingBytes - used
			checkPool(t, s, org, pool)
			l.check(t, at, pool)
		}
		return grants
	}
	round(t0, "kycalendar", "kypost", "kyvault") // the worst order: before the holders renew
	for c, g := range round(t0, "kydrive", "kynotes", "kymessages") {
		if g > share {
			t.Errorf("%s kept %d over its share %d", c, g, share)
		}
	}
	// The holders' old grants are still live: nothing they gave back is handed out yet.
	for c, g := range round(t0.Add(time.Second), "kycalendar", "kypost", "kyvault") {
		if g != 0 {
			t.Errorf("%s got %d while the old grants can still be used", c, g)
		}
	}
	released := t0.Add((StorageGrantTTL + StorageShrinkMargin) * time.Second)
	for c, g := range round(released, "kycalendar", "kypost", "kyvault") {
		if g < share {
			t.Errorf("%s got %d, below its share %d", c, g, share)
		}
	}
	for at := t0; !at.After(released); at = at.Add(30 * time.Second) {
		l.check(t, at, pool)
	}
}

// An app holding more than its share gets a smaller grant on renewal, marked shrunk. The
// bytes it gave back stay reserved until its old grant has expired by any clock (the TTL
// and the margin after the renewal), then go to the starved app on its next report. Any
// change that releases them a second early fails here.
func TestStorageOverShareShrinks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pool := 16 * gib
	org, apps := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool})
	t0 := time.Now()
	l := newLedger()
	holdForTest(t, s, org, apps["kydrive"], 0, 2*gib) // the whole limit
	l.hold("kydrive", 0, 2*gib, t0)
	if r := l.report(t, s, "kypost", t0, StorageReport{OrgID: org.id, Seq: 1, WantBytes: 2 * gib}); r.CeilingBytes != 0 || r.Shrunk {
		t.Fatalf("post before drive renews %+v", r.StorageGrant)
	}
	r := l.report(t, s, "kydrive", t0, StorageReport{OrgID: org.id, Seq: 2, WantBytes: 2 * gib})
	if r.CeilingBytes != gib || !r.Shrunk || r.PreviousCeilingBytes == nil || *r.PreviousCeilingBytes != 2*gib {
		t.Fatalf("drive renewal %+v", r.StorageGrant)
	}
	// A replay answers the same, and does not move the release.
	if r := reportAt(t, s, "kydrive", t0.Add(100*time.Second), StorageReport{OrgID: org.id, Seq: 2, WantBytes: 2 * gib})[0]; r.CeilingBytes != gib || !r.Shrunk {
		t.Fatalf("drive replay %+v", r.StorageGrant)
	}
	release := t0.Add((StorageGrantTTL + StorageShrinkMargin) * time.Second)
	seq := int64(1)
	for _, at := range []time.Time{t0, t0.Add(time.Second), t0.Add(StorageGrantTTL*time.Second - time.Second),
		t0.Add(StorageGrantTTL * time.Second), release.Add(-time.Second)} {
		seq++
		if r := l.report(t, s, "kypost", at, StorageReport{OrgID: org.id, Seq: seq, WantBytes: 2 * gib}); r.CeilingBytes != 0 {
			t.Fatalf("post %ds after drive shrank got %d: drive's old grant was released early", at.Unix()-t0.Unix(), r.CeilingBytes)
		}
		l.check(t, at, pool)
	}
	if r := l.report(t, s, "kypost", release, StorageReport{OrgID: org.id, Seq: seq + 1, WantBytes: 2 * gib}); r.CeilingBytes != gib {
		t.Fatalf("post after drive's old grant expired %+v", r.StorageGrant)
	}
	l.check(t, release, pool)
	// Drive's next report no longer says shrunk: its old grant has expired.
	if r := reportAt(t, s, "kydrive", release, StorageReport{OrgID: org.id, Seq: 3, WantBytes: 2 * gib})[0]; r.CeilingBytes != gib || r.Shrunk || r.PreviousCeilingBytes != nil {
		t.Fatalf("drive after release %+v", r.StorageGrant)
	}
}

// The council's case, checked against what the apps can actually write: an app holding
// the whole limit renews to less while its old grant is valid, the other app asks at
// every moment of that grant's life and after, and the grants usable at once (the old,
// unexpired one and every new one) never pass the limit or the pool. The ledger check is
// shown to catch an early release: with the reservation dropped, the same ask is over.
func TestStorageShrinkKeepsTheOldGrantReserved(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pool := 16 * gib // limit 2 GiB, share 1 GiB
	org, apps := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool})
	t0 := time.Now()
	l := newLedger()
	holdForTest(t, s, org, apps["kydrive"], 0, 2*gib)
	l.hold("kydrive", 0, 2*gib, t0)
	// Drive releases most of it; its first grant still lets it write 2 GiB until t0+900.
	r := l.report(t, s, "kydrive", t0.Add(10*time.Second), StorageReport{OrgID: org.id, Seq: 2, WantBytes: gib / 2})
	if r.CeilingBytes != gib/2 || !r.Shrunk || *r.PreviousCeilingBytes != 2*gib {
		t.Fatalf("drive release %+v", r.StorageGrant)
	}
	release := t0.Add((10 + StorageGrantTTL + StorageShrinkMargin) * time.Second)
	seq := int64(0)
	for at := t0.Add(10 * time.Second); at.Before(t0.Add(1200 * time.Second)); at = at.Add(37 * time.Second) {
		seq++
		got := l.report(t, s, "kypost", at, StorageReport{OrgID: org.id, Seq: seq, WantBytes: 2 * gib}).CeilingBytes
		want := gib
		if at.Before(release) {
			want = 0
		}
		if got != want {
			t.Fatalf("kypost at t0+%ds got %d, want %d", at.Unix()-t0.Unix(), got, want)
		}
		l.check(t, at, pool)
		l.check(t, at.Add(time.Second), pool)
	}

	// The mutation: the same shrink with its reservation dropped hands the bytes out at
	// once, and the ledger sees drive's live old grant plus kypost's new one over the limit.
	org2, apps2 := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool})
	m := newLedger()
	holdForTest(t, s, org2, apps2["kydrive"], 0, 2*gib)
	m.hold("kydrive", 0, 2*gib, t0)
	m.report(t, s, "kydrive", t0, StorageReport{OrgID: org2.id, Seq: 2, WantBytes: gib / 2})
	tenancyExec(t, s, `UPDATE org_storage SET fence_until=0 WHERE org_id='`+org2.id+`' AND app_id='`+apps2["kydrive"]+`'`)
	m.report(t, s, "kypost", t0.Add(time.Second), StorageReport{OrgID: org2.id, Seq: 1, WantBytes: 2 * gib})
	if _, headroom := m.usable(t0.Add(time.Second).Unix()); headroom <= pool/8 {
		t.Fatalf("the ledger misses an early release: usable %d within the limit %d", headroom, pool/8)
	}
}

// nextFence keeps the largest grant that may still be used and the time it ends.
func TestNextFence(t *testing.T) {
	t.Parallel()
	const now, end = 1000, 1000 + StorageGrantTTL + StorageShrinkMargin
	for _, c := range []struct {
		name      string
		old, next int64
		f, want   storageFence
	}{
		{"first grant grows", 10, 20, storageFence{}, storageFence{}},
		{"unchanged", 20, 20, storageFence{}, storageFence{}},
		{"shrinks", 20, 15, storageFence{}, storageFence{20, end}},
		{"shrinks again under a live fence", 15, 12, storageFence{20, 1500}, storageFence{20, end}},
		{"grows under a live fence", 15, 18, storageFence{20, 1500}, storageFence{20, 1500}},
		{"grows past the live fence", 15, 25, storageFence{20, 1500}, storageFence{}},
		{"reaches the live fence", 15, 20, storageFence{20, 1500}, storageFence{}},
		{"an expired fence is forgotten", 15, 12, storageFence{20, now}, storageFence{15, end}},
		{"grows over an expired fence", 15, 18, storageFence{20, now - 1}, storageFence{}},
	} {
		if got := nextFence(c.old, c.next, c.f, now); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Six apps on several replicas race for one org's grants: the sum never passes the
// grant limit or the pool, and no app ends above its share.
func TestStorageFairShareRace(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pool := 8 * gib
	org, _ := poolFixtureApps(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool}, sixApps...)
	stores := replicasOf(t, s, proofHandles)
	for i, err := range race(stores, 6, func(i int, h *Store) error {
		_, err := h.Platform().ReportStorage(context.Background(), sixApps[i%6], []StorageReport{{OrgID: org.id, UsedBytes: gib, Seq: int64(i + 1), WantBytes: gib}}, time.Now())
		return err
	}) {
		if err != nil {
			t.Fatalf("report %d: %v", i, err)
		}
	}
	checkPool(t, s, org, pool)
	var most int64
	if err := s.db.QueryRow(`SELECT CAST(MAX(ceiling_bytes-used_bytes) AS BIGINT) FROM org_storage WHERE org_id=?`, org.id).Scan(&most); err != nil || most > pool/8/6 {
		t.Fatalf("largest grant %d, share %d: %v", most, pool/8/6, err)
	}
}

// oldEnabledAppsSQL is the divisor this PR first shipped: an all_apps org counted every
// registered client, disabled and public ones included, so N was too big and every share
// too small. TestStorageShareDivisor runs against it to prove it catches that.
const oldEnabledAppsSQL = `CASE WHEN o.all_apps THEN (SELECT COUNT(*) FROM app_registry r WHERE r.client_id IS NOT NULL)
 ELSE (SELECT COUNT(*) FROM org_apps e WHERE e.org_id=o.id AND e.enabled) END`

// divisor is the fair-share N that query q gives org.
func divisor(t *testing.T, s *Store, q string, org OrgID) int64 {
	t.Helper()
	var n int64
	if err := s.db.QueryRow(`SELECT `+q+` FROM orgs o WHERE o.id=?`, org.id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// addNonReporters registers clients POST /api/suite/storage never admits: a disabled
// confidential one and an enabled public one (a workstation or custom browser app). With
// orgs, they are enabled for each of those orgs too.
func addNonReporters(t *testing.T, s *Store, orgs ...OrgID) {
	t.Helper()
	for _, c := range []OAuthClient{
		{ID: "custom-disabled", ClientType: "confidential", Enabled: false},
		{ID: "workstation-app", ClientType: "public", Enabled: true},
	} {
		c.ClientName, c.RedirectURIsJSON, c.AllowedScopesJSON = c.ID, `["https://`+c.ID+`.test/cb"]`, `["openid"]`
		if err := s.CreateOAuthClient(&c, nil); err != nil {
			t.Fatal(err)
		}
		app, err := s.suiteAppID(c.ID)
		if err != nil || app == "" {
			t.Fatal(app, err)
		}
		for _, org := range orgs {
			if err := EnableOrgAppForTest(s, org, app, `{}`); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// The divisor counts only apps that can report storage, the same in both branches: a
// disabled client and a public one leave N where it was, in an all_apps org and in an
// org that enables them by name. The old query fails the same check.
func TestStorageShareDivisor(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pool := 16 * gib
	named, _ := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool})
	all, _ := poolFixtureApps(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='`+all.id+`'`)
	queries := map[string]string{"new": enabledAppsSQL, "old": oldEnabledAppsSQL}
	before := map[string][2]int64{}
	for name, q := range queries {
		before[name] = [2]int64{divisor(t, s, q, named), divisor(t, s, q, all)}
	}
	if n := before["new"][0]; n != 2 {
		t.Fatalf("named org N %d, want its 2 apps", n)
	}
	if n := before["new"][1]; n < 2 {
		t.Fatalf("all_apps org N %d, want at least kydrive and kypost", n)
	}
	addNonReporters(t, s, named)
	changed := func(q string, was [2]int64) bool {
		return divisor(t, s, q, named) != was[0] || divisor(t, s, q, all) != was[1]
	}
	if changed(enabledAppsSQL, before["new"]) {
		t.Fatalf("a disabled or public client changed N: named %d, all_apps %d, was %v",
			divisor(t, s, enabledAppsSQL, named), divisor(t, s, enabledAppsSQL, all), before["new"])
	}
	if !changed(oldEnabledAppsSQL, before["old"]) {
		t.Fatal("the old divisor passes: the check catches nothing")
	}
	// The grant an all_apps org gives is the cap over its reporters only.
	n := before["new"][1]
	if r := report(t, s, "kydrive", StorageReport{OrgID: all.id, Seq: 1, WantBytes: pool})[0]; r.Result != "ok" || r.CeilingBytes != pool/8/n {
		t.Fatalf("all_apps grant %+v, want the cap %d over %d apps", r, pool/8, n)
	}
}

// Migration 53 completes after a partial apply: a table that already has
// fence_ceiling_bytes but not fence_until gets fence_until, and reports work after it.
// Before the fix the SQLite form saw the first column and skipped the second.
func TestStorageFenceMigrationCompletesAPartialApply(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	var m migration
	for _, c := range migrations {
		if c.version == 53 {
			m = c
		}
	}
	if m.name != "storage_fence" {
		t.Fatalf("migration 53 is %q", m.name)
	}
	tenancyExec(t, s, `ALTER TABLE org_storage DROP COLUMN fence_until`, `DELETE FROM schema_migrations WHERE version=53`)
	if err := s.applyMigration(m); err != nil {
		t.Fatalf("re-run after a partial apply: %v", err)
	}
	if _, err := s.db.Exec(`SELECT fence_ceiling_bytes,fence_until FROM org_storage WHERE 1=0`); err != nil {
		t.Fatalf("columns after the re-run: %v", err)
	}
	// A re-run on the complete table changes nothing.
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	up := m.up
	if s.postgres {
		up = m.pgUp
	}
	if err := up(tx); err != nil {
		tx.Rollback()
		t.Fatalf("re-run on the complete table: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	org, _ := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: 16 * gib})
	if r := report(t, s, "kydrive", StorageReport{OrgID: org.id, UsedBytes: gib, Seq: 1, WantBytes: 3 * gib})[0]; r.Result != "ok" || r.CeilingBytes != 2*gib {
		t.Fatalf("report after the migration %+v %+v", r, r.StorageGrant)
	}
	if r := report(t, s, "kydrive", StorageReport{OrgID: org.id, UsedBytes: gib, Seq: 2, WantBytes: gib / 2})[0]; !r.Shrunk || *r.PreviousCeilingBytes != 2*gib {
		t.Fatalf("shrink after the migration %+v %+v", r, r.StorageGrant)
	}
}
