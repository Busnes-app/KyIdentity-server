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
// limit. Calendar, Mail and Vault report first, then the three renew; on their next report
// Calendar, Mail and Vault each get at least their share, and the holders shrank to theirs.
func TestStorageFairShareUAT(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	pool := 10 * gib
	org, apps := poolFixtureApps(t, s, OrgLimits{MaxSeats: 1, StorageBytes: pool}, sixApps...)
	share, used := pool/8/6, 100*mib
	holdForTest(t, s, org, apps["kydrive"], used, 768*mib)
	holdForTest(t, s, org, apps["kynotes"], used, 256*mib)
	holdForTest(t, s, org, apps["kymessages"], used, 256*mib)
	checkPool(t, s, org, pool)
	seq := int64(1)
	round := func(clients ...string) map[string]int64 {
		seq++
		grants := map[string]int64{}
		for _, c := range clients {
			r := report(t, s, c, StorageReport{OrgID: org.id, UsedBytes: used, Seq: seq, WantBytes: gib})[0]
			if r.Result != "ok" {
				t.Fatalf("%s: %+v", c, r)
			}
			grants[c] = r.CeilingBytes - used
			checkPool(t, s, org, pool)
		}
		return grants
	}
	round("kycalendar", "kypost", "kyvault") // the worst order: before the holders renew
	for c, g := range round("kydrive", "kynotes", "kymessages") {
		if g > share {
			t.Errorf("%s kept %d over its share %d", c, g, share)
		}
	}
	for c, g := range round("kycalendar", "kypost", "kyvault") {
		if g < share {
			t.Errorf("%s got %d, below its share %d", c, g, share)
		}
	}
}

// An app holding more than its share gets a smaller grant on renewal, and the bytes it
// gave back go to the starved app on its next report.
func TestStorageOverShareShrinks(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	org, apps := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: 16 * gib})
	holdForTest(t, s, org, apps["kydrive"], 0, 2*gib) // the whole limit
	if r := report(t, s, "kypost", StorageReport{OrgID: org.id, Seq: 1, WantBytes: 2 * gib})[0]; r.CeilingBytes != 0 {
		t.Fatalf("post before drive renews %+v", r.StorageGrant)
	}
	if r := report(t, s, "kydrive", StorageReport{OrgID: org.id, Seq: 2, WantBytes: 2 * gib})[0]; r.CeilingBytes != gib {
		t.Fatalf("drive renewal %+v", r.StorageGrant)
	}
	if r := report(t, s, "kypost", StorageReport{OrgID: org.id, Seq: 2, WantBytes: 2 * gib})[0]; r.CeilingBytes != gib {
		t.Fatalf("post after drive renews %+v", r.StorageGrant)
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
