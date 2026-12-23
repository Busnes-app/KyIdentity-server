package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestPostgresStorageWritersByOrg(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	a, b := storageLockOrgs(t, s)
	other := replicasOf(t, s, 2)[1]
	hold, err := s.Org(a).beginWrite()
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := StorageReport{OrgID: b.id, Seq: 1, WantBytes: gib}
	out, err := other.Platform().ReportStorage(ctx, "kydrive", []StorageReport{r}, time.Now())
	if err != nil || len(out) != 1 || out[0].StorageGrant == nil || out[0].StorageGrant.CeilingBytes != gib/2 { // two apps share the 1 GiB limit
		t.Fatalf("org B must commit a storage grant while org A holds its lock: %+v, %v", out, err)
	}

	r.OrgID = a.id
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := other.Platform().ReportStorage(ctx, "kydrive", []StorageReport{r}, time.Now()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("another writer for org A must wait: %v", err)
	}
}

func TestPostgresGlobalWritersExcludeOrgWriters(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	a, _ := storageLockOrgs(t, s)
	other := replicasOf(t, s, 2)[1]
	for _, tc := range []struct {
		name       string
		hold, wait []string
	}{
		{"global behind global", nil, nil},
		{"org behind global", nil, []string{a.id}},
		{"global behind org", []string{a.id}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := s.beginOrgWrite(context.Background(), tc.hold...)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			wait, err := other.beginOrgWrite(ctx, tc.wait...)
			if wait != nil {
				_ = wait.Rollback()
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("writer did not wait: %v", err)
			}
		})
	}
}

func TestPostgresStorageBatchesOrderLocksAndRevisions(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	var orgs []OrgID
	for range 8 {
		org, _ := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib})
		orgs = append(orgs, org)
	}
	stores := replicasOf(t, s, proofHandles)
	for round := range 6 {
		// Disjoint flips contend on the revision allocator, not on the org locks.
		for i, err := range race(stores, 2, func(i int, h *Store) error {
			return storageBatch(h, orgs[i:i+1], int64(2*round+1), 9*gib)
		}) {
			if err != nil {
				t.Fatalf("org %d overflow: %v", i, err)
			}
		}
		seen := map[int64]bool{}
		for _, org := range orgs {
			over, rev := overSince(t, s, org)
			if !over || seen[rev] {
				t.Fatalf("org %s: over=%v, duplicate or missing revision %d", org.id, over, rev)
			}
			seen[rev] = true
		}
		// Overlapping, randomly ordered batches return orgs within the pool. Each
		// keeps its caller's order while all transactions acquire the same lock order.
		for i, err := range race(stores, 4, func(i int, h *Store) error {
			rng := rand.New(rand.NewPCG(uint64(round), uint64(i)))
			ids := rng.Perm(len(orgs))[:4]
			batch := make([]OrgID, 0, len(ids))
			for _, id := range ids {
				batch = append(batch, orgs[id])
			}
			return storageBatch(h, batch, int64(2*round+2), 0)
		}) {
			if err != nil {
				t.Fatalf("batch %d: %v", i, err)
			}
		}
		for _, org := range orgs {
			if over, _ := overSince(t, s, org); over {
				t.Fatalf("org %s did not clear its over-pool state", org.id)
			}
		}
	}
}

func storageBatch(s *Store, orgs []OrgID, seq, used int64) error {
	reports := make([]StorageReport, 0, len(orgs))
	for _, org := range orgs {
		reports = append(reports, StorageReport{OrgID: org.id, Seq: seq, UsedBytes: used, WantBytes: gib})
	}
	results, err := s.Platform().ReportStorage(context.Background(), "kydrive", reports, time.Now())
	if err != nil {
		return err
	}
	if len(results) != len(reports) {
		return fmt.Errorf("got %d storage results for %d reports", len(results), len(reports))
	}
	for i, result := range results {
		if result.OrgID != reports[i].OrgID || result.Result != "ok" || result.StorageGrant == nil || result.StorageGrant.Seq != seq {
			return fmt.Errorf("report %d: unexpected result %+v", i, result)
		}
	}
	return nil
}

func TestPostgresSuiteSlugsAreUniqueAcrossOrgsAndBackup(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	a, b := storageLockOrgs(t, s)
	orgs := []OrgID{a, b}
	groups := []*Group{{ID: "north-a", Name: "Project North"}, {ID: "north-b", Name: "Project-North"}}
	for i, org := range orgs {
		if err := s.Org(org).CreateGroup(groups[i], nil); err != nil {
			t.Fatal(err)
		}
	}
	for i, err := range race(replicasOf(t, s, 2), 1, func(i int, h *Store) error {
		_, err := h.Org(orgs[i]).SetSuiteGroup(groups[i].ID, true, nil, nil)
		return err
	}) {
		if err != nil {
			t.Fatalf("enable suite group %d: %v", i, err)
		}
	}
	if err := s.SnapshotTo(filepath.Join(t.TempDir(), "snapshot.db")); err != nil {
		t.Fatalf("SQLite snapshot must accept both suite groups: %v", err)
	}
}

func TestPostgresTerminationFencesStorageGrants(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	org := OrgID{"proof-org"}
	erasureOrg(t, s, org.id, nil)
	_, apps := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib})
	if err := EnableOrgAppForTest(s, org, apps["kydrive"], `{}`); err != nil {
		t.Fatal(err)
	}
	if err := s.Platform().SetOrgLimits(org, OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib}, false, &AuditEvent{}); err != nil {
		t.Fatal(err)
	}
	r := StorageReport{OrgID: org.id, Seq: 1, WantBytes: gib}
	if got := report(t, s, "kydrive", r)[0]; got.StorageGrant == nil || got.StorageGrant.CeilingBytes != gib {
		t.Fatalf("before termination: %+v", got)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='proof-org'`)
	grant := requestTestTerminationGrant(t, s, "proof-org-holder@test.invalid")
	if grant == nil {
		t.Fatal("no termination grant")
	}
	other := replicasOf(t, s, 2)[1]
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := s.Platform().TerminateOrg(tx, rowTime(), PlatformCaller{}, org.id, grant.Raw, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := other.Platform().ReportStorage(ctx, "kydrive", []StorageReport{r}, time.Now()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a grant must wait for the termination to commit: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for seq := range int64(2) {
		r.Seq = seq + 1
		if got := report(t, other, "kydrive", r)[0]; got.Result != "unknown_org" || got.StorageGrant != nil {
			t.Fatalf("after termination, sequence %d: %+v", r.Seq, got)
		}
	}
}

func storageLockOrgs(t testing.TB, s *Store) (OrgID, OrgID) {
	t.Helper()
	limits := OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib}
	a, _ := poolFixture(t, s, limits)
	b, _ := poolFixture(t, s, limits)
	return a, b
}

func TestPostgresMemberIdempotencySpansOrgs(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	a, b := storageLockOrgs(t, s)
	token := scopedMemberToken(t, s)
	other := replicasOf(t, s, 2)[1]
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, _, err := s.Platform().PlatformMemberWrite(context.Background(), a.id, token, "key", "a", func(*sql.Tx, time.Time) (int, any, error) {
			close(entered)
			<-release
			return 200, nil, nil
		})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("first request failed before entering: %v", err)
	case <-entered:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	unexpected := errors.New("ran a different request under the same idempotency key")
	fn := func(*sql.Tx, time.Time) (int, any, error) { return 0, nil, unexpected }
	_, _, err := other.Platform().PlatformMemberWrite(ctx, b.id, token, "key", "b", fn)
	close(release)
	if firstErr := <-done; firstErr != nil {
		t.Fatal(firstErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second request must wait on the first key: %v", err)
	}
	if _, _, err := other.Platform().PlatformMemberWrite(context.Background(), b.id, token, "key", "b", fn); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("same key across orgs: %v", err)
	}
}

func TestPostgresMemberWritesShareSeatAndEmailGuards(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	limits := OrgLimits{MaxSeats: 2, StorageBytes: 8 * gib}
	a, _ := poolFixture(t, s, limits)
	b, _ := poolFixture(t, s, limits)
	for _, org := range []OrgID{a, b} {
		u := &User{ID: org.id + "-holder", Username: org.id + "@test.invalid", Email: org.id + "@test.invalid", DisplayName: "Holder", Role: "user", Status: "active"}
		if err := s.Org(org).CreateUser(u); err != nil {
			t.Fatal(err)
		}
		if err := SetAccountHolderForTest(s, org, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	token := scopedMemberToken(t, s)
	add := func(h *Store, org OrgID, key, email string) error {
		p := h.Platform()
		_, _, err := p.PlatformMemberWrite(context.Background(), org.id, token, key, key, func(tx *sql.Tx, now time.Time) (int, any, error) {
			status, res, _, _, err := p.AddMember(tx, now, PlatformCaller{}, org.id, email, "Member", "", "")
			return status, res, err
		})
		return err
	}
	stores := replicasOf(t, s, 2)
	exactlyOne(t, "email across orgs", race(stores, 1, func(i int, h *Store) once {
		err := add(h, []OrgID{a, b}[i], fmt.Sprint(i), "one@test.invalid")
		if errors.Is(err, ErrEmailInUse) {
			return once{}
		}
		return once{ok: err == nil, err: err}
	}))
	// The org that lost the email race still has exactly one seat left.
	var winner string
	if err := s.rdb.QueryRow(`SELECT org_id FROM users WHERE email=?`, "one@test.invalid").Scan(&winner); err != nil {
		t.Fatal(err)
	}
	loser := a
	if winner == a.id {
		loser = b
	}
	exactlyOne(t, "last seat", race(stores, 4, func(i int, h *Store) once {
		key := fmt.Sprintf("seat-%d", i)
		err := add(h, loser, key, key+"@test.invalid")
		if errors.Is(err, ErrSeatLimit) {
			return once{}
		}
		return once{ok: err == nil, err: err}
	}))
}

func scopedMemberToken(t *testing.T, s *Store) string {
	t.Helper()
	_, tok, err := s.Platform().CreatePlatformToken("test members", []string{"members:write"}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tok.ID
}

func BenchmarkPostgresConcurrentStorageWrites(b *testing.B) {
	if !OnPostgresTest() {
		b.Skip("PostgreSQL writer locks")
	}
	b.Run("loopback", func(b *testing.B) { benchmarkStorageWrites(b, false) })
	b.Run("delayed-write", func(b *testing.B) { benchmarkStorageWrites(b, true) })
}

func benchmarkStorageWrites(b *testing.B, delay bool) {
	s, err := NewTest(filepath.Join(b.TempDir(), "storage.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	s.SetWritePoolSizeForTest(8)
	orgs := make([]OrgID, 8)
	for i := range orgs {
		orgs[i], _ = poolFixture(b, s, OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib})
	}
	if delay {
		_, err := s.db.Exec(`CREATE FUNCTION bench_storage_delay() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM pg_sleep(0.003); RETURN NEW; END $$;
 CREATE TRIGGER bench_storage_delay BEFORE INSERT OR UPDATE ON org_storage
 FOR EACH ROW EXECUTE FUNCTION bench_storage_delay()`)
		if err != nil {
			b.Fatal(err)
		}
	}
	var worker, seq atomic.Int64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		org := orgs[(worker.Add(1)-1)%int64(len(orgs))]
		for pb.Next() {
			if err := storageBatch(s, []OrgID{org}, seq.Add(1), gib); err != nil {
				b.Error(err)
				return
			}
		}
	})
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "writes/s")
}
