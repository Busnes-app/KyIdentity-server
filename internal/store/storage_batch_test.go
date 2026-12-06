package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

func storageBatchFixture(t testing.TB, n int) (*Store, []StorageReport, *int) {
	t.Helper()
	if !OnPostgresTest() {
		t.Skip("requires PostgreSQL")
	}
	s, err := NewTest(filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	reports := make([]StorageReport, n)
	for i := range reports {
		org, _ := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib})
		reports[i] = StorageReport{OrgID: org.id, Seq: 1, UsedBytes: gib, WantBytes: gib}
	}
	dsn, err := PostgresURLForTest(s.path)
	if err != nil {
		t.Fatal(err)
	}
	base, err := pgdialect.NewConnector(dsn, false)
	if err != nil {
		t.Fatal(err)
	}
	counter := &statementCounter{Connector: base}
	db := sql.OpenDB(counter)
	t.Cleanup(func() { _ = db.Close() })
	return &Store{db: db, rdb: s.rdb, postgres: true, writerKey: s.writerKey}, reports, &counter.n
}

// Count handler SQL at the database/sql boundary against real PostgreSQL. BEGIN,
// COMMIT and #352's one batched driver lock statement are independent of batch size.
type statementCounter struct {
	driver.Connector
	n int
}

func (s *statementCounter) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := s.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countedStatements{Conn: c, n: &s.n}, nil
}

type countedStatements struct {
	driver.Conn
	n *int
}

func (s *countedStatements) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return s.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (s *countedStatements) CheckNamedValue(v *driver.NamedValue) error {
	return s.Conn.(driver.NamedValueChecker).CheckNamedValue(v)
}

func (s *countedStatements) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	(*s.n)++
	return s.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (s *countedStatements) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	(*s.n)++
	return s.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func TestPostgresStorageBatchStatementBound(t *testing.T) {
	t.Parallel()
	s, reports, count := storageBatchFixture(t, 500)
	for _, n := range []int{100, 500} {
		for _, used := range []int64{gib, 9 * gib, gib} {
			for i := range reports[:n] {
				reports[i].Seq++
				reports[i].UsedBytes = used
			}
			*count = 0
			result := report(t, s, "kydrive", reports[:n]...)
			if len(result) != n || result[n-1].StorageGrant == nil || result[n-1].OrgUsedBytes != used {
				t.Fatalf("%d reports: wrong batch result", n)
			}
			if *count > 4 {
				t.Errorf("%d reports, %d bytes: %d SQL statements, want at most 4", n, used, *count)
			}
		}
	}
}

func TestPostgresStorageBatchOrderVisibilityAndRollback(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("requires PostgreSQL")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	a, b := storageLockOrgs(t, s)
	hidden, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	_, beforeA := overSince(t, s, a)
	_, beforeB := overSince(t, s, b)
	reports := []StorageReport{{OrgID: b.id, Seq: 1, UsedBytes: 9 * gib}, {OrgID: hidden.id, Seq: 1, UsedBytes: gib}, {OrgID: a.id, Seq: 1, UsedBytes: 9 * gib}}
	trigger := dialect(s, `CREATE TRIGGER refuse_storage_audit BEFORE INSERT ON audit_events WHEN NEW.action='org.storage_over' AND NEW.org_id='`+a.id+`' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)
	tenancyExec(t, s, trigger)
	if _, err := s.Platform().ReportStorage(t.Context(), "kydrive", reports, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "audit unavailable") {
		t.Fatalf("expected audit failure: %v", err)
	}
	var stored int
	if err := s.db.QueryRow(`SELECT count(*) FROM org_storage`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("audit failure left %d storage rows: %v", stored, err)
	}
	if over, rev := overSince(t, s, a); over || rev != beforeA {
		t.Fatalf("failed batch changed A's revision: %v, %d", over, rev)
	}
	if over, rev := overSince(t, s, b); over || rev != beforeB {
		t.Fatalf("failed batch changed B's revision: %v, %d", over, rev)
	}
	tenancyExec(t, s, `DROP TRIGGER refuse_storage_audit ON audit_events`)
	out := report(t, s, "kydrive", reports...)
	if out[0].OrgID != b.id || out[1].OrgID != hidden.id || out[1].Result != "unknown_org" || out[1].StorageGrant != nil || out[2].OrgID != a.id {
		t.Fatalf("batch order or visibility changed: %+v", out)
	}
	overA, revA := overSince(t, s, a)
	overB, revB := overSince(t, s, b)
	if !overA || !overB || revA != revB+1 {
		t.Fatalf("flip revisions must follow report order: B %v/%d, A %v/%d", overB, revB, overA, revA)
	}
	for _, result := range report(t, s, "kydrive", reports...) {
		if result.OrgID != hidden.id && (result.Result != "ok" || result.StorageGrant == nil || result.Seq != 1 || result.OverSince == nil) {
			t.Fatalf("bad replay: %+v", result)
		}
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM audit_events WHERE action='org.storage_over' AND org_id=target_id`).Scan(&stored); err != nil || stored != 2 {
		t.Fatalf("want exactly two org-scoped transition audits, got %d: %v", stored, err)
	}
}

func TestPostgresStorageBatchRandomizedReservations(t *testing.T) {
	t.Parallel()
	if !OnPostgresTest() {
		t.Skip("requires PostgreSQL")
	}
	s, closeStore := setupTestStore(t)
	defer closeStore()
	const used = 7 * gib / 2
	var reports []StorageReport
	for range 12 {
		org, _ := poolFixture(t, s, OrgLimits{MaxSeats: 1, StorageBytes: 8 * gib})
		reports = append(reports, StorageReport{OrgID: org.id, Seq: 1, UsedBytes: used})
	}
	clients := []string{"kydrive", "kypost"}
	for _, client := range clients {
		report(t, s, client, reports...)
	}
	stores := replicasOf(t, s, 4)
	for round := range 8 {
		for _, err := range race(stores, 4, func(i int, store *Store) error {
			rng := rand.New(rand.NewPCG(uint64(round), uint64(i)))
			var batch []StorageReport
			for _, at := range rng.Perm(len(reports))[:10] {
				r := reports[at]
				r.Seq, r.WantBytes = int64(round+2), gib
				batch = append(batch, r)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			out, err := store.Platform().ReportStorage(ctx, clients[i%2], batch, time.Now().UTC())
			if err != nil {
				return err
			}
			if len(out) != len(batch) {
				return fmt.Errorf("round %d worker %d: got %d results for %d reports", round, i, len(out), len(batch))
			}
			for j, result := range out {
				if result.OrgID != batch[j].OrgID || result.Result != "ok" || result.StorageGrant == nil || result.Seq != batch[j].Seq || result.OrgUsedBytes != 2*used {
					return fmt.Errorf("round %d worker %d report %d: %+v", round, i, j, result)
				}
			}
			return nil
		}) {
			if err != nil {
				t.Fatal(err)
			}
		}
		var overbooked bool
		if err := s.rdb.QueryRow(`SELECT EXISTS(SELECT org_id FROM org_storage GROUP BY org_id HAVING SUM(ceiling_bytes)>?)`, 8*gib).Scan(&overbooked); err != nil || overbooked {
			t.Fatalf("round %d: storage pool double-booked=%v: %v", round, overbooked, err)
		}
	}
}

func BenchmarkPostgresStorageBatch(b *testing.B) {
	for _, n := range []int{100, 500} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s, reports, count := storageBatchFixture(b, n)
			now := time.Now().UTC()
			ctx := context.Background()
			if _, err := s.Platform().ReportStorage(ctx, "kydrive", reports, now); err != nil {
				b.Fatal(err)
			}
			*count = 0
			for b.Loop() {
				for i := range reports {
					reports[i].Seq++
				}
				if _, err := s.Platform().ReportStorage(ctx, "kydrive", reports, now); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(*count)/float64(b.N), "statements/op")
		})
	}
}
