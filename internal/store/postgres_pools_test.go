package store

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

func TestPostgresConnectionBudget(t *testing.T) {
	requirePostgres(t)
	if err := testSetup(); err != nil {
		t.Fatal(err)
	}
	raw := testDatabaseURL()
	observer, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()

	for _, tc := range []struct {
		name      string
		maxOpen   int
		maxIdle   int
		wantWrite int
		wantRead  int
		wantAtom  int
	}{
		{name: "min_4", maxOpen: 4, maxIdle: 3, wantWrite: 1, wantRead: 1, wantAtom: 2},
		{name: "budget_5", maxOpen: 5, maxIdle: 3, wantWrite: 2, wantRead: 1, wantAtom: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "db")
			schema, note, err := testSchema(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := createTestSchema(raw, schema, note); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			q.Set("application_name", schema)
			u.RawQuery = q.Encode()
			t.Setenv("KYIDENTITY_DATA_DIR", filepath.Dir(path))
			t.Setenv("KYIDENTITY_DATABASE_URL", u.String())
			t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
			t.Setenv("KYIDENTITY_DB_MAX_OPEN_CONNS", strconv.Itoa(tc.maxOpen))
			t.Setenv("KYIDENTITY_DB_MAX_IDLE_CONNS", strconv.Itoa(tc.maxIdle))
			t.Setenv("KYIDENTITY_DB_CONN_MAX_LIFETIME", "0")
			t.Setenv("KYIDENTITY_DB_CONN_MAX_IDLE_TIME", "0")
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			wp, rp, ap := cfg.PostgresPools.Pools()
			if wp.Open != tc.wantWrite || rp.Open != tc.wantRead || ap.Open != tc.wantAtom {
				t.Fatalf("pool split = %d/%d/%d, want %d/%d/%d", wp.Open, rp.Open, ap.Open, tc.wantWrite, tc.wantRead, tc.wantAtom)
			}
			s, err := openPostgres(cfg.DatabaseURL, schema+",public", true, false, false, cfg.PostgresPools)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			count := func() int {
				t.Helper()
				var n int
				if err := observer.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=$1 AND backend_type='client backend'`, schema).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}

			const perPool = 4
			pools := []*sql.DB{s.db, s.rdb, s.free}
			finished := make(chan error, len(pools)*perPool)
			release := make(chan struct{})
			for _, pool := range pools {
				for range perPool {
					go func() {
						c, err := pool.Conn(ctx)
						if err == nil {
							select {
							case <-release:
							case <-ctx.Done():
							}
							err = c.Close()
						}
						finished <- err
					}()
				}
			}
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			wantWaitW := int64(perPool - tc.wantWrite)
			wantWaitR := int64(perPool - tc.wantRead)
			wantWaitA := int64(perPool - tc.wantAtom)
			for {
				n := count()
				if n > tc.maxOpen {
					t.Fatalf("PostgreSQL saw %d connections from one process, budget is %d", n, tc.maxOpen)
				}
				w, r, a := s.db.Stats(), s.rdb.Stats(), s.free.Stats()
				if n == tc.maxOpen && w.WaitCount >= wantWaitW && r.WaitCount >= wantWaitR && a.WaitCount >= wantWaitA {
					t.Logf("PostgreSQL saw exactly %d connections while all three pools had waiters", n)
					break
				}
				select {
				case <-tick.C:
				case <-ctx.Done():
					t.Fatalf("did not saturate the pools: connections=%d, writer=%+v, reader=%+v, atomic=%+v", n, w, r, a)
				}
			}
			close(release)
			for range cap(finished) {
				if err := <-finished; err != nil {
					t.Fatal(err)
				}
			}
			for n := count(); n != tc.maxIdle; n = count() {
				select {
				case <-tick.C:
				case <-ctx.Done():
					t.Fatalf("PostgreSQL retained %d idle connections, want %d", n, tc.maxIdle)
				}
			}
		})
	}
}

func TestSessionLimitsRefreshDoesNotReenterWriterPool(t *testing.T) {
	requirePostgres(t)
	s, _, _ := refreshFixture(t, time.Hour, time.Hour)
	seed := SessionLimits{Absolute: 86400, Idle: 28800}
	if err := s.LoadSessionLimits(seed); err != nil {
		t.Fatal(err)
	}
	// The migration has finished. One connection now forces each transaction to use
	// only its own connection for the stale-cache read.
	s.db.SetMaxOpenConns(1)
	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"refresh", func() error {
			_, err := s.RotateRefreshToken("rt1", "client", "rt2", refreshAccess("at1"))
			return err
		}},
		{"keyring", func() error {
			return s.DefaultOrg().keyringTx(KeyringSession{}, nil, nil, nil)
		}},
	} {
		t.Run(step.name, func(t *testing.T) {
			want := SessionLimits{Absolute: 7200, Idle: 900}
			if _, err := s.db.Exec(`INSERT INTO system_settings (key,value,updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, sessionLimitsKey, `{"absolute":7200,"idle":900}`); err != nil {
				t.Fatal(err)
			}
			s.limits.Store(&seed)
			s.limitsAt.Store(time.Now().Add(-2 * sessionLimitsRefresh).UnixNano())
			done := make(chan error, 1)
			go func() { done <- step.run() }()
			select {
			case err := <-done:
				if step.name == "refresh" && err != nil || step.name == "keyring" && err != ErrKeyringDenied {
					t.Fatalf("unexpected result: %v", err)
				}
				if got := *s.limits.Load(); got != want {
					t.Fatalf("session limits were not refreshed: got %v, want %v", got, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("session limits refresh waited on its own writer pool")
			}
		})
		if t.Failed() {
			return
		}
	}
}

func TestPostgresConnectionRetirement(t *testing.T) {
	requirePostgres(t)
	connector, err := pgdialect.NewUnlockedConnector(testDatabaseURL())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		limits config.PostgresPool
		closed func(sql.DBStats) int64
	}{
		{"lifetime", config.PostgresPool{Open: 1, Idle: 1, Lifetime: 20 * time.Millisecond}, func(s sql.DBStats) int64 { return s.MaxLifetimeClosed }},
		{"idle time", config.PostgresPool{Open: 1, Idle: 1, IdleTime: 20 * time.Millisecond}, func(s sql.DBStats) int64 { return s.MaxIdleTimeClosed }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := openPool(connector, tc.limits)
			defer pool.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			if err := pool.PingContext(ctx); err != nil {
				t.Fatal(err)
			}
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for tc.closed(pool.Stats()) == 0 {
				select {
				case <-tick.C:
				case <-ctx.Done():
					t.Fatalf("connection was not retired by %s: %+v", tc.name, pool.Stats())
				}
			}
		})
	}
}
