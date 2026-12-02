package config

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPostgresPoolSettings(t *testing.T) {
	t.Setenv("KYIDENTITY_DATA_DIR", t.TempDir())
	t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
	t.Setenv("KYIDENTITY_DATABASE_URL", "postgres://localhost/kyidentity")
	for _, name := range []string{pgMaxOpen, pgMaxIdle, pgMaxLifetime, pgMaxIdleTime, pgWrite, pgAtomic, pgActive, pgQueued, pgWait} {
		t.Setenv(name, "")
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	w, r, a := cfg.PostgresPools.Pools()
	legacy := PostgresPool{Open: runtime.NumCPU() + 4, Idle: 4, Lifetime: 5 * time.Minute}
	if cfg.PostgresPools.MaxOpen != 0 || w != legacy || r != legacy || a != (PostgresPool{Open: 8, Idle: 4, Lifetime: 5 * time.Minute}) {
		t.Fatalf("unset settings changed the default pools: %v %v %v", w, r, a)
	}

	t.Setenv(pgAtomic, "2")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), pgMaxOpen) {
		t.Fatalf("an override without an open budget: %v", err)
	}
	t.Setenv(pgAtomic, "")
	t.Setenv(pgMaxOpen, "5")
	for _, bad := range []struct{ name, value, want string }{
		{pgMaxOpen, "3", pgMaxOpen},
		{pgMaxOpen, "0", pgMaxOpen},
		{pgMaxOpen, "five", pgMaxOpen},
		{pgMaxIdle, "-1", pgMaxIdle},
		{pgMaxIdle, "6", pgMaxIdle},
		{pgMaxLifetime, "-1s", pgMaxLifetime},
		{pgMaxLifetime, "100", pgMaxLifetime},
		{pgMaxIdleTime, "-1s", pgMaxIdleTime},
		{pgMaxIdleTime, "forever", pgMaxIdleTime},
		{pgWrite, "1", pgWrite},
		{pgWrite, "5", pgMaxOpen},
		{pgAtomic, "0", pgAtomic},
		{pgAtomic, "4", pgMaxOpen},
		{pgActive, "0", pgActive},
		{pgQueued, "-1", pgQueued},
		{pgWait, "0", pgWait},
		{pgWait, "2s", pgWait},
		{"KYIDENTITY_DATABASE_URL", "", "pool settings require KYIDENTITY_DATABASE_URL"},
	} {
		t.Run(bad.name+"="+bad.value, func(t *testing.T) {
			t.Setenv(bad.name, bad.value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), bad.want) {
				t.Fatalf("startup error = %v, want %s", err, bad.want)
			}
		})
	}
	t.Setenv(pgMaxIdle, "0")
	t.Setenv(pgMaxLifetime, "0")
	t.Setenv(pgMaxIdleTime, "30s")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	w, r, a = cfg.PostgresPools.Pools()
	if cfg.PostgresPools.MaxOpen != 5 || w.Open != 2 || r.Open != 2 || a.Open != 1 {
		t.Fatalf("five connections split as %v %v %v", w, r, a)
	}
	for _, p := range []PostgresPool{w, r, a} {
		if p.Idle != 0 || p.Lifetime != 0 || p.IdleTime != 30*time.Second {
			t.Fatalf("pool settings = %v", p)
		}
	}

	check := func(wantWrite, wantRead, wantAtomic, wantActive, wantQueued int, wantWait time.Duration) {
		t.Helper()
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		w, r, a := cfg.PostgresPools.Pools()
		if w.Open != wantWrite || r.Open != wantRead || a.Open != wantAtomic {
			t.Fatalf("configured split: %d/%d/%d, want %d/%d/%d", w.Open, r.Open, a.Open, wantWrite, wantRead, wantAtomic)
		}
		x, q, d := cfg.PostgresPools.AdmissionLimits()
		if x != wantActive || q != wantQueued || d != wantWait {
			t.Fatalf("admission %d active, %d queued, %v wait; want %d, %d, %v", x, q, d, wantActive, wantQueued, wantWait)
		}
	}
	t.Setenv(pgMaxOpen, "7")
	check(3, 2, 2, 10, 7, 500*time.Millisecond)
	t.Setenv(pgWrite, "4")
	t.Setenv(pgAtomic, "2")
	t.Setenv(pgActive, "8")
	t.Setenv(pgQueued, "3")
	t.Setenv(pgWait, "100ms")
	check(4, 1, 2, 8, 3, 100*time.Millisecond)
}

func TestPostgresPoolSplitRespectsBothTotals(t *testing.T) {
	for open := 4; open <= 64; open++ {
		for idle := 0; idle <= open; idle++ {
			w, r, a := (PostgresPoolConfig{MaxOpen: open, maxIdle: &idle}).Pools()
			if w.Open < 2 || r.Open < 1 || a.Open < 1 || w.Open+r.Open+a.Open != open ||
				w.Idle > w.Open || r.Idle > r.Open || a.Idle > a.Open || w.Idle+r.Idle+a.Idle != idle {
				t.Fatalf("budget %d open/%d idle split as %v %v %v", open, idle, w, r, a)
			}
		}
	}
}
