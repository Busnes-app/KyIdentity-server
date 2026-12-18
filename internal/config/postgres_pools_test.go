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
	for _, name := range []string{pgMaxOpen, pgAtomicOpen, pgMaxIdle, pgMaxLifetime, pgMaxIdleTime} {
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

	t.Setenv(pgMaxOpen, "4")
	for _, bad := range []struct{ name, value, want string }{
		{pgMaxOpen, "3", pgMaxOpen},
		{pgMaxOpen, "0", pgMaxOpen},
		{pgMaxOpen, "four", pgMaxOpen},
		{pgAtomicOpen, "1", pgAtomicOpen},
		{pgAtomicOpen, "3", pgAtomicOpen},
		{pgReadOpen, "2", pgReadOpen},
		{pgMaxIdle, "-1", pgMaxIdle},
		{pgMaxIdle, "5", pgMaxIdle},
		{pgMaxLifetime, "-1s", pgMaxLifetime},
		{pgMaxLifetime, "100", pgMaxLifetime},
		{pgMaxIdleTime, "-1s", pgMaxIdleTime},
		{pgMaxIdleTime, "forever", pgMaxIdleTime},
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
	if cfg.PostgresPools.MaxOpen != 4 || w.Open != 1 || r.Open != 1 || a.Open != 2 {
		t.Fatalf("four connections split as %v %v %v, want write=1 read=1 atomic=2", w, r, a)
	}
	for _, p := range []PostgresPool{w, r, a} {
		if p.Idle != 0 || p.Lifetime != 0 || p.IdleTime != 30*time.Second {
			t.Fatalf("pool settings = %v", p)
		}
	}

	// Explicit AtomicOpen=2 and ReadOpen=1 are accepted at MaxOpen=4.
	t.Setenv(pgAtomicOpen, "2")
	t.Setenv(pgReadOpen, "1")
	t.Setenv(pgMaxIdle, "")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("MaxOpen=4 with AtomicOpen=2 ReadOpen=1: %v", err)
	}
	w, r, a = cfg.PostgresPools.Pools()
	if w.Open != 1 || r.Open != 1 || a.Open != 2 || w.Idle != 1 || r.Idle != 1 || a.Idle != 2 {
		t.Fatalf("explicit MaxOpen=4 split = %+v %+v %+v", w, r, a)
	}

	// MaxOpen=5 keeps write=2, read=1, atomic=2.
	t.Setenv(pgMaxOpen, "5")
	t.Setenv(pgAtomicOpen, "")
	t.Setenv(pgReadOpen, "")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	w, r, a = cfg.PostgresPools.Pools()
	if cfg.PostgresPools.MaxOpen != 5 || w.Open != 2 || r.Open != 1 || a.Open != 2 {
		t.Fatalf("five connections split as %v %v %v", w, r, a)
	}
}

func TestPostgresPoolSplitRespectsBothTotals(t *testing.T) {
	for open := 4; open <= 64; open++ {
		minWrite := 2
		if open == 4 {
			minWrite = 1
		}
		for idle := 0; idle <= open; idle++ {
			w, r, a := (PostgresPoolConfig{MaxOpen: open, maxIdle: &idle}).Pools()
			if w.Open < minWrite || r.Open < 1 || a.Open < 2 || w.Open+r.Open+a.Open != open ||
				w.Idle > w.Open || r.Idle > r.Open || a.Idle > a.Open || w.Idle+r.Idle+a.Idle != idle {
				t.Fatalf("budget %d open/%d idle split as %v %v %v", open, idle, w, r, a)
			}
		}
	}
}

func TestPostgresAtomicPoolOverrideRespectsConnectionBudget(t *testing.T) {
	t.Setenv(pgMaxIdle, "7")
	t.Setenv(pgMaxOpen, "9")
	t.Setenv(pgAtomicOpen, "4")
	c, err := loadPostgresPools("postgres://localhost/kyidentity")
	if err != nil {
		t.Fatal(err)
	}
	w, r, a := c.Pools()
	if w.Open != 3 || r.Open != 2 || a.Open != 4 || w.Idle+r.Idle+a.Idle != 7 {
		t.Fatalf("open/idle split: write %+v, read %+v, atomic %+v", w, r, a)
	}
	for _, v := range []string{"", "5", "6"} {
		t.Setenv(pgMaxOpen, v)
		if _, err := loadPostgresPools("postgres://localhost/kyidentity"); err == nil || !strings.Contains(err.Error(), pgAtomicOpen) {
			t.Fatalf("total %q: want rejection naming %s, got %v", v, pgAtomicOpen, err)
		}
	}
	// Explicit AtomicOpen=1 is refused (both at MaxOpen=4 and larger budgets) so PoW
	// always leaves at least one atomic slot free.
	for _, total := range []string{"4", "12"} {
		t.Setenv(pgMaxOpen, total)
		t.Setenv(pgAtomicOpen, "1")
		if _, err := loadPostgresPools("postgres://localhost/kyidentity"); err == nil || !strings.Contains(err.Error(), pgAtomicOpen) || !strings.Contains(err.Error(), "2") {
			t.Fatalf("maxOpen=%s atomicOpen=1: want rejection requiring at least 2, got %v", total, err)
		}
	}
}

func TestPostgresReadPoolOverrideAndProportionalIdle(t *testing.T) {
	t.Setenv("KYIDENTITY_DATA_DIR", t.TempDir())
	t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
	t.Setenv("KYIDENTITY_DATABASE_URL", "postgres://localhost/kyidentity")
	for _, name := range []string{pgMaxOpen, pgAtomicOpen, pgReadOpen, pgMaxIdle, pgMaxLifetime, pgMaxIdleTime, envMaxInflight} {
		t.Setenv(name, "")
	}

	// Explicit MaxOpen without MaxIdle retains all budgeted open connections warm.
	t.Setenv(pgMaxOpen, "20")
	t.Setenv(pgAtomicOpen, "6")
	t.Setenv(pgReadOpen, "10")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	w, r, a := cfg.PostgresPools.Pools()
	if w.Open != 4 || r.Open != 10 || a.Open != 6 {
		t.Fatalf("open split = write %d read %d atomic %d, want 4/10/6", w.Open, r.Open, a.Open)
	}
	if w.Idle != 4 || r.Idle != 10 || a.Idle != 6 {
		t.Fatalf("default idle should keep all open conns warm: got %d/%d/%d", w.Idle, r.Idle, a.Idle)
	}
	if cfg.MaxInflightRequests != 80 {
		t.Fatalf("default MaxInflightRequests = %d, want 80", cfg.MaxInflightRequests)
	}

	// Proportional idle split gives atomic/read their fair share instead of starving to 1.
	t.Setenv(pgMaxOpen, "10")
	t.Setenv(pgAtomicOpen, "5")
	t.Setenv(pgReadOpen, "3")
	t.Setenv(pgMaxIdle, "8")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	w, r, a = cfg.PostgresPools.Pools()
	if w.Open != 2 || r.Open != 3 || a.Open != 5 {
		t.Fatalf("open split = %d/%d/%d, want 2/3/5", w.Open, r.Open, a.Open)
	}
	if w.Idle != 2 || r.Idle != 2 || a.Idle != 4 || w.Idle+r.Idle+a.Idle != 8 {
		t.Fatalf("proportional idle = %d/%d/%d, want 2/2/4", w.Idle, r.Idle, a.Idle)
	}
	if cfg.MaxInflightRequests != 48 {
		t.Fatalf("default MaxInflightRequests for MaxOpen=10 = %d, want 48", cfg.MaxInflightRequests)
	}

	// Exhaustive invariant check across asymmetric ReadOpen/AtomicOpen and all idle caps.
	for open := 5; open <= 24; open += 2 {
		for ao := 2; ao <= open-3; ao++ {
			for ro := 1; ro <= open-2-ao; ro++ {
				for idle := 0; idle <= open; idle++ {
					w, r, a := (PostgresPoolConfig{MaxOpen: open, AtomicOpen: ao, ReadOpen: ro, maxIdle: &idle}).Pools()
					if w.Open < 2 || r.Open != ro || a.Open != ao || w.Open+r.Open+a.Open != open ||
						w.Idle < 0 || r.Idle < 0 || a.Idle < 0 ||
						w.Idle > w.Open || r.Idle > r.Open || a.Idle > a.Open ||
						w.Idle+r.Idle+a.Idle != idle {
						t.Fatalf("open=%d ao=%d ro=%d idle=%d -> w=%+v r=%+v a=%+v", open, ao, ro, idle, w, r, a)
					}
				}
			}
		}
	}

	// Invalid ReadOpen values are rejected cleanly.
	t.Setenv(pgMaxOpen, "10")
	t.Setenv(pgAtomicOpen, "5")
	t.Setenv(pgMaxIdle, "")
	for _, bad := range []string{"0", "-1", "4", "ten"} {
		t.Setenv(pgReadOpen, bad)
		if _, err := loadPostgresPools("postgres://localhost/kyidentity"); err == nil || !strings.Contains(err.Error(), pgReadOpen) {
			t.Fatalf("readOpen=%q: want error naming %s, got %v", bad, pgReadOpen, err)
		}
	}
	t.Setenv(pgMaxOpen, "")
	t.Setenv(pgAtomicOpen, "")
	t.Setenv(pgReadOpen, "2")
	if _, err := loadPostgresPools("postgres://localhost/kyidentity"); err == nil || !strings.Contains(err.Error(), pgReadOpen) {
		t.Fatalf("readOpen without maxOpen: want error naming %s, got %v", pgReadOpen, err)
	}

	// Explicit KYIDENTITY_MAX_INFLIGHT_REQUESTS override and validation.
	t.Setenv(pgReadOpen, "")
	t.Setenv(envMaxInflight, "120")
	cfg, err = Load()
	if err != nil || cfg.MaxInflightRequests != 120 {
		t.Fatalf("explicit MaxInflightRequests = %d, err = %v", cfg.MaxInflightRequests, err)
	}
	for _, bad := range []string{"0", "-5", "many"} {
		t.Setenv(envMaxInflight, bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), envMaxInflight) {
			t.Fatalf("inflight=%q: want error naming %s, got %v", bad, envMaxInflight, err)
		}
	}
}
