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
	for _, v := range []string{"", "4", "6"} {
		t.Setenv(pgMaxOpen, v)
		if _, err := loadPostgresPools("postgres://localhost/kyidentity"); err == nil || !strings.Contains(err.Error(), pgAtomicOpen) {
			t.Fatalf("total %q: want rejection naming %s, got %v", v, pgAtomicOpen, err)
		}
	}
}
