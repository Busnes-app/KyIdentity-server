package config

import (
	"strings"
	"testing"
)

// The proof-of-work check is on out of the box at the low base; operators may tune or turn it off.
func TestLoadPoW(t *testing.T) {
	t.Setenv("KYIDENTITY_DATA_DIR", t.TempDir())
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PoWEnabled || cfg.PoWBase != DefaultPoWBase || cfg.PoWCeiling != DefaultPoWCeiling || cfg.PoWBusy != DefaultPoWBusy {
		t.Fatalf("defaults: %v %d %d", cfg.PoWEnabled, cfg.PoWBase, cfg.PoWCeiling)
	}
	t.Setenv("KYIDENTITY_POW", "off")
	t.Setenv("KYIDENTITY_POW_BASE", "5000")
	t.Setenv("KYIDENTITY_POW_CEILING", "80000")
	if cfg, err = Load(); err != nil || cfg.PoWEnabled || cfg.PoWBase != 5000 || cfg.PoWCeiling != 80000 {
		t.Fatalf("tuned: %+v %v", cfg, err)
	}
	for _, bad := range [][4]string{{"no", "", ""}, {"on", "0", ""}, {"on", "x", ""}, {"on", "90000", "80000"}, {"on", "", "999999999"}, {"on", "25000", "", "100"}} {
		t.Setenv("KYIDENTITY_POW", bad[0])
		t.Setenv("KYIDENTITY_POW_BASE", bad[1])
		t.Setenv("KYIDENTITY_POW_CEILING", bad[2])
		t.Setenv("KYIDENTITY_POW_BUSY", bad[3])
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "KYIDENTITY_POW") {
			t.Errorf("%v: err = %v, want a startup failure naming the variable", bad, err)
		}
	}
}

// The spray threshold defaults to DefaultPoWSpray and is bounded.
func TestLoadPoWSpray(t *testing.T) {
	t.Setenv("KYIDENTITY_DATA_DIR", t.TempDir())
	if cfg, err := Load(); err != nil || cfg.PoWSpray != DefaultPoWSpray {
		t.Fatalf("default: %v %v", cfg, err)
	}
	t.Setenv("KYIDENTITY_POW_SPRAY", "75")
	if cfg, err := Load(); err != nil || cfg.PoWSpray != 75 {
		t.Fatalf("tuned: %v", err)
	}
	for _, bad := range []string{"0", "4", "100001", "x"} {
		t.Setenv("KYIDENTITY_POW_SPRAY", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "KYIDENTITY_POW_SPRAY") {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
}
