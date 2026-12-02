package config

import (
	"strings"
	"testing"
	"time"
)

// The legacy window: upgrade by default, 90 days from the first keying, a deadline only
// 30 to 180 days out, and nothing else accepted.
func TestLegacyPasswordSettings(t *testing.T) {
	t.Setenv("KYIDENTITY_DATA_DIR", t.TempDir())
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	want := "upgrade"
	if HostedBuild {
		want = "reset" // a hosted build has no window (design §4.1)
	}
	if cfg.LegacyPasswords != want {
		t.Fatalf("default mode %q", cfg.LegacyPasswords)
	}
	if until, err := cfg.LegacyWindow(since); err != nil || (want == "upgrade" && !until.Equal(since.Add(90*24*time.Hour))) || (want == "reset" && !until.IsZero()) {
		t.Fatalf("default window: %v %v", until, err)
	}
	if HostedBuild {
		t.Setenv("KYIDENTITY_LEGACY_PASSWORDS", "upgrade")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "hosted build") {
			t.Fatalf("hosted build accepted upgrade: %v", err)
		}
		return
	}
	for _, c := range []struct {
		until string
		ok    bool
	}{{"2026-12-31", true}, {"2027-05-30", true}, {"2026-12-30", false}, {"2027-05-31", false}} {
		cfg.LegacyPasswordUntil = c.until
		if _, err := cfg.LegacyWindow(since); (err == nil) != c.ok {
			t.Errorf("until %s: err %v, want ok=%v", c.until, err, c.ok)
		}
	}
	t.Setenv("KYIDENTITY_LEGACY_PASSWORDS", "reset")
	if cfg, err := Load(); err != nil || cfg.LegacyPasswords != "reset" {
		t.Fatalf("reset: %v %v", cfg, err)
	} else if until, _ := cfg.LegacyWindow(since); !until.IsZero() {
		t.Fatal("reset mode opened a window")
	}
	for _, bad := range [][2]string{{"maybe", ""}, {"reset", "2027-01-15"}, {"upgrade", "15/01/2027"}} {
		t.Setenv("KYIDENTITY_LEGACY_PASSWORDS", bad[0])
		t.Setenv("KYIDENTITY_LEGACY_PASSWORD_UNTIL", bad[1])
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "KYIDENTITY_LEGACY_PASSWORD") {
			t.Errorf("%v: err = %v", bad, err)
		}
	}
}
