package config

import (
	"strings"
	"testing"
)

func TestDocumentVersions(t *testing.T) {
	for _, c := range []struct {
		tenancy, eula, privacy, wantErr string
	}{
		{"multi", "2026-12-20", " 2026-12-21 ", ""},
		{"multi", "2026-12-20", "", "must both be a date"},
		{"multi", "", "2026-12-20", "must both be a date"},
		{"multi", "2026-02-30", "2026-12-20", "must both be a date"},
		{"multi", "2026-12-20", "20 December 2026", "must both be a date"},
		{"single", "2026-12-20", "2026-12-20", "multi-tenant mode only"},
		{"single", "", "2026-12-20", "multi-tenant mode only"},
	} {
		t.Setenv(EULAVersionEnv, c.eula)
		t.Setenv(PrivacyVersionEnv, c.privacy)
		eula, privacy, err := loadDocumentVersions(c.tenancy)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%+v: err %v", c, err)
			}
			continue
		}
		if err != nil || eula != "2026-12-20" || privacy != "2026-12-21" {
			t.Errorf("%+v: %q, %q, %v", c, eula, privacy, err)
		}
	}
	t.Setenv(EULAVersionEnv, "")
	t.Setenv(PrivacyVersionEnv, "")
	if eula, privacy, err := loadDocumentVersions("single"); eula != "" || privacy != "" || (err != nil) != HostedBuild {
		t.Errorf("unset: %q, %q, %v", eula, privacy, err)
	}
}
