package config

import (
	"strings"
	"testing"
)

func TestTerminationGrantsEnabledGate(t *testing.T) {
	for _, tc := range []struct {
		name, val, tenancy, listen, portal string
		wantOn                             bool
		wantErr                            string
	}{
		{"unset defaults off", "", "multi", "127.0.0.1:5868", "portal", false, ""},
		{"false stays off", "false", "single", "", "", false, ""},
		{"invalid boolean refused", "yes", "multi", "127.0.0.1:5868", "portal", false, "KYIDENTITY_TERMINATION_GRANTS_ENABLED"},
		{"single tenant refused", "true", "single", "127.0.0.1:5868", "portal", false, "requires multi-tenant mode"},
		{"missing platform listen refused", "true", "multi", "", "portal", false, "KYIDENTITY_PLATFORM_LISTEN"},
		{"missing portal client refused", "true", "multi", "127.0.0.1:5868", "", false, "KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID"},
		{"multi with listen and portal accepted", "true", "multi", "127.0.0.1:5868", "portal", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KYIDENTITY_TERMINATION_GRANTS_ENABLED", tc.val)
			got, err := loadTerminationGrantsEnabled(tc.tenancy, tc.listen, tc.portal)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got (%v, %v), want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.wantOn {
				t.Fatalf("got (%v, %v), want (%v, nil)", got, err, tc.wantOn)
			}
		})
	}
}
