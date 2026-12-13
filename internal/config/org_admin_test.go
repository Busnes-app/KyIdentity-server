package config

import "testing"

func TestOrgAdminAdmissionGate(t *testing.T) {
	for _, tc := range []struct {
		name, value, tenancy string
		hosted, want, fail   bool
	}{
		{"default", "", "multi", true, false, false},
		{"hosted refuses I1", "true", "multi", true, false, true},
		{"single refuses", "true", "single", false, false, true},
		{"test multi", "true", "multi", false, true, false},
		{"invalid", "perhaps", "multi", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KYIDENTITY_ORG_ADMIN_ADMISSION", tc.value)
			got, err := loadOrgAdminAdmission(tc.tenancy, tc.hosted)
			if got != tc.want || (err != nil) != tc.fail {
				t.Fatalf("enabled=%v error=%v", got, err)
			}
		})
	}
}
