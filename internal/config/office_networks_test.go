package config

import (
	"strings"
	"testing"
)

// The office-networks switch is on/off, defaults off and exists only in multi-tenant mode;
// the edge list is stored in netallow's canonical form.
func TestLoadOfficeNetworks(t *testing.T) {
	for _, tc := range []struct {
		value, edge, tenancy string
		on                   bool
		want                 string
		err                  string
	}{
		{tenancy: "multi"},
		{value: "off", tenancy: "multi"},
		{value: "ON", tenancy: "multi", on: true},
		{value: "true", tenancy: "multi", on: true},
		{value: "on", edge: " 198.51.100.7/32, 2001:db8:5::/64 ", tenancy: "multi", on: true, want: "198.51.100.7/32,2001:db8:5::/64"},
		{value: "yes", tenancy: "multi", err: "is not on or off"},
		{value: "on", tenancy: "single", err: "multi-tenant mode only"},
		{edge: "198.51.100.7/32", tenancy: "single", err: "multi-tenant mode only"},
		{value: "on", edge: "0.0.0.0/0", tenancy: "multi", err: "KYIDENTITY_OFFICE_EDGE_CIDRS"},
		{tenancy: "single"},
	} {
		t.Setenv("KYIDENTITY_ORG_OFFICE_NETWORKS", tc.value)
		t.Setenv("KYIDENTITY_OFFICE_EDGE_CIDRS", tc.edge)
		on, edge, err := loadOfficeNetworks(tc.tenancy)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%+v: err = %v, want %q", tc, err, tc.err)
			}
			continue
		}
		if err != nil || on != tc.on || edge != tc.want {
			t.Errorf("%+v: got %v %q %v", tc, on, edge, err)
		}
	}
}
