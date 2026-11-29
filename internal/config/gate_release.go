//go:build !kye2e && !kyhosted

package config

// multiTenantBuild is false in every shipped binary: KYIDENTITY_TENANCY=multi is refused.
// Only the cross-app test harness (gate_kye2e.go) and the private hosted build
// (gate_hosted.go) build with other values.
const multiTenantBuild = false

// HostedBuild is false outside the private hosted build.
const HostedBuild = false
