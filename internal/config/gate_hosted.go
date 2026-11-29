//go:build kyhosted && !kye2e

package config

// The private hosted build (ky-kubernetes docs/HOSTED-BUILD.md). It runs only
// KYIDENTITY_TENANCY=multi, and only as one of hostedIssuerHosts. No public image carries it:
// scripts/check-release-image.sh refuses one that does. With kye2e as well, nothing compiles.
const multiTenantBuild = true

const HostedBuild = true
