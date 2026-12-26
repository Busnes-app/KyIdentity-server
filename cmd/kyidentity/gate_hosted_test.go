//go:build kyhosted

package main

import (
	"strings"
	"testing"
)

// A hosted build runs the server and the subcommands that load the multi-tenant
// configuration; every other subcommand would open a single-tenant install.
func TestHostedCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"backfill-holder-apps"}, {"platform-token"}, {"purge-key"}, {"bootstrap-admin"}, {"accept-replica-config", "x"}, {"healthcheck"}} {
		if err := checkHostedCommand(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, cmd := range []string{"apply-setup", "migrate-to-postgres", "restore", "disable-user",
		"proxy-app", "resync-system", "backup-drill", "export-capsule", "deposit", "unknown", ""} {
		if err := checkHostedCommand([]string{cmd}); err == nil || !strings.Contains(err.Error(), "this is a hosted build") {
			t.Errorf("%q: err = %v, want the hosted refusal", cmd, err)
		}
	}
}
