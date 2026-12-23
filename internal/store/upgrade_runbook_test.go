package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// auditActionsEndingNoAccess are the audit actions, and the event and other names that look
// like one, whose change neither turns an app or an organisation off nor takes a logout's
// reason away (dropLogoutReasonSQL). A trailing * stands for the rest of the name.
const auditActionsEndingNoAccess = `
access.*
account.activation_delivery account.activation_resent account.end_failed account.end_refused account.erase_notice
account.org_exported account.termination_grant_delivery account.termination_grant_issued account.termination_grant_requested
admin.account_link_delivery admin.account_link_issued admin.ad_agent_token_issued admin.alert_acknowledged admin.alerts_configured
admin.app_assignment_added admin.app_authentication_changed admin.app_claims_changed admin.app_linked admin.app_requestable_changed
admin.app_unlinked admin.application_* admin.attestation_configured admin.audit_* admin.backup_* admin.branding_*
admin.client_launcher_updated admin.client_regions_changed admin.group_created admin.group_suite_updated
admin.group_updated admin.hr_configured admin.icon_uploaded admin.logout_retry admin.mail_configured admin.mail_tested
admin.mfa_enrollment_policy_changed admin.mfa_enrollment_policy_previewed admin.oauth_client_created admin.password
admin.provisioning_resumed admin.provisioning_retried admin.proxy_app_* admin.rate_limit_networks_configured admin.reconcile_*
admin.recovery_evidence_exported admin.recovery_release_exported admin.replica_config_accepted admin.scim_connector_created admin.scim_connector_updated
admin.scim_token_* admin.step_up_required admin.suite_* admin.sync_* admin.system_* admin.user_apps_assigned admin.user_created
admin.user_mailbox_address_changed admin.user_mfa_reset_requested admin.workstation_app_created
app.assignment_expiry_failed app.client_id
auth.account_activated auth.legacy_code_sent auth.legacy_upgraded auth.login auth.login_success auth.mfa_* auth.password_reset_delivery
auth.password_reset_requested auth.recovery_requested auth.step_up auth.step_up_challenge
custom_domain.* device.* device_grant.approved device_grant.code_rejected device_grant.denied device_grant.issued
device_grant.redeemed directory.* forward.*
group. group.deleted group.membership_expiry_failed group.updated hr. hr.mailbox.reserve installer.*
keyring. keyring.app_key_provisioned keyring.initialized keyring.transfer_*
mfa.* oauth.* onboarding.* org.*
platform. platform.activation_link_captured platform.email_checked platform.events_secret_set platform.holder_apps_assigned
platform.holder_apps_backfilled platform.invite_delivery platform.member_invite_resent platform.members_listed platform.notice_delivery
platform.org_blocks_grant_issued platform.org_created platform.org_read platform.orgs_listed platform.refused platform.replayed
platform.resumed platform.token_*
recovery.* reserved_name.* scim.group_created scim.user_created staff.* suite.* system.*
user. user.created user.deleted user.erased user.mfa_reset user.updated`

// The upgrade runbook has the operator search the audit log for everything that turned an app
// or an organisation off, or ended somebody's access. A new action must be named there or above.
func TestUpgradeRunbookNamesEveryActionThatEndsAccess(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("../../docs/RUNBOOKS.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n## Upgrading to schema version 62")
	section, _, _ = strings.Cut(section, "\n## ")
	names := regexp.MustCompile(`^(access|account|admin|app|auth|custom_domain|device|device_grant|directory|forward|group|hr|installer|keyring|mfa|oauth|onboarding|org|platform|recovery|reserved_name|scim|staff|suite|system|user)\.[a-z_.]*$`)
	harmless := strings.Fields(auditActionsEndingNoAccess)
	matches := func(pattern, name string) bool {
		prefix, any := strings.CutSuffix(pattern, "*")
		return pattern == name || any && strings.HasPrefix(name, prefix)
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile("`([a-z_]+\\.[a-z_]+\\*?)`").FindAllStringSubmatch(section, -1) {
		named[m[1]] = false
	}
	used, found := map[string]bool{}, 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				name, err := strconv.Unquote(lit.Value)
				if err != nil || !names.MatchString(name) {
					return true
				}
				found++
				known := false
				for pattern := range named {
					if matches(pattern, name) {
						named[pattern], known = true, true
					}
				}
				for _, pattern := range harmless {
					if matches(pattern, name) {
						used[pattern], known = true, true
					}
				}
				if !known {
					t.Errorf("%s: %q: does it end access? Name it in docs/RUNBOOKS.md (Upgrading to schema version 62) or in auditActionsEndingNoAccess", path, name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found < 200 {
		t.Fatalf("found only %d names", found)
	}
	for _, pattern := range harmless {
		if !used[pattern] {
			t.Errorf("auditActionsEndingNoAccess: nothing is called %q", pattern)
		}
	}
	// These are put together from a prefix and an event, a state or a change.
	for name, source := range map[string]string{"platform.suspended": "org.suspended", "platform.deletion_scheduled": "org.deletion_scheduled",
		"platform.hosted_expired": "org.hosted_expired", "platform.member_*": "platform.member_", "keyring.wrapper_revoked": "keyring."} {
		if _, ok := named[name]; !ok {
			t.Errorf("the runbook does not name %s (%s)", name, source)
		}
		named[name] = true
	}
	for name, exists := range named {
		if !exists {
			t.Errorf("the runbook names %s, which no code writes", name)
		}
	}
}
