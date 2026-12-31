package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sqlTableRef finds the tables a statement reads or writes.
var sqlTableRef = regexp.MustCompile(`(?i)\b(?:FROM|JOIN|INTO|UPDATE|TABLE|ON)\s+([a-z_]+)\b`)

// orgSQLUnit is one SQL text in the store: a string literal, or a chain of literals joined
// with +, the parts that are not literals standing in as "?".
type orgSQLUnit struct {
	decl, text string
	pos        token.Position
}

// orgSQLUnits returns every unit in the package's non-test files that names an org-owned
// table and not org_id, keyed by the declaration (function, method or package-level name)
// it is in.
func orgSQLUnits(t *testing.T) map[string][]orgSQLUnit {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	owned := map[string]bool{}
	for _, name := range orgOwnedTables {
		owned[name] = true
	}
	fset := token.NewFileSet()
	out := map[string][]orgSQLUnit{}
	scan := func(node ast.Node, name string) {
		ast.Inspect(node, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			text, ok := sqlText(e)
			if !ok {
				return true
			}
			if strings.Contains(text, "org_id") {
				return false
			}
			for _, m := range sqlTableRef.FindAllStringSubmatch(text, -1) {
				if owned[strings.ToLower(m[1])] {
					out[name] = append(out[name], orgSQLUnit{name, text, fset.Position(e.Pos())})
					break
				}
			}
			return false
		})
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, file, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				for _, spec := range g.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok && len(v.Names) > 0 {
						scan(spec, v.Names[0].Name)
					}
				}
				continue
			}
			scan(d, declName(d))
		}
	}
	return out
}

func declName(d ast.Decl) string {
	f := d.(*ast.FuncDecl)
	if f.Recv != nil && len(f.Recv.List) > 0 {
		recv := f.Recv.List[0].Type
		if s, ok := recv.(*ast.StarExpr); ok {
			recv = s.X
		}
		if id, ok := recv.(*ast.Ident); ok {
			return id.Name + "." + f.Name.Name
		}
	}
	return f.Name.Name
}

// sqlText joins the literal parts of a string expression; ok is false for anything that
// holds no string literal.
func sqlText(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, lok := sqlText(e.X)
		r, rok := sqlText(e.Y)
		if !lok && !rok {
			return "", false
		}
		if !lok {
			l = " ? "
		}
		if !rok {
			r = " ? "
		}
		return l + r, true
	case *ast.ParenExpr:
		return sqlText(e.X)
	}
	return "", false
}

// Every store SQL text that names an org-owned table also names org_id, or its declaration
// is listed here with the reason it may not. Crude by design (the tenancy design's
// "Isolation enforcement"): a listed declaration may hold a scoped and an unscoped text.
func TestOrgSQLNamesOrgID(t *testing.T) {
	t.Parallel()
	units := orgSQLUnits(t)
	for _, name := range slices.Sorted(maps.Keys(units)) {
		if _, ok := orgSQLAllowlist[name]; ok {
			continue
		}
		for _, u := range units[name] {
			t.Errorf("%s: %s names an org-owned table and not org_id: %.120q", u.pos, name, strings.Join(strings.Fields(u.text), " "))
		}
	}
	for name := range orgSQLAllowlist {
		if units[name] == nil {
			t.Errorf("orgSQLAllowlist[%q]: no unscoped SQL left there; remove the entry", name)
		}
	}
}

// orgSQLAllowlist: the declarations whose SQL may name an org-owned table without org_id.
// "pre-org" and "platform" entries stay; an entry naming a build plan step (2b, 2c, 2d,
// PR 3) goes when that step scopes it. The test fails on an entry with nothing left to allow.
var orgSQLAllowlist = map[string]string{
	"Store.dueReplaysSQL":                     "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"roleUpdatesSQL":                          "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.DropStaleRoleReplay":               "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.dropRoleReplayTx":                  "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"dueRoleReplaysSQL":                       "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.replayBatch":                       "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"announceGoneTx":                          "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"countReplaysTx":                          "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"eventTimeTx":                             "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"recordStatesTx":                          "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"userStatesTx":                            "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"migrateLogoutRepeats":                    "migration: adds columns to every org's logouts",
	"migrateLogoutRepeatsPostgres":            "migration: adds columns to every org's logouts",
	"migrateRemovalReplayPostgres":            "migration: dates the removals every org made before it",
	"recordEarlierRemovalsTx":                 "migration: dates the removals every org made before it",
	"lastAudit":                               "platform: the newest audit row of the whole install, any org, dates one database against another",
	"lastForeignHold":                         "platform: the restore fence's own rows, one per run of the operator command, whichever org holds them",
	"Store.CheckPutBack":                      "platform: the operator command that puts back accounts and organisations after a restore, over every org; its rows carry org_id",
	"putBack.addFromOld":                      "platform: the operator command that puts back accounts and organisations after a restore, over every org; its rows carry org_id",
	"putBack.addressTaken":                    "platform: the operator command that puts back accounts and organisations after a restore, over every org; its rows carry org_id",
	"putBackTx":                               "platform: whether people are marked as put back after a restore, by ID, for the provisioning worker over every org",
	"putBackOwnAccessViewSQL":                 "migration: the part of a view that joins on the account's ID",
	"migratePutBackHold":                      "migration: adds a column to users",
	"migratePutBackHoldPostgres":              "migration: adds a column to users",
	"Store.settleCarry":                       "platform: the operator command asks for the one audit row it wrote itself, by its new ID",
	"Store.ReleaseIfBusy":                     "platform: the dispatcher hands back the event it claimed, by ID and claim token",
	"Store.slowTurnSQL":                       "platform: how much a busy connector is sent at once, whoever the events are about",
	"Store.DeliverKeyringNotices":             "platform: one worker sends every org's notices; each names its own account by unique id",
	"Store.waitForBusyTx":                     "platform: the dispatcher asks about the event it claimed, by its ID",
	"busySinceTx":                             "platform: part of queueStateBatchTx",
	"keepBusySinceTx":                         "platform: part of queueStateBatchTx",
	"Store.DropRemoteNames":                   "platform: a connector's report spans every org it serves; asks only whether an entry's ID still has an account",
	"failingConnectorsTx":                     "platform: the state of a connector; its alert is raised per org by the caller",
	"queueDeliveriesTx":                       "platform: the limit on alert mails counts every org's, as they share one mail relay",
	"resetBehindSQL":                          "compares events of one connector and one account; an account has one org",
	"Store.AccountTokenUser":                  "pre-org registration: the hashed token identifies its own user; compare only that user's current primary",
	"appUsernameSQL":                          "the outer user is its caller's; it asks only whether an older account of any org has an ID that begins the same",
	"issueActivationTx":                       "keyed by the user its caller admitted in the owning org",
	"migrateAccountTokenRecipients":           "migration: installs row-local token expiry for every org, keyed by the triggering user's unique id",
	"migrateAccountTokenRecipientsPostgres":   "migration: installs row-local token expiry for every org, keyed by the triggering user's unique id",
	"migrateEmailVerificationInsertsPostgres": "migration: normalizes only the triggering NEW row on insert in any org",
	"migrateEmailVerificationSource":          "migration: adds the provenance column for every org; its trigger updates only the triggering org and row",
	"backfillEmailVerificationSource":         "migration: labels existing timestamps across all orgs without creating proof",
	"retireFoldedRecipients":                  "migration: under the install-wide migration lease, expires old emailed links and removes mismatched allocation proof across every org; never grants proof",
	"migrateEmailVerificationSourcePostgres":  "migration: installs a BEFORE trigger for every org; it changes only the triggering NEW row",
	"migrateSuiteEmailVerificationPostgres":   "migration: installs a BEFORE trigger for every org; it changes only the triggering NEW row",
	"migrateDeletedAccounts":                  "migration: installs an AFTER DELETE trigger for every org; it records only the triggering OLD row, with its org",
	"migrateDeletedAccountsPostgres":          "migration: installs an AFTER DELETE trigger for every org; it records only the triggering OLD row, with its org",
	"migrateKeyringNotices":                   "migration: installs an AFTER INSERT trigger for every org; keyringNoticeSQL binds the triggering row's org and user",
	"migrateKeyringNoticesPostgres":           "migration: installs an AFTER INSERT trigger for every org; keyringNoticeSQL binds the triggering row's org and user",

	"appSessionLinksTableSQL":        "migration: the kept app session links of every org, keyed by their user",
	"keepAppSessionLinkSQL":          "trigger: keeps only the deleted row's own link, in any org",
	"raiseFeedRevisionsTx":           "platform: a restore renumbers the custom-domain feed of every org at once",
	"logoutWaitsSQL":                 "one delivery's own account update, by its user's random ID",
	"logoutQueuedSQL":                "one login by its unique random sid, inside statements its caller scopes",
	"Store.OpaqueRecord":             "pre-org sign-in: the record of the account being proven, by its unique id",
	"scaleIndexesSQL":                "migration: adds scale index on opaque_records(user_id) across every org",
	"pgOnlineIndexes":                "migration: adds online scale index on opaque_records(user_id) across every org",
	"Store.CredentialVersion":        "pre-org registration: the version of the account a link or session already names, by its unique id",
	"migrateExportReminder":          "migration: adds the reminder column",
	"migrateExportReminderPostgres":  "migration: adds the reminder column",
	"migrateOpaque":                  "migration: adds users.credential_version for every org",
	"migrateOpaquePostgres":          "migration: adds users.credential_version for every org",
	"authorityTriggers":              "trigger body: names only the users the triggering row names, by unique id",
	"authorityTrigger.body":          "trigger body: raises only the users the triggering row names",
	"endProofsSQL":                   "trigger body: ends only the proofs of the users the triggering row names",
	"Store.KeyLegacyPasswords":       "platform startup: keys every org's legacy hashes once (OPAQUE 3b)",
	"Store.WipeLegacyVerifiers":      "platform startup: the legacy window closes for every org at once",
	"Store.CountLegacyVerifiers":     "platform: install-wide count of accounts not yet upgraded",
	"Store.HasOpaqueRecord":          "pre-org sign-in: whether the account being proven holds an OPAQUE credential, by its unique id",
	"Store.LegacyCredential":         "pre-org sign-in: the legacy salt of the account being proven, by its unique id",
	"migrateLegacyPasswordsPostgres": "migration: adds the legacy columns for every org",
	"Store.GuidedGrantUser":          "pre-org: the indexed grant identifies exactly its own pending holder",
	"Store.GuidedSetupLive":          "pre-org: the indexed setup credential identifies exactly its own pending holder",
	"Store.GuidedResumable":          "pre-org: sign-in reads one pending holder by its own user id, before any org is known",
	"Store.GuidedFactorProved":       "pre-org: sign-in reads one pending holder by its own user id, before any org is known",
	"Store.RecoveryTicketUser":       "pre-org reset: the indexed ticket identifies exactly its own holder",
	"Store.RecoveryPasskeyHolder":    "pre-org recovery: lookup by unique hosted address before the passkey assertion",
	"Store.RedeemRecoveryCode":       "pre-org recovery: lookup by unique hosted address; the code is bound to that holder",

	"Store.HostedPasskeyHolder": "pre-org signup: the live browser grant identifies its pending holder",
	"Store.HostedPasskeyUser":   "pre-org sign-in: lookup by unique hosted address before the passkey assertion",
	"Store.HostedPasskeyInUse":  "pre-org sign-in page: whether any account on the server signs in with a passkey alone, names none",

	"pairedAgainSQL":                                "pre-org registration: the spent code names its own user; the text also requires that user's organisation to be active",
	"Store.CreateWebAuthnCredential":                "pre-org: the caller's own passkey, flagged from the caller's own users row by id",
	"migrateMFAResetRequests":                       "migration: adds the table and columns, admin_since for every org's administrators",
	"migrateMFAResetRequestsPostgres":               "migration: adds the table and columns, admin_since for every org's administrators",
	"Store.copyAuditFacts":                          "platform: every start and housekeeping take erased people out of the audit rows of every live org, by the rows' unique ids",
	"Store.stampSuiteGroups":                        "platform: the install-wide suite group revision counter stamps every org's changed groups",
	"clearRevisionSQL":                              "platform: trigger marks clear a revision by the changed row's own keys, in any org",
	"markUser":                                      "platform: trigger mark keyed by the changed row's user",
	"markMembers":                                   "platform: trigger mark keyed by the changed row's group",
	"migrateSuiteGroupRevisions":                    "migration: adds the revision column",
	"migrateSuiteGroupRevisionsPostgres":            "migration: adds the revision column",
	"suiteRevisionColumnsSQL":                       "migration: revision indexes",
	"migrateCustomDomainFeed":                       "migration: adds the feed revision column",
	"migrateStorageFence":                           "migration: adds the shrink fence columns to org_storage for every org",
	"migrateStorageFencePostgres":                   "migration: adds the shrink fence columns to org_storage for every org",
	"migrateCustomDomainFeedPostgres":               "migration: adds the feed revision column",
	"customDomainFeedDDL":                           "migration: feed revision backfill and index",
	"domainDKIMRecordsDDL":                          "migration: clears version 1 mail reports and adds the rotation columns for every org",
	"refusedIndex":                                  "migration: the refused-delivery index over every org",
	"orgRequirementsSQL":                            "migration: org-bound policy scopes through enrollmentScopesSQL",
	"OrgStore.AcknowledgeAlert":                     "fragment: alertVisibleSQL binds the org (a.org_id=?)",
	"OrgStore.ListAlerts":                           "fragment: alertVisibleSQL binds the org (a.org_id=?)",
	"OrgStore.ConfigureHR":                          "keyed by a connector it first finds in the org",
	"OrgStore.DeleteSCIMConnector":                  "keyed by a connector it first finds in the org (requireOrgConnectorTx)",
	"PlatformStore.ClaimLogoutDelivery":             "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"PlatformStore.ClaimLogoutRepeat":               "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"PlatformStore.LogoutRepeatHolds":               "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"PlatformStore.FinishLogoutRepeat":              "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"logoutRepeatTrueSQL":                           "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"logoutClientBusySQL":                           "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"logoutLeasedIndex":                             "migration: index over every org",
	"PlatformStore.FinishLogoutDelivery":            "platform: the back-channel delivery worker, over every org; each delivery carries its org_id",
	"PlatformStore.DeleteLogoutDeliveriesOlderThan": "platform: retention over every org",
	"PlatformStore.giveUpOldLogouts":                "platform: retention over every org; each audit row goes to its delivery's org_id",
	"PlatformStore.RequeueFailedLogouts":            "platform: makes deliveries due again over every org",
	"accessRepairSQL":                               "platform: the periodic repair, over every org; it returns user IDs only",
	"settleLogoutReasonSQL":                         "keyed by the user, login or app its callers' own transactions end; it only replaces a reason",
	"enqueueLogoutFromTx":                           "keyed by the login being ended; the row it queues carries the user's org_id",
	"logoutReasonIndex":                             "migration: index over every org",
	"OrgStore.DecideAccessRequest":                  "the actor's own authority, read by the actor's ID; the request is found in the org first",
	"OrgStore.ExplainAccess":                        "keyed by a user it first finds in the org",
	"OrgStore.ListAccessRequests":                   "the actor's own authority, by the actor's ID; the rows are filtered by u.org_id",
	"expireMembershipTx":                            "platform: the expiry sweep over every org, one membership by group and user",
	"PlatformStore.RunDueExpiries":                  "platform: the expiry sweep over every org, each user ended in its own org",
	"provisioningDriftSQL":                          "platform: read-only discovery of user IDs needing repair, across all orgs",
	"provisioningRepairSQL":                         "platform: read-only discovery of resource IDs needing repair, across all orgs",
	"provisioningGainsSQL":                          "fragment: shared by platform repair discovery and the org/resource-scoped writer",
	"provisioningLossesSQL":                         "fragment: shared by platform repair discovery and the org/resource-scoped writer",
	"provisioningRecauseSQL":                        "fragment: shared by platform repair discovery and the org/resource-scoped writer",
	"provisioningGroupsSQL":                         "fragment: shared by platform repair discovery and the org/resource-scoped writer",
	"provisioningLostGroupsSQL":                     "fragment: shared by platform repair discovery and the org/resource-scoped writer",
	"Store.deleteUserAtOnceTx":                      "keyed by the user its caller found in the org; its provisioning rows are the worker's",
	"PlatformStore.EarlierDeletions":                "platform worker: one number for the start log, names nobody",
	"migrateUserDeletion":                           "migration: adds the deletion columns for every org",
	"migrateUserDeletionPostgres":                   "migration: adds the deletion columns for every org",
	"PlatformStore.EmailAvailable":                  "an email is unique across orgs (D5): availability is a question about every org",
	"mailboxUsersSQL":                               "an address is unique across orgs (D5): another org's account can have its mailbox",
	"PlatformStore.AddMember":                       "an email is unique across orgs (D5): the lookup finds it anywhere, so another org's is email_in_use",
	"Store.DeleteExpiredAccountTokens":              "platform: retention over every org; the holder_invite_expired event names each org",
	"PlatformStore.CheckPurge":                      "a listed person with an account in any org stops the erasure: the lookup is a question about every org",
	"PlatformStore.CountAdmins":                     "platform: the first-start bootstrap counts every org's administrators; only the default or staff org has any (D8)",
	"Store.ADGroupMembers":                          "platform: the AD connector (ad_connectors is platform) and its agent, over every org",
	"Store.ADPasswordBehind":                        "platform: the AD connector (ad_connectors is platform) and its agent, over every org",
	"Store.ADPasswordStatuses":                      "platform: the AD connector (ad_connectors is platform) and its agent, over every org",
	"Store.AccessEndsAt":                            "principal: the user a code, refresh family or device sign-on names, at token issuance",
	"Store.ApplyInstallerSetup":                     "installer: single-tenant only, its objects are in the default org",
	"Store.AuthenticateSCIMToken":                   "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.ClaimDueSyncEvents":                      "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ClaimHR":                                 "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"consumeStepUpTokenTx":                          "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"checkPasskeyRemovalTx":                         "principal: keyed by the user whose passkey the signed-in session removes",
	"refuseOnlyPasskeyTx":                           "principal: keyed by the user its callers read and locked in their own org",
	"Store.HasValidFactorStepUpToken":               "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"Store.CountSCIMConnectorGroups":                "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.CountSCIMConnectorUsers":                 "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.CreateAuthorizationCode":                 "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"Store.CreateMFAToken":                          "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"Store.CreateSessionForInteraction":             "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"Store.DeleteExpiredKeyringTransfers":           "platform: sweeps only tombstones past their expiry across orgs",
	"Store.DeleteAlertsOlderThan":                   "platform: the alert worker over every org; each alert carries its org_id",
	"Store.DeleteAuditEventsOlderThan":              "platform: audit retention over every org",
	"Store.DeleteOldAuditFacts":                     "platform: housekeeping over every org",
	"Store.DeleteDeliveredSyncEvents":               "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.DeletePairedSystem":                      "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.DeleteSCIMLink":                          "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.DeleteUpstreamGroup":                     "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.DeleteWebAuthnCredential":                "principal: the signed-in user's own passkey",
	"Store.DeliverAlerts":                           "platform: the alert worker over every org; each alert carries its org_id",
	"Store.ExportRecoveryEvidence":                  "platform: a paired system's recovery export (platform route)",
	"recoveryDueRolesSQL":                           "platform: a paired system's recovery export (platform route)",
	"recoveryPeopleTx":                              "platform: a paired system's recovery export (platform route)",
	"recoveryOpenSQL":                               "platform: a paired system's recovery export (platform route)",
	"Store.FinishADPassword":                        "platform: the AD connector (ad_connectors is platform) and its agent, over every org",
	"Store.FinishHR":                                "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.FinishSyncDeliveryAnswer":                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.AlertRecipientCount":                     "platform: the install-wide alert recipients, by the IDs in the alert settings; answers a number only",
	"Store.CountRefusedRemovals":                    "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ListRefusedRemovals":                     "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.SystemBacklogs":                          "platform: the provisioning worker and its admin views (platform routes), over every org; counts only",
	"Store.stuckWorkSQL":                            "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"recordAnswerTx":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ForwardSessionFor":                       "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"Store.GetDueSyncEvents":                        "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.GetPendingSyncEvents":                    "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.GetUpstreamGroup":                        "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.GetUpstreamUser":                         "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.GetUserByEmail":                          "pre-org: forgot-password finds the principal by email (unique across orgs, D5)",
	"Store.GetUserByUsername":                       "pre-org: sign-in and operator commands find the principal by username (unique across orgs, D5)",
	"primaryFactsSQL":                               "pre-org sign-in: the factors and enrollment requirement of the account being proven, by its unique id or username (D5)",
	"Store.ImportHR":                                "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.InstallerSetupAdministrator":             "installer: single-tenant only, its objects are in the default org",
	"Store.LauncherAdminClients":                    "principal: keyed by the signed-in user's ID or a suite call's sub, so it reads only that user's roles",
	"Store.ListFailingSyncEvents":                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ListProvisioningState":                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ListSyncDeliveryAttempts":                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ListUpstreamGroups":                      "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.ListUpstreamUsers":                       "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.MarkSyncDeliveryUncertain":               "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.PingContext":                             "platform: the readiness probe reads one row of any org",
	"Store.PrincipalByID":                           "pre-org: the user a session, code, refresh family, MFA or step-up token, device sign-on or verified token names",
	"Store.SessionSubject":                          "pre-org: the session a cookie's token hash names, with its user (as PrincipalByID) and that user's enrollment",
	"Store.QueueDirectoryPassword":                  "platform: the AD connector (ad_connectors is platform) and its agent, over every org",
	"Store.ReconcileDrift":                          "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.RedeemAccountTokenAgreed":                "pre-org: an account token found by its hash names the user",
	"Store.rotateRefreshToken":                      "principal: the user the refresh family names",
	"startWorkstationSessionTx":                     "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"Store.RejectSCIMCreate":                        "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ReleaseSyncEventLease":                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ReplaceUpstreamGroup":                    "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"Store.ResumeSyncDeliveries":                    "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.ResumeSyncDelivery":                      "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.resyncSystem":                            "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.RetryProvisioning":                       "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.SCIMGroupMembers":                        "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.SCIMLink":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.SyncBacklog":                             "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.UpdateSyncEventStatus":                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.applyRestoredStateTx":                    "platform: a restore is the whole install",
	"endKeptLoginsTx":                               "platform: a restore is the whole install",
	"Store.changeEnrollmentDeviceTx":                "platform: enrollment policies are platform-wide (D10)",
	"Store.settleRestoreTx":                         "platform: a restore is the whole install; its alerts are the platform's (NULL org)",
	"restoreLogoutsTx":                              "platform: a restore is the whole install",
	"Store.evaluateSpray":                           "platform: spraying is install-wide; its alert is the platform's (NULL org)",
	"Store.evaluateOutages":                         "platform: the alert worker over every org; each alert carries its org_id",
	"migrateOrgIDRequiredPostgres":                  "migration: lifts and restores the alerts org_id trigger around the platform-alert move",
	"Store.RaiseSeenGeneration":                     "platform: an operator's command after a restore, over the accounts it names or every org's",
	"carriedSinceRestore":                           "platform: asks whether this database's own restore was followed by a carry, not about an org",
	"Store.OldestWaitingMail":                       "platform: a metric of the whole server, one time over every org's waiting mail",
	"Store.QueueMail":                               "a code or link found by its hash names its own account",
	"Store.NoticeAddressHolds":                      "one worker for the whole server; a queued notice names its account by ID",
	"Store.DeliverHeldNotices":                      "one worker for the whole server; a notice names its account by ID",
	"Store.AuditDetailsNamingPeopleForTest":         "test helper: every account and audit row of a test database",
	"cleanStaffText":                                "migration: takes staff's free text out of every org's audit rows",
	"cleanLoginAlertKeys":                           "migration: takes source addresses out of every org's login alerts",
	"migrateAuditNames":                             "migration: takes names out of every org's audit rows",
	"migrateMailUsers":                              "migration: adds users.email_unsettled for every org",
	"migrateMailUsersPostgres":                      "migration: adds users.email_unsettled for every org",
	"migrateMailboxAddress":                         "migration: the users column, its global unique index and the triggers that compare it across the install",
	"migrateMailboxAddressPostgres":                 "migration: the users column, its global unique index and the triggers that compare it across the install",
	"migrateCustomerKind":                           "migration: recreates the mailbox triggers, which compare addresses across the install",
	"migrateCustomerKindPostgres":                   "migration: replaces the mailbox trigger function, which compares addresses across the install",
	"refuseRemovingUsedDomainsTx":                   "platform: a suite mail domain is install-wide, so its use is counted over every org",
	"Store.migrateAlerts":                           "migration: written before org_id existed",
	"Store.migrateAppAccess":                        "migration: written before org_id existed",
	"Store.migrateAuditIndexes":                     "migration: written before org_id existed",
	"Store.migrateEnrollmentPolicy":                 "migration: written before org_id existed",
	"Store.migrateInboundSCIM":                      "migration: written before org_id existed",
	"Store.migrateInboundSCIMGroups":                "migration: written before org_id existed",
	"Store.migrateLegacy":                           "migration: written before org_id existed",
	"Store.migrateLogoutDeliveries":                 "migration: written before org_id existed",
	"Store.migrateOnboarding":                       "migration: written before org_id existed",
	"Store.migratePasswordChangeRequired":           "migration: written before org_id existed",
	"Store.migrateProvisioning":                     "migration: written before org_id existed",
	"Store.migrateReconcile":                        "migration: written before org_id existed",
	"Store.migrateSyncDelivery":                     "migration: written before org_id existed",
	"Store.migrateSyncEventLease":                   "migration: written before org_id existed",
	"Store.migrateSyncEventsUserReference":          "migration: written before org_id existed",
	"Store.reconcileSyncEvents":                     "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"expiredAttemptsSQL":                            "platform: the provisioning worker releases attempts over every org; their rows carry org_id",
	"Store.releaseFencesForRemovalsTx":              "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.resolveQuietLoginAlerts":                 "platform: the alert worker over every org; each alert carries its org_id",
	"Store.workstationGroups":                       "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"accessRequestSelect":                           "fragment: OrgStore.ListAccessRequests adds u.org_id; DecideAccessRequest reads a request it found in the org",
	"alertReaderTx":                                 "platform: the alert worker over every org; each alert carries its org_id",
	"alertSelect":                                   "platform: the alert worker over every org; each alert carries its org_id",
	"roleHoldersTx":                                 "platform: an app role is global; everybody who holds it, in every org, loses it with the role",
	"appClaimsTx":                                   "keyed by a user ID its caller resolved: token claims of a principal",
	"auditFrom":                                     "fragment: AuditFilter.where binds the org (a.org_id=?); users join resolves live actor username",
	"bootstrapPasswordUnchangedSQL":                 "principal: the signed-in user's own password state",
	"Store.classifyTx":                              "platform: the alert worker over every org; each alert carries its org_id",
	"configureInstallerGroups":                      "installer: single-tenant only, its objects are in the default org",
	"createStepUpTokenTx":                           "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"deleteGroupTx":                                 "keyed by a group ID it first checks is in the org; the org of a row cannot change",
	"externalGroupFreeTx":                           "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"groupMembersTx":                                "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"membersOwnedTx":                                "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"pgSchemaV1":                                    "migration: the version-1 Postgres schema, before org_id existed",
	"prepareSyncDeliveryTx":                         "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"previewEnrollmentTx":                           "platform: enrollment policies are platform-wide (D10)",
	"provisionedTx":                                 "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"accountsGoneTx":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"firstOfItsPersonSQL":                           "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"queuedForTx":                                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"queueUserNotificationTx":                       "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"refuseLinkThatDropsRowsTx":                     "platform: staff link two app records; what any org has under the one that goes refuses the link",
	"Store.UnlinkAppRecord":                         "platform: staff split an app record; every org's storage figures go with the client that reports them",
	"announceAppRolesTx":                            "platform: staff link an app record; keyed by the app and the accounts of every org its system already holds",
	"followResetsTx":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"forgetGroupsTx":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"queueStateBatchTx":                             "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"takeResetsTx":                                  "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"unsentSQL":                                     "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"offboardUsersTx":                               "keyed by users its caller resolved in the org",
	"queueUserUpdateTx":                             "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"raiseAlertTx":                                  "platform: the alert worker over every org; each alert carries its org_id",
	"reconcileGroupsTx":                             "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"recordIssuedTokenTx":                           "principal: keyed by the user a session, code, token or verified credential names (PR 4 names these checks credential_principals/active_principals)",
	"refreshSyncEventProfileTx":                     "platform: keyed by a queued event's user, in the provisioning worker",
	"rejectCrossIdentityTx":                         "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
	"dropRepeatTx":                                  "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"resyncCountsTx":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"undeliveredStatelessTx":                        "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"resetPayloadTx":                                "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"renewEventTx":                                  "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"overtakenTx":                                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"renewOvertakenTx":                              "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"renewStatelessEventsTx":                        "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"settleRepeatsTx":                               "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"releaseAttemptEventTx":                         "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"followRemovalTx":                               "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"Store.giveWayToRemovalTx":                      "platform: the dispatcher drops the event it finished, by its ID",
	"Store.soonForResetTx":                          "platform: the dispatcher asks about the event it finished, by its ID",
	"forgetProfileTx":                               "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"sendAgainTx":                                   "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"releaseFencesByVersionTx":                      "platform: the provisioning worker and its admin views (platform routes), over every org; their rows carry org_id",
	"requirePermanentAdminTx":                       "the last-administrator rule counts every org: only the default or staff org has administrators (D8)",
	"resendRolesTx":                                 "keyed by user IDs its caller resolved in the org",
	"uniqueSuiteSlugTx":                             "slugs stay unique across orgs: SQLite keeps the global unique (D2), and whether apps use the slug globally is unverified",
	"upstreamGroupColumns":                          "connector: keyed by the inbound connector its token names, whose org owns the rows (inbound SCIM and HR are off in multi-tenant v1)",
}

// The pre-org lookups find the principal that decides the org, and DefaultOrg binds the
// single-tenant org without one. Outside the store each call site is listed here, keyed
// "file:function", so a handler cannot reach a user by a request-chosen name or ID.
var preOrgCallers = map[string]string{
	"internal/api/hosted_passkey.go:WebAuthnHandler.beginHostedPasskey":       "resolve the holder from a live signup grant",
	"internal/api/hosted_passkey.go:WebAuthnHandler.activateHostedPasskey":    "resolve the holder from a live signup grant before the bound registration",
	"internal/api/setup_agreement.go:Server.setupAgreement":                   "resolve the holder from a live signup grant",
	"internal/api/hosted_passkey.go:WebAuthnHandler.beginHostedPasskeyLogin":  "passwordless login before an org is known",
	"internal/api/hosted_passkey.go:WebAuthnHandler.finishHostedPasskeyLogin": "verify the credential and its signed challenge before getting a session",

	"cmd/kyidentity/main.go:bootstrapAdmin":                                      "operator bootstrap; default org in single-tenant mode, staff org in multi-tenant mode",
	"cmd/kyidentity/main.go:checkBootstrapName":                                  "operator bootstrap: whether the first administrator exists already",
	"cmd/kyidentity/main.go:clearFirstRunPasswordFile":                           "operator start-up: the first-run administrator, by username",
	"internal/api/alert_handlers.go:AlertHandler.PutSettings":                    "a recipient named by username must be in the caller's org (checked)",
	"internal/api/authorization_interactions.go:OAuthHandler.InteractionDetails": "the user bound to a pending authorization",
	"internal/api/auth_handlers.go:AuthHandler.LoginStart":                       "sign-in",
	"internal/api/auth_handlers.go:AuthHandler.LoginFinish":                      "sign-in: the name given at start, checked against the proof",
	"internal/api/legacy_handlers.go:AuthHandler.LegacyFinish":                   "legacy sign-in: the name given at start, checked against its verifier",
	"internal/api/legacy_handlers.go:AuthHandler.LegacyUpgrade":                  "legacy sign-in: the account a sealed upgrade ticket names",
	"internal/api/legacy_handlers.go:AuthHandler.LegacyVerify":                   "legacy sign-in: the account a sealed upgrade ticket names",
	"internal/api/auth_handlers.go:AuthHandler.resolveMFAToken":                  "the user an MFA token names",
	"internal/api/onboarding_handlers.go:OnboardingHandler.resetAccount":         "forgot-password",
	"internal/api/keyring.go:keyringHandler.appForToken":                         "org binding for the subject from a verified keyring access token",
	"internal/api/seen_heads.go:seenHeadsHandler.authenticated":                  "org binding for the subject from a verified KyDrive access token",
	"internal/api/middleware.go:MiddlewareManager.authenticate":                  "the user a session names",
	"internal/api/suite_handlers.go:SuiteHandler.Apps":                           "a suite call's sub; its org picks a regioned app's home-region URL",
	"internal/api/suite_handlers.go:SuiteHandler.People":                         "a suite call's sub; the people listed are in that user's org",
	"internal/api/suite_handlers.go:SuiteHandler.StorageRead":                    "a suite call's sub; the pool read is that user's own org",
	"internal/api/suite_handlers.go:SuiteHandler.Groups":                         "single-tenant: the install's one org; multi-tenant binds the org_id org instead",
	"internal/mfa/mfa.go:Engine.dispatchPushChallenge":                           "the user a push challenge names (display only)",
	"internal/oauth/oauth.go:Engine.ExchangeAuthorizationCode":                   "the user an authorization code names",
	"internal/oauth/oauth.go:Engine.GetUserinfo":                                 "a verified access token's sub",
	"internal/oauth/device_grant.go:Engine.PollDeviceCode":                       "the user an approved device code names",
	"internal/oauth/device_assertion.go:Engine.ExchangeDeviceAssertion":          "a device sign-on assertion's subject, after its JTI is spent",
}

func TestPreOrgCallers(t *testing.T) {
	t.Parallel()
	preOrg := map[string]bool{"PrincipalByID": true, "GetUserByUsername": true, "GetUserByEmail": true, "DefaultOrg": true, "HostedPasskeyHolder": true, "HostedPasskeyUser": true, "LoginSubject": true, "SignInSubject": true, "PrimaryFactsFor": true, "SessionSubject": true}
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "../../internal/store/") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				key := strings.TrimPrefix(path, "../../") + ":" + declName(fn)
				ast.Inspect(fn, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok && preOrg[sel.Sel.Name] {
						seen[key] = true
						if _, ok := preOrgCallers[key]; !ok {
							t.Errorf("%s: %s calls %s; list it in preOrgCallers with its reason, or use the request's OrgStore", fset.Position(sel.Pos()), key, sel.Sel.Name)
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for key := range preOrgCallers {
		if !seen[key] {
			t.Errorf("preOrgCallers[%q]: no such call left; remove the entry", key)
		}
	}
}
