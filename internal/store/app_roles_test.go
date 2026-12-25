package store

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func rolesFixture(t *testing.T) (*Store, *User, AppRecord, AppRecord) {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	u := createTestUser(t, s)
	var apps []AppRecord
	for _, id := range []string{"billing", "hr"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: `["openid","profile","email"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		rows, _, err := s.ListAppRecords(id, 25, 0)
		if err != nil || len(rows) != 1 {
			t.Fatal(err)
		}
		if err := s.SetAppPolicy(rows[0].ID, "all_active_users", true, rows[0].Revision, nil); err != nil {
			t.Fatal(err)
		}
		app, _ := s.GetAppRecord(rows[0].ID)
		apps = append(apps, app)
	}
	if err := s.CreateSession(&Session{ID: "session", UserID: u.ID, SessionTokenHash: "hash", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return s, u, apps[0], apps[1]
}

// A group mapped to one app's role grants that role there and nothing anywhere else.
func TestAppRolesAreScopedToTheirApp(t *testing.T) {
	t.Parallel()
	s, u, billing, hr := rolesFixture(t)
	if err := s.DefaultOrg().CreateGroup(&Group{ID: "finance", Name: "Finance"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership("finance", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	role, err := s.CreateAppRole(billing.ID, "billing.admin", "Runs invoices", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAppRole(billing.ID, "Billing.Admin", "", nil); !errors.Is(err, ErrAppRoleExists) {
		t.Fatalf("case-insensitive duplicate accepted: %v", err)
	}
	for _, bad := range []string{"", "has space", strings.Repeat("x", 65), "-leading"} {
		if _, err := s.CreateAppRole(billing.ID, bad, "", nil); !errors.Is(err, ErrAppRoleInvalid) {
			t.Fatalf("invalid role name %q accepted: %v", bad, err)
		}
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "groups", "finance", true, nil); err != nil {
		t.Fatal(err)
	}
	claims, err := s.UserAppClaims(u.ID, "billing")
	if err != nil || len(claims.Roles) != 1 || claims.Roles[0] != "billing.admin" {
		t.Fatalf("billing claims: %+v %v", claims, err)
	}
	if claims.LegacyRole {
		t.Fatal("a new app started with the legacy role claim on")
	}
	other, _ := s.UserAppClaims(u.ID, "hr")
	if len(other.Roles) != 0 {
		t.Fatalf("role leaked into another app: %+v", other)
	}
	// A direct mapping and a group mapping to the same role yield the role once.
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if claims, _ = s.UserAppClaims(u.ID, "billing"); len(claims.Roles) != 1 {
		t.Fatalf("duplicate role: %+v", claims)
	}
	listed, _ := s.DefaultOrg().ListAppRoles(billing.ID)
	if len(listed) != 1 || len(listed[0].Users) != 1 || len(listed[0].Groups) != 1 || listed[0].Groups[0].Name != "Finance" {
		t.Fatalf("listing: %+v", listed)
	}
	// Mapping a role of one app through another app's id is refused.
	if err := s.DefaultOrg().SetAppRoleAssignment(hr.ID, role.ID, "users", u.ID, true, nil); !errors.Is(err, ErrAppRecordMissing) {
		t.Fatalf("cross-app mapping: %v", err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "users", uuid.NewString(), true, nil); !errors.Is(err, ErrAppRecordMissing) {
		t.Fatalf("unknown principal: %v", err)
	}
	// Removing the group mapping leaves the direct one; removing that leaves nothing.
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "groups", "finance", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if claims, _ = s.UserAppClaims(u.ID, "billing"); len(claims.Roles) != 0 {
		t.Fatalf("roles after unmapping: %+v", claims)
	}
	// A client with no app record only ever carries the legacy role.
	if claims, _ = s.UserAppClaims(u.ID, "unknown-client"); !claims.LegacyRole || len(claims.Roles) != 0 {
		t.Fatalf("unknown client claims: %+v", claims)
	}
}

// Role changes revoke the affected users' live grants for that app and only that app,
// and a code issued before the change cannot be exchanged after it.
func TestRoleChangesRevokeGrantsAndBlockStaleCodes(t *testing.T) {
	t.Parallel()
	s, u, billing, hr := rolesFixture(t)
	other := createTestUser(t, s)
	if err := s.CreateSession(&Session{ID: "other-session", UserID: other.ID, SessionTokenHash: "hash2", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	role, _ := s.CreateAppRole(billing.ID, "reader", "", nil)
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	code := func(id, client string, user *User, session string) {
		t.Helper()
		if err := s.CreateAuthorizationCode(&AuthorizationCode{ID: id, CodeHash: id, ClientID: client, UserID: user.ID, RedirectURI: "https://example.com/cb", SessionID: session, ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	code("c-billing", "billing", u, "session")
	code("c-hr", "hr", u, "session")
	code("c-other", "billing", other, "other-session")
	for _, tok := range []IssuedToken{{JTI: "t-billing", ClientID: "billing"}, {JTI: "t-hr", ClientID: "hr"}} {
		tok.UserID, tok.SessionID, tok.ExpiresAt = u.ID, "session", time.Now().UTC().Add(time.Hour)
		if err := s.RecordIssuedToken(&tok); err != nil {
			t.Fatal(err)
		}
	}
	// Spend the other user's code now: it must still be exchangeable until roles change.
	if ok, _ := s.ConsumeAuthorizationCode("c-other"); !ok {
		t.Fatal("consume")
	}

	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if revoked, _ := s.IsTokenRevoked("t-billing"); !revoked {
		t.Fatal("billing token survived the role change")
	}
	if revoked, _ := s.IsTokenRevoked("t-hr"); revoked {
		t.Fatal("hr token was revoked by a billing role change")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM authorization_codes WHERE id='c-billing'`); n != 0 {
		t.Fatal("billing code survived the role change")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM authorization_codes WHERE id='c-hr'`); n != 1 {
		t.Fatal("hr code was deleted by a billing role change")
	}
	// The other user's spent code carries the old role revision: exchange is refused.
	err := s.RecordIssuedToken(&IssuedToken{JTI: "t-stale", UserID: other.ID, ClientID: "billing", SessionID: "other-session", AuthorizationCodeID: "c-other", ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("stale code exchanged after a role change: %v", err)
	}
	app, _ := s.GetAppRecord(billing.ID)
	if app.RoleRevision != 2 {
		t.Fatalf("role revision = %d, want 2 (map, unmap; the first role changes nobody's)", app.RoleRevision)
	}
	_ = hr

	// Claim settings are part of the token shape: changing them revokes every grant.
	code("c-billing-2", "billing", u, "session")
	if err := s.SetAppClaimSettings(billing.ID, true, true, app.Revision, nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM authorization_codes WHERE client_id='billing'`); n != 0 {
		t.Fatal("codes survived a claim-shape change")
	}
	if err := s.SetAppClaimSettings(billing.ID, true, true, app.Revision, nil); !errors.Is(err, ErrAppLinkConflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	claims, _ := s.UserAppClaims(u.ID, "billing")
	if !claims.LegacyRole || !claims.GroupsClaim {
		t.Fatalf("claim settings not applied: %+v", claims)
	}
}

// A role held through a group reaches the app's provisioning connection as a SCIM role,
// and a role change re-sends the profile.
func TestAppRolesReachProvisioningAndDeletingARoleRevokesIt(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().CreateGroup(&Group{ID: "ops", Name: "Ops"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership("ops", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appID, "groups", "ops", true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	role, err := s.CreateAppRole(appID, "operator", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, role.ID, "groups", "ops", true, nil); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil {
		t.Fatalf("no desired-state event after mapping: %v", err)
	}
	if !strings.Contains(payload, `"operator"`) || strings.Contains(payload, `"value":"user"`) {
		t.Fatalf("payload carries the wrong roles: %s", payload)
	}
	deliverAll(t, s)
	if err := s.DeleteAppRole(appID, role.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil {
		t.Fatalf("no desired-state event after deleting the role: %v", err)
	}
	if strings.Contains(payload, `"operator"`) {
		t.Fatalf("deleted role still delivered: %s", payload)
	}
	if roles, _ := s.DefaultOrg().ListAppRoles(appID); len(roles) != 0 {
		t.Fatalf("role survived deletion: %+v", roles)
	}
	// Apps with roles cannot be linked or unlinked until the roles are removed.
	if err := s.CreateOAuthClient(&OAuthClient{ID: "portal", ClientName: "Portal", ClientType: "public", RedirectURIsJSON: `["https://p/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAppRole(appID, "again", "", nil); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := s.ListAppRecords("portal", 25, 0)
	target, _ := s.GetAppRecord(appID)
	if err := s.LinkAppRecords(target.ID, rows[0].ID, target.Revision, rows[0].Revision, nil); !errors.Is(err, ErrAppLinkConflict) {
		t.Fatalf("link with roles present: %v", err)
	}
}

// Leaving a group that is mapped to an app role is a role change: the user's live grants
// for that app end and the provisioned account is re-sent without the role, even while
// they keep access to the app on other grounds.
func TestLeavingAMappedGroupRevokesTheRoleDownstream(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	if err := s.SetAppPolicy(appID, "all_active_users", true, 1, nil); err != nil {
		t.Fatal(err)
	}
	u := createTestUser(t, s)
	if err := s.DefaultOrg().CreateGroup(&Group{ID: "ops", Name: "Ops"}, nil); err != nil {
		t.Fatal(err)
	}
	role, _ := s.CreateAppRole(appID, "operator", "", nil)
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, role.ID, "groups", "ops", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership("ops", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	app, _ := s.GetAppRecord(appID)
	revisionBefore := app.RoleRevision
	if err := s.DefaultOrg().SetGroupMembership("ops", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil {
		t.Fatalf("leaving the group queued nothing: %v", err)
	}
	if strings.Contains(payload, `"operator"`) {
		t.Fatalf("revoked role still delivered: %s", payload)
	}
	if app, _ = s.GetAppRecord(appID); app.RoleRevision != revisionBefore+1 {
		t.Fatalf("role revision not bumped by a membership change: %d -> %d", revisionBefore, app.RoleRevision)
	}
	// Deleting a mapped group does the same for every member.
	if err := s.DefaultOrg().SetGroupMembership("ops", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	if err := s.DefaultOrg().DeleteGroup("ops", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil || strings.Contains(payload, `"operator"`) {
		t.Fatalf("group deletion did not revoke the role downstream: %s %v", payload, err)
	}
}

// Unmapping the last of a user's roles sends an explicit empty list, never an omitted
// attribute a merging receiver could read as unchanged.
func TestRevokedRolesAreSentAsAnEmptyList(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.SetAppPolicy(appID, "all_active_users", true, 1, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	held, _ := s.CreateAppRole(appID, "held", "", nil)
	if _, err := s.CreateAppRole(appID, "other", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, held.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, held.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, `"roles":[]`) {
		t.Fatalf("revocation not stated explicitly: %s", payload)
	}
}

// First/last role edits re-send every provisioned profile, always using app roles.
// Removing the final definition must never restore a directory-wide admin grant.
func TestFirstAndLastRoleRepushEveryProvisionedProfile(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.SetAppPolicy(appID, "all_active_users", true, 1, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	latest := func(step string) string {
		t.Helper()
		var payload string
		if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil {
			t.Fatalf("%s re-sent nothing: %v", step, err)
		}
		return payload
	}
	first, err := s.CreateAppRole(appID, "first", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := latest("first role"); !strings.Contains(p, `"roles":[]`) || strings.Contains(p, `"value":"user"`) {
		t.Fatalf("first role left the global role downstream: %s", p)
	}
	deliverAll(t, s)
	if _, err := s.CreateAppRole(appID, "second", "", nil); err != nil {
		t.Fatal(err)
	}
	if n := pendingRoleEvents(t, s, u.ID); n != 0 {
		t.Fatalf("a further role re-sent %d profiles for nothing", n)
	}
	if err := s.DeleteAppRole(appID, first.ID, nil); err != nil {
		t.Fatal(err)
	}
	if n := pendingRoleEvents(t, s, u.ID); n != 0 {
		t.Fatalf("deleting one of two roles re-sent %d profiles for nothing", n)
	}
	roles, _ := s.DefaultOrg().ListAppRoles(appID)
	if err := s.DeleteAppRole(appID, roles[0].ID, nil); err != nil {
		t.Fatal(err)
	}
	if p := latest("last role"); !strings.Contains(p, `"roles":[]`) {
		t.Fatalf("last role did not clear roles downstream: %s", p)
	}
}

func pendingRoleEvents(t *testing.T, s *Store, userID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM account_sync_events WHERE user_id=? AND status='pending'`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Retry and Repair re-send the app's roles, never the global KyIdentity role: a global
// administrator holding only an ordinary app role must not reach the target as "admin".
func TestRetryAndRepairSendAppRoles(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAppPolicy(appID, "all_active_users", true, 1, nil); err != nil {
		t.Fatal(err)
	}
	member, err := s.CreateAppRole(appID, "member", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, member.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	latest := func(step string) string {
		t.Helper()
		var payload string
		if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE user_id=? AND status='pending' ORDER BY rowid DESC LIMIT 1`, u.ID).Scan(&payload); err != nil {
			t.Fatalf("%s queued nothing: %v", step, err)
		}
		return payload
	}
	if err := s.RetryProvisioning("target", u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if p := latest("retry"); !strings.Contains(p, `"value":"member"`) || strings.Contains(p, `"value":"admin"`) {
		t.Fatalf("retry sent the wrong roles: %s", p)
	}
	deliverAll(t, s)
	fresh, err := s.DefaultOrg().GetUserByID(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	listing := RemoteListing{Supported: true, Complete: true,
		Users: []RemoteAccount{{ID: "r1", ExternalID: u.ID, UserName: fresh.Username, DisplayName: "stale", Email: fresh.Email, Active: true}}}
	if _, err := s.ReconcileDrift("target", listing, true); err != nil {
		t.Fatal(err)
	}
	if p := latest("repair"); !strings.Contains(p, `"value":"member"`) || strings.Contains(p, `"value":"admin"`) {
		t.Fatalf("repair sent the wrong roles: %s", p)
	}
}

// App-backed SCIM never inherits directory admin, with or without definitions.
// The no-app path retains the historical contract for genuinely unmapped systems.
func TestProvisioningGlobalAdminNeedsExplicitAppRoles(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if _, err := s.db.Exec(`UPDATE users SET role='admin' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	u.Role = "admin"
	check := func(systemID, want string) {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		p, err := scimUserPayloadTx(tx, u, true, systemID)
		if err != nil || !strings.Contains(string(p), want) {
			t.Fatalf("%s: %s %v; want %s", systemID, p, err, want)
		}
	}
	check("target", `"roles":[]`)
	check("unmapped", `"roles":[{"value":"admin","primary":true}]`)
	role, err := s.CreateAppRole(appID, "admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	check("target", `"roles":[]`)
	if err := s.DefaultOrg().SetAppRoleAssignment(appID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	check("target", `"roles":[{"value":"admin","primary":true}]`)
	if err := s.DeleteAppRole(appID, role.ID, nil); err != nil {
		t.Fatal(err)
	}
	check("target", `"roles":[]`)
}

// Old persisted profiles are narrowed only at the unfenced claim boundary. Do not
// turn a stateless MFA reset into a replacement profile or change its identity.
func TestClaimRefreshesLegacyQueuedAppRoles(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"user.created", "user.updated", "user.deleted", "user.mfa_reset"} {
		t.Run(kind, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			original := `{"active":false,"userName":"retained","custom":"keep","roles":[{"value":"admin","primary":true}]}`
			ev := &AccountSyncEvent{ID: "legacy", UserID: u.ID, SystemID: "target", EventType: kind, PayloadJSON: original, Revision: 7, Status: "pending"}
			if err := s.CreateAccountSyncEvent(ev); err != nil {
				t.Fatal(err)
			}
			got, err := s.ClaimDueSyncEvents(10, time.Minute)
			if err != nil || len(got) != 1 {
				t.Fatalf("claim: %+v %v", got, err)
			}
			if got[0].ID != ev.ID || got[0].EventType != kind || got[0].Revision != 7 {
				t.Fatalf("event effect/identity changed: %+v", got[0])
			}
			var before, after map[string]json.RawMessage
			if err := json.Unmarshal([]byte(original), &before); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(got[0].PayloadJSON), &after); err != nil {
				t.Fatal(err)
			}
			if string(after["roles"]) != "[]" {
				t.Fatalf("global admin remained: %s", got[0].PayloadJSON)
			}
			delete(before, "roles")
			delete(after, "roles")
			before["userName"] = json.RawMessage(`"` + u.Username + `"`) // renewed like the roles
			if kind == "user.mfa_reset" {                                // a reset that finds the account inactive says why
				before["ky_reason"] = json.RawMessage(`"` + UpdateAccessEnded + `"`)
			}
			if kind != "user.created" { // each of these ends the sign-ins of an inactive account
				before["ky_event_at"] = json.RawMessage(strconv.FormatInt(got[0].CreatedAt.Unix(), 10))
			}
			b, _ := json.Marshal(before)
			a, _ := json.Marshal(after)
			if string(a) != string(b) {
				t.Fatalf("non-role profile fields changed: %s -> %s", b, a)
			}
			var stored string
			if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE id=?`, ev.ID).Scan(&stored); err != nil || stored != got[0].PayloadJSON {
				t.Fatalf("claim/body durability: %s %v", stored, err)
			}
		})
	}
}

func TestLegacyRoleRefreshPreservesUncertainAttempt(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	// This reset's active profile represents a current app entitlement. Access-loss
	// narrowing is covered separately; this test pins role refresh after recovery.
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, s)
	ev := &AccountSyncEvent{ID: "legacy-reset", UserID: u.ID, SystemID: "target", EventType: "user.mfa_reset", PayloadJSON: `{"active":true,"roles":[]}`, Revision: 4, Status: "pending"}
	if err := s.CreateAccountSyncEvent(ev); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	if ok, err := s.BeginSyncDelivery(claimed[0], time.Minute); err != nil || !ok {
		t.Fatalf("begin: %v %v", ok, err)
	}
	// Persist the body an older process could have sent before the upgrade.
	legacy := `{"active":true,"roles":[{"value":"admin","primary":true}]}`
	if _, err := s.db.Exec(`UPDATE account_sync_events SET payload_json=? WHERE id=?`, legacy, ev.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ClaimDueSyncEvents(10, time.Minute); err != nil || len(got) != 0 {
		t.Fatalf("uncertain attempt was reclaimed: %+v %v", got, err)
	}
	var stored string
	if err := s.db.QueryRow(`SELECT payload_json FROM account_sync_events WHERE id=?`, ev.ID).Scan(&stored); err != nil || stored != legacy {
		t.Fatalf("uncertain body was changed: %s %v", stored, err)
	}
	attempts, err := s.ListSyncDeliveryAttempts("target")
	if err != nil || len(attempts) != 1 || attempts[0].Token != claimed[0].ClaimToken || attempts[0].EventID != ev.ID {
		t.Fatalf("fence changed: %+v %v", attempts, err)
	}
	if err := s.ResumeSyncDelivery("target", claimed[0].ClaimToken, false, nil); err == nil {
		t.Fatal("live fence was recoverable")
	}
	if _, err := s.db.Exec(`UPDATE sync_delivery_attempts SET recover_after=?`, time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	// This existing operator action asserts remote quiescence; only now may a new
	// attempt refresh roles. The original reset still has the same identity/effect.
	if err := s.ResumeSyncDelivery("target", claimed[0].ClaimToken, false, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(got) != 1 {
		t.Fatalf("recovered claim: %+v %v", got, err)
	}
	if got[0].ID != ev.ID || got[0].EventType != ev.EventType || got[0].Revision != ev.Revision || !strings.Contains(got[0].PayloadJSON, `"roles":[]`) || !strings.Contains(got[0].PayloadJSON, `"active":true`) {
		t.Fatalf("reset effect/identity or role policy lost: %+v", got[0])
	}
}

// An app role reaches only its app: a change to it, whether direct, through a group
// membership or by that membership's expiry, ends that app's tokens and logins (the
// receiver is told) in the change's transaction, and leaves the KyIdentity session, the
// account's rights and every other app alone.
func TestAppRoleChangeEndsOnlyThatAppsAccess(t *testing.T) {
	t.Parallel()
	s, u, billing, _ := rolesFixture(t)
	for _, id := range []string{"billing", "hr"} {
		c, err := s.GetOAuthClientByID(id)
		if err != nil {
			t.Fatal(err)
		}
		c.BackchannelLogoutURI = "https://" + id + ".example.com/backchannel"
		if err := s.UpdateOAuthClient(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DefaultOrg().CreateGroup(&Group{ID: "finance", Name: "Finance"}, nil); err != nil {
		t.Fatal(err)
	}
	role, err := s.CreateAppRole(billing.ID, "billing.admin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "groups", "finance", true, nil); err != nil {
		t.Fatal(err)
	}
	before, err := s.DefaultOrg().GetUserByID(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(step string) map[string]string {
		t.Helper()
		jtis := map[string]string{}
		for _, client := range []string{"billing", "hr"} {
			if _, err := s.EnsureClientSession(client, "session", u.ID); err != nil {
				t.Fatal(err)
			}
			jtis[client] = step + "-" + client
			if err := s.RecordIssuedToken(&IssuedToken{JTI: jtis[client], UserID: u.ID, ClientID: client, SessionID: "session", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
				t.Fatal(step, client, err)
			}
		}
		return jtis
	}
	check := func(step string, jtis map[string]string) {
		t.Helper()
		for client, want := range map[string]bool{"billing": true, "hr": false} {
			if revoked, err := s.IsTokenRevoked(jtis[client]); err != nil || revoked != want {
				t.Fatalf("%s: %s token revoked=%v, want %v (%v)", step, client, revoked, want, err)
			}
			var sids, queued int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM oidc_client_sessions WHERE user_id=? AND client_id=?`, u.ID, client).Scan(&sids); err != nil {
				t.Fatal(err)
			}
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM logout_deliveries WHERE user_id=? AND client_id=? AND status='queued'`, u.ID, client).Scan(&queued); err != nil {
				t.Fatal(err)
			}
			if want && (sids != 0 || queued == 0) || !want && (sids != 1 || queued != 0) {
				t.Fatalf("%s: %s has %d sid mappings and %d queued logouts", step, client, sids, queued)
			}
		}
		if _, err := s.db.Exec(`DELETE FROM logout_deliveries WHERE user_id=?`, u.ID); err != nil {
			t.Fatal(err)
		}
		if sess, err := s.GetSessionByTokenHash("hash", time.Hour); err != nil || sess == nil {
			t.Fatalf("%s: the KyIdentity session ended: %v", step, err)
		}
		if after, err := s.DefaultOrg().GetUserByID(u.ID); err != nil || after.AuthorityVersion != before.AuthorityVersion {
			t.Fatalf("%s: an app role moved the account's authority", step)
		}
	}

	jtis := signIn("join")
	if err := s.DefaultOrg().SetGroupMembership("finance", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	check("group membership", jtis)

	jtis = signIn("expire")
	if _, err := s.db.Exec(`UPDATE group_memberships SET expires_at=unixepoch()-1 WHERE user_id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	check("membership expiry", jtis)

	jtis = signIn("direct")
	if err := s.DefaultOrg().SetAppRoleAssignment(billing.ID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	check("direct assignment", jtis)
}
