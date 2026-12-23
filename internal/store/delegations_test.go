package store

import (
	"errors"
	"testing"
	"time"
)

// Delegations are explicit rows a global administrator sets; they follow the user and
// the app they name, and commit with their audit row or not at all.
func TestDelegationsFollowUserAndApp(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	if err := s.CreateOAuthClient(&OAuthClient{ID: "billing", ClientName: "Billing", ClientType: "public", RedirectURIsJSON: `["https://b/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := s.ListAppRecords("billing", 25, 0)
	app := rows[0]

	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{Helpdesk: true, AppOwner: []string{"missing-app"}}, nil); !errors.Is(err, ErrAppRecordMissing) {
		t.Fatalf("unknown app accepted: %v", err)
	}
	if err := s.DefaultOrg().SetDelegations("missing-user", Delegations{Auditor: true}, nil); !errors.Is(err, ErrUserMissing) {
		t.Fatalf("unknown user accepted: %v", err)
	}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{Helpdesk: true, Auditor: true, AppOwner: []string{app.ID, app.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	d, err := s.DefaultOrg().Delegations(u.ID)
	if err != nil || !d.Helpdesk || !d.Auditor || len(d.AppOwner) != 1 || d.AppOwner[0] != app.ID {
		t.Fatalf("delegations = %+v %v", d, err)
	}
	owned, total, err := s.ListAppRecordsOwnedBy(u.ID, "", 25, 0)
	if err != nil || total != 1 || len(owned) != 1 || owned[0].ID != app.ID {
		t.Fatalf("owned listing = %+v %d %v", owned, total, err)
	}

	// A poisoned audit row rolls the whole change back.
	if _, err := s.db.Exec(dialect(s, `CREATE TRIGGER fail_delegation_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)); err != nil {
		t.Fatal(err)
	}
	audit := &AuditEvent{ID: "audit", Action: "admin.delegations_updated", Outcome: "success", CreatedAt: time.Now().UTC()}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{}, audit); err == nil {
		t.Fatal("change committed without its audit row")
	}
	if _, err := s.db.Exec(dialect(s, `DROP TRIGGER fail_delegation_audit`)); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.DefaultOrg().Delegations(u.ID); !d.Helpdesk {
		t.Fatal("failed audit lost the delegation")
	}

	// Replacing the set is exact: only what the caller states remains.
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{Auditor: true}, nil); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.DefaultOrg().Delegations(u.ID); d.Helpdesk || !d.Auditor || len(d.AppOwner) != 0 {
		t.Fatalf("replace left stale rows: %+v", d)
	}
	if _, total, _ = s.ListAppRecordsOwnedBy(u.ID, "", 25, 0); total != 0 {
		t.Fatal("ownership survived its removal")
	}

	// Deleting the app or the user removes the rows that named them.
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{AppOwner: []string{app.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteOAuthClient("billing", nil); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.DefaultOrg().Delegations(u.ID); len(d.AppOwner) != 0 {
		t.Fatalf("ownership outlived the app: %+v", d)
	}
	if err := s.DefaultOrg().DeleteUserWithSyncEvents(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM admin_delegations WHERE user_id=?`, u.ID).Scan(&n); err != nil || n != 0 {
		t.Fatal("delegations outlived the user", n, err)
	}
}

// A delegate holds administrative power, so the administrators MFA policy covers them
// from the moment the delegation lands and stops when it goes.
func TestDelegatesFallUnderTheAdministratorPolicy(t *testing.T) {
	t.Parallel()
	s, u, _ := enrollmentFixture(t)
	if err := s.SetEnrollmentPolicy(enrollmentPolicy("administrators", 0), "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	status, err := s.SessionEnrollmentStatus(u.ID, "session")
	if err != nil || status.Required {
		t.Fatalf("ordinary user under the administrator policy: %+v %v", status, err)
	}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{Helpdesk: true}, nil); err != nil {
		t.Fatal(err)
	}
	status, err = s.SessionEnrollmentStatus(u.ID, "session")
	if err != nil || !status.Required || !status.Restricted {
		t.Fatalf("delegate escaped the administrator policy: %+v %v", status, err)
	}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{}, nil); err != nil {
		t.Fatal(err)
	}
	if status, _ = s.SessionEnrollmentStatus(u.ID, "session"); status.Required {
		t.Fatalf("policy outlived the delegation: %+v", status)
	}
	// A user whose group policy leaves no factor in common with the administrator policy
	// cannot be delegated to: the trigger aborts the way a role change would.
	if err := s.CreateWebAuthnCredential(&WebAuthnCredential{ID: "admin-key", UserID: "emergency", CredentialID: "admin-key", PublicKeySPKI: "test", Name: "key"}, nil); err != nil {
		t.Fatal(err)
	}
	totpOnly := enrollmentPolicy("administrators", 0)
	totpOnly.AllowedMethods = []string{"totp"}
	totpOnly.Revision = 2
	if err := s.SetEnrollmentPolicy(totpOnly, "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	group := &Group{ID: "key-only", Name: "Key only"}
	if err := s.DefaultOrg().CreateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	gp := enrollmentPolicy("group:key-only", 0)
	gp.AllowedMethods = []string{"webauthn"}
	if err := s.SetEnrollmentPolicy(gp, "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembershipForSession("key-only", u.ID, true, "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{Auditor: true}, nil); !errors.Is(err, ErrEnrollmentPolicy) {
		t.Fatalf("conflicting policies accepted: %v", err)
	}
	if d, _ := s.DefaultOrg().Delegations(u.ID); d.Auditor {
		t.Fatal("refused delegation persisted")
	}
}

// Setting the delegations a user already has, in another order and with a repeat, changes
// nothing: no row, no revocation, no audit row and no new authority.
func TestSameDelegationsInAnotherOrderKeepEverything(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	var apps []string
	for _, id := range []string{"zeta", "alpha"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "public", RedirectURIsJSON: `["https://b/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		rows, _, _ := s.ListAppRecords(id, 25, 0)
		if err := s.SetAppPolicy(rows[0].ID, "all_active_users", true, rows[0].Revision, nil); err != nil {
			t.Fatal(err)
		}
		apps = append(apps, rows[0].ID)
	}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{Auditor: true, AppOwner: []string{apps[0], apps[1]}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(&Session{ID: "kept", UserID: u.ID, SessionTokenHash: "kept", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIssuedToken(&IssuedToken{JTI: "kept-token", UserID: u.ID, ClientID: "alpha", SessionID: "kept", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := s.DefaultOrg().GetUserByID(u.ID)
	var audits int
	count := func() int {
		t.Helper()
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='admin.delegations_updated'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	audits = count()
	audit := &AuditEvent{ID: "same-set", Action: "admin.delegations_updated", ActorID: "admin", TargetID: u.ID, TargetType: "user", Outcome: "success", CreatedAt: time.Now().UTC()}
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{AppOwner: []string{apps[1], apps[0], apps[1]}, Auditor: true}, audit); err != nil {
		t.Fatal(err)
	}
	if sess, err := s.GetSessionByTokenHash("kept", time.Hour); err != nil || sess == nil {
		t.Fatalf("the same set ended the session: %v", err)
	}
	if revoked, err := s.IsTokenRevoked("kept-token"); err != nil || revoked {
		t.Fatalf("the same set revoked a token: %v %v", revoked, err)
	}
	var live int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM account_tokens WHERE user_id=? AND expires_at>?`, u.ID, time.Now().UTC()).Scan(&live); err != nil || live != 1 {
		t.Fatalf("the same set expired the link: %d %v", live, err)
	}
	if after, _ := s.DefaultOrg().GetUserByID(u.ID); after.AuthorityVersion != before.AuthorityVersion {
		t.Fatalf("authority %d -> %d for the same set", before.AuthorityVersion, after.AuthorityVersion)
	}
	if n := count(); n != audits {
		t.Fatalf("an unchanged set wrote %d audit rows", n-audits)
	}

	// A real change moves the authority and ends the session.
	if err := s.DefaultOrg().SetDelegations(u.ID, Delegations{AppOwner: []string{apps[1]}, Auditor: true}, nil); err != nil {
		t.Fatal(err)
	}
	if after, _ := s.DefaultOrg().GetUserByID(u.ID); after.AuthorityVersion == before.AuthorityVersion {
		t.Fatal("a changed set kept the authority")
	}
	if sess, _ := s.GetSessionByTokenHash("kept", time.Hour); sess != nil {
		t.Fatal("a changed set kept the session")
	}
}
