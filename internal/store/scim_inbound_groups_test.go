package store

import (
	"errors"
	"testing"
	"time"
)

func activated(t *testing.T, s *Store, connectorID, external, username string) *User {
	t.Helper()
	u := upstream(t, s, connectorID, external, username)
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	return u
}

// An upstream group carries exactly its connector's accounts; a foreign member, a local
// account or a group in the member list fails the whole write.
// replaceGroup writes g's name and external id and exactly members, refusing like an
// If-Match would when expect is set and the group has moved on.
func replaceGroup(s *Store, connectorID string, g *Group, members []string, expect *time.Time) error {
	return s.ReplaceUpstreamGroup(connectorID, g.ID, nil, func(cur *UpstreamGroup) error {
		if expect != nil && !cur.UpdatedAt.Equal(*expect) {
			return ErrGroupVersionStale
		}
		cur.Name, cur.Members = g.Name, members
		if g.ExternalID != "" {
			cur.ExternalID = g.ExternalID
		}
		return nil
	})
}

func TestUpstreamGroupsHoldOnlyTheConnectorsAccounts(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	b, _ := s.DefaultOrg().CreateSCIMConnector("B", nil)
	alice := activated(t, s, a.ID, "ext-a", "alice")
	bob := activated(t, s, a.ID, "ext-b", "bob")
	other := activated(t, s, b.ID, "ext-o", "other")
	local := createTestUser(t, s)

	g := &Group{Name: "Engineering", SourceConnectorID: a.ID, ExternalID: "grp-1"}
	if err := s.CreateUpstreamGroup(g, []string{alice.ID, bob.ID, alice.ID}, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetUpstreamGroup(a.ID, g.ID)
	if got == nil || got.Name != "Engineering" || len(got.Members) != 2 || got.ExternalID != "grp-1" {
		t.Fatalf("created group: %+v", got)
	}
	for _, bad := range [][]string{{alice.ID, other.ID}, {local.ID}, {g.ID}} {
		bad := bad
		if err := s.CreateUpstreamGroup(&Group{Name: "Bad", SourceConnectorID: a.ID}, bad, nil); !errors.Is(err, ErrGroupMemberForeign) {
			t.Fatalf("foreign member accepted %v: %v", bad, err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM directory_groups WHERE name='Bad'`); n != 0 {
		t.Fatal("a refused create left a group behind")
	}
	if err := s.CreateUpstreamGroup(&Group{Name: "Engineering", SourceConnectorID: a.ID}, nil, nil); !errors.Is(err, ErrGroupNameExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if err := s.CreateUpstreamGroup(&Group{Name: "Other name", SourceConnectorID: a.ID, ExternalID: "grp-1"}, nil, nil); !errors.Is(err, ErrGroupExternalExists) {
		t.Fatalf("duplicate external id: %v", err)
	}
	if got, _ := s.GetUpstreamGroup(b.ID, g.ID); got != nil {
		t.Fatal("another connector could read the group")
	}
	list, total, err := s.ListUpstreamGroups(a.ID, "displayName", "engineering", 1, 10)
	if err != nil || total != 1 || len(list) != 1 || len(list[0].Members) != 2 {
		t.Fatalf("filter: %+v %d %v", list, total, err)
	}

	// Replace is all or nothing: a foreign member in the new set rolls the rename back.
	g.Name = "Renamed"
	if err := replaceGroup(s, a.ID, g, []string{alice.ID, other.ID}, nil); !errors.Is(err, ErrGroupMemberForeign) {
		t.Fatalf("cross-connector member accepted on replace: %v", err)
	}
	if got, _ = s.GetUpstreamGroup(a.ID, g.ID); got.Name != "Engineering" || len(got.Members) != 2 {
		t.Fatalf("refused replace changed the group: %+v", got)
	}
	if err := replaceGroup(s, a.ID, g, []string{bob.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetUpstreamGroup(a.ID, g.ID); got.Name != "Renamed" || len(got.Members) != 1 || got.Members[0] != bob.ID {
		t.Fatalf("replace: %+v", got)
	}
	g.ExternalID = "grp-2"
	if err := replaceGroup(s, a.ID, g, []string{bob.ID}, nil); err == nil {
		t.Fatal("external id changed")
	}
	if err := replaceGroup(s, b.ID, &Group{ID: g.ID, Name: "Hijack"}, nil, nil); !errors.Is(err, ErrGroupTargetMissing) {
		t.Fatalf("another connector replaced the group: %v", err)
	}

	// A local rename of an upstream group is refused; a description edit is fine.
	local2, _ := s.GetUpstreamGroup(a.ID, g.ID)
	if err := s.DefaultOrg().UpdateGroup(&Group{ID: g.ID, Name: "Local name", Description: ""}, nil); !errors.Is(err, ErrGroupSourceOwned) {
		t.Fatalf("local rename of an upstream group: %v", err)
	}
	if err := s.DefaultOrg().UpdateGroup(&Group{ID: g.ID, Name: local2.Name, Description: "local note"}, nil); err != nil {
		t.Fatalf("local description edit refused: %v", err)
	}
}

// Upstream membership drives app access and downstream provisioning, and deleting the
// group removes what it granted without touching its users.
func TestUpstreamGroupMembershipDrivesAccessAndDeletionKeepsUsers(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	alice := activated(t, s, a.ID, "ext-a", "alice")
	g := &Group{Name: "Staff", SourceConnectorID: a.ID}
	if err := s.CreateUpstreamGroup(g, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app, "groups", g.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "target", alice.ID); len(got) != 0 {
		t.Fatalf("access before membership: %+v", got)
	}
	if err := replaceGroup(s, a.ID, g, []string{alice.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "target", alice.ID); len(got) != 1 || got[0].Type != "user.created" {
		t.Fatalf("join did not provision: %+v", got)
	}
	deliverAll(t, s)
	if err := replaceGroup(s, a.ID, g, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := pendingFor(t, s, "target", alice.ID); len(got) != 1 || got[0].Active {
		t.Fatalf("leave did not deprovision: %+v", got)
	}
	if err := replaceGroup(s, a.ID, g, []string{alice.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUpstreamGroup(a.ID, g.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DefaultOrg().GetUserByID(alice.ID); got == nil || got.Status != "active" || got.SourceConnectorID != a.ID {
		t.Fatalf("group deletion touched the user: %+v", got)
	}
	if got := pendingFor(t, s, "target", alice.ID); len(got) != 1 || got[0].Active {
		t.Fatalf("group deletion did not remove the grant: %+v", got)
	}
	if err := s.DeleteUpstreamGroup(a.ID, g.ID, nil, nil); !errors.Is(err, ErrGroupTargetMissing) {
		t.Fatalf("double delete: %v", err)
	}
	// Disconnecting releases the groups it owned as local groups.
	g2 := &Group{Name: "Kept", SourceConnectorID: a.ID, ExternalID: "k"}
	if err := s.CreateUpstreamGroup(g2, []string{alice.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().DeleteSCIMConnector(a.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	groups, _, _ := s.DefaultOrg().ListGroups("Kept", "", 10, 0)
	if len(groups) != 1 || groups[0].SourceConnectorID != "" || groups[0].MemberCount != 1 {
		t.Fatalf("released group: %+v", groups)
	}
}

func TestUpstreamGroupCreateRollsBackWithoutItsAuditRow(t *testing.T) {
	s, _ := newStoreWithUser(t, "admin")
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	alice := activated(t, s, a.ID, "ext-a", "alice")
	g := &Group{Name: "Audited", SourceConnectorID: a.ID}
	if err := s.CreateUpstreamGroup(g, []string{alice.ID}, poisonedAudit(t, s, "scim.group_created", "")); err == nil {
		t.Fatal("group created without its audit row")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM directory_groups WHERE name='Audited'`); n != 0 {
		t.Fatal("group survived the rollback")
	}
}

// A batch membership write reconciles the directory once, not once per member.
func TestUpstreamGroupBulkMembershipReconcilesOnce(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	provisioningFixture(t, s, "target")
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	members := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		u := upstream(t, s, a.ID, "ext-"+string(rune('a'+i%26))+strconvItoa(i), "bulk"+strconvItoa(i))
		members = append(members, u.ID)
	}
	before := reconcileRuns.Load()
	g := &Group{Name: "Bulk", SourceConnectorID: a.ID}
	if err := s.CreateUpstreamGroup(g, members, nil); err != nil {
		t.Fatal(err)
	}
	if runs := reconcileRuns.Load() - before; runs != 1 {
		t.Fatalf("create reconciled %d times for 200 members", runs)
	}
	before = reconcileRuns.Load()
	if err := replaceGroup(s, a.ID, g, members[:100], nil); err != nil {
		t.Fatal(err)
	}
	if runs := reconcileRuns.Load() - before; runs != 1 {
		t.Fatalf("replace reconciled %d times for 100 removals", runs)
	}
	if got, _ := s.GetUpstreamGroup(a.ID, g.ID); len(got.Members) != 100 {
		t.Fatalf("members after replace: %d", len(got.Members))
	}
}

func strconvItoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// A required MFA policy makes the group a local administrator's to change: the upstream
// may not even rename it.
func TestUpstreamRenameOfMFARequiredGroupIsRefused(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	admin := &User{ID: "admin-1", Username: "boss", DisplayName: "Boss", Email: "boss@x.test", PasswordHash: "x", Role: "admin", Status: "active"}
	if err := s.DefaultOrg().CreateUser(admin); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMFAMethod(&MFAMethod{ID: "admin-totp", UserID: admin.ID, MethodType: "totp", EncryptedSecret: "test"}, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "admin-session", UserID: admin.ID, SessionTokenHash: "admin-session", ExpiresAt: at.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at, FactorAuthenticatedAt: &at, FactorMethod: "totp"}}); err != nil {
		t.Fatal(err)
	}
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	alice := activated(t, s, a.ID, "ext-a", "alice")
	g := &Group{Name: "Secure", SourceConnectorID: a.ID}
	if err := s.CreateUpstreamGroup(g, []string{alice.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnrollmentPolicy(enrollmentPolicy("group:"+g.ID, 3600), "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	renamed := *g
	renamed.Name = "Relabelled"
	if err := replaceGroup(s, a.ID, &renamed, []string{alice.ID}, nil); !errors.Is(err, ErrEmergencyAdministrator) {
		t.Fatalf("upstream renamed an MFA-required group: %v", err)
	}
	if got, _ := s.GetUpstreamGroup(a.ID, g.ID); got.Name != "Secure" {
		t.Fatalf("name changed: %+v", got)
	}
	// The same name with the same members is a no-op the upstream may still send.
	if err := replaceGroup(s, a.ID, g, []string{alice.ID}, nil); err != nil {
		t.Fatalf("idempotent replace refused: %v", err)
	}
}

// A conditional write carries the version it read into the transaction.
func TestUpstreamGroupReplaceRejectsStaleVersion(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	alice := activated(t, s, a.ID, "ext-a", "alice")
	g := &Group{Name: "Versioned", SourceConnectorID: a.ID}
	if err := s.CreateUpstreamGroup(g, nil, nil); err != nil {
		t.Fatal(err)
	}
	read, _ := s.GetUpstreamGroup(a.ID, g.ID)
	stale := read.UpdatedAt
	first := read.Group
	first.Name = "Versioned 2"
	if err := replaceGroup(s, a.ID, &first, []string{alice.ID}, &stale); err != nil {
		t.Fatalf("first conditional write: %v", err)
	}
	second := read.Group
	second.Name = "Versioned 3"
	if err := replaceGroup(s, a.ID, &second, nil, &stale); !errors.Is(err, ErrGroupVersionStale) {
		t.Fatalf("stale write accepted: %v", err)
	}
	got, _ := s.GetUpstreamGroup(a.ID, g.ID)
	if got.Name != "Versioned 2" || len(got.Members) != 1 {
		t.Fatalf("stale write applied: %+v", got)
	}
	if err := s.DeleteUpstreamGroup(a.ID, g.ID, &stale, nil); !errors.Is(err, ErrGroupVersionStale) {
		t.Fatalf("stale delete accepted: %v", err)
	}
	fresh := got.UpdatedAt
	if err := s.DeleteUpstreamGroup(a.ID, g.ID, &fresh, nil); err != nil {
		t.Fatalf("fresh delete refused: %v", err)
	}
}

// A member a local administrator added never blocks the upstream: its PATCH starts from
// the current members, so only the members it adds must be its own.
func TestLocallyAddedMemberDoesNotBlockUpstreamEdits(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	b, _ := s.DefaultOrg().CreateSCIMConnector("B", nil)
	alice := activated(t, s, a.ID, "ext-a", "alice")
	bob := activated(t, s, a.ID, "ext-b", "bob")
	other := activated(t, s, b.ID, "ext-o", "other")
	local := createTestUser(t, s)
	g := &Group{Name: "Finance", SourceConnectorID: a.ID, ExternalID: "grp-f"}
	if err := s.CreateUpstreamGroup(g, []string{alice.ID, bob.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembershipForSession(g.ID, local.ID, true, "", nil); err != nil {
		t.Fatal(err)
	}
	// The upstream removes alice; the set it writes still holds the local member.
	if err := replaceGroup(s, a.ID, g, []string{bob.ID, local.ID}, nil); err != nil {
		t.Fatalf("upstream removal refused because of a local member: %v", err)
	}
	got, _ := s.GetUpstreamGroup(a.ID, g.ID)
	if got == nil || len(got.Members) != 2 {
		t.Fatalf("after removal: %+v", got)
	}
	if err := replaceGroup(s, a.ID, g, []string{bob.ID, local.ID, other.ID}, nil); !errors.Is(err, ErrGroupMemberForeign) {
		t.Fatalf("upstream added another connector's account: %v", err)
	}
}
