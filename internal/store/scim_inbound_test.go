package store

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func upstream(t *testing.T, s *Store, connectorID, external, username string) *User {
	t.Helper()
	u := &User{Username: username, DisplayName: strings.ToUpper(username), Email: username + "@up.test", SourceConnectorID: connectorID, ExternalID: external, SourceActive: true}
	if err := s.CreateUpstreamUser(u, nil); err != nil {
		t.Fatal(err)
	}
	return u
}

// upstreamWrite sends u as the upstream's whole view of the account: its profile, active
// flag and external id, plus a role the store must ignore.
func upstreamWrite(s *Store, u *User) error {
	_, err := s.UpdateUpstreamUser(u.SourceConnectorID, u.ID, nil, func(n *User) error {
		n.Username, n.DisplayName, n.Email, n.SourceActive, n.ExternalID, n.Role = u.Username, u.DisplayName, u.Email, u.SourceActive, u.ExternalID, u.Role
		return nil
	})
	return err
}

func TestSCIMConnectorTokensAreHashedScopedAndRevocable(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	c, err := s.DefaultOrg().CreateSCIMConnector("Upstream", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, tok, err := s.DefaultOrg().IssueSCIMToken(c.ID, "write", nil)
	if err != nil || !strings.HasPrefix(raw, "scim_") || tok.ID == "" {
		t.Fatalf("issue: %q %+v %v", raw, tok, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM scim_connector_tokens WHERE token_hash=? OR token_hash=?`, raw, strings.TrimPrefix(raw, "scim_")); n != 0 {
		t.Fatal("raw token stored")
	}
	got, scope, err := s.AuthenticateSCIMToken(raw)
	if err != nil || got.ID != c.ID || scope != "write" {
		t.Fatalf("authenticate: %+v %q %v", got, scope, err)
	}
	if list, _ := s.ListSCIMConnectorTokens(c.ID); len(list) != 1 || list[0].LastUsedAt == nil || list[0].RevokedAt != nil {
		t.Fatalf("tokens after use: %+v", list)
	}
	if _, _, err := s.AuthenticateSCIMToken("scim_nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
	readRaw, _, err := s.DefaultOrg().IssueSCIMToken(c.ID, "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().RevokeSCIMToken(c.ID, tok.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AuthenticateSCIMToken(raw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token still works: %v", err)
	}
	if err := s.DefaultOrg().RevokeSCIMToken(c.ID, tok.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double revoke: %v", err)
	}
	if _, scope, err := s.AuthenticateSCIMToken(readRaw); err != nil || scope != "read" {
		t.Fatalf("read token: %q %v", scope, err)
	}
	if err := s.DefaultOrg().UpdateSCIMConnector(c.ID, "Upstream", "disabled", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AuthenticateSCIMToken(readRaw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token of a disabled connector still works: %v", err)
	}
	if _, _, err := s.DefaultOrg().IssueSCIMToken("missing", "read", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token for a missing connector: %v", err)
	}
	if _, _, err := s.DefaultOrg().IssueSCIMToken(c.ID, "admin", nil); err == nil {
		t.Fatal("unknown scope accepted")
	}
}

func TestIssuingATokenRollsBackWithoutItsAuditRow(t *testing.T) {
	t.Parallel()
	s, _ := newStoreWithUser(t, "admin")
	c, _ := s.DefaultOrg().CreateSCIMConnector("Upstream", nil)
	if _, _, err := s.DefaultOrg().IssueSCIMToken(c.ID, "write", poisonedAudit(t, s, "admin.scim_token_issued", c.ID)); err == nil {
		t.Fatal("token issued without its audit row")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM scim_connector_tokens`); n != 0 {
		t.Fatal("token row survived the rollback")
	}
}

// An upstream account is keyed by connector and external id, never takes over a local
// account, and is invisible to other connectors.
func TestUpstreamUsersAreKeyedByConnectorAndExternalID(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	a, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	b, _ := s.DefaultOrg().CreateSCIMConnector("B", nil)
	local := createTestUser(t, s)
	u := upstream(t, s, a.ID, "ext-1", "alice")
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if !stored.Pending || stored.Status != "active" && stored.Status != "disabled" || stored.Status != "disabled" || stored.PasswordHash != "" || stored.Role != "user" {
		t.Fatalf("upstream account: %+v", stored)
	}
	for _, dup := range []*User{
		{Username: "other", Email: "other@up.test", SourceConnectorID: a.ID, ExternalID: "ext-1", SourceActive: true},
		{Username: "alice", Email: "x@up.test", SourceConnectorID: b.ID, ExternalID: "ext-9", SourceActive: true},
		{Username: "fresh", Email: local.Email, SourceConnectorID: a.ID, ExternalID: "ext-2", SourceActive: true},
		{Username: local.Username, Email: "fresh@up.test", SourceConnectorID: a.ID, ExternalID: "ext-3", SourceActive: true},
	} {
		if err := s.CreateUpstreamUser(dup, nil); !errors.Is(err, ErrUserConflict) {
			t.Fatalf("conflict not reported for %+v: %v", dup, err)
		}
	}
	if err := s.CreateUpstreamUser(&User{Username: "nobody", Email: "n@up.test", SourceConnectorID: a.ID}, nil); err == nil {
		t.Fatal("upstream account without external id accepted")
	}
	// An identifier may not shadow another account across the username/email boundary.
	if err := s.CreateUpstreamUser(&User{Username: local.Email, Email: "shadow@up.test", SourceConnectorID: a.ID, ExternalID: "ext-4", SourceActive: true}, nil); !errors.Is(err, ErrUserConflict) {
		t.Fatalf("userName equal to a local email accepted: %v", err)
	}
	if err := s.CreateUpstreamUser(&User{Username: "shadow", Email: local.Username, SourceConnectorID: a.ID, ExternalID: "ext-5", SourceActive: true}, nil); !errors.Is(err, ErrUserConflict) {
		t.Fatalf("email equal to a local username accepted: %v", err)
	}
	renamed, _ := s.DefaultOrg().GetUserByID(u.ID)
	renamed.Username = local.Email
	if err := upstreamWrite(s, renamed); !errors.Is(err, ErrUserConflict) {
		t.Fatalf("rename onto a local email accepted: %v", err)
	}
	if got, _ := s.GetUpstreamUser(b.ID, u.ID); got != nil {
		t.Fatal("another connector could read the account")
	}
	if got, _ := s.GetUpstreamUser(a.ID, local.ID); got != nil {
		t.Fatal("a connector could read a local account")
	}
	upstream(t, s, a.ID, "ext-2", "bob")
	list, total, err := s.ListUpstreamUsers(a.ID, "externalId", "ext-2", 1, 100)
	if err != nil || total != 1 || len(list) != 1 || list[0].Username != "bob" {
		t.Fatalf("filter: %+v %d %v", list, total, err)
	}
	list, total, _ = s.ListUpstreamUsers(a.ID, "", "", 2, 1)
	if total != 2 || len(list) != 1 || list[0].Username != "bob" {
		t.Fatalf("page: %+v %d", list, total)
	}
	if _, _, err := s.ListUpstreamUsers(a.ID, "displayName", "x", 1, 10); err == nil {
		t.Fatal("unsupported attribute accepted")
	}
	if _, total, _ := s.ListUpstreamUsers(a.ID, "userName", local.Username, 1, 10); total != 0 {
		t.Fatal("local account listed for a connector")
	}
}

// The upstream's active flag drives status only within what the local administrator
// allows: a local disable holds until a local administrator lifts it.
func TestUpstreamActiveFlagRespectsTheLocalOverride(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	c, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	u := upstream(t, s, c.ID, "ext-1", "alice")
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	seedSession(t, s, u.ID, now.Add(time.Hour), now)
	stored, _ := s.DefaultOrg().GetUserByID(u.ID)
	if stored.Status != "active" {
		t.Fatalf("after activation: %+v", stored)
	}

	stored.SourceActive = false
	if err := upstreamWrite(s, stored); err != nil {
		t.Fatal(err)
	}
	stored, _ = s.DefaultOrg().GetUserByID(u.ID)
	if stored.Status != "active" && stored.Status != "disabled" || stored.Status != "disabled" {
		t.Fatalf("upstream deactivation: %+v", stored)
	}
	if left, _ := s.DefaultOrg().ListUserSessions(u.ID, time.Hour); len(left) != 0 {
		t.Fatal("session survived upstream deactivation")
	}
	stored.SourceActive = true
	if err := upstreamWrite(s, stored); err != nil {
		t.Fatal(err)
	}
	if stored, _ = s.DefaultOrg().GetUserByID(u.ID); stored.Status != "active" {
		t.Fatalf("upstream reactivation: %+v", stored)
	}

	// A local disable is an override the upstream cannot lift.
	stored.LocallyDisabled = true
	stored.ApplySourceState()
	if err := s.UpdateUserWithSyncEvents(stored, true, nil); err != nil {
		t.Fatal(err)
	}
	stored, _ = s.DefaultOrg().GetUserByID(u.ID)
	stored.SourceActive = true
	stored.DisplayName = "Alice Renamed"
	if err := upstreamWrite(s, stored); err != nil {
		t.Fatal(err)
	}
	stored, _ = s.DefaultOrg().GetUserByID(u.ID)
	if stored.Status != "disabled" || !stored.LocallyDisabled || stored.DisplayName != "Alice Renamed" {
		t.Fatalf("upstream undid a local override or lost the profile edit: %+v", stored)
	}
	stored.LocallyDisabled = false
	stored.ApplySourceState()
	if err := s.UpdateUserWithSyncEvents(stored, false, nil); err != nil {
		t.Fatal(err)
	}
	if stored, _ = s.DefaultOrg().GetUserByID(u.ID); stored.Status != "active" {
		t.Fatalf("lifting the override: %+v", stored)
	}

	// The external id is immutable and local role decisions are not the upstream's.
	stored.ExternalID = "ext-2"
	if err := upstreamWrite(s, stored); err == nil {
		t.Fatal("external id changed")
	}
	stored, _ = s.DefaultOrg().GetUserByID(u.ID)
	stored.Role = "admin"
	if err := upstreamWrite(s, stored); err != nil {
		t.Fatal(err)
	}
	if stored, _ = s.DefaultOrg().GetUserByID(u.ID); stored.Role != "user" {
		t.Fatal("upstream granted a local role")
	}
}

func TestDeletingAConnectorTransfersOrDisablesItsUsers(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	keep, _ := s.DefaultOrg().CreateSCIMConnector("Keep", nil)
	drop, _ := s.DefaultOrg().CreateSCIMConnector("Drop", nil)
	k := upstream(t, s, keep.ID, "k-1", "kept")
	d := upstream(t, s, drop.ID, "d-1", "dropped")
	for _, u := range []*User{k, d} {
		raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
		if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.DefaultOrg().IssueSCIMToken(keep.ID, "write", nil); err != nil {
		t.Fatal(err)
	}

	n, err := s.DefaultOrg().DeleteSCIMConnector(keep.ID, false, nil)
	if err != nil || n != 1 {
		t.Fatalf("transfer: %d %v", n, err)
	}
	after, _ := s.DefaultOrg().GetUserByID(k.ID)
	if after.SourceConnectorID != "" || after.ExternalID != "" || after.Status != "active" {
		t.Fatalf("transferred account: %+v", after)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM scim_connector_tokens`); n != 0 {
		t.Fatal("tokens outlived the connector")
	}

	// Disabling the owned accounts may not remove the last active administrator.
	promoted, _ := s.DefaultOrg().GetUserByID(d.ID)
	promoted.Role = "admin"
	if err := s.UpdateUserWithSyncEvents(promoted, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().DeleteSCIMConnector(drop.ID, true, nil); !errors.Is(err, ErrLastActiveAdmin) {
		t.Fatalf("disconnect disabled the last administrator: %v", err)
	}
	if still, _ := s.DefaultOrg().GetUserByID(d.ID); still.Status != "active" || still.SourceConnectorID != drop.ID {
		t.Fatalf("refused disconnect changed the account: %+v", still)
	}
	localAdmin := createTestUser(t, s)
	localAdmin.Role = "admin"
	if err := s.UpdateUserWithSyncEvents(localAdmin, false, nil); err != nil {
		t.Fatal(err)
	}
	n, err = s.DefaultOrg().DeleteSCIMConnector(drop.ID, true, nil)
	if err != nil || n != 1 {
		t.Fatalf("deactivate: %d %v", n, err)
	}
	after, _ = s.DefaultOrg().GetUserByID(d.ID)
	if after.SourceConnectorID != "" || after.Status != "disabled" {
		t.Fatalf("deactivated account: %+v", after)
	}
	if _, err := s.DefaultOrg().DeleteSCIMConnector(drop.ID, true, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
}

// A local disable that lands while the upstream is writing is never lost: whichever
// commits last, the override and the disabled status survive.
func TestLocalOverrideSurvivesAConcurrentUpstreamWrite(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	c, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	u := upstream(t, s, c.ID, "ext-1", "alice")
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	fromUpstream, _ := s.DefaultOrg().GetUserByID(u.ID)
	fromAdmin, _ := s.DefaultOrg().GetUserByID(u.ID)
	fromUpstream.SourceActive, fromUpstream.DisplayName = true, "Alice Upstream"
	fromAdmin.LocallyDisabled = true
	fromAdmin.ApplySourceState()

	var start, done sync.WaitGroup
	start.Add(1)
	done.Add(2)
	errs := make(chan error, 2)
	go func() {
		defer done.Done()
		start.Wait()
		errs <- upstreamWrite(s, fromUpstream)
	}()
	go func() {
		defer done.Done()
		start.Wait()
		errs <- s.UpdateUserWithSyncEvents(fromAdmin, true, nil)
	}()
	start.Done()
	done.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	after, _ := s.DefaultOrg().GetUserByID(u.ID)
	if !after.LocallyDisabled || after.Status != "disabled" {
		t.Fatalf("override lost to a concurrent upstream write: %+v", after)
	}
}

// The mirror image: an upstream deactivation that lands while an administrator is editing
// something else is never undone by the administrator's stale copy of the row.
func TestUpstreamDeactivationSurvivesAConcurrentLocalEdit(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	// A local administrator exists so the promoted upstream account is never the last one.
	localAdmin := createTestUser(t, s)
	localAdmin.Role = "admin"
	if err := s.UpdateUserWithSyncEvents(localAdmin, false, nil); err != nil {
		t.Fatal(err)
	}
	c, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	u := upstream(t, s, c.ID, "ext-1", "alice")
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	fromUpstream, _ := s.DefaultOrg().GetUserByID(u.ID)
	fromAdmin, _ := s.DefaultOrg().GetUserByID(u.ID)
	fromUpstream.SourceActive = false
	fromAdmin.Role = "admin"

	var start, done sync.WaitGroup
	start.Add(1)
	done.Add(2)
	errs := make(chan error, 2)
	go func() {
		defer done.Done()
		start.Wait()
		errs <- upstreamWrite(s, fromUpstream)
	}()
	go func() {
		defer done.Done()
		start.Wait()
		errs <- s.UpdateUserWithSyncEvents(fromAdmin, false, nil)
	}()
	start.Done()
	done.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	after, _ := s.DefaultOrg().GetUserByID(u.ID)
	if after.SourceActive || after.Status != "disabled" || after.Role != "admin" {
		t.Fatalf("upstream deactivation lost to a concurrent local edit: %+v", after)
	}
}

// An upstream rename or address change racing a local promotion is either kept or, once
// the account is an administrator, refused whole; neither write is lost.
func TestUpstreamProfileSurvivesAConcurrentLocalEdit(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	localAdmin := createTestUser(t, s)
	localAdmin.Role = "admin"
	if err := s.UpdateUserWithSyncEvents(localAdmin, false, nil); err != nil {
		t.Fatal(err)
	}
	c, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	u := upstream(t, s, c.ID, "ext-1", "alice")
	raw, _ := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "email", time.Hour, nil)
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	fromUpstream, _ := s.DefaultOrg().GetUserByID(u.ID)
	fromAdmin, _ := s.DefaultOrg().GetUserByID(u.ID)
	if fromAdmin.EmailVerifiedAt == nil {
		t.Fatal("mailed activation did not verify the address")
	}
	fromUpstream.Username, fromUpstream.DisplayName, fromUpstream.Email = "alice.moved", "Alice Moved", "alice.moved@up.test"
	fromAdmin.Role = "admin"

	var start, done sync.WaitGroup
	start.Add(1)
	done.Add(2)
	errs := make(chan error, 2)
	go func() {
		defer done.Done()
		start.Wait()
		errs <- upstreamWrite(s, fromUpstream)
	}()
	go func() {
		defer done.Done()
		start.Wait()
		errs <- s.UpdateUserWithSyncEvents(fromAdmin, false, nil)
	}()
	start.Done()
	done.Wait()
	close(errs)
	refused := false
	for err := range errs {
		if errors.Is(err, ErrPrivilegedIdentity) {
			refused = true
		} else if err != nil {
			t.Fatal(err)
		}
	}
	after, _ := s.DefaultOrg().GetUserByID(u.ID)
	// Promotion first refuses the rename outright; the rename first is kept.
	want := fromUpstream
	if refused {
		want = u
	}
	if after.Username != want.Username || after.DisplayName != want.DisplayName || after.Email != want.Email || after.Role != "admin" {
		t.Fatalf("refused=%v, upstream profile lost to a concurrent local edit: %+v", refused, after)
	}
}

// An upstream cannot re-address or rename an account that was made an administrator or
// given a delegation locally: the address would receive that account's password reset.
func TestUpstreamCannotChangePrivilegedIdentifiers(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	c, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)
	admin := upstream(t, s, c.ID, "ext-1", "alice")
	admin.Role = "admin"
	if err := s.UpdateUserWithSyncEvents(admin, false, nil); err != nil {
		t.Fatal(err)
	}
	helpdesk := upstream(t, s, c.ID, "ext-2", "bob")
	if err := s.DefaultOrg().SetDelegations(helpdesk.ID, Delegations{Helpdesk: true}, nil); err != nil {
		t.Fatal(err)
	}
	plain := upstream(t, s, c.ID, "ext-3", "carol")

	for _, u := range []*User{admin, helpdesk} {
		for _, change := range []func(*User){
			func(n *User) { n.Email = "attacker@evil.test" },
			func(n *User) { n.Username = "renamed" },
		} {
			next, _ := s.DefaultOrg().GetUserByID(u.ID)
			change(next)
			if err := upstreamWrite(s, next); !errors.Is(err, ErrPrivilegedIdentity) {
				t.Fatalf("%s: err = %v, want ErrPrivilegedIdentity", u.Username, err)
			}
			if got, _ := s.DefaultOrg().GetUserByID(u.ID); got.Email != u.Email || got.Username != u.Username {
				t.Fatalf("%s changed anyway: %+v", u.Username, got)
			}
		}
		// Other upstream fields still flow.
		next, _ := s.DefaultOrg().GetUserByID(u.ID)
		next.DisplayName = "Renamed Display"
		if err := upstreamWrite(s, next); err != nil {
			t.Fatalf("%s display name: %v", u.Username, err)
		}
	}

	next, _ := s.DefaultOrg().GetUserByID(plain.ID)
	next.Email, next.Username = "carol.new@up.test", "carol.new"
	if err := upstreamWrite(s, next); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DefaultOrg().GetUserByID(plain.ID); got.Email != "carol.new@up.test" || got.Username != "carol.new" {
		t.Fatalf("ordinary account not updated: %+v", got)
	}
}

// Activation never outranks the source state: an owned account the upstream marks
// inactive, or a local override holds down, gets no link, and a link that slipped through
// (issued before the flag flipped) still yields a disabled account.
func TestActivationDerivesStatusFromSourceState(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	c, _ := s.DefaultOrg().CreateSCIMConnector("A", nil)

	inactive := &User{Username: "inactive", DisplayName: "Inactive", Email: "inactive@up.test", SourceConnectorID: c.ID, ExternalID: "ext-i", SourceActive: false}
	if err := s.CreateUpstreamUser(inactive, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().IssueAccountToken(inactive.ID, "activation", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link issued for an upstream-inactive account: %v", err)
	}

	// A link issued while the upstream wanted the account active, then deactivated.
	flipped := upstream(t, s, c.ID, "ext-f", "flipped")
	raw, err := s.DefaultOrg().IssueAccountToken(flipped.ID, "activation", "manual", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET source_active=FALSE WHERE id=?`, flipped.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	got, _ := s.DefaultOrg().GetUserByID(flipped.ID)
	if got.Pending || got.Status != "disabled" || !got.HasPassword {
		t.Fatalf("activation outranked the upstream's inactive flag: %+v", got)
	}

	// The same with a local override in force.
	held := upstream(t, s, c.ID, "ext-h", "held")
	raw, _ = s.DefaultOrg().IssueAccountToken(held.ID, "activation", "manual", time.Hour, nil)
	if _, err := s.db.Exec(`UPDATE users SET locally_disabled=TRUE WHERE id=?`, held.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.DefaultOrg().GetUserByID(held.ID); got.Pending || got.Status != "disabled" || !got.LocallyDisabled {
		t.Fatalf("activation outranked a local override: %+v", got)
	}
	if _, err := s.DefaultOrg().IssueAccountToken(held.ID, "activation", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activation link issued for a locally disabled account: %v", err)
	}

	// Lifting the override or the upstream flag later makes the account active with the
	// password that was set.
	got, _ = s.DefaultOrg().GetUserByID(held.ID)
	got.LocallyDisabled = false
	got.ApplySourceState()
	if err := s.UpdateUserWithSyncEvents(got, false, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.DefaultOrg().GetUserByID(held.ID); got.Status != "active" {
		t.Fatalf("lifting the override after activation: %+v", got)
	}
}

// An invitee the upstream deactivated must not activate through a link issued earlier
// once the connector is disconnected and the account becomes local.
func TestDisconnectExpiresLinksOfShutOutInvitees(t *testing.T) {
	t.Parallel()
	for _, disable := range []bool{false, true} {
		s, cleanup := setupTestStore(t)
		c, _ := s.DefaultOrg().CreateSCIMConnector("Entra", nil)
		u := upstream(t, s, c.ID, "ext-1", "leaver")
		raw, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		u.SourceActive = false
		if err := upstreamWrite(s, u); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DefaultOrg().DeleteSCIMConnector(c.ID, disable, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RedeemAccountToken(raw, "activation", 1, 0, []byte("fixture-record"), nil); err == nil {
			t.Fatalf("disable=%v: a deactivated invitee activated after the disconnect", disable)
		}
		if got, _ := s.DefaultOrg().GetUserByID(u.ID); got == nil || got.Status == "active" {
			t.Fatalf("disable=%v: account %+v", disable, got)
		}
		cleanup()
	}
}
