package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestRestoreHelpUsesStableServiceIdentity(t *testing.T) {
	if help := restoreServiceHelp(); !strings.Contains(help, config.DefaultAppName) {
		t.Fatalf("restore help = %q, want %q", help, config.DefaultAppName)
	}
}

func testStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.NewTest(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// linkToken reads the one-time activation link bootstrap wrote, and returns its token.
func linkToken(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "first-run-password.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, ok := strings.Cut(string(raw), "/activate?token=")
	if !ok || strings.Contains(string(raw), "Password:") {
		t.Fatalf("first-run file holds no activation link, or a password: %q", raw)
	}
	return strings.TrimSpace(token)
}

// activate redeems the link as the browser does: an OPAQUE record, never a password.
func activate(t *testing.T, db *store.Store, token string) *store.User {
	t.Helper()
	u, err := db.RedeemAccountToken(token, "activation", 1, 0, []byte("fixture-opaque-record"), nil)
	if err != nil {
		t.Fatalf("redeeming the bootstrap link: %v", err)
	}
	return u
}

// The owner's rule: no server receives a password. BOOTSTRAP_ADMIN_PASS refuses startup
// instead of being hashed, and -password is refused.
func TestBootstrapRefusesPasswords(t *testing.T) {
	db := testStore(t)
	err := bootstrapOnStart(db, "admin", "a-good-first-password", t.TempDir(), "https://id.example.test", false)
	if err == nil || !strings.Contains(err.Error(), "BOOTSTRAP_ADMIN_PASS is no longer accepted") {
		t.Fatalf("BOOTSTRAP_ADMIN_PASS: %v", err)
	}
	if u, _ := db.GetUserByUsername("admin"); u != nil {
		t.Fatal("an administrator was created from a password")
	}
	if _, err := parseBootstrap([]string{"-password", "a-good-first-password"}); err == nil {
		t.Fatal("bootstrap-admin accepted -password")
	}
}

// First start: a pending administrator with no credential, and a private one-time link that
// activates it. A restart before activation issues a fresh link to the same account.
func TestBootstrapCreatesPendingAdminWithLink(t *testing.T) {
	db := testStore(t)
	dir := t.TempDir()
	if err := bootstrapOnStart(db, "admin", "", dir, "https://id.example.test/", false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "first-run-password.txt"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("link file: %v %v", info, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "first-run-password.txt"))
	if !strings.Contains(string(raw), "https://id.example.test/activate?token=") {
		t.Fatalf("link file: %q", raw)
	}
	first := linkToken(t, dir)
	admin, _ := db.GetUserByUsername("admin")
	if admin == nil || !admin.Pending || admin.Role != "admin" || admin.PasswordHash != "" || admin.HasPassword {
		t.Fatalf("bootstrap admin: %+v", admin)
	}
	if err := bootstrapOnStart(db, "admin", "", dir, "https://id.example.test", false); err != nil {
		t.Fatal(err)
	}
	second := linkToken(t, dir)
	if second == first {
		t.Fatal("restart did not issue a fresh link")
	}
	if again, _ := db.GetUserByUsername("admin"); again == nil || again.ID != admin.ID {
		t.Fatal("restart created a second administrator")
	}
	u := activate(t, db, second)
	if u.Pending || u.Status != "active" || !u.HasPassword {
		t.Fatalf("activated admin: %+v", u)
	}
	if n, err := db.Platform().CountAdmins(); err != nil || n != 1 {
		t.Fatalf("CountAdmins = %d %v", n, err)
	}
	// Once active, bootstrap leaves the account alone and writes nothing new.
	if raw, _, err := bootstrapAdmin(db, "admin", "", "kyidentity-cli"); err != nil || raw != "" {
		t.Fatalf("bootstrap over an active admin: %q %v", raw, err)
	}
}

func TestBootstrapRefusesAnExistingNonAdmin(t *testing.T) {
	db := testStore(t)
	if err := db.DefaultOrg().CreateUser(&store.User{ID: "u1", Username: "admin", Email: "a@x.test", Role: "user", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bootstrapAdmin(db, "admin", "", "test"); err == nil || !strings.Contains(err.Error(), "not an active administrator") {
		t.Fatalf("bootstrap over a user: %v", err)
	}
}

func TestBootstrapHonoursEmailAndAudits(t *testing.T) {
	db := testStore(t)
	raw, _, err := bootstrapAdmin(db, "root", "root@example.test", "kyidentity-cli")
	if err != nil || raw == "" {
		t.Fatalf("bootstrap: %q %v", raw, err)
	}
	u, _ := db.GetUserByUsername("root")
	if u == nil || u.Email != "root@example.test" {
		t.Fatalf("email not honoured: %+v", u)
	}
	for _, action := range []string{"admin.user_created", "admin.account_link_issued"} {
		events, _, err := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: action, Limit: 5})
		if err != nil || len(events) != 1 || events[0].TargetID != u.ID {
			t.Fatalf("%s audit: %+v %v", action, events, err)
		}
	}
}

func TestFirstRunLinkFileIsRemovedAfterAdminSignsIn(t *testing.T) {
	db := testStore(t)
	dir := t.TempDir()
	if err := bootstrapOnStart(db, "admin", "", dir, "https://id.example.test", false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "first-run-password.txt")
	if err := clearFirstRunPasswordFile(db, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the link file was removed before anyone used it")
	}
	admin := activate(t, db, linkToken(t, dir))
	if err := db.CreateSession(&store.Session{ID: "s1", UserID: admin.ID, SessionTokenHash: "h", IPAddress: "1.1.1.1", UserAgent: "t", ExpiresAt: adminSessionExpiry()}); err != nil {
		t.Fatal(err)
	}
	if err := clearFirstRunPasswordFile(db, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the link file survived the administrator's first sign-in")
	}
}

func TestBootstrapMultiTenantUsesStaffOrg(t *testing.T) {
	db := testStore(t)
	if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	if err := bootstrapOnStart(db, "admin", "", t.TempDir(), "https://id.example.test", false); err != nil {
		t.Fatal(err)
	}
	admin, _ := db.GetUserByUsername("admin")
	if admin == nil || admin.Org().String() == store.DefaultOrgID {
		t.Fatalf("admin outside the staff org: %+v", admin)
	}
	if staff, err := db.IsStaffOrg(admin.Org()); err != nil || !staff {
		t.Fatalf("IsStaffOrg = %v %v", staff, err)
	}
	if _, _, err := bootstrapAdmin(db, "rescue", "", "kyidentity-cli"); err != nil {
		t.Fatal(err)
	}
	if rescue, _ := db.GetUserByUsername("rescue"); rescue == nil || rescue.Org() != admin.Org() {
		t.Fatal("rescue administrator outside the staff org")
	}
	if orgs, err := db.Platform().FindOrgs(""); err != nil || len(orgs) != 1 || orgs[0].Kind != "staff" {
		t.Fatalf("FindOrgs = %+v %v", orgs, err)
	}
}

// A replica serves without an administrator and creates none: the operator runs
// bootstrap-admin, which prints the link on their own terminal.
func TestBootstrapReplicatedLeavesItToTheCLI(t *testing.T) {
	db, dir := testStore(t), t.TempDir()
	if err := bootstrapOnStart(db, "admin", "", dir, "https://id.example.test", true); err != nil {
		t.Fatalf("replicated first start: %v", err)
	}
	if u, _ := db.GetUserByUsername("admin"); u != nil {
		t.Fatal("a replica created an administrator")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("files written: %v", left)
	}
}

func TestConcurrentMultiTenantFirstStartsCreateOneStaffOrgAndAdmin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "multi-first-start.db")
	const replicas = 6
	stores := make([]*store.Store, replicas)
	for i := range replicas {
		s, err := store.NewTest(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores[i] = s
	}
	if err := stores[0].SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range replicas {
		wg.Go(func() {
			<-start
			errs[i] = bootstrapOnStart(stores[i], "admin", "", dir, "https://id.example.test", false)
		})
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
	}
	orgs, err := stores[0].Platform().FindOrgs("")
	if err != nil || len(orgs) != 1 || orgs[0].Kind != "staff" {
		t.Fatalf("FindOrgs = %+v %v", orgs, err)
	}
	admin, err := stores[0].GetUserByUsername("admin")
	if err != nil || admin == nil || admin.Org().String() != orgs[0].ID || !admin.Pending {
		t.Fatalf("admin = %+v %v", admin, err)
	}
	activate(t, stores[0], linkToken(t, dir))
}

func TestFreshMultiTenantPostgresBootstrapsStaffOrg(t *testing.T) {
	multi := freshPostgresTenancy(t)
	s, err := openStore(multi)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()

	if err := checkTenancy(multi, s); err != nil {
		t.Fatalf("checkTenancy: %v", err)
	}
	s.SetSealKey(bytes.Repeat([]byte{7}, 32))
	if err := bootstrapOnStart(s, "admin", "", t.TempDir(), "https://id.example.test", false); err != nil {
		t.Fatalf("bootstrapOnStart: %v", err)
	}
	admin, err := s.GetUserByUsername("admin")
	if err != nil || admin == nil {
		t.Fatalf("GetUserByUsername(admin): %v %v", admin, err)
	}
	if admin.Org().String() == store.DefaultOrgID {
		t.Fatalf("multi-tenant Postgres bootstrap placed admin in default org %s", store.DefaultOrgID)
	}
	if staff, err := s.IsStaffOrg(admin.Org()); err != nil || !staff {
		t.Fatalf("IsStaffOrg(%s) = %v, %v; want true", admin.Org(), staff, err)
	}
	orgs, err := s.Platform().FindOrgs("")
	if err != nil || len(orgs) != 1 || orgs[0].ID != admin.Org().String() || orgs[0].Kind != "staff" {
		t.Fatalf("FindOrgs(\"\") = %+v (%v), want 1 staff org %s", orgs, err, admin.Org())
	}
	policies, err := s.ListEnrollmentPolicies()
	if err != nil {
		t.Fatalf("ListEnrollmentPolicies: %v", err)
	}
	var pinned bool
	for _, p := range policies {
		if p.Scope == "administrators" && p.Required && strings.Join(p.AllowedMethods, ",") == "webauthn" && p.GraceSeconds == 0 {
			pinned = true
		}
	}
	if !pinned {
		t.Fatalf("administrators passkey policy was not pinned: %+v", policies)
	}
}
