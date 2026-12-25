package store

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestStepUpCompletionIsAtomicAndCancellable(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	user := createTestUser(t, s)
	now := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "session", UserID: user.ID, SessionTokenHash: "session", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	newChallenge := func(id string) *StepUpChallenge {
		c := &StepUpChallenge{TokenHash: id, UserID: user.ID, SessionID: "session", Operation: "DELETE /api/user/passkeys/key", Method: "webauthn", Proof: "proof", PrimaryAuthenticatedAt: now, ExpiresAt: now.Add(time.Minute)}
		if err := s.CreateStepUpChallenge(c, nil); err != nil {
			t.Fatal(err)
		}
		return c
	}
	grant := func(c *StepUpChallenge) *StepUpToken {
		return &StepUpToken{ID: c.TokenHash, TokenHash: c.TokenHash, UserID: c.UserID, SessionID: c.SessionID, Operation: c.Operation, FactorMethod: c.Method, ExpiresAt: c.ExpiresAt}
	}
	c := newChallenge("audit")
	if _, err := s.db.Exec(dialect(s, `CREATE TRIGGER fail_step_up_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit failed'); END`)); err != nil {
		t.Fatal(err)
	}
	rejected := *c
	rejected.TokenHash = "audit-start"
	if err := s.CreateStepUpChallenge(&rejected, &AuditEvent{ID: "start-event", Action: "auth.step_up_challenge", Outcome: "success", CreatedAt: now}); err == nil || !strings.Contains(err.Error(), "audit failed") {
		t.Fatalf("expected injected audit failure, got %v", err)
	}
	if saved, err := s.GetStepUpChallenge(rejected.TokenHash, rejected.UserID, rejected.SessionID); err != nil || saved != nil {
		t.Fatal("failed audit left pending challenge")
	}
	if ok, err := s.CompleteStepUpChallenge(c, grant(c), &AuditEvent{ID: "event", Action: "auth.step_up", Outcome: "success", CreatedAt: now}); err == nil || !strings.Contains(err.Error(), "audit failed") || ok {
		t.Fatalf("expected injected audit failure, got %v (completed %v)", err, ok)
	}
	if saved, err := s.GetStepUpChallenge(c.TokenHash, c.UserID, c.SessionID); err != nil || saved == nil {
		t.Fatal("failed audit consumed challenge")
	}
	if ok, err := s.HasValidStepUpToken(c.TokenHash, c.UserID, c.SessionID, c.Operation); err != nil || ok {
		t.Fatal("failed audit left grant")
	}
	if _, err := s.db.Exec(dialect(s, "DROP TRIGGER fail_step_up_audit")); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if ok, err := s.CompleteStepUpChallenge(c, grant(c), nil); err != nil {
				t.Error(err)
			} else if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("completion winners: %d", wins.Load())
	}
	if err := s.CancelStepUp(c.TokenHash, c.UserID, c.SessionID); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeStepUpToken(c.TokenHash, c.UserID, c.SessionID, c.Operation); err != nil || ok {
		t.Fatal("late cancellation left spendable grant")
	}

	c = newChallenge("spend")
	if err := s.CreateStepUpToken(grant(c), nil); err != nil {
		t.Fatal(err)
	}
	wins.Store(0)
	for range 8 {
		wg.Go(func() {
			if ok, err := s.ConsumeStepUpToken(c.TokenHash, c.UserID, c.SessionID, c.Operation); err != nil {
				t.Error(err)
			} else if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("spending winners: %d", wins.Load())
	}

	for _, id := range []string{"expired", "attempts", "revoked"} {
		c = newChallenge(id)
		switch id {
		case "expired":
			if _, err := s.db.Exec("UPDATE step_up_challenges SET expires_at = ? WHERE token_hash = ?", now.Add(-time.Second), id); err != nil {
				t.Fatal(err)
			}
		case "attempts":
			for range 5 {
				if err := s.FailStepUpChallenge(id); err != nil {
					t.Fatal(err)
				}
			}
		case "revoked":
			if err := s.DeleteSession("session"); err != nil {
				t.Fatal(err)
			}
		}
		if saved, err := s.GetStepUpChallenge(c.TokenHash, c.UserID, c.SessionID); err != nil || saved != nil {
			t.Fatalf("%s challenge survived: %v", id, err)
		}
		if ok, err := s.CompleteStepUpChallenge(c, grant(c), nil); err != nil || ok {
			t.Fatalf("%s completion accepted: %v", id, err)
		}
	}
}

func TestStepUpMigrationInvalidatesUnscopedGrants(t *testing.T) {
	t.Parallel()
	SkipOnPostgres(t, "exercises a SQLite legacy migration (pre-version schema, pragma_table_info or sqlite_master)")
	s, cleanup := setupTestStore(t)
	defer cleanup()
	user := createTestUser(t, s)
	now := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "session", UserID: user.ID, SessionTokenHash: "session", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO step_up_tokens(id,user_id,session_id,token_hash,expires_at,created_at) VALUES ('legacy',?,'session','legacy',?,?)`, user.ID, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"operation", "factor_method"} {
		if _, err := s.db.Exec("ALTER TABLE step_up_tokens DROP COLUMN " + column); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrateStepUpChallenges(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM step_up_tokens").Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy grant survived: %v", err)
	}
	if err := s.CreateStepUpToken(&StepUpToken{ID: "new", UserID: user.ID, SessionID: "session", TokenHash: "new", Operation: "POST /api/admin/users", ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateStepUpChallenges(); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.HasValidStepUpToken("new", user.ID, "session", "POST /api/admin/users"); err != nil || !ok {
		t.Fatalf("repeat migration removed scoped grant: %v", err)
	}
}

// A challenge started before a password change carries the old password's proof; it must not
// finish into a grant afterwards, even in the session that made the change (issue #136 review).
func TestPasswordChangeBurnsPendingStepUpChallenges(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	user := createTestUser(t, s)
	now := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "session", UserID: user.ID, SessionTokenHash: "session", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	c := &StepUpChallenge{TokenHash: "pending", UserID: user.ID, SessionID: "session", Operation: "POST /api/user/password", Method: "push", Proof: "proof", PrimaryAuthenticatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := s.CreateStepUpChallenge(c, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().ChangePassword(user.ID, "session", 1, 0, []byte("changed"), nil); err != nil {
		t.Fatal(err)
	}
	if saved, err := s.GetStepUpChallenge(c.TokenHash, c.UserID, c.SessionID); err != nil || saved != nil {
		t.Fatalf("challenge survived the password change: %v", err)
	}
	grant := &StepUpToken{ID: "grant", TokenHash: c.TokenHash, UserID: c.UserID, SessionID: c.SessionID, Operation: c.Operation, FactorMethod: c.Method, ExpiresAt: c.ExpiresAt}
	if ok, err := s.CompleteStepUpChallenge(c, grant, nil); err != nil || ok {
		t.Fatalf("pre-change challenge completed: %v %v", ok, err)
	}
}

// A sign-in that proved the old password but not yet its second factor must not finish
// after a password change or an access revocation.
func TestPasswordChangeAndRevocationSpendPendingMFALogins(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	user := createTestUser(t, s)
	now := time.Now().UTC()
	pending := func(hash string) {
		t.Helper()
		if err := s.CreateMFAToken(&MFAToken{ID: hash, UserID: user.ID, TokenHash: hash, ExpiresAt: now.Add(time.Minute), PrimaryAuthenticatedAt: &now}); err != nil {
			t.Fatal(err)
		}
	}
	live := func(hash string) bool {
		t.Helper()
		tok, err := s.GetValidMFAToken(hash, 5)
		if err != nil {
			t.Fatal(err)
		}
		return tok != nil
	}
	if err := s.CreateSession(&Session{ID: "session", UserID: user.ID, SessionTokenHash: "session", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	pending("before-change")
	if err := s.DefaultOrg().ChangePassword(user.ID, "session", 1, 0, []byte("changed"), nil); err != nil {
		t.Fatal(err)
	}
	if live("before-change") {
		t.Fatal("pending MFA login survived the password change")
	}
	pending("before-revoke")
	if err := s.DefaultOrg().RevokeUserAccess(user.ID, nil); err != nil {
		t.Fatal(err)
	}
	if live("before-revoke") {
		t.Fatal("pending MFA login survived the revocation")
	}
}

// A sign-in that proved a password which a change, reset or disable replaced while push
// was being dispatched gets no MFA token: the cleanup already ran and would miss it.
func TestMFATokenNotIssuedAfterThePasswordChanged(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	user := createTestUser(t, s)
	now := time.Now().UTC()
	issue := func(id string) error {
		return s.CreateMFAToken(&MFAToken{ID: id, UserID: user.ID, TokenHash: id, ExpiresAt: now.Add(time.Minute), PrimaryAuthenticatedAt: &now, ProvenCredential: "v0"})
	}
	if err := issue("current"); err != nil {
		t.Fatalf("token for the current password: %v", err)
	}
	session := seedSession(t, s, user.ID, now.Add(time.Hour), now)
	if err := s.DefaultOrg().ChangePassword(user.ID, session, 1, 0, []byte("changed"), nil); err != nil {
		t.Fatal(err)
	}
	if err := issue("stale"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token for a replaced password: %v", err)
	}
	if tok, err := s.GetValidMFAToken("stale", 5); err != nil || tok != nil {
		t.Fatalf("stale token stored: %v %v", tok, err)
	}
}

// ConsumeFactorStepUpToken and HasValidFactorStepUpToken: in a hosted (customer) org only a
// grant that proved a real factor counts; a password-only or recovery-code grant is refused
// and left unspent. Outside customer orgs any grant for the operation counts.
func TestFactorStepUpGrant(t *testing.T) {
	t.Parallel()
	s, local := newStoreWithUser(t, "user")
	tenant, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	hosted := &User{ID: "hosted", Username: "hosted", Email: "hosted@example.test", Role: "user", Status: "active", PasswordHash: "hash"}
	if err := s.Org(tenant).CreateUser(hosted); err != nil {
		t.Fatal(err)
	}
	grant := func(user, factor string) (hash, session string) {
		t.Helper()
		session = uuid.NewString()
		if err := s.CreateSession(&Session{ID: session, UserID: user, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		hash = uuid.NewString()
		if err := s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: user, SessionID: session, TokenHash: hash, Operation: "GET /x", FactorMethod: factor, ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
			t.Fatal(err)
		}
		return hash, session
	}
	for _, c := range []struct {
		user, factor string
		spent        bool
	}{{hosted.ID, "", false}, {hosted.ID, "recovery", false}, {hosted.ID, "totp", true}, {hosted.ID, "push", true}, {hosted.ID, "webauthn", true}, {local.ID, "", true}} {
		hash, session := grant(c.user, c.factor)
		if ok, err := s.HasValidFactorStepUpToken(hash, c.user, session, "GET /x"); err != nil || ok != c.spent {
			t.Fatalf("%s %q: checked %v, want %v (%v)", c.user, c.factor, ok, c.spent, err)
		}
		if spent, err := s.ConsumeFactorStepUpToken(hash, c.user, session, "GET /x"); err != nil || spent != c.spent {
			t.Fatalf("%s %q: spent %v, want %v (%v)", c.user, c.factor, spent, c.spent, err)
		}
		if live, _ := s.HasValidStepUpToken(hash, c.user, session, "GET /x"); live == c.spent {
			t.Fatalf("%s %q: refused grant spent, or spent grant live", c.user, c.factor)
		}
	}
}

// A grant for the password alone counts only while its owner has no second factor. This is apart
// from what EnrollTOTP ends: the grant here is given after the factor, as by a step-up that began
// before it, and a passkey or a phone ends no grant.
func TestPasswordGrantEndsWithTheFirstFactor(t *testing.T) {
	t.Parallel()
	for name, enroll := range map[string]func(*Store, string) error{
		"none": func(*Store, string) error { return nil },
		"totp": func(s *Store, u string) error { return s.SetMFAMethod(newTOTPFor(u), nil) },
		"phone": func(s *Store, u string) error {
			return s.UpsertNativeDevice(&NativeDevice{ID: "d", UserID: u, DeviceName: "d", DeviceIdentifier: "d", PublicKey: "k", IsMFAApprover: true})
		},
		"passkey": func(s *Store, u string) error {
			return s.CreateWebAuthnCredential(&WebAuthnCredential{ID: "p", UserID: u, CredentialID: "p", PublicKeySPKI: "k", Name: "p"}, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, user := newStoreWithUser(t, "user")
			now := time.Now().UTC()
			session := seedSession(t, s, user.ID, now.Add(time.Hour), now)
			if err := enroll(s, user.ID); err != nil {
				t.Fatal(err)
			}
			for _, factor := range []string{"", "recovery", "totp"} {
				want := name == "none" || factor != ""
				grant := stepUpFor(t, s, user.ID, session, factor)
				for what, use := range map[string]func(string, string, string, string) (bool, error){"check": s.HasValidStepUpToken, "check factor": s.HasValidFactorStepUpToken} {
					if ok, err := use(grant, user.ID, session, "op"); err != nil || ok != want {
						t.Errorf("%q, %s: %v %v, want %v", factor, what, ok, err, want)
					}
				}
				if ok, err := s.ConsumeStepUpToken(grant, user.ID, session, "op"); err != nil || ok != want {
					t.Errorf("%q, spend: %v %v, want %v", factor, ok, err, want)
				}
			}
		})
	}
}

// A first authenticator app leaves ordinary sign-ins alone and ends what the password alone had
// opened: unspent grants, pairing codes and sessions that may only enrol. A grant without a
// factor, spent a moment before, replaces nothing.
func TestFirstAuthenticatorAppEndsWhatThePasswordOpened(t *testing.T) {
	t.Parallel()
	s, user := newStoreWithUser(t, "user")
	other := &User{ID: "other", Username: "other", Email: "other@example.test", Role: "user", Status: "active", PasswordHash: "hash"}
	if err := s.DefaultOrg().CreateUser(other); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	session := func(u string) string { return seedSession(t, s, u, now.Add(time.Hour), now) }
	mine, ordinary, enrolling, theirs := session(user.ID), session(user.ID), session(user.ID), session(other.ID)
	for _, id := range []string{mine, enrolling} {
		tenancyExec(t, s, `UPDATE sessions SET enrollment_only=TRUE WHERE id='`+id+`'`)
	}
	grant, late := stepUpFor(t, s, user.ID, mine, ""), stepUpFor(t, s, user.ID, ordinary, "")
	open := []string{stepUpFor(t, s, user.ID, mine, ""), stepUpFor(t, s, user.ID, ordinary, "")}
	kept := stepUpFor(t, s, other.ID, theirs, "")
	for _, g := range []string{grant, late} {
		tenancyExec(t, s, `UPDATE step_up_tokens SET used_at=created_at WHERE token_hash='`+g+`'`)
	}
	for _, u := range []string{user.ID, other.ID} {
		if err := s.CreateDevicePairingToken(&DevicePairingToken{ID: uuid.NewString(), UserID: u, TokenHash: uuid.NewString(), PINHash: uuid.NewString(), ProofKey: "k", ExpiresAt: now.Add(time.Minute)}, nil); err != nil {
			t.Fatal(err)
		}
	}

	first := newTOTPFor(user.ID)
	if err := s.DefaultOrg().EnrollTOTP(first, mine, grant, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{mine, ordinary, theirs} {
		if count(t, s, `SELECT COUNT(*) FROM sessions WHERE id=?`, id) != 1 {
			t.Errorf("session %s ended", id)
		}
	}
	if count(t, s, `SELECT COUNT(*) FROM sessions WHERE id=?`, enrolling) != 0 {
		t.Error("another session that may only enrol goes on")
	}
	for _, g := range open {
		if count(t, s, `SELECT COUNT(*) FROM step_up_tokens WHERE token_hash=? AND used_at IS NULL`, g) != 0 {
			t.Error("a grant for the password alone is still open")
		}
	}
	if count(t, s, `SELECT COUNT(*) FROM step_up_tokens WHERE token_hash=? AND used_at IS NULL`, kept) != 1 {
		t.Error("somebody else's grant was spent")
	}
	for u, want := range map[string]int{user.ID: 0, other.ID: 1} {
		if codes, err := s.ListValidDevicePairingTokens(u); err != nil || len(codes) != want {
			t.Errorf("%s: %d pairing codes %v, want %d", u, len(codes), err, want)
		}
	}
	if err := s.DefaultOrg().EnrollTOTP(newTOTPFor(user.ID), ordinary, late, nil); !errors.Is(err, ErrStepUpNeedsFactor) {
		t.Errorf("a replacement for the password alone: %v", err)
	}
	if m, err := s.GetMFAMethod(user.ID, "totp"); err != nil || m.EncryptedSecret != first.EncryptedSecret {
		t.Errorf("the authenticator app was replaced: %v", err)
	}
}

// A recovery code means something was lost: a first authenticator app set up with one, or from a
// sign-in with one, ends every other session.
func TestAuthenticatorAppAfterRecoveryEndsOtherSessions(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		signIn, grant string
		left          int
	}{"passkey": {"webauthn", "webauthn", 2}, "recovered sign-in": {"recovery", "webauthn", 1}, "recovery grant": {"webauthn", "recovery", 1}} {
		t.Run(name, func(t *testing.T) {
			s, user := newStoreWithUser(t, "user")
			if err := s.CreateWebAuthnCredential(&WebAuthnCredential{ID: "p", UserID: user.ID, CredentialID: "p", PublicKeySPKI: "k", Name: "p"}, nil); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			mine := seedSession(t, s, user.ID, now.Add(time.Hour), now)
			seedSession(t, s, user.ID, now.Add(time.Hour), now)
			tenancyExec(t, s, `UPDATE sessions SET factor_method='`+c.signIn+`' WHERE id='`+mine+`'`)
			if err := s.DefaultOrg().EnrollTOTP(newTOTPFor(user.ID), mine, stepUpFor(t, s, user.ID, mine, c.grant), nil); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM sessions WHERE user_id=?`, user.ID); n != c.left || count(t, s, `SELECT COUNT(*) FROM sessions WHERE id=?`, mine) != 1 {
				t.Fatalf("%d sessions left, want %d", n, c.left)
			}
		})
	}
}
