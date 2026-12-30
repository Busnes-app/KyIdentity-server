package store

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

const removePasskeyOp = "DELETE /api/user/passkeys/"

// passkeyGrant gives userID a session and a grant to delete passkey id, proved by provedBy.
func passkeyGrant(t *testing.T, s *Store, userID, id, provedBy string) StepUpUse {
	t.Helper()
	now := time.Now().UTC()
	g := StepUpUse{TokenHash: uuid.NewString(), SessionID: uuid.NewString(), Operation: removePasskeyOp + id}
	if err := s.CreateSession(&Session{ID: g.SessionID, UserID: userID, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `INSERT INTO step_up_tokens(id,user_id,session_id,token_hash,expires_at,created_at,operation,factor_method,proved_by) VALUES(?,?,?,?,?,?,?,'webauthn',?)`,
		uuid.NewString(), userID, g.SessionID, g.TokenHash, now.Add(time.Minute), now, g.Operation, provedBy)
	return g
}

func addPasskeys(t *testing.T, s *Store, userID string, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = uuid.NewString()
		if err := s.CreateWebAuthnCredential(&WebAuthnCredential{ID: ids[i], UserID: userID, CredentialID: ids[i], PublicKeySPKI: "test", Name: "key"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// customerUser is a customer with a password, or one that signs in with passkeys alone.
func customerUser(t *testing.T, s *Store, passwordless bool) *User {
	t.Helper()
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	u := testOrgUser(t, testOrg(t, s, customerKind), "user")
	if passwordless {
		mustExec(t, s, `UPDATE users SET hosted_passkey=TRUE, password_hash='' WHERE id=?`, u.ID)
	} else {
		mustExec(t, s, `UPDATE users SET password_hash='test' WHERE id=?`, u.ID)
	}
	return u
}

func permitMethods(t *testing.T, s *Store, u *User, mask int) {
	t.Helper()
	mustExec(t, s, `UPDATE enrollment_policies SET required=TRUE,allowed_mask=? WHERE scope=?`, mask, "org:"+u.Org().String())
}

func saveCodes(t *testing.T, s *Store, userID string, n int, confirm bool) []string {
	t.Helper()
	codes := make([]RecoveryCode, n)
	hashes := make([]string, n)
	for i := range codes {
		hashes[i] = RecoveryCodeHMACPrefix + uuid.NewString()
		codes[i] = RecoveryCode{ID: uuid.NewString(), CodeHash: hashes[i]}
	}
	if err := s.ReplaceRecoveryCodes(userID, codes, nil); err != nil {
		t.Fatal(err)
	}
	if confirm {
		if ok, err := s.ConfirmRecoveryCodes(userID, hashes[0], nil); err != nil || !ok {
			t.Fatal("confirm", ok, err)
		}
	}
	return hashes
}

func readiness(t *testing.T, s *Store, userID string) string {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	state, err := recoveryStateTx(tx, userID)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestRecoveryReadiness(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, c := range []struct {
		name         string
		passwordless bool
		codes        int
		confirmed    bool
		mask, keys   int
		want         string
	}{
		{"no codes", false, 0, false, 7, 0, RecoveryCodes},
		{"codes never confirmed", false, 10, false, 7, 0, RecoveryCodes},
		{"one code left", false, 1, true, 7, 0, RecoveryCodes},
		{"two codes", false, 2, true, 7, 0, RecoveryReady},
		{"a code app fits however many passkeys there are", false, 2, true, 1, MaxPasskeysPerUser, RecoveryReady},
		{"only passkeys, with room", false, 2, true, 4, MaxPasskeysPerUser - 1, RecoveryReady},
		{"only passkeys, no room", false, 2, true, 4, MaxPasskeysPerUser, RecoveryPasskeyLimit},
		{"only the phone app", false, 2, true, 2, 0, RecoveryPolicy},
		{"no password, one passkey", true, 10, true, 7, 1, RecoveryPasskeys},
		{"no password, two passkeys", true, 0, false, 7, 2, RecoveryReady},
		{"no password, passkeys not permitted", true, 0, false, 3, 2, RecoveryPolicy},
	} {
		u := customerUser(t, s, c.passwordless)
		permitMethods(t, s, u, c.mask)
		if c.codes > 0 {
			saveCodes(t, s, u.ID, c.codes, c.confirmed)
		}
		addPasskeys(t, s, u.ID, c.keys)
		if got := readiness(t, s, u.ID); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// Staff and single-tenant accounts have no such state.
	for _, o := range []*OrgStore{s.DefaultOrg(), testOrg(t, s, "staff")} {
		if got := readiness(t, s, testOrgUser(t, o, "user").ID); got != "" {
			t.Errorf("%s: %q", o.ID(), got)
		}
	}
	// /me reads it for a hosted session only.
	u := customerUser(t, s, true)
	addPasskeys(t, s, u.ID, 1)
	for session, want := range map[string]string{"": "", "some-session": RecoveryPasskeys} {
		if f, err := s.Org(u.Org()).AccountFacts(u.ID, session); err != nil || f.RecoveryState != want {
			t.Errorf("session %q: %q %v", session, f.RecoveryState, err)
		}
	}
}

func TestConfirmRecoveryCodes(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u, other := customerUser(t, s, false), customerUser(t, s, false)
	try := func(userID, hash string, want bool) {
		t.Helper()
		if ok, err := s.ConfirmRecoveryCodes(userID, hash, nil); err != nil || ok != want {
			t.Fatalf("confirm = %v %v, want %v", ok, err, want)
		}
	}
	hashes := saveCodes(t, s, u.ID, 3, false)
	try(u.ID, "hmac:wrong", false)
	try(other.ID, hashes[0], false)
	mustExec(t, s, `UPDATE recovery_codes SET used_at=? WHERE code_hash=?`, time.Now().UTC(), hashes[2])
	try(u.ID, hashes[2], false)
	if got := readiness(t, s, u.ID); got != RecoveryCodes {
		t.Fatal("a refused code confirmed the set:", got)
	}
	try(u.ID, hashes[0], true)
	try(u.ID, hashes[0], true) // it was not used up
	if got := readiness(t, s, u.ID); got != RecoveryReady {
		t.Fatal(got)
	}
	// A new set is unconfirmed, and the old code no longer confirms.
	saveCodes(t, s, u.ID, 3, false)
	try(u.ID, hashes[0], false)
	if got := readiness(t, s, u.ID); got != RecoveryCodes {
		t.Fatal("a new set counted as confirmed:", got)
	}
	// A server of the previous version replaces the codes and knows nothing of the confirmation.
	hashes = saveCodes(t, s, u.ID, 3, true)
	mustExec(t, s, `DELETE FROM recovery_codes WHERE user_id=?`, u.ID)
	for i := range 3 {
		mustExec(t, s, `INSERT INTO recovery_codes(id,user_id,code_hash,created_at) VALUES(?,?,?,?)`, uuid.NewString(), u.ID, fmt.Sprintf("hmac:old-%d", i), time.Now().UTC())
	}
	try(u.ID, "hmac:old-0", false)
	if got := readiness(t, s, u.ID); got != RecoveryCodes {
		t.Fatal("codes of the previous version counted as confirmed:", got)
	}
}

func TestPasskeyRemovalNeedsAnother(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	remove := func(u *User, id, provedBy string, want error) StepUpUse {
		t.Helper()
		g := passkeyGrant(t, s, u.ID, id, provedBy)
		deleted, err := s.DeleteWebAuthnCredential(id, u.ID, g, nil)
		if !errors.Is(err, want) || deleted != (want == nil) {
			t.Fatalf("deleted=%v err=%v, want %v", deleted, err, want)
		}
		return g
	}
	unspent := func(g StepUpUse, want int) {
		t.Helper()
		if n := count(t, s, `SELECT COUNT(*) FROM step_up_tokens WHERE token_hash=? AND used_at IS NULL`, g.TokenHash); n != want {
			t.Fatalf("unspent grants: %d, want %d", n, want)
		}
	}

	// Two passkeys are the least a ready account without a password keeps.
	u := customerUser(t, s, true)
	keys := addPasskeys(t, s, u.ID, 2)
	unspent(remove(u, keys[0], keys[1], ErrRecoveryNotReady), 1)
	keys = append(keys, addPasskeys(t, s, u.ID, 1)...)
	// Itself, no passkey (a code, or a grant from the previous version), and one long gone.
	for _, by := range []string{keys[0], "", "removed-before"} {
		unspent(remove(u, keys[0], by, ErrOtherPasskeyRequired), 1)
	}
	g := remove(u, keys[0], keys[1], nil)
	unspent(g, 0)
	if _, err := s.DeleteWebAuthnCredential(keys[1], u.ID, g, nil); !errors.Is(err, ErrStepUpGrant) {
		t.Fatal("a spent grant for another passkey was taken:", err)
	}
	// The grant is bound to its operation, session and account.
	stolen := passkeyGrant(t, s, u.ID, keys[1], keys[2])
	for _, bad := range []StepUpUse{{}, {stolen.TokenHash, stolen.SessionID, removePasskeyOp + keys[2]}, {stolen.TokenHash, "other", stolen.Operation}} {
		if _, err := s.DeleteWebAuthnCredential(keys[1], u.ID, bad, nil); !errors.Is(err, ErrStepUpGrant) {
			t.Fatalf("grant %+v: %v", bad, err)
		}
	}
	if _, err := s.DeleteWebAuthnCredential(keys[1], customerUser(t, s, true).ID, stolen, nil); !errors.Is(err, ErrStepUpGrant) {
		t.Fatal("another account's grant:", err)
	}

	// Not ready, because the policy permits no passkey: only the proof by another one is asked.
	u = customerUser(t, s, true)
	keys = addPasskeys(t, s, u.ID, 2)
	mustExec(t, s, `INSERT INTO mfa_methods(id,user_id,method_type,encrypted_secret) VALUES(?,?,'totp','x')`, uuid.NewString(), u.ID)
	permitMethods(t, s, u, 1)
	remove(u, keys[0], keys[0], ErrOtherPasskeyRequired)
	remove(u, keys[0], keys[1], nil)

	// With a password, ready or not, neither rule applies.
	for _, ready := range []bool{true, false} {
		u = customerUser(t, s, false)
		mustExec(t, s, `INSERT INTO mfa_methods(id,user_id,method_type,encrypted_secret) VALUES(?,?,'totp','x')`, uuid.NewString(), u.ID)
		if ready {
			saveCodes(t, s, u.ID, 2, true)
		}
		keys = addPasskeys(t, s, u.ID, 1)
		remove(u, keys[0], "", nil)
	}
}

// Two deletions at once, each proved by the passkey the other one removes, or both by a third.
func TestPasskeyRemovalRaces(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for round := range 12 {
		for _, c := range []struct {
			name         string
			total        int
			proofs       [2]int
			left, passed int
		}{
			{"crossed, two keys", 2, [2]int{1, 0}, 2, 0},
			{"crossed, three keys", 3, [2]int{1, 0}, 2, 1},
			{"crossed, four keys", 4, [2]int{1, 0}, 3, 1},
			{"both by the third", 3, [2]int{2, 2}, 2, 1},
		} {
			u := customerUser(t, s, true)
			keys := addPasskeys(t, s, u.ID, c.total)
			var grants [2]StepUpUse
			for i := range grants {
				grants[i] = passkeyGrant(t, s, u.ID, keys[i], keys[c.proofs[i]])
			}
			start, results := make(chan struct{}), make(chan error, 2)
			for i := range grants {
				go func() {
					<-start
					_, err := s.DeleteWebAuthnCredential(keys[i], u.ID, grants[i], nil)
					results <- err
				}()
			}
			close(start)
			passed := 0
			for range grants {
				if err := <-results; err == nil {
					passed++
				} else if !errors.Is(err, ErrOtherPasskeyRequired) && !errors.Is(err, ErrRecoveryNotReady) {
					t.Fatal(c.name, err)
				}
			}
			left := count(t, s, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=?`, u.ID)
			if passed != c.passed || left != c.left {
				t.Fatalf("round %d, %s: %d deletions, %d passkeys left", round, c.name, passed, left)
			}
		}
	}
}

// A database of the previous version keeps its codes and grants; both count as unproved.
func TestRecoveryReadinessUpgrade(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	i := slices.IndexFunc(migrations, func(m migration) bool { return m.name == "recovery_readiness" })
	migrations = saved[:i]
	path := t.TempDir() + "/previous.db"
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	u := customerUser(t, s, false)
	now := time.Now().UTC()
	mustExec(t, s, `INSERT INTO recovery_codes(id,user_id,code_hash,created_at) VALUES('a',?,'hmac:a',?),('b',?,'hmac:b',?)`, u.ID, now, u.ID, now)
	mustExec(t, s, `INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at,created_at,last_active_at) VALUES('se',?,'se','','',?,?,?)`, u.ID, now.Add(time.Hour), now, now)
	mustExec(t, s, `INSERT INTO step_up_tokens(id,user_id,session_id,token_hash,expires_at,created_at,operation,factor_method) VALUES('g',?,'se','g',?,?,'op','webauthn')`, u.ID, now.Add(time.Minute), now)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	if s, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := countRows(t, s, `SELECT (SELECT COUNT(*) FROM recovery_codes WHERE generation_id='')+(SELECT COUNT(*) FROM step_up_tokens WHERE proved_by='')`); n != 3 {
		t.Fatal(n)
	}
	if got := readiness(t, s, u.ID); got != RecoveryCodes {
		t.Fatal(got)
	}
	if ok, err := s.ConfirmRecoveryCodes(u.ID, "hmac:a", nil); err != nil || ok {
		t.Fatal("a set without a generation was confirmed", err)
	}
}
