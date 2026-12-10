package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func signInReadsFixture(t *testing.T) (*Store, *User) {
	t.Helper()
	s, err := NewTest(filepath.Join(t.TempDir(), "signin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	u := &User{ID: "u1", Username: "alice", DisplayName: "Alice", Email: "alice@example.com", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return s, u
}

// The batched sign-in reads answer what the single reads they replace answer.
func TestSignInReadsMatchTheSingleReads(t *testing.T) {
	s, u, _ := enrollmentFixture(t)
	check := func(step string) {
		t.Helper()
		for _, source := range []string{"192.0.2.1", "192.0.2.2"} {
			got, err := s.LoginSubject(strings.ToUpper(u.Username), source)
			if err != nil || got.User == nil || got.User.ID != u.ID {
				t.Fatal(step, "subject", got.User, err)
			}
			locked, _ := s.IsAccountLocked(u.ID, source)
			record, version, _ := s.OpaqueRecord(u.ID)
			if got.Locked != locked || string(got.Record) != string(record) || got.RecordVersion != version {
				t.Fatal(step, source, "login subject differs", got.Locked, locked, got.RecordVersion, version)
			}
		}
		user, facts, err := s.SignInSubject(u.Username)
		if err != nil || user == nil || user.ID != u.ID {
			t.Fatal(step, "sign-in subject", user, err)
		}
		byID, err := s.PrimaryFactsFor(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		methods, _ := s.ListUserMFAMethods(u.ID)
		var types []string
		for _, m := range methods {
			types = append(types, m.MethodType)
		}
		slices.Sort(types)
		passkeys, _ := s.ListUserWebAuthnCredentials(u.ID)
		status, _ := s.SessionEnrollmentStatus(u.ID, "")
		status.Restricted = false // no session: not read
		for _, f := range []PrimaryFacts{facts, byID} {
			got := slices.Clone(f.Factors)
			slices.Sort(got)
			if !slices.Equal(got, types) || f.Passkeys != (len(passkeys) > 0) || !slices.Equal(f.Enrollment.AllowedMethods, status.AllowedMethods) ||
				f.Enrollment.Required != status.Required || f.Enrollment.Deadline != status.Deadline || f.Enrollment.Enrolled != status.Enrolled {
				t.Fatal(step, "facts differ", f, types, len(passkeys), status)
			}
		}
	}
	check("fresh")
	for range MaxFailedLogins {
		if _, err := s.RecordFailedLogin(u.ID, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetOpaqueRecord(u.ID, 1, 1, []byte("record")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMFAMethod(&MFAMethod{ID: "totp", UserID: u.ID, MethodType: "totp", EncryptedSecret: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnrollmentPolicy(enrollmentPolicy("organization", 60), "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.LoginSubject(u.Username, "192.0.2.1"); !got.Locked || got.Record == nil {
		t.Fatal("fixture did not lock or register", got)
	}
	check("locked, registered, enrolled")
	if got, err := s.LoginSubject("nobody", "192.0.2.1"); err != nil || got.User != nil || got.Locked || got.Record != nil {
		t.Fatal("unknown name", got, err)
	}
	if _, err := s.PrimaryFactsFor("gone"); err != ErrNotFound {
		t.Fatal("missing user", err)
	}
}

// A session whose caller names an org takes that org's write lock, so it starts only for
// a user of that org; and it carries the status SessionEnrollmentStatus reads.
func TestSessionStartsOnlyInTheOrgItLocked(t *testing.T) {
	s, u := signInReadsFixture(t)
	other, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	wrong := &Session{ID: "wrong", UserID: u.ID, SessionTokenHash: "wrong", ExpiresAt: at.Add(time.Hour), Org: other, AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
	if err := s.CreateSession(wrong); err == nil {
		t.Fatal("a session started under another org's lock")
	}
	if live, _ := s.DefaultOrg().ListUserSessions(u.ID, time.Hour); len(live) != 0 {
		t.Fatal("refused session was stored", live)
	}
	loaded, err := s.PrincipalByID(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	sess := &Session{ID: "right", UserID: u.ID, SessionTokenHash: "right", ExpiresAt: at.Add(time.Hour), Org: loaded.Org(), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
	if err := s.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	want, err := s.SessionEnrollmentStatus(u.ID, sess.ID)
	if err != nil || !slices.Equal(want.AllowedMethods, sess.Enrollment.AllowedMethods) || want.Required != sess.Enrollment.Required ||
		want.Restricted != sess.Enrollment.Restricted || want.Enrolled != sess.Enrollment.Enrolled || want.ExportOnly != sess.Enrollment.ExportOnly || want.Deadline != sess.Enrollment.Deadline {
		t.Fatal("session enrollment differs", sess.Enrollment, want, err)
	}
}

// RequireAuth's one read answers what the three single reads it replaces answer:
// GetSessionByTokenHash, PrincipalByID and SessionEnrollmentStatus.
func TestSessionSubjectMatchesTheSingleReads(t *testing.T) {
	s, u, _ := enrollmentFixture(t)
	const idle = time.Hour
	at := time.Now().UTC()
	if err := s.CreateSession(&Session{ID: "s1", UserID: u.ID, SessionTokenHash: "h1", ExpiresAt: at.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}); err != nil {
		t.Fatal(err)
	}
	check := func(step, hash string, found bool) {
		t.Helper()
		sess, user, status, err := s.SessionSubject(hash, idle)
		if err != nil {
			t.Fatal(step, err)
		}
		single, err := s.GetSessionByTokenHash(hash, idle)
		if err != nil {
			t.Fatal(step, err)
		}
		if (sess != nil) != found || (single != nil) != found {
			t.Fatalf("%s: session %v, single read %v, want found %v", step, sess, single, found)
		}
		if !found {
			if user != nil || status != nil {
				t.Fatal(step, "a missing session came with a user or a status")
			}
			return
		}
		principal, err := s.PrincipalByID(single.UserID)
		if err != nil || !reflect.DeepEqual(sess, single) || !reflect.DeepEqual(user, principal) {
			t.Fatalf("%s: session or user differs (%v)\n%+v\n%+v\n%+v\n%+v", step, err, sess, single, user, principal)
		}
		want, err := s.SessionEnrollmentStatus(single.UserID, single.ID)
		if errors.Is(err, sql.ErrNoRows) {
			if status != nil {
				t.Fatal(step, "a status without a requirement row", status)
			}
			return
		}
		if err != nil || status == nil || !reflect.DeepEqual(*status, want) {
			t.Fatalf("%s: status differs (%v): %+v, want %+v", step, err, status, want)
		}
	}
	check("live", "h1", true)
	check("another user's", "admin-session", true)
	check("unknown", "nope", false)
	if err := s.SetEnrollmentPolicy(enrollmentPolicy("organization", 60), "admin-session", nil); err != nil {
		t.Fatal(err)
	}
	check("enrollment required", "h1", true)
	if err := s.SetMFAMethod(&MFAMethod{ID: "u-totp", UserID: u.ID, MethodType: "totp", EncryptedSecret: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	check("enrolled", "h1", true)
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE sessions SET export_only=TRUE WHERE id='s1'`)
	check("export-only flag in an active org", "h1", true)
	set(`UPDATE sessions SET last_active_at=? WHERE id='s1'`, at.Add(-2*idle))
	check("idle", "h1", false)
	set(`UPDATE sessions SET last_active_at=?, expires_at=? WHERE id='s1'`, at, at.Add(-time.Minute))
	check("expired", "h1", false)
	set(`UPDATE sessions SET expires_at=?, created_at=? WHERE id='s1'`, at.Add(time.Hour), at.Add(-s.SessionLimits().AbsoluteTTL()-time.Minute))
	check("past the absolute limit", "h1", false)
	set(`UPDATE sessions SET created_at=? WHERE id='s1'`, at)
	set(`UPDATE users SET status='disabled' WHERE id=?`, u.ID)
	check("disabled user", "h1", true)
	set(`UPDATE users SET status='active' WHERE id=?`, u.ID)
	set(`UPDATE orgs SET status='deletion_scheduled', account_holder_user_id=? WHERE id=?`, u.ID, u.Org().id)
	check("export-only in a deletion-scheduled org", "h1", true)
	if _, _, st, _ := s.SessionSubject("h1", idle); st == nil || !st.ExportOnly {
		t.Fatal("the holder's session is not export-only", st)
	}
	set(`UPDATE sessions SET export_only=FALSE WHERE id='s1'`)
	check("not export-only in a deletion-scheduled org", "h1", false)
	set(`UPDATE orgs SET status='suspended' WHERE id=?`, u.Org().id)
	check("suspended org", "h1", false)
}

// Me's one read answers what ListUserMFAMethods, HasLegacyRecoveryCodes and TwoStepPrompt
// answer, and an account it calls unguided has no RecoveryNotice.
func TestAccountFactsMatchTheSingleReads(t *testing.T) {
	s, u, admin := enrollmentFixture(t)
	check := func(step string, user *User) {
		t.Helper()
		org := s.Org(user.Org())
		f, err := org.AccountFacts(user.ID)
		if err != nil {
			t.Fatal(step, err)
		}
		methods, err := s.ListUserMFAMethods(user.ID)
		if err != nil {
			t.Fatal(err)
		}
		var types []string
		for _, m := range methods {
			types = append(types, m.MethodType)
		}
		got := slices.Clone(f.MFAMethods)
		slices.Sort(types)
		slices.Sort(got)
		legacy, _ := s.HasLegacyRecoveryCodes(user.ID)
		prompt, _ := org.TwoStepPrompt(user.ID)
		notice, _ := org.RecoveryNotice(user.ID)
		var guided bool
		if err := s.db.QueryRow(`SELECT hosted_guided FROM users WHERE id=?`, user.ID).Scan(&guided); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, types) || (f.MFAMethods == nil) != (types == nil) || f.LegacyRecovery != legacy || f.TwoStepPrompt != prompt || f.Guided != guided || !f.Guided && notice != "" {
			t.Fatalf("%s: %+v; single reads %v legacy %v prompt %v guided %v notice %q", step, f, types, legacy, prompt, guided, notice)
		}
	}
	check("no factor", u)
	check("one factor", admin)
	for i, kind := range []string{"totp", "push", "push"} {
		if err := s.SetMFAMethod(&MFAMethod{ID: fmt.Sprint("m", i), UserID: u.ID, MethodType: kind, EncryptedSecret: "x"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	if _, err := s.db.Exec(`INSERT INTO recovery_codes(id,user_id,code_hash,used_at,created_at) VALUES('rc-legacy',?,'bare',NULL,?)`, u.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET password_hash='', hosted_guided=TRUE WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	check("three factors, a legacy code, guided", u)
}

// A passkey lives in webauthn_credentials, not mfa_methods: Me still counts it as a factor.
func TestAccountFactsCountAPasskey(t *testing.T) {
	s, u, _ := enrollmentFixture(t)
	org := s.Org(u.Org())
	f, err := org.AccountFacts(u.ID)
	if err != nil || f.MFAMethods != nil {
		t.Fatalf("no passkey: %v %v", f.MFAMethods, err)
	}
	if _, err := s.db.Exec(`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at) VALUES('pk',?,'pk-cred','pk-key',0,'pk',?)`, u.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if f, err = org.AccountFacts(u.ID); err != nil || !slices.Equal(f.MFAMethods, []string{"webauthn"}) {
		t.Fatalf("passkey only: %v %v", f.MFAMethods, err)
	}
	if err := s.SetMFAMethod(&MFAMethod{ID: "pk-totp", UserID: u.ID, MethodType: "totp", EncryptedSecret: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if f, err = org.AccountFacts(u.ID); err != nil || !slices.Equal(f.MFAMethods, []string{"totp", "webauthn"}) {
		t.Fatalf("passkey and totp: %v %v", f.MFAMethods, err)
	}
}
