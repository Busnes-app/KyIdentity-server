package store

import (
	"path/filepath"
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
