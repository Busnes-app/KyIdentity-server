package store

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

// The vector web/src/legacyHash.test.ts pins: the browser's H for this salt and these
// parameters must equal the hash the server stored.
func TestParseLegacyHashVector(t *testing.T) {
	t.Parallel()
	salt, params, h, err := parseLegacyHash("$argon2id$v=19$m=65536,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w")
	if err != nil || salt != "a3lpZGVudGl0eS1zYWx0IQ" || params != "m=65536,t=3,p=4" || base64.RawURLEncoding.EncodeToString(h) != "kZPlnVd8WYSZ74MIMu4_7By-1k-rQ07BWx3dfBnMp7w" {
		t.Fatalf("%q %q %x %v", salt, params, h, err)
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=65536,t=3,p=4$a3lp$kZPl", "$argon2id$v=16$m=65536,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w", "$argon2id$v=19$m=0,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w"} {
		if _, _, _, err := parseLegacyHash(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The commit refuses an account that holds an OPAQUE credential even when its verifier is
// still there and the version matches: a reset's record is never replaced by an upgrade.
func TestLegacyUpgradeNeverReplacesAnOpaqueRecord(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := &User{ID: "reset-user", Username: "reset-user", DisplayName: "R", Email: "r@x.test", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOpaqueRecord(u.ID, 1, 1, []byte("reset-record")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET legacy_verifier='old-verifier' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	sess := &Session{ID: "s1", UserID: u.ID, SessionTokenHash: "h1", ExpiresAt: time.Now().Add(time.Hour),
		AuthenticationEvidence: AuthenticationEvidence{LegacyUpgrade: &LegacyUpgrade{Verifier: "old-verifier", Version: 1, Next: 2, Record: []byte("attacker-record")}}}
	if err := s.CreateSession(sess); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("upgrade over an OPAQUE record: %v", err)
	}
	if record, v, _ := s.OpaqueRecord(u.ID); string(record) != "reset-record" || v != 1 {
		t.Fatalf("the reset record was replaced: %q v%d", record, v)
	}
	// And setting any OPAQUE credential retires the verifier in the same write.
	if err := s.SetOpaqueRecord(u.ID, 1, 2, []byte("changed")); err != nil {
		t.Fatal(err)
	}
	if _, _, v, _ := s.LegacyCredential(u.ID); v != "" {
		t.Fatal("a new OPAQUE credential left the legacy verifier in place")
	}
}

// Keying retires every directory delivery tag derived from a password hash, pending or
// delivered: an unkeyed SHA-256 of the hash would still allow offline guessing.
func TestKeyingRetiresDirectoryPasswordTags(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	phc := "$argon2id$v=19$m=65536,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w"
	u := &User{ID: "ad-user", Username: "ad-user", DisplayName: "A", Email: "a@x.test", PasswordHash: phc, Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ad-1", "ad-2", "ad-3"} {
		if err := s.CreateADSystem(&PairedSystem{ID: id, Name: id, SystemType: "active_directory", CallbackURL: "ldaps://dc.example.test", HMACSecretEncrypted: "sealed", Status: "active"},
			&ADConnector{BindDN: "CN=sync,DC=example,DC=test", BaseDN: "DC=example,DC=test", CAPEM: "pem", AgentPublicKey: "x25519:key", AgentKeyMAC: "mac", PasswordTTLMinutes: 60}, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for _, row := range [][3]any{{"ad-1", passwordTag(phc), 0}, {"ad-2", passwordTag(phc), 5}, {"ad-3", adLockTag, 5}} {
		if _, err := s.db.Exec(`INSERT INTO ad_passwords(system_id,user_id,seq,ciphertext,signature,expires_at,password_tag,delivered_seq) VALUES(?,?,5,'ct','sig',?,?,?)`, row[0], u.ID, now.Add(time.Hour), row[1], row[2]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.KeyLegacyPasswords(make([]byte, 32), now); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.Query(`SELECT system_id, password_tag FROM ad_passwords ORDER BY system_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := map[string]string{"ad-1": adRetiredTag, "ad-2": adRetiredTag, "ad-3": adLockTag}
	for rows.Next() {
		var id, tag string
		if err := rows.Scan(&id, &tag); err != nil {
			t.Fatal(err)
		}
		if tag != want[id] {
			t.Errorf("%s: tag %q, want %q", id, tag, want[id])
		}
	}
	if behind, err := s.ADPasswordBehind("ad-2", u.ID); err != nil || !behind {
		t.Fatalf("a retired tag must read as behind: %v %v", behind, err)
	}
}

// An upgrade proved by a mailed code commits only while the account still has that address,
// verified: the check runs inside the credential-and-session transaction.
func TestLegacyCodeUpgradeNeedsTheSameVerifiedAddress(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := &User{ID: "code-user", Username: "code-user", DisplayName: "C", Email: "old@x.test", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET legacy_verifier='v', email='new@x.test' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	upgrade := func(email string) error {
		return s.CreateSession(&Session{ID: "s-" + email, UserID: u.ID, SessionTokenHash: "h-" + email, ExpiresAt: time.Now().Add(time.Hour),
			AuthenticationEvidence: AuthenticationEvidence{LegacyUpgrade: &LegacyUpgrade{Verifier: "v", Email: email, Version: 1, Next: 1, Record: []byte("r")}}})
	}
	// The address change also invalidated verification. A fresh proof is needed
	// before a code to the new address can upgrade credentials.
	if err := upgrade("new@x.test"); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("a code to the new unverified address: %v", err)
	}
	if _, err := s.db.Exec(`UPDATE users SET email_verified_at=CURRENT_TIMESTAMP WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := upgrade("old@x.test"); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("a code to the old address: %v", err)
	}
	if err := upgrade("new@x.test"); err != nil {
		t.Fatalf("a code to the current verified address: %v", err)
	}
}
