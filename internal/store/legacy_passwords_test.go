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
