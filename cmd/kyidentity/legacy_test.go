package main

import (
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func legacyUser(t *testing.T, db *store.Store, hash string) string {
	t.Helper()
	u := &store.User{ID: uuid.NewString(), Username: "l" + uuid.NewString()[:8], DisplayName: "L", Email: uuid.NewString()[:8] + "@x.test", PasswordHash: hash, Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// The first 3b start keys every hash (none stays usable as stored), keeps the window open
// in upgrade mode, and wipes the verifiers in reset mode or past the deadline. A deadline
// out of range refuses startup.
func TestStartLegacyPasswords(t *testing.T) {
	prev := auth.DefaultParams
	auth.DefaultParams = prodArgon2Params
	defer func() { auth.DefaultParams = prev }()

	db := testStore(t)
	hash, err := auth.HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	good, bad := legacyUser(t, db, hash), legacyUser(t, db, "$argon2id$v=19$m=1,t=1,p=1$!!$!!")
	cfg := &config.Config{EncryptionKey: make([]byte, 32), LegacyMode: "upgrade"}
	now := time.Now().UTC()
	until, err := startLegacyPasswords(db, cfg, now)
	if err != nil || !until.After(now.Add(89*24*time.Hour)) {
		t.Fatalf("upgrade mode: %v %v", until, err)
	}
	salt, params, verifier, err := db.LegacyCredential(good)
	if err != nil || salt == "" || params != "m=65536,t=3,p=4" || verifier == "" || strings.Contains(hash, verifier) {
		t.Fatalf("keyed: %q %q %q %v", salt, params, verifier, err)
	}
	if _, _, v, _ := db.LegacyCredential(bad); v != "" {
		t.Fatal("an unreadable hash got a verifier")
	}
	if n, err := db.CountLegacyVerifiers(); err != nil || n != 1 {
		t.Fatalf("remaining: %d %v", n, err)
	}
	if u, _ := db.DefaultOrg().GetUserByID(good); u.PasswordHash != "" {
		t.Fatal("the hash stayed")
	}
	// A second start keys nothing again and keeps the first date.
	since, _ := db.LegacySince()
	if _, err := startLegacyPasswords(db, cfg, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if again, _ := db.LegacySince(); !again.Equal(since) {
		t.Fatal("the upgrade date moved")
	}
	cfg.LegacyUntil = since.Add(10 * 24 * time.Hour).Format(time.DateOnly)
	if _, err := startLegacyPasswords(db, cfg, now); err == nil {
		t.Fatal("a deadline 10 days out was accepted")
	}
	cfg.LegacyUntil = ""
	// Past the deadline the window closes and the verifiers go; the salt stays.
	if until, err := startLegacyPasswords(db, cfg, now.Add(91*24*time.Hour)); err != nil || !until.IsZero() {
		t.Fatalf("past the deadline: %v %v", until, err)
	}
	if s, _, v, _ := db.LegacyCredential(good); v != "" || s != salt {
		t.Fatalf("after the deadline: salt %q verifier %q", s, v)
	}
	// Reset mode never opens the window.
	legacyUser(t, db, hash)
	if until, err := startLegacyPasswords(db, &config.Config{EncryptionKey: make([]byte, 32), LegacyMode: "reset"}, now); err != nil || !until.IsZero() {
		t.Fatalf("reset: %v %v", until, err)
	}
	if n, _ := db.CountLegacyVerifiers(); n != 0 {
		t.Fatalf("reset left %d verifiers", n)
	}
}
