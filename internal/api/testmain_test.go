package api

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

func TestMain(m *testing.M) {
	// Production Argon2id parameters (64 MiB, t=3, p=4) are tested in internal/auth.
	// Lowering them here keeps API handler tests fast under -race without touching production code.
	auth.DefaultParams = &auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	answerMinimum = 0 // TestAnswersToANameTakeAtLeastTheMinimum and its neighbours set their own
	os.Exit(m.Run())
}

// sharedTestRSAKeyPEM generates one 2048-bit RSA signing key per test binary.
// Each test still writes it to its own keyPath and parses it via LoadOrCreateRSAKey,
// getting an isolated JWTKeyManager without paying RSA prime generation hundreds of times.
var sharedTestRSAKeyPEM = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "kyidentity-api-rsa-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "jwt.key")
	if _, err := crypto.LoadOrCreateRSAKey(p); err != nil {
		return nil, err
	}
	return os.ReadFile(p)
})

func loadTestRSAKey(t testing.TB, keyPath string) *crypto.JWTKeyManager {
	t.Helper()
	pemBytes, err := sharedTestRSAKeyPEM()
	if err != nil {
		t.Fatalf("generate test RSA key: %v", err)
	}
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write test RSA key: %v", err)
	}
	km, err := crypto.LoadOrCreateRSAKey(keyPath)
	if err != nil {
		t.Fatalf("crypto.LoadOrCreateRSAKey failed: %v", err)
	}
	return km
}
