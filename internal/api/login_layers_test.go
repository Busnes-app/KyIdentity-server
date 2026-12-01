package api

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

func lockAttemptsBy(caller, scope string) (n uint64) {
	for _, st := range pgdialect.LockWaitStats() {
		if (caller == "" || st.Caller == caller) && st.Scope == scope {
			n += st.Attempts
		}
	}
	return n
}

// A password sign-in passes three layers in order: the address limit, then the proof of
// work, then a session write that takes the person's lock, not the install-wide one.
func TestLoginRunsRateLimitThenProofThenSignInWrite(t *testing.T) {
	f := newPoWFixture(t)
	freeze(f.srv)
	good := map[string]string{"username": f.user.Username, "password": f.pass}

	// 1. A spent address is refused before any proof is checked.
	const spent = "198.51.100.60"
	for i := range loginAddressBurst {
		f.srv.middleware.allowLogin(loginRequest(spent+":1"), fmt.Sprint("colleague-", i))
	}
	if w := powPostFrom(t, f.srv, spent, "/api/auth/login", good, ""); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a spent address without a proof: %d %s, want 429 before the proof", w.Code, w.Body.String())
	}

	// 2. Missing proofs are refused before Login spends the account's sign-in bucket.
	const ip = "198.51.100.61"
	for i := range loginAccountBurst + 2 {
		if w := powPostFrom(t, f.srv, ip, "/api/auth/login", good, ""); !isPoWRequired(w) {
			t.Fatalf("attempt %d without a proof: %d %s", i+1, w.Code, w.Body.String())
		}
	}

	// 3. With a proof the sign-in succeeds; on PostgreSQL its session write takes the
	// sign-in (person) lock and no install-wide lock.
	global, signIn := lockAttemptsBy("", "global"), lockAttemptsBy("sign_in", "shared_and_user")
	w := powPostFrom(t, f.srv, ip, "/api/auth/login", good, powProof(t, f.srv, ip, "login", f.user.Username))
	if w.Code != http.StatusOK {
		t.Fatalf("a proven sign-in after the refused proofs: %d %s", w.Code, w.Body.String())
	}
	if store.OnPostgresTest() {
		if d := lockAttemptsBy("", "global") - global; d != 0 {
			t.Fatalf("the sign-in took the install-wide writer lock %d times", d)
		}
		if lockAttemptsBy("sign_in", "shared_and_user") == signIn {
			t.Fatal("the sign-in wrote its session without the person-level sign-in lock")
		}
	}
}
