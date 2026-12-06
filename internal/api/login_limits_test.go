package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func loginRequest(peer string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	r.RemoteAddr = peer
	return r
}

// About 100 people behind one NAT address can sign in at once; the next distinct account
// from that address waits, and one account's retries stop at its own bucket.
func TestLoginLimitIsPerAccountAndAddress(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	m := srv.middleware
	const office = "198.51.100.20:41000"
	for i := range 100 {
		if !m.allowLogin(loginRequest(office), fmt.Sprint("colleague-", i)) {
			t.Fatalf("colleague %d behind one address was refused", i+1)
		}
	}
	if m.allowLogin(loginRequest(office), "colleague-101") {
		t.Fatal("the address ceiling did not bound a spray across accounts")
	}
	// The gate refuses a spent address before the body is read.
	if code := loginFrom(t, srv, "198.51.100.20", "", "colleague-0", "x"); code != http.StatusTooManyRequests {
		t.Fatalf("a spent address reached the handler: %d", code)
	}

	// One account retrying: ten, then refused; another account at that address is not.
	const home = "198.51.100.30:41000"
	for i := range loginAccountBurst {
		if !m.allowLogin(loginRequest(home), "Alice ") {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if m.allowLogin(loginRequest(home), "alice") {
		t.Fatal("one account's retries were not bounded per account and address")
	}
	if !m.allowLogin(loginRequest(home), "bob") {
		t.Fatal("one account's retries spent another account's allowance")
	}
	if !m.allowLogin(loginRequest("198.51.100.31:41000"), "alice") {
		t.Fatal("an account's bucket at one address applied at another")
	}
	// An IPv6 /64 is one address.
	for i := range loginAccountBurst {
		m.allowLogin(loginRequest(fmt.Sprintf("[2001:db8:1:2::%x]:41000", i+1)), "carol")
	}
	if m.allowLogin(loginRequest("[2001:db8:1:2::ff]:41000"), "carol") {
		t.Fatal("addresses in one /64 counted separately")
	}

	// Wired: the handler spends the account bucket.
	u := newUser(t, db, "user")
	for i := range loginAccountBurst {
		if code := loginFrom(t, srv, "198.51.100.40", "", u.Username, "wrong-password"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d answered %d", i+1, code)
		}
	}
	if code := loginFrom(t, srv, "198.51.100.40", "", u.Username, "wrong-password"); code != http.StatusTooManyRequests {
		t.Fatalf("attempt %d answered %d, want 429", loginAccountBurst+1, code)
	}
}
