package api

import (
	"net/http/httptest"
	"testing"
)

// maxSignInReads bounds the read-pool connections one OPAQUE sign-in (start and finish,
// no second factor) takes: the account, lock and record at start; the account and its
// factors and policy at finish; the account-wide attack check. Run 16 Part A measured
// about ten, queued on a two-connection read pool.
const maxSignInReads = 3

func TestSignInReadPoolAcquisitions(t *testing.T) {
	ps := planSuite(t)
	hosted := ps.planHolder("reads", "personal")
	self := newUser(t, ps.db, "user").Username
	for _, name := range []string{hosted, self} {
		browser := interactionBrowser(t, ps.srv)
		if r := browser("POST", "/api/auth/login", map[string]string{"username": name, "password": "correct-horse-battery"}); r.Code != 200 {
			t.Fatal("first sign-in", r.Code, r.Body.String())
		}
		reads, err := ps.db.CountReadsForTest()
		if err != nil {
			t.Fatal(err)
		}
		var taken int64
		post := func(path string, body any) *httptest.ResponseRecorder {
			before := reads()
			r := browser("POST", path, body)
			taken += reads() - before
			return r
		}
		r := opaqueSignIn(t, ps.srv, name, "correct-horse-battery", "", post)
		if r.Code != 200 || sessionCookie(r) == nil {
			t.Fatal("sign-in", r.Code, r.Body.String())
		}
		t.Logf("%s: %d read-pool acquisitions per sign-in", name, taken)
		if taken > maxSignInReads {
			t.Fatalf("%s: a sign-in took %d read-pool connections, want at most %d", name, taken, maxSignInReads)
		}
		// Then the browser's /me and its sign-out: RequireAuth reads the session, its user and
		// its enrollment in one statement (Run 17: three, then six more in Me).
		for _, step := range []struct {
			method, path string
			max          int64
		}{{"GET", "/api/auth/me", maxMeReads}, {"POST", "/api/auth/logout", 1}} {
			before := reads()
			if r := browser(step.method, step.path, nil); r.Code != 200 {
				t.Fatal(step.path, r.Code, r.Body.String())
			}
			n := reads() - before
			t.Logf("%s: %s %s took %d read-pool connections", name, step.method, step.path, n)
			if n > step.max {
				t.Fatalf("%s: %s %s took %d read-pool connections, want at most %d", name, step.method, step.path, n, step.max)
			}
		}
	}
}

// maxMeReads bounds /me's read-pool connections: the session with its user and enrollment,
// the account's factors, legacy codes and two-step prompt, and its delegations.
const maxMeReads = 3
