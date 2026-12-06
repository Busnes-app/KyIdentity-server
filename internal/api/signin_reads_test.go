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
	}
}
