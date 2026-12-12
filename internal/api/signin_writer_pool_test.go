package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// browserSignIn is Run 14's honest flow across replicas: a PoW challenge from b, OPAQUE
// start and finish on a, /me on b, sign-out on a. It returns the first refusal, or nil.
func browserSignIn(t *testing.T, a, b *Server, ip, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	w := powSignIn(t, a, ip, map[string]string{"username": username, "password": password}, powProof(t, b, ip, "login", username))
	if w.Code != http.StatusOK {
		return w
	}
	c := sessionCookie(w)
	if c == nil {
		t.Fatalf("sign-in set no session: %s", w.Body.String())
	}
	if w = call(t, b, c.Value, "GET", "/api/auth/me"); w.Code != http.StatusOK {
		return w
	}
	if w = call(t, a, c.Value, "POST", "/api/auth/logout"); w.Code != http.StatusOK {
		return w
	}
	return nil
}

// Run 14 broke at 25 sign-ins/s on the writer pool: about 11 waits per sign-in, mostly
// plain reads queued behind writes. A sign-in, its /me and its sign-out take a writer
// connection only for their two writes: the session row and its revocation.
func TestPostgresSignInUsesTheWriterPoolOnlyToWrite(t *testing.T) {
	f := newPoWFixture(t, withSpray, func(c *config.Config) { c.Replicated = true })
	if !f.store.Postgres() {
		t.Skip("PostgreSQL writer pool")
	}
	other, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
	upgradeFixturePassword(t, f.srv, f.user.Username, f.pass)
	const rounds = 5
	before := pgdialect.WriterUses()
	for i := range rounds {
		if w := browserSignIn(t, f.srv, other, fmt.Sprintf("192.0.2.%d", 40+i), f.user.Username, f.pass); w != nil {
			t.Fatalf("sign-in %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	if per := float64(pgdialect.WriterUses()-before) / rounds; per > 2 {
		t.Fatalf("a sign-in took a writer connection %.1f times; want at most 2 (session create, sign-out)", per)
	}
}

func TestPostgresHostedMeUsesOnlyTheReadPool(t *testing.T) {
	p, _, _ := calendarAdminFixture(t, "multi", "default", true)
	if !p.f.store.Postgres() {
		t.Skip("PostgreSQL writer pool")
	}
	before := pgdialect.WriterUses()
	assertKeyringEligible(t, p, false)
	if used := pgdialect.WriterUses() - before; used != 0 {
		t.Fatalf("hosted /me used %d writer connections, want zero", used)
	}
}
