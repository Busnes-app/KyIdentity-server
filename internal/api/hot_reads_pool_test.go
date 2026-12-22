package api

import (
	"net/http"
	"testing"
	"time"
)

// The launcher, /me and the session inventory read only: none of them takes a connection
// from the pools statements that write go through (the write pool and, on Postgres, the
// atomic pool), so under load their reads queue on the read pool, never behind writes.
// The admin lists that share their queries read the same way.
func TestHotReadsUseOnlyTheReadPool(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	exp := time.Now().UTC().Add(time.Hour)
	u := newUser(t, db, "user")
	mine := newSession(t, db, u, exp)
	tokenFor(t, db, u.ID, sessionIDFor(t, db, mine), "kynotes")
	admin := newSession(t, db, newUser(t, db, "admin"), exp)

	reads, err := db.CountReadsForTest()
	if err != nil {
		t.Fatal(err)
	}
	writes, err := db.CountWritesForTest()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ cookie, path string }{
		{mine, "/api/user/applications"},
		{mine, "/api/auth/me"},
		{mine, "/api/user/sessions"},
		{admin, "/api/admin/clients"},
		{admin, "/api/admin/applications"},
	} {
		// Once to warm caches (the session's last-active stamp, cached settings), then measured.
		if rr := call(t, srv, c.cookie, http.MethodGet, c.path); rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.path, rr.Code, rr.Body.String())
		}
		r0, w0 := reads(), writes()
		if rr := call(t, srv, c.cookie, http.MethodGet, c.path); rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.path, rr.Code, rr.Body.String())
		}
		r, w := reads()-r0, writes()-w0
		t.Logf("GET %s: %d read-pool, %d write-pool acquisitions", c.path, r, w)
		if w != 0 {
			t.Errorf("GET %s took %d write-pool connections, want none", c.path, w)
		}
	}
}
