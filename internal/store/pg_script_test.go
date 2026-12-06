package store

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// A script with bound arguments (revokeSessionGrantsTx, ReleaseFailedLogin) goes to Postgres
// as one pipeline: one round trip. The first error stops it, and outside a transaction
// none of it commits.
func TestPostgresBoundScriptIsOnePipeline(t *testing.T) {
	requirePostgres(t)
	s, u := signInReadsFixture(t)
	var mu sync.Mutex
	var sent []string
	stop := pgdialect.TraceQueriesForTest(func(pool, sql string) func() {
		if strings.Contains(sql, "login_failures") || strings.HasPrefix(sql, "pipeline") {
			mu.Lock()
			sent = append(sent, pool+": "+sql)
			mu.Unlock()
		}
		return func() {}
	})
	defer stop()
	for _, source := range []string{"192.0.2.1", AccountWideSource} {
		if _, err := s.ReserveFailedLogin(u.ID, source); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	sent = nil
	mu.Unlock()
	if err := s.ReleaseFailedLogin(u.ID, "192.0.2.1", AccountWideSource); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := slices.Clone(sent)
	mu.Unlock()
	if len(got) != 1 || !strings.HasPrefix(got[0], "atomic: pipeline of 2") {
		t.Fatalf("two releases sent %q, want one pipeline", got)
	}
	failures := func() (n int) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT COALESCE(SUM(failures), 0) FROM login_failures WHERE user_id=?`, u.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := failures(); n != 0 {
		t.Fatalf("%d failures left after both releases", n)
	}
	if _, err := s.ReserveFailedLogin(u.ID, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	_, err := s.atomicDB().Exec(`UPDATE login_failures SET failures = failures - 1 WHERE user_id = ?;
 UPDATE login_failures SET failures = 1/(failures - failures) WHERE user_id = ?;
 DELETE FROM login_failures WHERE user_id = ?`, u.ID, u.ID, u.ID)
	if err == nil {
		t.Fatal("a failing script reported success")
	}
	if n := failures(); n != 1 {
		t.Fatalf("a failed script left %d failures, want the 1 it started with", n)
	}
}
