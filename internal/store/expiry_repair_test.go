package store

import (
	"sort"
	"strings"
	"testing"
	"time"
)

func expiryRepairFixture(t testing.TB, n int) (*Store, []string, *int) {
	t.Helper()
	s, reports, count := storageBatchFixture(t, n)
	_, err := s.db.Exec(`UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='kydrive';
 INSERT INTO users(org_id,id,username,display_name,email,password_hash,role,status)
 SELECT id,id,id,'Test',id||'@test.invalid','x','user','active' FROM orgs WHERE kind='customer';
 INSERT INTO issued_tokens(jti,user_id,client_id,expires_at)
 SELECT id,id,'kydrive',now()+interval '1 hour' FROM users`)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, n)
	for i, r := range reports {
		ids[i] = r.OrgID
	}
	sort.Strings(ids)
	return s, ids, count
}

func TestPostgresExpiryRepairSkipsWriterWithoutCandidates(t *testing.T) {
	t.Parallel()
	s, _, count := expiryRepairFixture(t, 4)
	*count = 0
	if _, err := s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if *count != 0 {
		t.Fatalf("a quiet pass must not use the writer pool; got %d SQL statements", *count)
	}
}

func TestPostgresExpiryRepairContinuesAfterFailedChunk(t *testing.T) {
	t.Parallel()
	s, ids, _ := expiryRepairFixture(t, 65)
	tenancyExec(t, s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at) SELECT 'lost-'||id,id,'unregistered',now()+interval '1 hour' FROM users`,
		dialect(s, `CREATE TRIGGER refuse_repair_token BEFORE UPDATE ON issued_tokens WHEN NEW.jti='lost-`+ids[32]+`' BEGIN SELECT RAISE(ABORT,'revoke unavailable'); END`))
	check := func(want int) {
		t.Helper()
		var revoked, valid int
		err := s.db.QueryRow(`SELECT count(*) FILTER (WHERE client_id='unregistered' AND revoked_at IS NOT NULL),
 count(*) FILTER (WHERE client_id='kydrive' AND revoked_at IS NULL) FROM issued_tokens`).Scan(&revoked, &valid)
		if err != nil || revoked != want || valid != 65 {
			t.Fatalf("revoked=%d want=%d, valid=%d want=65: %v", revoked, want, valid, err)
		}
	}
	run, err := s.Platform().RunDueExpiries(time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), "revoke unavailable") || run != (ExpiryRun{}) {
		t.Fatalf("repair after a missed follow-up must report failure without due rows: %+v %v", run, err)
	}
	check(33)
	tenancyExec(t, s, `DROP TRIGGER refuse_repair_token ON issued_tokens`)
	if _, err := s.Platform().RunDueExpiries(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	check(65)
}

func BenchmarkPostgresQuietExpiryRepair(b *testing.B) {
	s, _, count := expiryRepairFixture(b, 500)
	now := time.Now().UTC()
	if _, err := s.Platform().RunDueExpiries(now); err != nil {
		b.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		b.Fatal(err)
	}
	*count = 0
	for b.Loop() {
		if _, err := s.Platform().RunDueExpiries(now); err != nil {
			b.Fatal(err)
		}
		if err := s.ReconcileProvisioning(); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(*count)/float64(b.N), "writer-pool-statements/op")
}

// The pass ends with exactly one provisioning repair whatever happened before it: with
// nothing due, and when a scan for due expiries fails.
func TestExpiryPassAlwaysEndsWithTheProvisioningRepair(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]func(t *testing.T, s *Store) []string{
		"nothing due": func(*testing.T, *Store) []string { return nil },
		"ended accounts scan fails": func(t *testing.T, s *Store) []string {
			// A due account whose row cannot be read fails the scan, not the repair.
			u := createTestUser(t, s)
			if s.postgres {
				return []string{`ALTER TABLE users ALTER COLUMN display_name DROP NOT NULL`,
					`UPDATE users SET display_name=NULL, ends_at=1 WHERE id='` + u.ID + `'`}
			}
			return []string{`UPDATE users SET created_at='not a time', ends_at=1 WHERE id='` + u.ID + `'`}
		},
		"memberships scan fails": func(*testing.T, *Store) []string {
			return []string{`ALTER TABLE group_memberships RENAME COLUMN expires_at TO expires_later`}
		},
		"assignments scan fails": func(*testing.T, *Store) []string {
			return []string{`ALTER TABLE app_user_assignments RENAME COLUMN expires_at TO expires_later`}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			app := provisioningFixture(t, s, "target")
			u := createTestUser(t, s)
			// Access granted behind the store's back: only the repair queues its create.
			tenancyExec(t, s, `INSERT INTO app_user_assignments(app_id,user_id) VALUES('`+app+`','`+u.ID+`')`)
			tenancyExec(t, s, broken(t, s)...)
			if got := pendingFor(t, s, "target", u.ID); len(got) != 0 {
				t.Fatal("queued before the pass", got)
			}
			before := s.ProvisioningRepairsForTest()
			_, err := s.Platform().RunDueExpiries(time.Now().UTC())
			if (err != nil) != (name != "nothing due") {
				t.Fatalf("pass error = %v", err)
			}
			if n := s.ProvisioningRepairsForTest() - before; n != 1 {
				t.Fatalf("pass ran %d provisioning repairs, want 1", n)
			}
			if got := pendingFor(t, s, "target", u.ID); len(got) != 1 || got[0].Type != "user.created" {
				t.Fatalf("provisioning repair did not run: %+v", got)
			}
		})
	}
}
