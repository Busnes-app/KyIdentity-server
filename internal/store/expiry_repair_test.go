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
