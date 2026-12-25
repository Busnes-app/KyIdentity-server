package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// The periodic repair passes and the storage batch as they were before they were made to
// read less. The tests below check that today's queries find the same rows, and
// TestPostgresBackgroundPassCost measures both.
var (
	// referenceAccessRepairSQL(unexpired) is the expiry discovery as it was, with
	// unexpired the token condition today's query adds: "" for the query as it was, or
	// " AND t.expires_at>?".
	referenceAccessRepairSQL = func(unexpired string) string {
		lost := lostAppAccessSQL("t.user_id", "t.client_id")
		return `SELECT t.user_id FROM issued_tokens t WHERE ` + liveIssuedTokenSQL + unexpired + ` AND ` + lost + `
 UNION SELECT t.user_id FROM authorization_codes t WHERE ` + lost + `
 UNION SELECT COALESCE(t.user_id,'') FROM device_codes t WHERE ` + liveDeviceCodeSQL + ` AND ` + lost + `
 UNION SELECT t.user_id FROM oidc_client_sessions t WHERE ` + lost + `
 UNION SELECT t.user_id FROM app_session_links t WHERE ` + lost + `
 UNION SELECT t.user_id FROM sessions t WHERE t.workstation_client_id IS NOT NULL AND ` + lostAppAccessSQL("t.user_id", "t.workstation_client_id") + ` ORDER BY 1`
	}
	referenceProvisioningDriftSQL = `SELECT u.id ` + provisioningGainsSQL + ` UNION SELECT st.resource_id ` + provisioningLossesSQL
	referenceStorageBatchReadSQL  = `SELECT batch.ord, a.id, o.status, o.storage_bytes+o.storage_per_seat_bytes*o.max_seats,
 o.storage_over_since, (o.all_apps OR COALESCE(oa.enabled,FALSE)), ` + enabledAppsSQL + `,
 COALESCE(own.used_bytes,0), COALESCE(own.seq,0), COALESCE(own.ceiling_bytes,0), COALESCE(own.fence_ceiling_bytes,0), COALESCE(own.fence_until,0), other.used, other.held
 FROM unnest(CAST(? AS text[])) WITH ORDINALITY AS batch(id,ord)
 JOIN orgs o ON o.id=batch.id
 JOIN app_registry a ON a.client_id=? AND a.id<>''
 LEFT JOIN org_apps oa ON oa.org_id=o.id AND oa.app_id=a.id
 LEFT JOIN org_storage own ON own.org_id=o.id AND own.app_id=a.id
 CROSS JOIN LATERAL (
   SELECT CAST(COALESCE(SUM(used_bytes),0) AS BIGINT) AS used, CAST(COALESCE(SUM(` + reservedCeilingSQL + `-used_bytes),0) AS BIGINT) AS held
   FROM org_storage WHERE org_id=o.id AND app_id<>a.id
 ) other
 WHERE o.kind='` + customerKind + `' AND o.status<>'deleted' AND ` + suiteOrgVisiblePrefixSQL + `a.id)))
 ORDER BY batch.ord`
)

var backgroundClients = []string{"kydrive", "kypost", "kymessage", "kycalendar", "kynotes"}

// backgroundFixture is n customer orgs with two users each and five suite apps, each app
// linked to a connector that holds every user. Every user has a browser session per app
// with its sid, and per app one refresh family, three access tokens, two revoked tokens
// and two expired ones not yet swept.
func backgroundFixture(t testing.TB, n int) (*Store, []string) {
	t.Helper()
	if !OnPostgresTest() {
		t.Skip("requires PostgreSQL")
	}
	s, err := NewTest(filepath.Join(t.TempDir(), "background.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	first, apps := poolFixtureApps(t, s, OrgLimits{MaxSeats: 2, StorageBytes: 8 * gib}, backgroundClients...)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	exec(`UPDATE org_apps SET access_mode='all_active_users'`)
	exec(`INSERT INTO orgs(id,name,kind,status,home_region,max_seats,revision,created_at,updated_at,storage_bytes)
 SELECT 'org-'||g,'org '||g,kind,status,home_region,max_seats,revision+g,created_at,updated_at,storage_bytes FROM orgs, generate_series(2,?) g WHERE id=?`, n, first.id)
	exec(`INSERT INTO org_apps(org_id,app_id,enabled,quotas_json,access_mode) SELECT o.id,oa.app_id,TRUE,'{}','all_active_users'
 FROM orgs o, org_apps oa WHERE o.id LIKE 'org-%' AND oa.org_id=? ORDER BY o.id, oa.app_id`, first.id)
	exec(`INSERT INTO users(org_id,id,username,display_name,email,password_hash,role,status)
 SELECT o.id,o.id||'-u'||k,o.id||'-u'||k,'Test',o.id||'-u'||k||'@test.invalid','x','user','active' FROM orgs o, generate_series(1,2) k WHERE o.kind='customer'`)
	for _, c := range backgroundClients {
		exec(`INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES(?,?,'suite_webhook','https://x.test/cb','x','active')`, "sys-"+c, c)
		exec(`DELETE FROM app_registry WHERE system_id=?`, "sys-"+c)
		exec(`UPDATE app_registry SET system_id=? WHERE id=?`, "sys-"+c, apps[c])
		exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) SELECT org_id,?,id,'user',TRUE,TRUE,1 FROM users WHERE org_id IN (SELECT id FROM orgs WHERE kind='customer')`, "sys-"+c)
		exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at) SELECT 'sess-'||id||'-'||?, id, 'h-'||id||'-'||?, '', '', now()+interval '8 hour'
 FROM users WHERE org_id IN (SELECT id FROM orgs WHERE kind='customer')`, c, c)
		exec(`INSERT INTO oidc_client_sessions(sid,client_id,session_id,user_id,created_at) SELECT 'sid-'||id, ?, id, user_id, now() FROM sessions WHERE id LIKE '%-'||?`, c, c)
		exec(`INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,revoked_at,session_id)
 SELECT u.id||'-'||?||'-'||k, u.id, ?, CASE WHEN k<=6 THEN now()+interval '1 hour' ELSE now()-interval '5 minute' END,
 CASE WHEN k IN (5,6) THEN now() END, 'sess-'||u.id||'-'||?
 FROM users u, generate_series(1,8) k WHERE u.org_id IN (SELECT id FROM orgs WHERE kind='customer')`, c, c, c)
	}
	// This schema's tables only: a bare ANALYZE locks every table of every test schema on
	// the shared database at once and can exhaust the lock table.
	exec(`ANALYZE orgs, org_apps, app_registry, users, paired_systems, sync_resource_state, sessions, oidc_client_sessions, issued_tokens, authorization_codes, device_codes`)
	orgs, err := scanStrings(s.db.Query(`SELECT id FROM orgs WHERE kind='customer' ORDER BY id`))
	if err != nil {
		t.Fatal(err)
	}
	return s, orgs
}

func sorted(ids ...string) []string {
	sort.Strings(ids)
	return ids
}

func discovered(t *testing.T, s *Store, query string, args ...any) []string {
	t.Helper()
	ids, err := scanStrings(s.rdb.Query(query, args...))
	if err != nil {
		t.Fatalf("%v\n%s", err, query)
	}
	sort.Strings(ids)
	return slices.Compact(ids)
}

// The repair passes' discovery finds the same users as the queries they replaced: users
// who lost an app while holding its tokens or sids, users a connector should gain or lose,
// on connectors that are not disabled. An expired token alone finds no one.
func TestPostgresRepairDiscoveryMatchesReference(t *testing.T) {
	t.Parallel()
	s, orgs := backgroundFixture(t, 12)
	user := func(i, k int) string { return fmt.Sprintf("%s-u%d", orgs[i], k) }
	now := time.Now().UTC()
	for _, q := range []string{
		// Lost every app: live tokens, sids and active connector state remain.
		`UPDATE users SET status='disabled' WHERE id='` + user(0, 1) + `'`,
		// Lost one app: only kypost's tokens and sids are left over.
		`UPDATE org_apps SET enabled=FALSE WHERE org_id='` + orgs[1] + `' AND app_id=(SELECT id FROM app_registry WHERE client_id='kypost')`,
		// Lost every app but holds only revoked and expired tokens, and no sids.
		`UPDATE users SET status='disabled' WHERE id='` + user(2, 1) + `'`,
		`UPDATE issued_tokens SET revoked_at=now() WHERE user_id='` + user(2, 1) + `' AND expires_at>now()`,
		`DELETE FROM oidc_client_sessions WHERE user_id='` + user(2, 1) + `'`,
		`DELETE FROM sync_resource_state WHERE resource_id='` + user(2, 1) + `'`,
		// A connector should gain these: no state, and inactive state.
		`DELETE FROM sync_resource_state WHERE resource_id='` + user(3, 1) + `' AND system_id='sys-kydrive'`,
		`UPDATE sync_resource_state SET active=FALSE WHERE resource_id='` + user(4, 2) + `' AND system_id='sys-kynotes'`,
		// A group state with no access is not a user loss.
		`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES('` + orgs[5] + `','sys-kydrive','group-x','group',TRUE,TRUE,1)`,
		// A disabled connector is out of both: a user it lacks and one it holds without access.
		`UPDATE paired_systems SET status='disabled' WHERE id='sys-kycalendar'`,
		`DELETE FROM sync_resource_state WHERE resource_id='` + user(6, 1) + `' AND system_id='sys-kycalendar'`,
		`UPDATE org_apps SET enabled=FALSE WHERE org_id='` + orgs[7] + `' AND app_id=(SELECT id FROM app_registry WHERE client_id='kycalendar')`,
		// A token and a sid for a client with no app at all.
		`INSERT INTO issued_tokens(jti,user_id,client_id,expires_at) VALUES('stray','` + user(8, 1) + `','unregistered',now()+interval '1 hour')`,
		`INSERT INTO oidc_client_sessions(sid,client_id,session_id,user_id,created_at) VALUES('stray-sid','unregistered','sess-` + user(9, 2) + `-kydrive','` + user(9, 2) + `',now())`,
	} {
		tenancyExec(t, s, q)
	}
	access := discovered(t, s, accessRepairSQL, now)
	if want := discovered(t, s, referenceAccessRepairSQL(" AND t.expires_at>?"), now); !slices.Equal(access, want) {
		t.Fatalf("access discovery %v, reference %v", access, want)
	}
	// user(7, *) lost kycalendar: its connector is disabled, its tokens still count.
	if want := sorted(user(0, 1), user(1, 1), user(1, 2), user(7, 1), user(7, 2), user(8, 1), user(9, 2)); !slices.Equal(access, want) {
		t.Fatalf("access discovery %v, want %v", access, want)
	}
	drift := discovered(t, s, provisioningDriftSQL)
	if want := discovered(t, s, referenceProvisioningDriftSQL); !slices.Equal(drift, want) {
		t.Fatalf("provisioning discovery %v, reference %v", drift, want)
	}
	if want := sorted(user(0, 1), user(1, 1), user(1, 2), user(3, 1), user(4, 2)); !slices.Equal(drift, want) {
		t.Fatalf("provisioning discovery %v, want %v", drift, want)
	}
}

// The edges of expiry discovery. Its one intended difference from the query it replaced:
// a user whose only leftover for a lost app is an expired, unrevoked token is no longer
// found. That token opens nothing (token checks and refresh need expires_at after now) and
// the expired-token sweep deletes it.
func TestPostgresRepairDiscoveryEdges(t *testing.T) {
	t.Parallel()
	matches := func(t *testing.T, s *Store, now time.Time) []string {
		t.Helper()
		access := discovered(t, s, accessRepairSQL, now)
		if want := discovered(t, s, referenceAccessRepairSQL(" AND t.expires_at>?"), now); !slices.Equal(access, want) {
			t.Fatalf("access discovery %v, reference %v", access, want)
		}
		return access
	}

	t.Run("an expired refresh family alone", func(t *testing.T) {
		t.Parallel()
		s, orgs := backgroundFixture(t, 2)
		u := orgs[0] + "-u1"
		now := time.Now().UTC()
		tenancyExec(t, s,
			`UPDATE users SET status='disabled' WHERE id='`+u+`'`,
			`DELETE FROM issued_tokens WHERE user_id='`+u+`'`,
			`DELETE FROM oidc_client_sessions WHERE user_id='`+u+`'`,
			`INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,session_id) VALUES('fam-expired','`+u+`','kydrive',now()-interval '5 minute','sess-`+u+`-kydrive')`,
			`INSERT INTO refresh_families(jti,scope,auth_app_id,auth_revision,role_revision,idle_seconds)
 SELECT 'fam-expired','openid',id,auth_revision,role_revision,3600 FROM app_registry WHERE client_id='kydrive'`,
			`INSERT INTO refresh_tokens(token_hash,family_jti,expires_at,created_at) VALUES('rt-expired','fam-expired',now()-interval '5 minute',now()-interval '1 hour')`)
		if access := matches(t, s, now); slices.Contains(access, u) {
			t.Fatalf("access discovery %v finds a user whose only token has expired", access)
		}
		if old := discovered(t, s, referenceAccessRepairSQL("")); !slices.Contains(old, u) {
			t.Fatalf("the query as it was finds %v, want %s too", old, u)
		}
		if revoked, err := s.IsTokenRevoked("fam-expired"); err != nil || !revoked {
			t.Fatalf("expired family reads as live: revoked=%v err=%v", revoked, err)
		}
		if err := s.repairExpiries(now); err != nil {
			t.Fatal(err)
		}
		var revokedAt sql.NullTime
		if err := s.db.QueryRow(`SELECT revoked_at FROM issued_tokens WHERE jti='fam-expired'`).Scan(&revokedAt); err != nil || revokedAt.Valid {
			t.Fatalf("the pass wrote the expired family: revoked_at=%v err=%v", revokedAt, err)
		}
		if err := s.DeleteExpiredIssuedTokens(); err != nil {
			t.Fatal(err)
		}
		var left int
		if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM issued_tokens WHERE jti='fam-expired')+(SELECT COUNT(*) FROM refresh_families WHERE jti='fam-expired')+(SELECT COUNT(*) FROM refresh_tokens WHERE family_jti='fam-expired')`).Scan(&left); err != nil || left != 0 {
			t.Fatalf("after the sweep %d rows of the family remain (%v)", left, err)
		}
	})

	t.Run("a token that expires exactly now", func(t *testing.T) {
		t.Parallel()
		s, orgs := backgroundFixture(t, 2)
		u := orgs[0] + "-u1"
		now := time.Now().UTC().Truncate(time.Microsecond)
		tenancyExec(t, s,
			`UPDATE users SET status='disabled' WHERE id='`+u+`'`,
			`DELETE FROM issued_tokens WHERE user_id='`+u+`'`,
			`DELETE FROM oidc_client_sessions WHERE user_id='`+u+`'`)
		if _, err := s.db.Exec(`INSERT INTO issued_tokens(jti,user_id,client_id,expires_at) VALUES('at-now',?,'kydrive',?)`, u, now); err != nil {
			t.Fatal(err)
		}
		if access := matches(t, s, now); slices.Contains(access, u) {
			t.Fatalf("a token whose expiry equals now is found: %v", access)
		}
		if _, err := s.db.Exec(`UPDATE issued_tokens SET expires_at=? WHERE jti='at-now'`, now.Add(time.Microsecond)); err != nil {
			t.Fatal(err)
		}
		if access := matches(t, s, now); !slices.Contains(access, u) {
			t.Fatalf("a token one microsecond from expiry is not found: %v", access)
		}
	})

	t.Run("direct and group grants that expire at different times", func(t *testing.T) {
		t.Parallel()
		s, orgs := backgroundFixture(t, 2)
		org, u, other := orgs[0], orgs[0]+"-u1", orgs[0]+"-u2"
		now := time.Now().UTC()
		past, future := now.Add(-time.Hour).Unix(), now.Add(time.Hour).Unix()
		tenancyExec(t, s,
			// kydrive is assigned-only in this org; the other user holds nothing for it.
			`UPDATE org_apps SET access_mode='assigned_only' WHERE org_id='`+org+`' AND app_id=(SELECT id FROM app_registry WHERE client_id='kydrive')`,
			`DELETE FROM issued_tokens WHERE user_id='`+other+`' AND client_id='kydrive'`,
			`DELETE FROM oidc_client_sessions WHERE user_id='`+other+`' AND client_id='kydrive'`,
			`INSERT INTO directory_groups(org_id,id,name,created_at,updated_at) VALUES('`+org+`','grp','Drive',now(),now())`,
			`INSERT INTO app_group_assignments(app_id,group_id) SELECT id,'grp' FROM app_registry WHERE client_id='kydrive'`,
			`INSERT INTO app_user_assignments(app_id,user_id) SELECT id,'`+u+`' FROM app_registry WHERE client_id='kydrive'`,
			`INSERT INTO group_memberships(org_id,group_id,user_id) VALUES('`+org+`','grp','`+u+`')`)
		for _, c := range []struct {
			name          string
			direct, group int64
			found         bool
		}{
			{"the direct grant ended, the group grant holds", past, future, false},
			{"the group grant ended, the direct grant holds", future, past, false},
			{"the direct grant ends first, both have ended", past - 60, past, true},
			{"the group grant ends first, both have ended", past, past - 60, true},
		} {
			if _, err := s.db.Exec(`UPDATE app_user_assignments SET expires_at=? WHERE user_id=?`, c.direct, u); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`UPDATE group_memberships SET expires_at=? WHERE user_id=?`, c.group, u); err != nil {
				t.Fatal(err)
			}
			if access := matches(t, s, now); slices.Contains(access, u) != c.found {
				t.Fatalf("%s: access discovery %v, want %s found=%v", c.name, access, u, c.found)
			}
		}
	})
}

// TestPostgresBackgroundPassCost prints what each background query reads at about
// 1,000 orgs (KY_BACKGROUND_COST=1, optionally KY_BACKGROUND_ORGS): shared buffers and
// the median of five runs, today's query beside the one it replaced. It measures the
// database only, on whatever machine runs it.
func TestPostgresBackgroundPassCost(t *testing.T) {
	if os.Getenv("KY_BACKGROUND_COST") != "1" {
		t.Skip("set KY_BACKGROUND_COST=1")
	}
	n := 1000
	if v := os.Getenv("KY_BACKGROUND_ORGS"); v != "" {
		if _, err := fmt.Sscan(v, &n); err != nil {
			t.Fatal(err)
		}
	}
	s, orgs := backgroundFixture(t, n)
	now := time.Now().UTC()
	for _, c := range backgroundClients {
		reports := make([]StorageReport, len(orgs))
		for i, o := range orgs {
			reports[i] = StorageReport{OrgID: o, Seq: 1, UsedBytes: gib / 4, WantBytes: gib / 4}
		}
		if _, err := s.Platform().ReportStorage(t.Context(), c, reports, now); err != nil {
			t.Fatal(err)
		}
	}
	// Opt-in and run alone, so every table gets statistics, as autovacuum would give them.
	if _, err := s.db.Exec(`ANALYZE`); err != nil {
		t.Fatal(err)
	}
	var tokens int
	if err := s.db.QueryRow(`SELECT count(*) FROM issued_tokens`).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d orgs, %d users' tokens: %d rows", len(orgs), 2*len(orgs), tokens)
	// Before: the query as it was, without the index it did not have.
	if _, err := s.db.Exec(`DROP INDEX idx_issued_tokens_live_pairs`); err != nil {
		t.Fatal(err)
	}
	bb, bt := explainCost(t, s, referenceAccessRepairSQL(""))
	if _, err := s.db.Exec(`CREATE INDEX ` + liveTokenPairsIndex); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`ANALYZE issued_tokens`); err != nil {
		t.Fatal(err)
	}
	ab, at := explainCost(t, s, accessRepairSQL, now)
	t.Logf("%-32s before %6d buffers %7.2f ms | after %6d buffers %7.2f ms", "expiry repair, not vacuumed", bb, bt, ab, at)
	// Index-only reads need the visibility map, which autovacuum keeps current.
	if _, err := s.free.Exec(`VACUUM ANALYZE issued_tokens`); err != nil {
		t.Fatal(err)
	}
	ab, at = explainCost(t, s, accessRepairSQL, now)
	t.Logf("%-32s before %6d buffers %7.2f ms | after %6d buffers %7.2f ms", "expiry repair, vacuumed", bb, bt, ab, at)
	for _, q := range []struct {
		name, before, after string
		args                []any
	}{
		{"provisioning repair: users", referenceProvisioningDriftSQL, provisioningDriftSQL, nil},
		{"storage batch, 100 orgs", referenceStorageBatchReadSQL, storageBatchReadSQL, []any{orgs[:min(100, len(orgs))], "kydrive", now.Unix()}},
		{"storage batch, 500 orgs", referenceStorageBatchReadSQL, storageBatchReadSQL, []any{orgs[:min(500, len(orgs))], "kydrive", now.Unix()}},
	} {
		bb, bt := explainCost(t, s, q.before, q.args...)
		ab, at := explainCost(t, s, q.after, q.args...)
		t.Logf("%-32s before %6d buffers %7.2f ms | after %6d buffers %7.2f ms", q.name, bb, bt, ab, at)
	}
}

// explainCost runs EXPLAIN (ANALYZE, BUFFERS) five times and returns the top node's shared
// buffers (hit and read) and the median execution time in milliseconds.
func explainCost(t *testing.T, s *Store, query string, args ...any) (int, float64) {
	t.Helper()
	var buffers int
	var times []float64
	for range 5 {
		plan, err := scanStrings(s.rdb.Query(`EXPLAIN (ANALYZE, BUFFERS) `+query, args...))
		if err != nil {
			t.Fatalf("%v\n%s", err, query)
		}
		buffers = 0
		for _, line := range plan {
			if f := strings.Fields(strings.TrimSpace(line)); len(f) > 0 && f[0] == "Buffers:" && buffers == 0 {
				for _, part := range f[1:] {
					var v int
					if _, err := fmt.Sscanf(strings.TrimPrefix(strings.TrimPrefix(part, "hit="), "read="), "%d", &v); err == nil && (strings.HasPrefix(part, "hit=") || strings.HasPrefix(part, "read=")) {
						buffers += v
					}
				}
			}
			if ms, ok := strings.CutPrefix(line, "Execution Time: "); ok {
				var v float64
				if _, err := fmt.Sscanf(ms, "%f", &v); err == nil {
					times = append(times, v)
				}
			}
		}
	}
	sort.Float64s(times)
	return buffers, times[len(times)/2]
}
