package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func seedAudit(t *testing.T, s *Store, n int, at time.Time, spread bool) {
	t.Helper()
	for i := 0; i < 7; i++ {
		u := &User{ID: "actor" + itoa(i), Username: "user" + itoa(i), DisplayName: "User " + itoa(i), Email: "user" + itoa(i) + "@audit.test", PasswordHash: "h", Role: "user", Status: "active"}
		if err := s.DefaultOrg().CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := 0; i < n; i++ {
		e := &AuditEvent{ID: "e" + strings.Repeat("0", 6-len(itoa(i))) + itoa(i), Action: []string{"oauth.authorize", "admin.user_updated", "scim.user_replaced"}[i%3], Outcome: []string{"success", "denied", "failure"}[i%3], ActorID: "actor" + itoa(i%7), ActorUsername: "user" + itoa(i%7), TargetID: "target" + itoa(i%11), TargetType: "user", IPAddress: "::1", UserAgent: "t", DetailsJSON: `{"password":"hunter2","note":"n","nested":{"apiToken":"x","ok":1}}`, CreatedAt: at}
		if spread {
			e.CreatedAt = at.Add(time.Duration(i) * time.Second)
		}
		if _, err := insertAuditEvent(tx, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// Paging under tied timestamps never repeats or skips: the order is total.
func TestAuditPagingIsStableUnderTiedTimestamps(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedAudit(t, s, 60, time.Now().UTC().Truncate(time.Second), false)
	seen := map[string]bool{}
	for offset := 0; offset < 60; offset += 25 {
		page, total, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Limit: 25, Offset: offset})
		if err != nil || total != 60 {
			t.Fatalf("page at %d: %d %v", offset, total, err)
		}
		for _, e := range page {
			if seen[e.ID] {
				t.Fatalf("row %s repeated across pages", e.ID)
			}
			seen[e.ID] = true
		}
	}
	if len(seen) != 60 {
		t.Fatalf("paged %d of 60 rows", len(seen))
	}
}

// Filters narrow by actor, target, type, action prefix, outcome and time range, and
// the filtered queries use the indexes at a representative volume.
func TestAuditFiltersAndIndexes(t *testing.T) {
	t.Parallel()
	SkipOnPostgres(t, "checks SQLite's EXPLAIN QUERY PLAN")
	s, cleanup := setupTestStore(t)
	defer cleanup()
	base := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second)
	seedAudit(t, s, 6000, base, true)
	cases := []struct {
		name   string
		filter AuditFilter
		want   int
	}{
		{"actor by id", AuditFilter{Actor: "actor3"}, 857},
		{"actor by username", AuditFilter{Actor: "user3"}, 857},
		{"target", AuditFilter{Target: "target5"}, 545},
		{"action prefix", AuditFilter{Action: "oauth."}, 2000},
		{"action exact", AuditFilter{Action: "admin.user_updated"}, 2000},
		{"outcome", AuditFilter{Outcome: "denied"}, 2000},
		{"like metacharacters are literal", AuditFilter{Action: "oauth%"}, 0},
		{"combined", AuditFilter{Action: "oauth.", Outcome: "success", TargetType: "user"}, 2000},
	}
	from, to := base.Add(100*time.Second), base.Add(200*time.Second)
	cases = append(cases, struct {
		name   string
		filter AuditFilter
		want   int
	}{"time range", AuditFilter{From: &from, To: &to}, 100})
	for _, c := range cases {
		c.filter.Limit = 10
		_, total, err := s.DefaultOrg().SearchAuditEvents(c.filter)
		if err != nil || total != c.want {
			t.Fatalf("%s: total %d %v, want %d", c.name, total, err, c.want)
		}
	}
	for _, q := range []struct{ name, sql string }{
		{"action", `SELECT id FROM audit_events WHERE action LIKE 'oauth.%' ORDER BY created_at DESC, id DESC LIMIT 25`},
		{"actor", `SELECT id FROM audit_events WHERE actor_id='actor3' ORDER BY created_at DESC, id DESC LIMIT 25`},
		{"target", `SELECT id FROM audit_events WHERE target_id='target5' ORDER BY created_at DESC, id DESC LIMIT 25`},
		{"range", `SELECT id FROM audit_events WHERE created_at>='2026-01-01' ORDER BY created_at DESC, id DESC LIMIT 25`},
	} {
		rows, err := s.db.Query(`EXPLAIN QUERY PLAN ` + q.sql)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var a, b, c int
			var detail string
			if err := rows.Scan(&a, &b, &c, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		joined := strings.Join(plan, " | ")
		if !strings.Contains(joined, "INDEX idx_audit_events_") || strings.Contains(joined, "USE TEMP B-TREE") {
			t.Fatalf("%s filter does not use an index or sorts in memory: %s", q.name, joined)
		}
	}
}

// Export streams the filtered order, stops at the row bound or when the sink refuses,
// and redacts credential-shaped detail keys at any depth.
func TestAuditExportIsBoundedAndRedacted(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	seedAudit(t, s, 30, time.Now().UTC().Truncate(time.Second), true)
	var got []AuditEvent
	n, err := s.DefaultOrg().StreamAuditEvents(context.Background(), AuditFilter{Action: "oauth."}, 5, func(e AuditEvent) error { got = append(got, e); return nil })
	if err != nil || n != 5 || len(got) != 5 {
		t.Fatalf("bounded stream = %d %v", n, err)
	}
	for i := 1; i < len(got); i++ {
		if got[i].CreatedAt.After(got[i-1].CreatedAt) {
			t.Fatal("export order is not the page order")
		}
	}
	stop := errors.New("client gone")
	if n, err := s.DefaultOrg().StreamAuditEvents(context.Background(), AuditFilter{}, 100, func(AuditEvent) error { return stop }); !errors.Is(err, stop) || n != 0 {
		t.Fatalf("sink refusal not honoured: %d %v", n, err)
	}
	// A deadline that has already passed reaches the query itself.
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if n, err := s.DefaultOrg().StreamAuditEvents(expired, AuditFilter{}, 100, func(AuditEvent) error { return nil }); err == nil || n != 0 {
		t.Fatalf("expired context ignored by the query: %d %v", n, err)
	}
	red := RedactAuditDetails(got[0].DetailsJSON)
	if strings.Contains(red, "hunter2") || strings.Contains(red, `"apiToken":"x"`) || !strings.Contains(red, `"note":"n"`) || !strings.Contains(red, `"ok":1`) {
		t.Fatalf("redaction = %s", red)
	}
	if RedactAuditDetails("not json") != `"[unparseable]"` || RedactAuditDetails("") != "" {
		t.Fatal("malformed details not neutralised")
	}
}

// Historical pre-upgrade rows with empty actor_id retain attribution and actor filtering
// exclusively for allowlisted fixed system actor labels, never exposing or matching
// personal usernames stored in legacy actor_username.
func TestAuditLegacySystemActorFallback(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()

	now := time.Now().UTC().Truncate(time.Second)
	insertLegacy := func(id, actorID, actorUsername, action string) {
		t.Helper()
		_, err := s.db.Exec(
			`INSERT INTO audit_events (org_id, id, actor_id, actor_username, action, target_id, target_type, ip_address, user_agent, outcome, details_json, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, 'system', '', '', 'success', '{}', ?)`,
			DefaultOrgID, id, actorID, actorUsername, action, "t-"+id, now,
		)
		if err != nil {
			t.Fatalf("insert legacy row %s: %v", id, err)
		}
	}

	// Every allowlisted system actor label with empty actor_id must resolve and filter.
	for label := range systemActorIDs {
		insertLegacy("legacy-"+label, "", label, "system.legacy_check")
	}
	// Personal username with empty actor_id must never be exposed or matched.
	insertLegacy("legacy-personal", "", "alice.personal", "auth.login")
	// Deleted user with non-empty actor_id must resolve to "<deleted>", not legacy actor_username.
	insertLegacy("legacy-deleted-user", "deleted-uid-1", "kyidentity-cli", "admin.user_updated")

	for label := range systemActorIDs {
		rows, total, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Actor: label, Limit: 10})
		if err != nil {
			t.Fatalf("SearchAuditEvents(%q): %v", label, err)
		}
		if total != 1 || len(rows) != 1 {
			t.Fatalf("SearchAuditEvents(%q): got %d/%d rows, want 1", label, len(rows), total)
		}
		if rows[0].ID != "legacy-"+label || rows[0].ActorUsername != label {
			t.Fatalf("SearchAuditEvents(%q): got id=%q actorUsername=%q", label, rows[0].ID, rows[0].ActorUsername)
		}

		var streamed []AuditEvent
		n, err := s.DefaultOrg().StreamAuditEvents(context.Background(), AuditFilter{Actor: label}, 10, func(e AuditEvent) error {
			streamed = append(streamed, e)
			return nil
		})
		if err != nil || n != 1 || len(streamed) != 1 || streamed[0].ActorUsername != label {
			t.Fatalf("StreamAuditEvents(%q): n=%d err=%v got=%+v", label, n, err, streamed)
		}

		plat, pTotal, err := s.Platform().AuditByActor(context.Background(), AuditFilter{Actor: label, Limit: 10})
		if err != nil || pTotal != 1 || len(plat) != 1 || plat[0].ActorUsername != label {
			t.Fatalf("AuditByActor(%q): total=%d err=%v got=%+v", label, pTotal, err, plat)
		}
	}

	// Filtering by a legacy personal username must match nothing.
	if rows, total, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Actor: "alice.personal", Limit: 10}); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("legacy personal username matched SearchAuditEvents: total=%d err=%v rows=%+v", total, err, rows)
	}
	if rows, total, err := s.Platform().AuditByActor(context.Background(), AuditFilter{Actor: "alice.personal", Limit: 10}); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("legacy personal username matched AuditByActor: total=%d err=%v rows=%+v", total, err, rows)
	}

	// Unfiltered reads must blank legacy personal username and mark non-empty missing user IDs "<deleted>".
	all, _, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Limit: 50})
	if err != nil {
		t.Fatalf("SearchAuditEvents(all): %v", err)
	}
	byID := map[string]AuditEvent{}
	for _, e := range all {
		byID[e.ID] = e
	}
	if got := byID["legacy-personal"].ActorUsername; got != "" {
		t.Fatalf("legacy-personal leaked ActorUsername=%q, want empty", got)
	}
	if got := byID["legacy-deleted-user"].ActorUsername; got != "<deleted>" {
		t.Fatalf("legacy-deleted-user ActorUsername=%q, want <deleted>", got)
	}
}

// Pre-upgrade rows may hold a raw IP and User-Agent; reads never return them.
func TestAuditPrivacyUpgradeLegacyRead(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()

	const token = "iph_0123456789abcdef"
	now := time.Now().UTC().Truncate(time.Second)
	for id, ip := range map[string]string{"legacy-raw": "203.0.113.99", "legacy-hashed": token} {
		if _, err := s.db.Exec(
			`INSERT INTO audit_events (org_id, id, actor_id, actor_username, action, target_id, target_type, ip_address, user_agent, outcome, details_json, created_at)
			 VALUES (?, ?, '', '', 'auth.login', 't', 'user', ?, 'CanaryAgent/9.9', 'failure', '{}', ?)`,
			DefaultOrgID, id, ip, now,
		); err != nil {
			t.Fatal(err)
		}
	}
	rows, _, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Action: "auth.login", Limit: 10})
	if err != nil || len(rows) != 2 {
		t.Fatalf("search: %d %v", len(rows), err)
	}
	for _, e := range rows {
		want := map[string]string{"legacy-raw": "", "legacy-hashed": token}[e.ID]
		if e.IPAddress != want || e.UserAgent != "" {
			t.Fatalf("legacy row %s read back ip=%q ua=%q", e.ID, e.IPAddress, e.UserAgent)
		}
	}
}

// Connector and platform-token actors read back under their labels, and filter by them.
func TestAuditNonUserActorLabels(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()

	now := time.Now().UTC().Truncate(time.Second)
	if _, err := s.db.Exec(`INSERT INTO scim_connectors (org_id, id, name, status, created_at, updated_at) VALUES (?, 'conn-1', 'HR sync', 'active', ?, ?)`, DefaultOrgID, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO platform_tokens (id, name, token_hash, scopes, created_at, expires_at) VALUES ('tok-1', 'billing', 'h1', 'orgs:read', ?, ?)`, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"conn-1", "tok-1"} {
		if _, err := s.db.Exec(
			`INSERT INTO audit_events (org_id, id, actor_id, actor_username, action, target_id, target_type, ip_address, user_agent, outcome, details_json, created_at)
			 VALUES (?, ?, ?, '', 'label.check', 't', 'user', '', '', 'success', '{}', ?)`,
			DefaultOrgID, "ev-"+actor, actor, now,
		); err != nil {
			t.Fatal(err)
		}
	}
	for label, id := range map[string]string{"HR sync": "ev-conn-1", "billing": "ev-tok-1"} {
		rows, _, err := s.DefaultOrg().SearchAuditEvents(AuditFilter{Actor: label, Action: "label.check", Limit: 5})
		if err != nil || len(rows) != 1 || rows[0].ID != id || rows[0].ActorUsername != label {
			t.Fatalf("filter %q: %+v %v", label, rows, err)
		}
	}
}
