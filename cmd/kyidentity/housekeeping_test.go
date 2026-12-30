package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestHousekeepingPurgesExpiredStepUpGrants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.db")
	s, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u := &store.User{ID: "u", Username: "ada", Email: "ada@example.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUserWithSyncEvents(u, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.CreateSession(&store.Session{ID: "sess", UserID: u.ID, SessionTokenHash: "sess", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for id, expires := range map[string]time.Time{"expired": now.Add(-time.Minute), "live": now.Add(time.Minute)} {
		if err := s.CreateStepUpToken(&store.StepUpToken{ID: id, UserID: u.ID, SessionID: "sess", TokenHash: id, Operation: "POST /x", ExpiresAt: expires}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for subject, days := range map[string]int{"dropped": 31, "kept": 29} {
		if err := s.HoldNotice(u.ID, subject, "Body.", now.Add(-time.Duration(days)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for id, days := range map[string]int{"dropped": 31, "kept": 29} {
		if _, err := raw.Exec(`INSERT INTO keyring_notices(id,user_id,kind,wrapper,to_recovery,email,added_at,next_attempt_at) VALUES(?,'u','device','w',false,'',?,0)`,
			id, now.Add(-time.Duration(days)*24*time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
	}

	if err := purgeExpired(s, now, config.DefaultAuditRetention); err != nil {
		t.Fatal(err)
	}

	var left []string
	rows, err := raw.Query(`SELECT id FROM step_up_tokens ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		left = append(left, id)
	}
	if len(left) != 1 || left[0] != "live" {
		t.Fatalf("step-up tokens after purge: %v", left)
	}
	var notices string
	if err := raw.QueryRow(`SELECT MIN(subject)||' '||MAX(subject) FROM held_notices`).Scan(&notices); err != nil || notices != "kept kept" {
		t.Fatalf("held notices after purge: %q %v", notices, err)
	}
	if err := raw.QueryRow(`SELECT MIN(id)||' '||MAX(id) FROM keyring_notices`).Scan(&notices); err != nil || notices != "kept kept" {
		t.Fatalf("keyring notices after purge: %q %v", notices, err)
	}
}

// Audit events, resolved alerts and finished alert mails stay for the whole configured period
// and go after it. Live alerts, waiting mails and the facts beside the audit trail stay.
func TestHousekeepingKeepsTheConfiguredAuditPeriod(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.db")
	s, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u := &store.User{ID: "u", Username: "ada", Email: "ada@example.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUserWithSyncEvents(u, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for name, at := range map[string]time.Time{"young": now.Add(-config.MinAuditRetention + time.Minute), "old": now.Add(-config.MinAuditRetention - time.Minute)} {
		if err := s.RecordAuditEvent(&store.AuditEvent{ID: name, Action: "test.event", TargetID: "u", TargetType: "user", Outcome: "success", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		for _, status := range []string{"resolved", "open"} {
			alert := name + "-" + status
			var resolved any
			if status == "resolved" {
				resolved = at
			}
			exec(`INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen,resolved_at) VALUES(?,?,'test',?,'warning','t','s',?,1,?,?,?)`,
				store.DefaultOrgID, alert, alert, status, at, at, resolved)
		}
		for kind, status := range map[string]string{"opened": "delivered", "resolved": "pending"} {
			exec(`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES(?,'u',?,?,?,?,?)`,
				name+"-open", kind, status, at, at, at)
		}
	}
	// The alert rules have read both events, but not this one.
	exec(`DELETE FROM alert_queue`)
	old := now.Add(-config.MinAuditRetention - time.Minute)
	if err := s.RecordAuditEvent(&store.AuditEvent{ID: "unread", Action: "test.event", TargetID: "u", TargetType: "user", Outcome: "success", CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	// Alerts resolved before the cutoff: one message is still to be sent, one was sent after
	// the cutoff, one before it.
	for alert, d := range map[string]struct {
		status string
		at     time.Time
	}{"unsent": {"pending", old}, "sent-late": {"delivered", now.Add(-time.Hour)}, "sent-early": {"delivered", old}} {
		exec(`INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen,resolved_at) VALUES(?,?,'test',?,'warning','t','s','resolved',1,?,?,?)`,
			store.DefaultOrgID, alert, alert, old, old, old)
		exec(`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES(?,'u','resolved',?,?,?,?)`,
			alert, d.status, old, old, d.at)
	}
	exec(`INSERT INTO password_resets(user_id,reset_at) VALUES('u',?)`, now.Add(-48*time.Hour))
	exec(`INSERT INTO logouts_given_up(id,org_id,user_id,app,deliveries,given_up_at) VALUES('g',?,'u','a',1,?)`, store.DefaultOrgID, now.Add(-48*time.Hour))

	if err := purgeExpired(s, now, config.MinAuditRetention); err != nil {
		t.Fatal(err)
	}

	for query, want := range map[string]string{
		`SELECT id FROM audit_events WHERE action='test.event' ORDER BY id`:                        "unread young",
		`SELECT id FROM alerts ORDER BY id`:                                                        "old-open sent-late unsent young-open young-resolved",
		`SELECT alert_id||':'||status FROM alert_deliveries ORDER BY alert_id,status`:              "old-open:pending sent-late:delivered unsent:pending young-open:delivered young-open:pending",
		`SELECT user_id FROM password_resets UNION ALL SELECT id FROM logouts_given_up ORDER BY 1`: "g u",
	} {
		rows, err := raw.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		var left []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			left = append(left, v)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(left, " "); got != want {
			t.Errorf("%s: %q left, want %q", query, got, want)
		}
	}
}
