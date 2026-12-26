package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCaseReferenceIsATicketNumber(t *testing.T) {
	for ref, want := range map[string]bool{
		"1": true, "case-7": true, "#4711": true, "KY/2026-12": true, strings.Repeat("1", 40): true,
		"": false, "case": false, "case 7": false, "somebody@example.test": false, "7\n": false, "Müller-7": false, strings.Repeat("1", 41): false,
	} {
		if validCaseReference(ref) != want {
			t.Errorf("%q: %v", ref, !want)
		}
	}
}

// The upgrade takes what staff typed, and the addresses of old login alerts, out of the rows of
// earlier releases; the rows stay (schema version 71).
func TestUpgradeCleansStaffTextAndLoginAlertKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "staff.db")
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version >= 71 })
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	rows := []struct{ action, details, want string }{
		{"reserved_name.exception_granted", `{"reason":"Leaver married","case_reference":"case-1","field":"display_name"}`, `{"case_reference":"case-1","field":"display_name"}`},
		{"custom_domain.override_granted", `{"reason":"asked","case_reference":"call Leaver 7","rules":["a"]}`, `{"rules":["a"]}`},
		{"custom_domain.ended_by_staff", `{"case_reference":"leaver@example.test"}`, `{}`},
		{"custom_domain.ended_by_staff", `{"case_reference":"#12", "domain":"a.test"}`, `{"case_reference":"#12", "domain":"a.test"}`},
		{"custom_domain.review_needed", `{"reason":"both_proofs_present"}`, `{"reason":"both_proofs_present"}`},
	}
	for i, r := range rows {
		mustExec(t, s, `INSERT INTO audit_events(org_id,id,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at) VALUES(?,?,?,'t','org_domain','','','success',?,?)`,
			DefaultOrgID, "row-"+string(rune('0'+i)), r.action, r.details, now)
	}
	mustExec(t, s, `INSERT INTO audit_events(org_id,id,action,ip_address,user_agent,outcome,created_at) VALUES(?,'bare','custom_domain.ended_by_staff','','','success',?)`, DefaultOrgID, now)
	kept := []string{"many-sources", "unknown-source", "iph_0123456789abcdef", uuid.NewString(), "root-7"}
	mustExec(t, s, `INSERT INTO users(org_id,id,username,display_name,email,password_hash,role,status,created_at,updated_at) VALUES(?,'root-7','r','r','r@example.test','x','user','active',?,?)`, DefaultOrgID, now, now)
	sources := []string{"203.0.113.7", "2001:db8::7", "::ffff:203.0.113.8", "203.0.113.9"}
	alert := func(rule, key, status string) {
		t.Helper()
		mustExec(t, s, `INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen,resolved_at) VALUES(?,?,?,?,'warning','t','s',?,3,?,?,?)`,
			DefaultOrgID, "al-"+rule+key, rule, key, status, now, now, map[bool]any{true: now}[status == "resolved"])
	}
	for _, key := range kept {
		alert("login_failures", key, "resolved")
	}
	for i, source := range sources {
		alert("login_failures", source, []string{"open", "acknowledged", "resolved", "resolved"}[i])
	}
	alert("connector_credentials", "mail", "open")
	for i, text := range []string{"550 <boss@example.test> unknown", alertHeldBack, alertNoReader} {
		mustExec(t, s, `INSERT INTO alert_deliveries(alert_id,kind,status,user_id,last_error,next_attempt_at,created_at,updated_at) VALUES('al-connector_credentialsmail','opened','failed',?,?,?,?,?)`,
			string(rune('a'+i)), text, now, now, now)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	migrations = saved
	if s, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for i, r := range rows {
		var details string
		if err := s.db.QueryRow(`SELECT details_json FROM audit_events WHERE id=?`, "row-"+string(rune('0'+i))).Scan(&details); err != nil || details != r.want {
			t.Errorf("%s became %s, %v", r.details, details, err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE count=3 AND first_seen=?`, now); n != len(kept)+len(sources)+1 {
		t.Errorf("%d alerts are left as they were", n)
	}
	for _, key := range kept {
		if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE key=?`, key); n != 1 {
			t.Errorf("the key %s is gone", key)
		}
	}
	if n := count(t, s, `SELECT COUNT(DISTINCT key) FROM alerts WHERE key LIKE 'earlier-source:%'`); n != len(sources) {
		t.Errorf("%d neutral keys", n)
	}

	left, err := scanStrings(s.db.Query(`SELECT last_error FROM alert_deliveries ORDER BY user_id`))
	if err != nil || !slices.Equal(left, []string{"", alertHeldBack, alertNoReader}) {
		t.Errorf("errors of the deliveries: %q %v", left, err)
	}

	// The same source fails again: an alert of its own, and the old one resolves.
	for range 10 {
		auditedFrom(t, s, sources[0], "auth.login", "nobody", "", "user", "failure", `{}`)
	}
	evaluate(t, s)
	live := openAlerts(t, s)
	if len(live) != 2 || live["connector_credentials/mail"].ID == "" {
		t.Errorf("live alerts: %+v", live)
	}
	for key, a := range live {
		if a.Rule == "login_failures" && (!strings.HasPrefix(a.Key, "iph_") || a.Count != 10) {
			t.Errorf("the new alert is %s: %+v", key, a)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE key LIKE 'earlier-source:%' AND status='resolved'`); n != len(sources) {
		t.Errorf("%d of the old alerts are resolved", n)
	}
}
