package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// Two facts that pages show have rows of their own, so that how long audit_events is kept
// decides nothing but how far back the trail itself goes: when somebody's password was last
// reset (RecoveryNotice), and the sign-outs an app was never told of (UserOffboarding).
// Nothing else that a page shows may be read from audit_events.

// auditFactsKept is how long both are shown, whatever the audit retention.
const auditFactsKept = 180 * 24 * time.Hour

const auditFactsVersion = 75

func migrateAuditFacts(tx *sql.Tx) error {
	return migrateAuditFactsWith(tx, "DATETIME", sqliteTriggerSQL)
}

func migrateAuditFactsPostgres(tx *sql.Tx) error {
	// The references lock users and orgs: wait briefly, sign-ins queue behind. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	return migrateAuditFactsWith(tx, "TIMESTAMPTZ", pgTriggerSQL)
}

// migrateAuditFactsWith makes the tables. copyAuditFacts, which every start runs after the
// migrations and under their lease, fills them.
func migrateAuditFactsWith(tx *sql.Tx, timestamp string, triggerSQL func(tenancyTrigger, string) string) error {
	var b strings.Builder
	fmt.Fprintf(&b, `CREATE TABLE IF NOT EXISTS password_resets (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, reset_at %[1]s NOT NULL);
CREATE TABLE IF NOT EXISTS logouts_given_up (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL,
 app TEXT NOT NULL, deliveries BIGINT NOT NULL, given_up_at %[1]s NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logouts_given_up_user ON logouts_given_up(org_id, user_id, given_up_at);
`, timestamp)
	refusals := tenancyRefusals("")
	for _, t := range []tenancyTrigger{
		{"logouts_given_up_org_exists", "BEFORE INSERT", "logouts_given_up", refusals["org_missing"], msgOrgMissing},
		{"logouts_given_up_org_immutable", "BEFORE UPDATE OF org_id", "logouts_given_up", refusals["org_changed"], msgOrgChanged},
	} {
		b.WriteString(triggerSQL(t, t.refusal))
	}
	_, err := tx.Exec(b.String())
	return err
}

const laterResetWins = ` ON CONFLICT(user_id) DO UPDATE SET reset_at=excluded.reset_at WHERE password_resets.reset_at<excluded.reset_at`

// recordPasswordResetTx keeps when user's password was last reset, in the reset's transaction.
func recordPasswordResetTx(tx *sql.Tx, user string, at time.Time) error {
	_, err := tx.Exec(`INSERT INTO password_resets(user_id,reset_at) VALUES(?,?)`+laterResetWins, user, at)
	return err
}

// recordLogoutGivenUpTx keeps what the audit row e says for UserOffboarding. They share an ID,
// so copyAuditFacts never adds it again.
func recordLogoutGivenUpTx(tx *sql.Tx, org string, e *AuditEvent, app string, count int) error {
	_, err := tx.Exec(`INSERT INTO logouts_given_up(id,org_id,user_id,app,deliveries,given_up_at) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		e.ID, org, e.TargetID, app, count, e.CreatedAt)
	return err
}

// auditFactsBatch is how many given-up sign-outs one transaction of copyAuditFacts copies.
const auditFactsBatch = 500

const (
	resetFactsSQL = ` FROM audit_events a JOIN users u ON u.id=a.target_id AND u.org_id=a.org_id
 WHERE a.action='auth.password_reset' AND a.outcome='success' AND a.created_at>=?
 AND NOT EXISTS(SELECT 1 FROM password_resets r WHERE r.user_id=a.target_id AND r.reset_at>=a.created_at)`
	// Nobody who was erased gets a row again.
	givenUpFactsSQL = ` FROM audit_events a JOIN orgs o ON o.id=a.org_id AND o.status<>'deleted'
 WHERE a.action='` + logoutGivenUpAction + `' AND a.created_at>=? AND a.id>? AND COALESCE(a.target_id,'')<>''
 AND NOT EXISTS(SELECT 1 FROM logouts_given_up g WHERE g.id=a.id)
 AND NOT EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=a.target_id)`
)

// copyAuditFacts fills both tables from audit rows that have no fact yet: those of earlier
// releases, and those a replica still on such a release writes during an update. It runs on
// every start (reconcileOnStart) and before audit events are deleted. Repeating it changes
// nothing, and it takes the write lock only if such a row is there.
func (s *Store) copyAuditFacts(now time.Time) error {
	since := now.Add(-auditFactsKept)
	if work, err := s.hasWork(`SELECT EXISTS(SELECT 1`+resetFactsSQL+`)`, since); err != nil {
		return err
	} else if work {
		if err := s.inTx(func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO password_resets(user_id,reset_at) SELECT a.target_id,MAX(a.created_at)`+resetFactsSQL+` GROUP BY a.target_id`+laterResetWins, since)
			return err
		}); err != nil {
			return err
		}
	}
	for after := ""; ; {
		if work, err := s.hasWork(`SELECT EXISTS(SELECT 1`+givenUpFactsSQL+`)`, since, after); err != nil || !work {
			return err
		}
		if err := s.inTx(func(tx *sql.Tx) (err error) {
			after, err = copyGivenUpTx(tx, since, after)
			return err
		}); err != nil {
			return err
		}
		if after == "" {
			return nil
		}
	}
}

// copyGivenUpTx copies the next auditFactsBatch given-up sign-outs by ID and returns the last
// one, or "" once none are left. A row that names no app is logged and skipped: it must not
// keep the server from starting.
func copyGivenUpTx(tx *sql.Tx, since time.Time, after string) (string, error) {
	type fact struct {
		org   string
		event AuditEvent
	}
	var facts []fact
	rows, err := tx.Query(`SELECT a.id,a.org_id,a.target_id,COALESCE(a.details_json,''),a.created_at`+givenUpFactsSQL+` ORDER BY a.id LIMIT ?`, since, after, auditFactsBatch)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var f fact
		if err := rows.Scan(&f.event.ID, &f.org, &f.event.TargetID, &f.event.DetailsJSON, &f.event.CreatedAt); err != nil {
			return "", err
		}
		facts = append(facts, f)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	last := ""
	for _, f := range facts {
		last = f.event.ID
		var details logoutGivenUpDetails
		if err := json.Unmarshal([]byte(f.event.DetailsJSON), &details); err != nil {
			log.Printf("Audit row %s names no app that was never told of a sign-out: %v", f.event.ID, err)
			continue
		}
		if err := recordLogoutGivenUpTx(tx, f.org, &f.event, details.App, details.Count); err != nil {
			return "", err
		}
	}
	return last, nil
}

// DeleteOldAuditFacts ends both after auditFactsKept.
func (s *Store) DeleteOldAuditFacts(now time.Time) error {
	cutoff := now.Add(-auditFactsKept)
	if err := s.deleteExpiredBatched(
		`DELETE FROM password_resets WHERE reset_at < ?`,
		`DELETE FROM password_resets WHERE ctid IN (SELECT ctid FROM password_resets WHERE reset_at < ? LIMIT 1000)`,
		cutoff); err != nil {
		return err
	}
	return s.deleteExpiredBatched(
		`DELETE FROM logouts_given_up WHERE given_up_at < ?`,
		`DELETE FROM logouts_given_up WHERE ctid IN (SELECT ctid FROM logouts_given_up WHERE given_up_at < ? LIMIT 1000)`,
		cutoff)
}
