package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/google/uuid"
)

// Alerts are derived from the audit trail and from connector state by a fixed rule set.
// Every audit insert queues its id through a trigger, so the row and its evaluation
// obligation commit together; the evaluator writes alerts and drains the queue in one
// transaction, so a crash can only repeat work, never skip it. Bursts fold into one
// open alert per rule and key. Mail goes to configured recipients, who must be able to
// read alerts both when configured and again when each message is sent.

var (
	ErrAlertMissing   = errors.New("alert not found")
	ErrAlertNotOpen   = errors.New("alert is not open")
	ErrAlertRecipient = errors.New("recipient may not read alerts")
	ErrAlertSettings  = errors.New("invalid alert settings")
)

const (
	alertSettingsKey      = "alert_settings"
	alertDeliveryAttempts = 8
	// alertDeliveryLease is how long a claimed delivery stays with the replica sending it;
	// longer than a pass, so only a dead replica's claim is ever taken over.
	alertDeliveryLease = 2 * time.Minute
	alertBatch         = 500
	alertMaxBatches    = 10
	// loginAlertCeiling bounds live login-failure alerts: past it, further sources
	// fold into one alert rather than each minting an alert and its mail.
	loginAlertCeiling = 10
	// loginAlertCooldown bounds the mail of login-failure and refused-erasure alerts: once
	// one has been mailed, further alerts of its rule within this long open without mail, so
	// neither quiet-then-burst cycles nor rotating addresses or orgs can re-mail recipients.
	// It must stay below config.MinAuditRetention, after which those mails are deleted.
	loginAlertCooldown = 4 * time.Hour
	// maxAlertWindowSeconds is the longest a login rule may count over: audit events live at
	// least this long, so a rule never looks for deleted ones.
	maxAlertWindowSeconds = int(config.MinAuditRetention / time.Second)
)

type Alert struct {
	ID             string        `json:"id"`
	Rule           string        `json:"rule"`
	Key            string        `json:"key"`
	Severity       string        `json:"severity"`
	Title          string        `json:"title"`
	Summary        string        `json:"summary"`
	Status         string        `json:"status"`
	Count          int           `json:"count"`
	FirstSeen      time.Time     `json:"firstSeen"`
	LastSeen       time.Time     `json:"lastSeen"`
	AcknowledgedAt *time.Time    `json:"acknowledgedAt,omitempty"`
	AcknowledgedBy string        `json:"acknowledgedBy,omitempty"`
	ResolvedAt     *time.Time    `json:"resolvedAt,omitempty"`
	Delivery       AlertDelivery `json:"delivery"`
}

// What a delivery that was not tried stores as its error.
const (
	alertHeldBack = "held back: the recipient's email is not settled"
	alertNoReader = "recipient may no longer read alerts"
	alertRestored = "ended by a restore: it may have been sent before"
)

// AlertNotTried reports whether a stored delivery error is one of the fixed reasons above.
func AlertNotTried(text string) bool {
	return text == alertHeldBack || text == alertNoReader || text == alertRestored
}

// AlertDelivery summarises the mail queued for one alert; LastError is the latest send
// failure (or, failing that, skip reason) so a broken relay stays visible on the inbox.
// Delivered means handed to the mail service, whichever it is: not that the mail arrived.
type AlertDelivery struct {
	Pending   int    `json:"pending"`
	Delivered int    `json:"delivered"`
	Failed    int    `json:"failed"`
	Skipped   int    `json:"skipped"`
	LastError string `json:"lastError"`
}

type AlertSettings struct {
	LoginFailureThreshold     int `json:"loginFailureThreshold"`
	LoginFailureWindowSeconds int `json:"loginFailureWindowSeconds"`
	// login_spray: this many accounts, each under LoginFailureThreshold failures, within
	// the window. 0 when setting means the default.
	LoginSprayAccounts      int      `json:"loginSprayAccounts"`
	LoginSprayWindowSeconds int      `json:"loginSprayWindowSeconds"`
	Recipients              []string `json:"recipients"`
}

// Default login_spray settings: about one account failing every 30 seconds for ten
// minutes, from any number of addresses.
const (
	defaultSprayAccounts = 20
	defaultSprayWindow   = 600
)

func (s *Store) migrateAlerts() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS alerts (
 id TEXT PRIMARY KEY, rule TEXT NOT NULL, key TEXT NOT NULL,
 severity TEXT NOT NULL CHECK (severity IN ('critical','warning')),
 title TEXT NOT NULL, summary TEXT NOT NULL,
 status TEXT NOT NULL CHECK (status IN ('open','acknowledged','resolved')),
 count INTEGER NOT NULL DEFAULT 1,
 first_seen DATETIME NOT NULL, last_seen DATETIME NOT NULL,
 acknowledged_at DATETIME, acknowledged_by TEXT, resolved_at DATETIME);
 CREATE UNIQUE INDEX IF NOT EXISTS alerts_live ON alerts(rule, key) WHERE status<>'resolved';
 CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, last_seen DESC, id DESC);
 CREATE TABLE IF NOT EXISTS alert_queue (
 event_id TEXT PRIMARY KEY REFERENCES audit_events(id) ON DELETE CASCADE,
 created_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_alert_queue_order ON alert_queue(created_at, event_id);
 CREATE TRIGGER IF NOT EXISTS audit_events_alert_queue AFTER INSERT ON audit_events
 BEGIN INSERT INTO alert_queue(event_id, created_at) VALUES (NEW.id, NEW.created_at); END;
 CREATE TABLE IF NOT EXISTS alert_deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('opened','resolved')),
 status TEXT NOT NULL CHECK (status IN ('pending','delivered','failed','skipped')),
 attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at DATETIME NOT NULL,
 last_error TEXT NOT NULL DEFAULT '', delivered_at DATETIME,
 created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_alert_deliveries_due ON alert_deliveries(status, next_attempt_at)`)
	return err
}

func (s *Store) AlertSettings() (AlertSettings, error) { return readAlertSettings(s.db) }

func readAlertSettings(q settingsQuerier) (AlertSettings, error) {
	out := AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, LoginSprayAccounts: defaultSprayAccounts, LoginSprayWindowSeconds: defaultSprayWindow, Recipients: []string{}}
	raw, err := getSetting(q, alertSettingsKey)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, err
	}
	if out.Recipients == nil {
		out.Recipients = []string{}
	}
	return out, nil
}

// alertReaderSQL is true for an account that may read alerts right now: an active,
// unended administrator or auditor.
const alertReaderSQL = `status='active' AND (ends_at IS NULL OR ends_at>unixepoch()) AND (role='admin' OR EXISTS (SELECT 1 FROM admin_delegations d WHERE d.user_id=users.id AND d.kind='auditor'))`

// alertReaderTx returns the address of an alert reader, and whether it is unsettled
// (User.EmailUnsettled): then it gets no mail for now.
func alertReaderTx(tx *sql.Tx, userID string) (email string, ok, unsettled bool, err error) {
	err = tx.QueryRow(`SELECT email, email_unsettled, `+alertReaderSQL+` FROM users WHERE id=?`, userID).Scan(&email, &unsettled, &ok)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	return email, ok && email != "", unsettled, err
}

// AlertRecipientCount is how many of the configured recipients get alert mail right now. None
// are configured on a new install, and one may have lost their role or email since.
func (s *Store) AlertRecipientCount() (int, error) {
	settings, err := readAlertSettings(s.rdb)
	if err != nil || len(settings.Recipients) == 0 {
		return 0, err
	}
	ids := make([]any, len(settings.Recipients))
	for i, id := range settings.Recipients {
		ids[i] = id
	}
	var n int
	err = s.rdb.QueryRow(`SELECT COUNT(*) FROM users WHERE id IN (?`+strings.Repeat(",?", len(ids)-1)+`) AND email<>'' AND NOT email_unsettled AND `+alertReaderSQL, ids...).Scan(&n)
	return n, err
}

// StaffAlertsUnmailed reports whether org is the staff org of a hosted install that mails its
// alerts to nobody.
func (s *Store) StaffAlertsUnmailed(org OrgID) (bool, error) {
	var staff bool
	if err := s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='staff')`, org.id).Scan(&staff); err != nil || !staff {
		return false, err
	}
	n, err := s.AlertRecipientCount()
	return n == 0, err
}

func (s *Store) SetAlertSettings(a AlertSettings, audit *AuditEvent) error {
	if a.LoginSprayAccounts == 0 {
		a.LoginSprayAccounts = defaultSprayAccounts
	}
	if a.LoginSprayWindowSeconds == 0 {
		a.LoginSprayWindowSeconds = defaultSprayWindow
	}
	if a.LoginFailureThreshold < 1 || a.LoginFailureThreshold > 1000 || a.LoginFailureWindowSeconds < 60 || a.LoginFailureWindowSeconds > maxAlertWindowSeconds ||
		a.LoginSprayAccounts < 5 || a.LoginSprayAccounts > 10000 || a.LoginSprayWindowSeconds < 60 || a.LoginSprayWindowSeconds > maxAlertWindowSeconds {
		return ErrAlertSettings
	}
	seen, recipients := map[string]bool{}, []string{}
	for _, id := range a.Recipients {
		if !seen[id] {
			seen[id], recipients = true, append(recipients, id)
		}
	}
	a.Recipients = recipients
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		// An unsettled email refuses only a new recipient: one already listed gets the alerts
		// once it is settled, and must not hold up every other change.
		before, err := readAlertSettings(tx)
		if err != nil {
			return err
		}
		for _, id := range a.Recipients {
			if _, ok, unsettled, err := alertReaderTx(tx, id); err != nil {
				return err
			} else if !ok {
				return ErrAlertRecipient
			} else if unsettled && !slices.Contains(before.Recipients, id) {
				return ErrEmailUnsettled
			}
		}
		raw, err := json.Marshal(a)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP`, alertSettingsKey, string(raw))
		return err
	})
}

// alertText makes untrusted names safe as display and header text: control characters
// out, length bounded.
func alertText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120])
	}
	return s
}

type queuedEvent struct {
	id, actor, action, target, targetType, ip, outcome string
	org                                                sql.NullString // the event's org; NULL is a platform event
	created                                            time.Time
	details                                            map[string]any
}

func (e queuedEvent) detail(key string) string {
	switch v := e.details[key].(type) {
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
	}
	return ""
}

type alertSpec struct {
	rule, key, severity, title, summary string
	count                               int
}

// EvaluateAlerts applies the rules to the audit events queued since the last pass (a
// bounded number of batches; the rest wait for the next pass) and to the connectors'
// current state. Safe to run at any cadence.
func (s *Store) EvaluateAlerts(now time.Time) error {
	settings, err := s.AlertSettings()
	if err != nil {
		return err
	}
	if err := s.resolveQuietLoginAlerts(now, settings); err != nil {
		return err
	}
	for i := 0; i < alertMaxBatches; i++ {
		n, err := s.evaluateBatch(now, settings)
		if err != nil {
			return err
		}
		if n < alertBatch {
			break
		}
	}
	if err := s.evaluateSpray(now, settings); err != nil {
		return err
	}
	return s.evaluateOutages(now, settings)
}

// resolveQuietLoginAlerts closes login alerts whose source has recorded no failure for
// a whole window, so retention can reclaim them and a later burst opens a fresh alert.
// Resolution is not mailed: a quiet attacker is not news.
func (s *Store) resolveQuietLoginAlerts(now time.Time, settings AlertSettings) error {
	if live, err := s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM alerts WHERE rule='login_failures' AND status<>'resolved')`); err != nil || !live {
		return err
	}
	since := now.Add(-time.Duration(settings.LoginFailureWindowSeconds) * time.Second)
	_, err := s.db.ExecContext(alertScope, `UPDATE alerts SET status='resolved', resolved_at=?, last_seen=? WHERE rule='login_failures' AND status<>'resolved'
 AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.action='auth.login' AND e.outcome<>'success' AND e.created_at>?
 AND (alerts.key='many-sources' OR e.target_id=alerts.key OR e.ip_address=alerts.key))`, now, now, since)
	return err
}

func (s *Store) evaluateBatch(now time.Time, settings AlertSettings) (int, error) {
	if queued, err := s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM alert_queue)`); err != nil || !queued {
		return 0, err
	}
	tx, err := s.db.BeginTx(alertScope, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT e.id, COALESCE(e.actor_id,''), e.action, COALESCE(e.target_id,''), COALESCE(e.target_type,''), e.ip_address, e.outcome, COALESCE(e.details_json,''), e.created_at, e.org_id
 FROM alert_queue q JOIN audit_events e ON e.id=q.event_id ORDER BY q.created_at, q.event_id LIMIT ?`, alertBatch)
	if err != nil {
		return 0, err
	}
	var events []queuedEvent
	for rows.Next() {
		var e queuedEvent
		var actor, details sql.NullString
		if err := rows.Scan(&e.id, &actor, &e.action, &e.target, &e.targetType, &e.ip, &e.outcome, &details, &e.created, &e.org); err != nil {
			rows.Close()
			return 0, err
		}
		e.actor = actor.String
		if details.String != "" {
			_ = json.Unmarshal([]byte(details.String), &e.details)
		}
		events = append(events, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := make([]any, 0, len(events))
	for _, e := range events {
		spec, err := s.classifyTx(tx, e, settings, now)
		if err != nil {
			return 0, err
		}
		if spec.rule != "" {
			org := e.org
			// Outbound systems and the mail relay are platform settings: one alert whoever
			// changed them, an administrator or the CLI.
			if e.action == "admin.system_created" || e.action == "admin.system_configured" || e.action == "admin.mail_configured" {
				org = sql.NullString{}
			}
			recipients := settings.Recipients
			if spec.rule == "mfa_reset_approved" || spec.rule == "office_network_contested" || spec.rule == "office_denylist_stale" || spec.rule == "purge_refused" {
				// Platform alert to all staff administrators, whatever the configured list says.
				org = sql.NullString{}
				if recipients, err = staffAdminsTx(tx); err != nil {
					return 0, err
				}
			}
			if err := raiseAlertTx(tx, now, spec, recipients, org); err != nil {
				return 0, err
			}
		}
		done = append(done, e.id)
	}
	// One delete for the batch. A queue row whose event retention trimmed goes with it:
	// both backends enforce the foreign key's cascade.
	if len(done) > 0 {
		if _, err := tx.Exec(`DELETE FROM alert_queue WHERE event_id IN (?`+strings.Repeat(",?", len(done)-1)+`)`, done...); err != nil {
			return 0, err
		}
	}
	return len(events), tx.Commit()
}

// staffAdminsTx lists every active staff administrator.
func staffAdminsTx(tx *sql.Tx) ([]string, error) {
	rows, err := tx.Query(`SELECT id FROM users WHERE role='admin' AND ` + alertReaderSQL + ` AND org_id IN (SELECT id FROM orgs WHERE kind='staff') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func nameTx(tx *sql.Tx, table, id string) string {
	col := "name"
	if table == "users" {
		col = "username"
	} else if table == "oauth_clients" {
		col = "client_name"
	}
	var name string
	if err := tx.QueryRow(`SELECT `+col+` FROM `+table+` WHERE id=?`, id).Scan(&name); err != nil || name == "" {
		return id
	}
	return name
}

func (s *Store) classifyTx(tx *sql.Tx, e queuedEvent, settings AlertSettings, now time.Time) (alertSpec, error) {
	success := e.outcome == "success"
	// Use opaque user/actor identifiers in persisted alerts — never usernames or emails.
	user := func() string {
		if e.target != "" {
			return alertText(e.target)
		}
		return "unknown-user"
	}
	actor := func() string {
		if e.actor != "" {
			return alertText(e.actor)
		}
		return "system"
	}
	switch e.action {
	case "admin.user_created":
		if success && e.detail("role") == "admin" {
			return alertSpec{"privilege_change", e.target, "critical", "Privileges changed for " + user(), actor() + " created " + user() + " as an administrator.", 1}, nil
		}
	case "admin.user_updated":
		if success && e.detail("roleChanged") == "true" {
			return alertSpec{"privilege_change", e.target, "critical", "Privileges changed for " + user(), actor() + " changed the role of " + user() + " to " + alertText(e.detail("role")) + ".", 1}, nil
		}
	case "admin.delegations_updated":
		if success {
			return alertSpec{"privilege_change", e.target, "critical", "Privileges changed for " + user(), actor() + " changed the delegated administration of " + user() + ".", 1}, nil
		}
	case "auth.mfa_recovery_consumed":
		if success {
			return alertSpec{"recovery_use", e.target, "warning", "Recovery used for " + user(), "A recovery code was used to sign in as " + user() + ".", 1}, nil
		}
	case "admin.user_mfa_reset":
		if success && e.detail("requested_by") != "" {
			// A second staff administrator approved a customer reset: its own alert, mailed to
			// every staff administrator (evaluateBatch), referencing opaque IDs only.
			org := alertText(e.org.String)
			if org == "" {
				org = "unknown-org"
			}
			return alertSpec{"mfa_reset_approved", e.id, "critical", "Customer MFA reset approved in " + org,
				actor() + " approved the request of " + alertText(e.detail("requested_by")) + " to reset the second factor of " + user() + " in organisation " + org + ".", 1}, nil
		}
		if success {
			return alertSpec{"recovery_use", e.target, "warning", "Recovery used for " + user(), actor() + " reset the second factor of " + user() + ".", 1}, nil
		}
	case "staff.office_network_requested":
		// An overlap with another org's range was refused (office networks spec §5.2): a
		// platform alert keyed by the org that asked, naming neither range.
		if !success && e.detail("reason") == "unavailable" {
			org := alertText(e.org.String)
			if org == "" {
				org = "unknown-org"
			}
			return alertSpec{"office_network_contested", org, "warning", "Office network overlap refused in " + org,
				actor() + " asked for an office range in organisation " + org + " that overlaps another organisation's range.", 1}, nil
		}
	case "system.office_denylist_stale":
		return alertSpec{"office_denylist_stale", "install", "warning", "Office network deny list is stale",
			"At least one office network deny-list source has not refreshed for more than 3 days. Verified ranges keep matching against the last good copy; new ranges are refused until it refreshes.", 1}, nil
	case "suite.purge_order":
		// An erasure that is owed does not go on, or an app lists what it may not erase.
		if !success {
			// The app names the org, so one that this directory has not confirmed is no key:
			// requests with made-up IDs share one alert.
			org := alertText(e.target)
			if slices.Contains([]string{"not_found", "invalid_request", "other_issuer", "unknown_org"}, e.detail("reason")) {
				return alertSpec{"purge_refused", "invalid-requests", "critical", "Invalid erasure orders refused",
					config.ProductName(config.HostedBuild) + " refused a request for an erasure order: " + alertText(e.detail("reason")) + ". The audit log has every request.", 1}, nil
			}
			return alertSpec{"purge_refused", org, "critical", "Erasure order refused for " + org,
				config.ProductName(config.HostedBuild) + " did not sign the erasure of mail in organisation " + org + ": " + alertText(e.detail("reason")) + ". Nothing of it is erased until this is resolved.", 1}, nil
		}
	case "auth.password_reset":
		if success {
			return alertSpec{"recovery_use", e.target, "warning", "Recovery used for " + user(), "A password reset link was redeemed for " + user() + ".", 1}, nil
		}
	case "auth.mfa_push_fatigue":
		return alertSpec{"push_fatigue", e.target, "warning", "Unanswered sign-in pushes for " + user(), "Several sign-in pushes for " + user() + " were denied or left unanswered within an hour; someone else may know the password.", 1}, nil
	case "admin.scim_token_issued", "admin.scim_token_revoked":
		if success {
			name := alertText(nameTx(tx, "scim_connectors", e.target))
			return alertSpec{"connector_credentials", e.target, "critical", "Connector credentials changed: " + name, actor() + " changed the inbound SCIM credentials of " + name + ".", 1}, nil
		}
	case "admin.system_created", "admin.system_configured":
		if success && (e.action == "admin.system_created" || e.detail("credentialRotated") == "true") {
			name := alertText(nameTx(tx, "paired_systems", e.target))
			return alertSpec{"connector_credentials", e.target, "critical", "Connector credentials changed: " + name, actor() + " changed the outbound credentials of " + name + ".", 1}, nil
		}
	case "admin.mail_configured":
		if success {
			return alertSpec{"connector_credentials", "mail", "critical", "Connector credentials changed: mail relay", actor() + " changed the mail relay settings.", 1}, nil
		}
	case "auth.login":
		if success {
			return alertSpec{}, nil
		}
		// The key is never the submitted name or raw IP: a known account keys by its id,
		// anything else by ephemeral keyed IP hash, so an attacker cannot mint alerts by
		// cycling names and raw IPs never enter the alerts table.
		by, val, key, subject := "target_id", e.target, e.target, "for "+user()
		if e.target == "" {
			hashed := s.normalizeNonSuccessIP(e.ip)
			by, val, key = "ip_address", e.ip, alertText(hashed)
			if key == "" {
				key = "unknown-source"
			}
			subject = "from " + key
		}
		var n int
		since := now.Add(-time.Duration(settings.LoginFailureWindowSeconds) * time.Second)
		// Only failures up to this one count, so a batch evaluated together opens the
		// alert once at the threshold and folds the rest in one at a time.
		if err := tx.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='auth.login' AND outcome<>'success' AND `+by+`=? AND created_at>? AND (created_at<? OR (created_at=? AND id<=?))`, val, since, e.created, e.created, e.id).Scan(&n); err != nil {
			return alertSpec{}, err
		}
		if n < settings.LoginFailureThreshold {
			return alertSpec{}, nil
		}
		spec := alertSpec{"login_failures", key, "warning", "Repeated login failures " + subject, fmt.Sprintf("%d failed sign-ins %s within %d minutes.", n, subject, settings.LoginFailureWindowSeconds/60), n}
		// Past the ceiling of live login alerts, a source without one of its own folds
		// into one shared alert instead of opening its own and mailing everyone again.
		var live, total int
		if err := tx.QueryRow(`SELECT (SELECT COUNT(*) FROM alerts WHERE rule='login_failures' AND key=? AND status<>'resolved'), (SELECT COUNT(*) FROM alerts WHERE rule='login_failures' AND key<>'many-sources' AND status<>'resolved')`, key).Scan(&live, &total); err != nil {
			return alertSpec{}, err
		}
		if live == 0 && total >= loginAlertCeiling {
			spec = alertSpec{"login_failures", "many-sources", "warning", "Repeated login failures from many sources", fmt.Sprintf("Failed sign-ins are arriving from more than %d accounts or addresses within %d minutes; sources past that share this alert.", loginAlertCeiling, settings.LoginFailureWindowSeconds/60), 1}
		}
		return spec, nil
	case "account.end_failed", "group.membership_expiry_failed", "app.assignment_expiry_failed", "access.expiry_reconcile_failed":
		key := e.target
		if key == "" {
			key = "directory"
		}
		what := "the directory"
		switch e.targetType {
		case "user", "group":
			what = e.targetType + " " + alertText(e.target)
		case "application":
			what = e.targetType + " " + alertText(nameTx(tx, "app_registry", e.target))
		}
		return alertSpec{"access_removal_failed", key, "critical", "Scheduled access removal failed", "Removing expired access for " + what + " failed; the access may still be live.", 1}, nil
	case "account.end_refused":
		return alertSpec{"access_removal_failed", e.target, "critical", "Account end refused for " + user(), "The scheduled end of " + user() + " was refused because it is the last active administrator.", 1}, nil
	}
	return alertSpec{}, nil
}

// raiseAlertTx folds the occurrence into the live alert for its rule, key and org, or
// opens one. An acknowledged alert reopens and is mailed again; an open one only counts. An
// erasure order is asked for again until it is signed, so its repeats reopen without a mail.
func raiseAlertTx(tx *sql.Tx, now time.Time, spec alertSpec, recipients []string, org sql.NullString) error {
	var id, status string
	var last time.Time
	err := tx.QueryRow(`SELECT id, status, last_seen FROM alerts WHERE org_id IS NOT DISTINCT FROM ? AND rule=? AND key=? AND status<>'resolved'`, org, spec.rule, spec.key).Scan(&id, &status, &last)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id = uuid.NewString()
		if _, err := tx.Exec(`INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,'open',?,?,?)`,
			org, id, spec.rule, spec.key, spec.severity, spec.title, spec.summary, spec.count, now, now); err != nil {
			return err
		}
		// Outside requests drive these rules (login failures without any credential, refused
		// erasure orders with an app's), so their mail is capped per rule, not per key: one
		// mailing per cooldown, the rest of the alerts open on the page only.
		if spec.rule == "login_failures" || spec.rule == "login_spray" || spec.rule == "purge_refused" {
			var recent int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE a.rule=? AND d.created_at>?`, spec.rule, now.Add(-loginAlertCooldown)).Scan(&recent); err != nil {
				return err
			}
			if recent > 0 {
				return nil
			}
		}
		return queueDeliveriesTx(tx, now, id, "opened", recipients)
	case err != nil:
		return err
	}
	if _, err := tx.Exec(`UPDATE alerts SET count=count+1, last_seen=?, summary=?, status='open', acknowledged_at=NULL, acknowledged_by=NULL WHERE id=?`, now, spec.summary, id); err != nil {
		return err
	}
	if status == "acknowledged" && (spec.rule != "purge_refused" || now.Sub(last) >= purgeRefusedQuiet) {
		return queueDeliveriesTx(tx, now, id, "opened", recipients)
	}
	return nil
}

const (
	// alertMailsPerHour bounds the opening mailings of one rule in an hour; alerts past it are on
	// the page only. Alert mail shares the install's mail account with invitations and resets.
	alertMailsPerHour = 10
	// purgeRefusedQuiet is how long the same erasure order must not have been refused before its
	// acknowledged alert is mailed again.
	purgeRefusedQuiet = 7 * 24 * time.Hour
	// outageOpensAfter is how long a connector fails before that is mailed, outageClearAfter how
	// long it must not fail before the outage is over: one outage, one pair of mails.
	outageOpensAfter = 3 * time.Minute
	outageClearAfter = 5 * time.Minute
)

// queueDeliveriesTx mails an alert to recipients, within alertMailsPerHour. An alert whose opening
// was not mailed is not mailed as resolved either. An approved MFA reset is always mailed: it is
// what tells the other administrators, and each takes two of them.
func queueDeliveriesTx(tx *sql.Tx, now time.Time, alertID, kind string, recipients []string) error {
	var mail bool
	var err error
	if kind == "opened" {
		err = tx.QueryRow(`SELECT rule='mfa_reset_approved' OR (SELECT COUNT(*) FROM (SELECT DISTINCT d.alert_id, d.created_at FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id
 WHERE a.rule=alerts.rule AND d.kind='opened' AND d.created_at>?) m)<? FROM alerts WHERE id=?`, now.Add(-time.Hour), alertMailsPerHour, alertID).Scan(&mail)
	} else {
		err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM alert_deliveries WHERE alert_id=? AND kind='opened')`, alertID).Scan(&mail)
	}
	if err != nil || !mail {
		return err
	}
	for _, r := range recipients {
		if _, err := tx.Exec(`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES(?,?,?,'pending',?,?,?)`, alertID, r, kind, now, now, now); err != nil {
			return err
		}
	}
	return nil
}

// Messages that did not arrive, of the last 24 hours.
const undeliveredMailSQL = `result='` + MailUndelivered + `' AND sent_at>unixepoch()-86400`

// evaluateOutages keeps one alert per outage, resolves it when that is over, and opens a fresh one
// if it comes back later, so an acknowledged outage never hides a new one. While it lasts, its text
// follows the numbers in it, without another mail. A connector's outage opens and ends with a delay
// (failingConnectorsTx), so refusals between deliveries are one outage.
func (s *Store) evaluateOutages(now time.Time, settings AlertSettings) error {
	// A paired system s in outage; it takes outageArgs.
	const outageSQL = `status<>'disabled' AND (status='failing'
 OR EXISTS (SELECT 1 FROM account_sync_events e WHERE e.system_id=s.id AND (e.status='failed' OR (e.status='pending' AND e.attempts>=?)))
 OR EXISTS (SELECT 1 FROM sync_delivery_attempts a WHERE a.system_id=s.id AND a.recover_after<=?)
 OR EXISTS (SELECT 1 FROM account_sync_events e WHERE e.system_id=s.id AND e.status='pending'
  AND (e.busy_since<=? OR (e.busy_since<=? AND (s.last_synced_at IS NULL OR s.last_synced_at<e.busy_since)))))`
	outageArgs := []any{SyncAttemptBudget, now, now.Add(-busyLimit), now.Add(-busySilence)}
	// An expired held notice alerts for seven days; DeleteExpiredRecoveryRows then purges it.
	// A send is uncertain while it is in flight. Its deadline is the proof's expiry, at most
	// five minutes after the reservation, so only older uncertain rows are stuck.
	const recoveryOutageSQL = `EXISTS(SELECT 1 FROM recovery_sends WHERE at>=unixepoch()-86400 AND (outcome='refused' OR (outcome='uncertain' AND at<=unixepoch()-330)))
 OR (SELECT COUNT(*) FROM recovery_sends WHERE channel='sms' AND at>=(unixepoch()/86400)*86400)>=?
 OR (SELECT COUNT(*) FROM recovery_sends WHERE channel='sms' AND at>=(unixepoch()/86400)*86400 AND country='')
  +COALESCE((SELECT MAX(n) FROM (SELECT COUNT(*) AS n FROM recovery_sends WHERE channel='sms' AND at>=(unixepoch()/86400)*86400 AND country NOT IN ('','US') GROUP BY country) c),0)>=?
 OR EXISTS(SELECT 1 FROM recovery_outbox WHERE (queued_at>0 AND queued_at<=unixepoch()-300 AND expires_at>unixepoch()) OR (notice AND expires_at<=unixepoch() AND expires_at>unixepoch()-604800))`
	textLimit, textAlertAt := s.recoveryTextLimit()
	countryLimit, countryAlertAt := s.recoveryCountryLimit()
	// Their times are the database's (ClaimLogoutDelivery), so this server's clock must not judge them.
	logoutNow, err := s.logoutClock()
	if err != nil {
		return err
	}
	untried, refusedSince := logoutNow.Add(-logoutUntried), logoutNow.Add(-logoutOutageAfter)
	// No outage and none open: nothing to write. The transaction below decides.
	if work, err := s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM alerts WHERE rule IN ('provisioning_outage','logout_outage','recovery_outage','mail_undelivered') AND status<>'resolved')
 OR EXISTS(SELECT 1 FROM logout_deliveries WHERE `+logoutOutageSQL+`)
 OR EXISTS(SELECT 1 FROM paired_systems WHERE failing_since IS NOT NULL)
 OR EXISTS(SELECT 1 FROM paired_systems s WHERE `+outageSQL+`) OR (`+recoveryOutageSQL+`) OR EXISTS(SELECT 1 FROM mail_results WHERE `+undeliveredMailSQL+`)`, slices.Concat([]any{untried, refusedSince}, outageArgs, []any{textAlertAt, countryAlertAt})...); err != nil || !work {
		return err
	}
	tx, err := s.db.BeginTx(alertScope, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	type outage struct{ rule, key, title, summary string }
	var live []outage
	failing, err := failingConnectorsTx(tx, now, outageSQL, outageArgs)
	if err != nil {
		return err
	}
	// Failing, or holding work that needs attention: given up, a removal retrying past the
	// attempt budget, or an attempt held past its recovery time with its outcome unknown.
	// held counts the people and groups whose updates wait until an administrator resumes them.
	rows, err := tx.Query(`SELECT id, name, (SELECT COUNT(*) FROM sync_delivery_attempts h WHERE h.system_id=s.id AND h.recover_after<=?
  AND h.event_id NOT IN (SELECT id FROM account_sync_events WHERE `+s.removalSQL()+`) AND NOT `+appliesByVersionSQL("s.id")+`)
 FROM paired_systems s WHERE `+outageSQL, append([]any{now}, outageArgs...)...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, name string
		var held int
		if err := rows.Scan(&id, &name, &held); err != nil {
			rows.Close()
			return err
		}
		if !failing[id] {
			continue
		}
		name = alertText(name)
		summary := "Deliveries to " + name + " are failing, retrying or held; accounts there may be out of date. See its Deliveries."
		if held > 0 {
			summary += fmt.Sprintf(" Held until an administrator resumes them: %d accounts or groups, removals included.", held)
		}
		live = append(live, outage{"provisioning_outage", id, "Provisioning failing: " + name, summary})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = tx.Query(`SELECT id, client_name FROM oauth_clients WHERE id IN (SELECT client_id FROM logout_deliveries WHERE `+logoutOutageSQL+`)`, untried, refusedSince)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return err
		}
		name = alertText(name)
		live = append(live, outage{"logout_outage", id, "Logout delivery failing: " + name, "Back-channel logouts to " + name + " are refused and are still tried; sessions there may outlive the sign-out."})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var recoveryProblem bool
	if err := tx.QueryRow(`SELECT (`+recoveryOutageSQL+`)`, textAlertAt, countryAlertAt).Scan(&recoveryProblem); err != nil {
		return err
	}
	if recoveryProblem {
		live = append(live, outage{"recovery_outage", "install", "Recovery delivery needs attention", fmt.Sprintf("Recovery delivery failed, has an unknown outcome, has a backlog, or has used %d of today's %d SMS/Voice reservations, or %d of the %d one country gets. Check provider billing and delivery; do not resend unknown outcomes.", textAlertAt, textLimit, countryAlertAt, countryLimit)})
	}
	var undelivered int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM mail_results WHERE ` + undeliveredMailSQL).Scan(&undelivered); err != nil {
		return err
	}
	if undelivered > 0 {
		live = append(live, outage{"mail_undelivered", "install", "Mail didn't arrive", fmt.Sprintf("Messages of the last 24 hours that were not delivered: %d. The log names their Twilio operations; Twilio's Console says why.", undelivered)})
	}
	keep := map[string]bool{}
	for id := range failing {
		keep["provisioning_outage/"+id] = true
	}
	for _, o := range live {
		keep[o.rule+"/"+o.key] = true
		var id string
		// Delivery outages are the platform's: NULL org.
		err := tx.QueryRow(`SELECT id FROM alerts WHERE org_id IS NULL AND rule=? AND key=? AND status<>'resolved'`, o.rule, o.key).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			id = uuid.NewString()
			// On the page only: a mail about mail that doesn't arrive helps nobody.
			quiet := o.rule == "mail_undelivered"
			severity := "critical"
			if quiet {
				severity = "warning"
			}
			if _, err := tx.Exec(`INSERT INTO alerts(org_id,id,rule,key,severity,title,summary,status,count,first_seen,last_seen) VALUES(NULL,?,?,?,?,?,?,'open',1,?,?)`, id, o.rule, o.key, severity, o.title, o.summary, now, now); err != nil {
				return err
			}
			if !quiet {
				if err := queueDeliveriesTx(tx, now, id, "opened", settings.Recipients); err != nil {
					return err
				}
			}
		case err != nil:
			return err
		default:
			if _, err := tx.Exec(`UPDATE alerts SET last_seen=?, summary=? WHERE id=?`, now, o.summary, id); err != nil {
				return err
			}
		}
	}
	rows, err = tx.Query(`SELECT id, rule, key FROM alerts WHERE rule IN ('provisioning_outage','logout_outage','recovery_outage','mail_undelivered') AND status<>'resolved'`)
	if err != nil {
		return err
	}
	var resolved []string
	for rows.Next() {
		var id, rule, key string
		if err := rows.Scan(&id, &rule, &key); err != nil {
			rows.Close()
			return err
		}
		if !keep[rule+"/"+key] {
			resolved = append(resolved, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range resolved {
		if _, err := tx.Exec(`UPDATE alerts SET status='resolved', resolved_at=?, last_seen=? WHERE id=?`, now, now, id); err != nil {
			return err
		}
		if err := queueDeliveriesTx(tx, now, id, "resolved", settings.Recipients); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// failingConnectorsTx keeps the start and the last sight of each connector's outage, and returns the
// connectors whose outage is not over yet; true is one that has lasted long enough to be reported.
// A delivery still being retried keeps an outage from ending, but starts none.
func failingConnectorsTx(tx *sql.Tx, now time.Time, outageSQL string, outageArgs []any) (map[string]bool, error) {
	over := now.Add(-outageClearAfter)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE paired_systems SET failing_since=NULL, failing_seen=NULL WHERE failing_since IS NOT NULL AND status='disabled'`, nil},
		// An alert from before these columns goes on.
		{`UPDATE paired_systems SET failing_since=?, failing_seen=? WHERE failing_since IS NULL AND status<>'disabled'
 AND id IN (SELECT key FROM alerts WHERE org_id IS NULL AND rule='provisioning_outage' AND status<>'resolved')`, []any{now, now}},
		{`UPDATE paired_systems SET failing_since=CASE WHEN failing_since IS NULL OR failing_seen<=? THEN ? ELSE failing_since END, failing_seen=?
 WHERE id IN (SELECT s.id FROM paired_systems s WHERE ` + outageSQL + `)`, append([]any{over, now, now}, outageArgs...)},
		{`UPDATE paired_systems SET failing_seen=? WHERE failing_since IS NOT NULL
 AND id IN (SELECT system_id FROM account_sync_events WHERE status='pending' AND last_error<>'' AND busy_since IS NULL)`, []any{now}},
		{`UPDATE paired_systems SET failing_since=NULL, failing_seen=NULL WHERE failing_seen<=?`, []any{over}},
	} {
		if _, err := tx.Exec(q.sql, q.args...); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(`SELECT id, failing_since FROM paired_systems WHERE failing_since IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	failing := map[string]bool{}
	for rows.Next() {
		var id string
		var since time.Time
		if err := rows.Scan(&id, &since); err != nil {
			return nil, err
		}
		failing[id] = now.Sub(since) >= outageOpensAfter
	}
	return failing, rows.Err()
}

const alertVisibleSQL = `(a.org_id=? OR a.org_id IS NULL AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=? AND o.kind IN ('default','staff')))`

const alertSelect = `SELECT a.id, a.rule, a.key, a.severity, a.title, a.summary, a.status, a.count, a.first_seen, a.last_seen, a.acknowledged_at, COALESCE(u.username, a.acknowledged_by, ''), a.resolved_at,
 (SELECT COUNT(*) FROM alert_deliveries d WHERE d.alert_id=a.id AND d.status='pending'),
 (SELECT COUNT(*) FROM alert_deliveries d WHERE d.alert_id=a.id AND d.status='delivered'),
 (SELECT COUNT(*) FROM alert_deliveries d WHERE d.alert_id=a.id AND d.status='failed'),
 (SELECT COUNT(*) FROM alert_deliveries d WHERE d.alert_id=a.id AND d.status='skipped'),
 COALESCE((SELECT last_error FROM alert_deliveries d WHERE d.alert_id=a.id AND d.last_error<>'' ORDER BY (d.status='skipped'), d.updated_at DESC, d.id DESC LIMIT 1),'')
 FROM alerts a LEFT JOIN users u ON u.id=a.acknowledged_by`

func scanAlert(rows *sql.Rows) (Alert, error) {
	var a Alert
	var ack, res sql.NullTime
	err := rows.Scan(&a.ID, &a.Rule, &a.Key, &a.Severity, &a.Title, &a.Summary, &a.Status, &a.Count, &a.FirstSeen, &a.LastSeen, &ack, &a.AcknowledgedBy, &res,
		&a.Delivery.Pending, &a.Delivery.Delivered, &a.Delivery.Failed, &a.Delivery.Skipped, &a.Delivery.LastError)
	if ack.Valid {
		t := ack.Time
		a.AcknowledgedAt = &t
	}
	if res.Valid {
		t := res.Time
		a.ResolvedAt = &t
	}
	return a, err
}

// ListAlerts pages alerts newest first; status is open, acknowledged, resolved or all.
// ListAlerts pages the org's alerts, and platform alerts for the org that administers the
// install (the default or staff org).
func (o *OrgStore) ListAlerts(status string, limit, offset int) ([]Alert, int, error) {
	s := o.s
	where, args := ` WHERE `+alertVisibleSQL, []any{o.org, o.org}
	if status != "all" {
		where, args = where+` AND a.status=?`, append(args, status)
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM alerts a`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(alertSelect+where+` ORDER BY a.last_seen DESC, a.id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// Another org's alert is ErrAlertMissing, like a missing one.
func (o *OrgStore) AcknowledgeAlert(id, actorID string, audit *AuditEvent) error {
	return o.auditedTx(audit, func(tx *sql.Tx) error {
		var status string
		if err := tx.QueryRow(`SELECT a.status FROM alerts a WHERE a.id=? AND `+alertVisibleSQL, id, o.org, o.org).Scan(&status); errors.Is(err, sql.ErrNoRows) {
			return ErrAlertMissing
		} else if err != nil {
			return err
		}
		if status != "open" {
			return ErrAlertNotOpen
		}
		_, err := tx.Exec(`UPDATE alerts SET status='acknowledged', acknowledged_at=?, acknowledged_by=? WHERE id=?`, time.Now().UTC(), actorID, id)
		return err
	})
}

func alertBackoff(attempts int) time.Duration {
	d := time.Minute
	for i := 1; i < attempts && d < 6*time.Hour; i++ {
		d *= 4
	}
	return min(d, 6*time.Hour)
}

// alertMail is the message that names an alert, never the audit details behind it.
func alertMail(product, kind, title, summary, severity, status string, count int, first, last time.Time) (subject, body string) {
	subject = product + " alert: " + title
	if kind == "resolved" {
		subject = product + " alert resolved: " + title
	}
	return subject, fmt.Sprintf("%s\r\n\r\nSeverity: %s\r\nStatus: %s\r\nOccurrences: %d (first %s, last %s)\r\n\r\nReview it on the Alerts page of the %s console, which has every alert: at most %d new ones of a kind are mailed in an hour. This message carries no further detail by design.\r\n",
		summary, severity, status, count, first.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339), product, alertMailsPerHour)
}

// DeliverAlerts sends every due message through send, one attempt each, until ctx
// ends, and returns how many were attempted. A recipient who can no longer read alerts is skipped, one
// whose email is unsettled gets the message once it is settled, a failed send is retried with growing delay, and a message that keeps failing is
// marked failed rather than retried forever. The message names the alert, never the
// audit details behind it. each hears before a send which message it is.
func (s *Store) DeliverAlerts(ctx context.Context, now time.Time, send func(to, subject, body string) error, each ...func(NoticeSource)) (int, error) {
	type due struct {
		id                                       int64
		userID, kind, title, summary, sev, state string
		attempts, count                          int
		first, last, created                     time.Time
	}
	// Claim before sending, as ClaimDueSyncEvents does: the outer WHERE re-checks the lease,
	// so two replicas never hold the same row. A claim a dead replica left expires.
	nowMS := now.UnixMilli()
	const claimable = `status='pending' AND next_attempt_at<=? AND lease_until_ms<=?`
	if ready, err := s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM alert_deliveries WHERE `+claimable+`)`, now, nowMS); err != nil || !ready {
		return 0, err
	}
	claimed, err := s.db.QueryContext(alertScope, `UPDATE alert_deliveries SET lease_until_ms=?
 WHERE id IN (SELECT id FROM alert_deliveries WHERE `+claimable+` ORDER BY id LIMIT 50)
 AND status='pending' AND lease_until_ms<=? RETURNING id`, nowMS+alertDeliveryLease.Milliseconds(), now, nowMS, nowMS)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for claimed.Next() {
		var id int64
		if err := claimed.Scan(&id); err != nil {
			claimed.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(claimed.Err(), claimed.Close()); err != nil {
		return 0, err
	}
	slices.Sort(ids)
	// What this pass never reached goes back at once rather than waiting out the lease. A
	// row whose mail may have left keeps its lease, so a lost outcome is not resent at once.
	unreached := map[int64]bool{}
	defer func() {
		for id := range unreached {
			_, _ = s.db.ExecContext(alertScope, `UPDATE alert_deliveries SET lease_until_ms=0 WHERE id=? AND status='pending'`, id)
		}
	}()
	var batch []due
	for _, id := range ids {
		unreached[id] = true
		d := due{id: id}
		if err := s.rdb.QueryRow(`SELECT d.user_id, d.kind, d.attempts, a.title, a.summary, a.severity, a.status, a.count, a.first_seen, a.last_seen, d.created_at
 FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE d.id=?`, id).Scan(&d.userID, &d.kind, &d.attempts, &d.title, &d.summary, &d.sev, &d.state, &d.count, &d.first, &d.last, &d.created); err != nil {
			return 0, err
		}
		batch = append(batch, d)
	}
	sent := 0
	for _, d := range batch {
		tx, err := s.db.BeginTx(alertScope, nil)
		if err != nil {
			return sent, err
		}
		email, ok, unsettled, err := alertReaderTx(tx, d.userID)
		if err != nil {
			tx.Rollback()
			return sent, err
		}
		if !ok || unsettled {
			if ok {
				_, err = tx.Exec(`UPDATE alert_deliveries SET last_error=?, next_attempt_at=?, lease_until_ms=0, updated_at=? WHERE id=?`, alertHeldBack, now.Add(heldMailWait), now, d.id)
			} else {
				_, err = tx.Exec(`UPDATE alert_deliveries SET status='skipped', last_error=?, updated_at=? WHERE id=?`, alertNoReader, now, d.id)
			}
			if err == nil {
				err = tx.Commit()
			}
			tx.Rollback()
			if err != nil {
				return sent, err
			}
			delete(unreached, d.id)
			continue
		}
		tx.Rollback()
		if ctx.Err() != nil {
			// Out of budget for this pass; the rest stay pending for the next one.
			return sent, nil
		}
		delete(unreached, d.id)
		subject, body := alertMail(config.ProductName(config.HostedBuild), d.kind, d.title, d.summary, d.sev, d.state, d.count, d.first, d.last)
		sent++
		for _, tell := range each {
			tell(NoticeSource{User: d.userID, ID: fmt.Sprintf("alert:%d:%d", d.id, d.created.UnixMilli())})
		}
		sendErr := send(email, subject, body)
		attempts := d.attempts + 1
		// A server that is away for hours neither uses the attempts up nor holds an alert back for
		// long after it is there again.
		waits := errors.Is(sendErr, ErrMailLater) && now.Sub(d.created) < queuedNoticeLife
		wait := alertBackoff(attempts)
		if waits {
			wait = min(wait, queuedNoticeRetryMax)
		}
		switch {
		case sendErr == nil:
			_, err = s.db.ExecContext(alertScope, `UPDATE alert_deliveries SET status='delivered', attempts=?, last_error='', delivered_at=?, updated_at=? WHERE id=?`, attempts, now, now, d.id)
		case attempts >= alertDeliveryAttempts && !waits || errors.Is(sendErr, ErrMailRefused) || errors.Is(sendErr, ErrMailUnknown):
			_, err = s.db.ExecContext(alertScope, `UPDATE alert_deliveries SET status='failed', attempts=?, last_error=?, updated_at=? WHERE id=?`, attempts, alertText(sendErr.Error()), now, d.id)
		default:
			_, err = s.db.ExecContext(alertScope, `UPDATE alert_deliveries SET attempts=?, last_error=?, next_attempt_at=?, updated_at=?, lease_until_ms=0 WHERE id=?`, attempts, alertText(sendErr.Error()), now.Add(wait), now, d.id)
		}
		if err != nil || errors.Is(sendErr, ErrMailRouteDown) {
			return sent, err
		}
	}
	return sent, nil
}

// DeleteAlertsOlderThan trims finished deliveries past the cutoff, then resolved alerts past
// it that have no delivery left: a message still to be sent, or finished less than the period
// ago, keeps its alert. Live alerts are kept whatever their age.
func (s *Store) DeleteAlertsOlderThan(cutoff time.Time) error {
	if err := s.deleteExpiredBatched(
		`DELETE FROM alert_deliveries WHERE status<>'pending' AND updated_at<?`,
		`DELETE FROM alert_deliveries WHERE ctid IN (SELECT ctid FROM alert_deliveries WHERE status<>'pending' AND updated_at<? LIMIT 1000)`,
		cutoff); err != nil {
		return err
	}
	return s.deleteExpiredBatched(
		`DELETE FROM alerts WHERE status='resolved' AND resolved_at<? AND id NOT IN (SELECT alert_id FROM alert_deliveries)`,
		`DELETE FROM alerts WHERE ctid IN (SELECT ctid FROM alerts a WHERE status='resolved' AND resolved_at<? AND NOT EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.alert_id=a.id) LIMIT 1000)`,
		cutoff)
}
