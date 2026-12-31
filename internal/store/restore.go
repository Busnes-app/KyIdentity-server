package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// A restored snapshot is a copy of the directory as it was, credentials included. Every
// login, token, link and queued delivery in it was minted for a world that has since
// moved on: the cookie in someone's browser, the invitation mailed last week, the
// create waiting in the outbox for a user who has since left. Restoring must bring back
// the directory, not the credentials, so applying a restore clears what is ephemeral
// and holds outbound provisioning until the operator has reconciled each connector
// against what is really on the far side.

// restoredRevision marks an outbox row as coming from a capsule. No sync_resource_state
// row can carry it, so the re-pending in reconcileProvisioningTx can never match it.
const restoredRevision = -1

// restoredCleared is every table whose rows are a credential or a queued task that
// cannot survive a restore. Long-lived credentials the user holds (passwords, enrolled
// factors, recovery codes) are deliberately absent: they are what the operator still
// has to work with, and the runbook covers rotating them. Queued back-channel logouts
// are absent for a different reason: they are work this server owes a relying party,
// and nothing would re-derive them. Spent device assertion IDs (device_signon_jtis) are
// absent because they only ever refuse: emptying them would let an assertion spent
// before the capsule was taken be replayed within its lifetime, so only expired ones go.
// Recovery send budgets (recovery_sends) are absent for the same reason: they only refuse.
var restoredCleared = []string{
	"keyring_transfers",
	"forward_codes",
	"forward_sessions",
	"sessions", // cascades oidc_client_sessions
	"refresh_tokens",
	"refresh_families",
	"issued_tokens",
	"authorization_codes",
	"device_codes",
	"authorization_interactions",
	"mfa_tokens",
	"mfa_challenges",
	"webauthn_challenges",
	"step_up_challenges",
	"step_up_tokens",
	"account_tokens",
	"termination_grants",
	"device_pairing_tokens",
	"login_failures",
	"login_decoys",
	"mfa_reset_requests",
	"sync_delivery_attempts",
	"recovery_proofs",
	"recovery_outbox",
	"mail_second_tries",
}

const restoredReason = "superseded by a restore; reconcile the connector to re-derive the work"

// RestoreReport is what one restore invalidated, for the log and the audit trail.
type RestoreReport struct {
	// Credentials counts the rows cleared across restoredCleared.
	Credentials int
	// NoticesEnded counts the notices of the backup that won't be mailed (EndRestoredNotices).
	NoticesEnded int
	// QueuedDeliveries counts outbox rows closed out rather than delivered.
	QueuedDeliveries int
	// ADEntriesDiscarded counts sealed directory-queue entries discarded; none may reach AD.
	ADEntriesDiscarded int
	// LogoutsQueued counts back-channel logouts newly queued for the logins this
	// restore ended, those an app may have kept (LogoutOrgNotActive) included. Other
	// logouts already owed are kept, not counted again.
	LogoutsQueued int
	// PeopleLoggedOut counts the logouts of a whole person at one app (endEveryoneTx).
	PeopleLoggedOut int
	// HeldConnectors counts connectors whose outbound provisioning is now held, and
	// Connectors names them: their stored credentials are in the capsule and the
	// runbook asks the operator to review them for rotation.
	HeldConnectors int
	Connectors     []string
	HeldOrgs       int `json:",omitempty"`
}

// endKeptLoginsTx tells every app to end the logins it was told, or is still owed, to end for
// the organisation's sake (LogoutOrgNotActive), and returns how many. It may have kept them, and
// their sid mapping is gone, so nothing else would: they would go on once the organisation is
// active, when everybody else has to sign in again. Each attempt signs a new token, so a
// receiver takes a second one for the same row. There is one per client and login. They had a cause
// before the restore, so they don't carry its mark (restoredLogout).
func endKeptLoginsTx(tx *sql.Tx, now time.Time) (int64, error) {
	if _, err := tx.Exec(`DELETE FROM logout_deliveries WHERE reason='` + LogoutOrgNotActive + `' AND EXISTS(SELECT 1 FROM logout_deliveries o
 WHERE o.client_id=logout_deliveries.client_id AND o.sid=logout_deliveries.sid AND (o.reason<>'` + LogoutOrgNotActive + `' OR o.id<logout_deliveries.id))`); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE logout_deliveries SET reason=`+signInAgainSQL("logout_deliveries.user_id", "logout_deliveries.client_id")+`, status='queued', attempts=0, last_error='', claim_token='', lease_until=NULL, next_attempt_at=?, created_at=?, updated_at=?
 WHERE reason='`+LogoutOrgNotActive+`'`, now, now, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) migrateRestoreHold() error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('paired_systems') WHERE name='provisioning_hold'`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := s.db.Exec(`ALTER TABLE paired_systems ADD COLUMN provisioning_hold BOOLEAN NOT NULL DEFAULT 0`)
	return err
}

// EndRestoredNotices makes a restore end the notices and alert mails that wait in the backup, for a
// deployment whose mail is never repeated: the server that made the backup may have sent them since,
// and the notes about that (BeginNotice) are not in it. Without it they go out again.
func (s *Store) EndRestoredNotices() { s.endsRestoredNotices = true }

// endRestoredNoticesTx ends what the queues of alerts, held, new-device and deletion notices hold.
// A deletion still far enough away keeps its reminder, which nobody can have sent before its time.
// carry-keyrings comes later and brings the new-device notices that the old database still owes.
func endRestoredNoticesTx(tx *sql.Tx, now time.Time) (int, error) {
	ended := 0
	run := func(query string, args ...any) error {
		res, err := tx.Exec(query, args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		ended += int(n)
		return err
	}
	for _, err := range []error{
		run(`UPDATE alert_deliveries SET status='skipped',last_error=?,updated_at=? WHERE status='pending'`, alertRestored, now),
		run(`DELETE FROM held_notices`),
		run(`DELETE FROM keyring_notices`),
	} {
		if err != nil {
			return 0, err
		}
	}
	rows, err := tx.Query(`SELECT id,COALESCE(delete_after,0) FROM orgs WHERE id IN (SELECT org_id FROM erase_notices)`)
	if err != nil {
		return 0, err
	}
	reminders := map[string]time.Time{}
	for rows.Next() {
		var org string
		var at int64
		if err := rows.Scan(&org, &at); err != nil {
			rows.Close()
			return 0, err
		}
		reminders[org] = time.Unix(at, 0).UTC().Add(-exportReminder)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	for org, at := range reminders {
		if at.After(now) {
			err = run(`UPDATE erase_notices SET reminder=TRUE,attempts=0,next_attempt_at=? WHERE org_id=? AND NOT reminder`, at, org)
		} else {
			err = run(`DELETE FROM erase_notices WHERE org_id=?`, org)
		}
		if err != nil {
			return 0, err
		}
	}
	return ended, nil
}

// ApplyRestoredState invalidates the ephemeral credentials and queued outbound work a
// restored snapshot carries, and holds provisioning on every connector that is not
// already disabled. It is idempotent: a second pass finds nothing left to clear and
// leaves the holds alone.
func (s *Store) ApplyRestoredState(now time.Time, audit *AuditEvent) (RestoreReport, error) {
	return s.applyRestoredState(now, audit, true)
}

// ApplyRestoredStateUnmarked is ApplyRestoredState for a database that other servers may be using:
// its logouts don't say that a restore is the cause (restoredLogoutsVersion).
func (s *Store) ApplyRestoredStateUnmarked(now time.Time, audit *AuditEvent) (RestoreReport, error) {
	return s.applyRestoredState(now, audit, false)
}

func (s *Store) applyRestoredState(now time.Time, audit *AuditEvent, mark bool) (RestoreReport, error) {
	var report RestoreReport
	err := s.auditedTx(audit, func(tx *sql.Tx) (err error) {
		report, err = s.applyRestoredStateTx(tx, now, audit, mark)
		return err
	})
	return report, err
}

// applyRestoredStateTx is ApplyRestoredState inside the caller's transaction; the caller
// records audit after it. mark is true only when no other server can be using the database.
func (s *Store) applyRestoredStateTx(tx *sql.Tx, now time.Time, audit *AuditEvent, mark bool) (RestoreReport, error) {
	report := RestoreReport{}
	var err error
	report.HeldOrgs, err = holdRestoredOrgsTx(tx, now, audit)
	if err != nil {
		return report, err
	}
	err = func() error {
		// Restored HR jobs and credentials require deliberate review.
		if _, err := tx.Exec(`UPDATE hr_connections SET held=TRUE`); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE hr_workers SET lease='',lease_until=NULL`); err != nil {
			return err
		}

		// Before the sessions go: every login this restore ends is announced to the
		// relying parties that saw it, because a receiver told nothing keeps its own
		// session until its own timeout. The sid mapping cascades away with the
		// sessions, so this cannot be done afterwards. A logout only ever removes
		// access, so re-announcing one is safe; a login already announced is not
		// queued twice. The new ones say that the restore is why (restoredLogout); one that
		// was owed before had another cause and keeps it.
		session := `CASE WHEN ` + ownAppAccessSQL("cs.user_id", "cs.client_id") + ` THEN '` + restoredLogout + `' ELSE '' END`
		if !mark {
			// Also those that the snapshot has from an earlier restore: the apps hear of them again.
			session = `''`
			if err := settleLogoutReasonTx(tx, now, logoutPasswordChange, restoredLogoutSQL); err != nil {
				return err
			}
		}
		paused, err := endKeptLoginsTx(tx, now)
		if err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, reason, session_id, status, attempts, next_attempt_at, created_at, updated_at)
 SELECT u.org_id, lower(hex(randomblob(16))), cs.client_id, cs.user_id, cs.sid, `+signInAgainSQL("cs.user_id", "cs.client_id")+`,
 `+session+`, 'queued', 0, ?, ?, ?
 FROM oidc_client_sessions cs JOIN oauth_clients c ON c.id=cs.client_id JOIN users u ON u.id=cs.user_id
 WHERE c.had_logout_receiver
 AND NOT EXISTS (SELECT 1 FROM logout_deliveries d WHERE d.client_id=cs.client_id AND d.sid=cs.sid AND d.status<>'delivered')`, now, now, now)
		if err != nil {
			return err
		}
		queued, err := res.RowsAffected()
		if err != nil {
			return err
		}
		report.LogoutsQueued = int(paused + queued)
		// The snapshot doesn't have the sign-ins made after it. A later pass starts these again.
		everyone, err := restoreLogoutsTx(tx, now, mark)
		if err != nil {
			return err
		}
		report.PeopleLoggedOut = int(everyone)
		// A delivery that was in flight when the snapshot was taken is owed by a process
		// that no longer exists: release the lease and let it go out again.
		if _, err := tx.Exec(`UPDATE logout_deliveries SET claim_token='', lease_until=NULL, attempts=0, last_error='', next_attempt_at=?, updated_at=? WHERE status='queued'`, now, now); err != nil {
			return err
		}
		// Claims the capsule's server held are not this server's: every capsule is taken
		// under the backup lease, which would otherwise refuse a backup here for hours.
		for _, q := range []string{`DELETE FROM leases`, `DELETE FROM rate_limits`, `UPDATE alert_deliveries SET lease_until_ms=0`,
			// What became of mail sent before the backup isn't asked again.
			`UPDATE mail_results SET result='` + MailUnknown + `' WHERE result=''`} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		if s.endsRestoredNotices {
			if report.NoticesEnded, err = endRestoredNoticesTx(tx, now); err != nil {
				return err
			}
		}
		for _, table := range restoredCleared {
			res, err := tx.Exec(`DELETE FROM ` + table)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			report.Credentials += int(n)
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM device_signon_jtis WHERE expires_at < ?`, []any{now}},
			// Each environment records its own replica configuration on its first start.
			{`DELETE FROM system_settings WHERE key=?`, []any{config.ReplicaConfigSetting}},
			// And notes its own database's timeline.
			{`DELETE FROM system_settings WHERE key IN (?,?)`, []any{DatabaseMarkSetting, RestoreFenceSetting}},
			// The updates of a resync before the backup are closed out below.
			{`DELETE FROM system_settings WHERE key LIKE ?`, []any{recoveryResyncSetting + "%"}},
		} {
			if _, err := tx.Exec(q.sql, q.args...); err != nil {
				return err
			}
		}
		// Whoever deleted an account did so on the server that made the backup, and its clock
		// went on: a restored one leaves time to look before it erases anybody.
		for _, table := range []string{"users", "earlier_deletions"} {
			if _, err := tx.Exec(eraseNoSooner(table, "unixepoch()")); err != nil {
				return err
			}
		}
		// Every undelivered provisioning event is closed out rather than deleted: an
		// operator reading the outbox after a restore should see why nothing was sent,
		// and reconciliation re-derives the work. Back-channel logouts are the opposite
		// case, handled above: nothing re-derives them, so they are kept and redelivered. The sentinel revision is what keeps it closed: the
		// worker's safety net re-pends exhausted work whose revision still matches the
		// connector's desired state (provisioning.go), and after a restore every row is
		// unfenced, so without this the capsule's queue would come back and deliver the
		// moment a hold lifted. A revision no state row can carry never matches, and the
		// same pass deletes the row once a real revision exists. Deletions and MFA resets
		// still retry. Resets retain their revision and narrow stale access before delivery.
		// A removal (an inactive update, a deletion) keeps its revision: reconciliation
		// re-derives only what is still active, so a closed-out removal would never be sent
		// again. It still waits behind the hold, and the safety net re-pends it.
		// Whatever is kept goes out as a new event with a new version: the server that made
		// the capsule may have sent it since, and newer updates after it.
		// It also starts afresh: a refusal it met before the snapshot would keep it from
		// being tried again.
		// So one with a repeat behind it doesn't need that any more.
		stateless, err := undeliveredStatelessTx(tx, "")
		if err != nil {
			return err
		}
		for id := range stateless {
			if err := dropRepeatTx(tx, id); err != nil {
				return err
			}
		}
		kept := `CASE WHEN event_type='user.mfa_reset' OR ` + s.removalSQL() + ` THEN `
		res, err = tx.Exec(`UPDATE account_sync_events SET status='failed', id=`+kept+`lower(hex(randomblob(16))) ELSE id END, revision=`+kept+`revision ELSE ? END, last_error=?, updated_at=?, lease_until=NULL, claim_token='',delivery_revision=`+kept+`0 ELSE delivery_revision END,
 attempts=`+kept+`0 ELSE attempts END, next_attempt_at=`+kept+`NULL ELSE next_attempt_at END, refused_at=`+kept+`NULL ELSE refused_at END, last_http_status=`+kept+`NULL ELSE last_http_status END, last_error_body=`+kept+`'' ELSE last_error_body END
 WHERE status IN ('pending','failed') AND revision<>? AND COALESCE(last_error,'')<>?`,
			restoredRevision, restoredReason, now, restoredRevision, restoredReason)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		report.QueuedDeliveries = int(n)
		// Of somebody deleted before the snapshot, only a deletion that is still to be sent
		// keeps the profile: an attempt under way then had kept its own.
		gone, err := scanStrings(tx.Query(`SELECT DISTINCT user_id FROM account_sync_events WHERE event_type LIKE 'user.%' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=account_sync_events.user_id)`))
		if err != nil {
			return err
		}
		for _, id := range gone {
			if _, err := tx.Exec(`UPDATE account_sync_events SET payload_json=? WHERE user_id=? AND event_type LIKE 'user.%' AND (status='delivered' OR event_type NOT IN ('user.deleted','user.erased'))`, string(scimInactivePayload(id)), id); err != nil {
				return err
			}
		}
		// Sealed directory passwords in the capsule are old passwords: none may reach AD.
		res, err = tx.Exec(`UPDATE ad_passwords SET ciphertext='',signature='',expires_at=NULL,last_error='restored' WHERE ciphertext<>''`)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		report.ADEntriesDiscarded = int(n)

		rows, err := tx.Query(`SELECT name FROM paired_systems WHERE status<>'disabled' ORDER BY name`)
		if err != nil {
			return err
		}
		report.Connectors = []string{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			report.Connectors = append(report.Connectors, name)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		report.HeldConnectors = len(report.Connectors)
		// Every connector is held, including one that was disabled when the snapshot was
		// taken: its queue survived too, and re-enabling it must not deliver capsule-era
		// work without a reconciliation. Only the connectors an operator must act on now
		// are reported.
		if _, err = tx.Exec(`UPDATE paired_systems SET provisioning_hold=TRUE`); err != nil {
			return err
		}
		// A restored copy does not deposit on its own (owner decision): it may be a test
		// copy, or the original may still be in service under the same pairing.
		if err := setSetting(tx, "backup_interval_sec", "0"); err != nil {
			return err
		}
		// The caller's details say which capsule this came from; the counts join them
		// rather than replacing them.
		if audit != nil {
			details := map[string]any{}
			if audit.DetailsJSON != "" {
				if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
					return err
				}
			}
			if report.HeldOrgs > 0 {
				details["customerOrgsHeld"] = report.HeldOrgs
			}
			if report.NoticesEnded > 0 {
				details["noticesEnded"] = report.NoticesEnded
			}
			details["credentialsInvalidated"] = report.Credentials
			details["queuedDeliveriesClosed"] = report.QueuedDeliveries
			details["directoryPasswordsDiscarded"] = report.ADEntriesDiscarded
			details["logoutsQueued"] = report.LogoutsQueued
			details["personLogoutsQueued"] = report.PeopleLoggedOut
			details["connectorsHeld"] = report.Connectors
			details["scheduledDepositsOff"] = true
			body, err := json.Marshal(details)
			if err != nil {
				return err
			}
			audit.DetailsJSON = string(body)
		}
		return nil
	}()
	return report, err
}

// releaseProvisioningHoldTx lifts the hold once a repair reconciliation has compared the
// connector with what is really there. A preview proves nothing was repaired and a
// failed run proves nothing at all, so neither releases it.
func releaseProvisioningHoldTx(tx *sql.Tx, systemID string) error {
	_, err := tx.Exec(`UPDATE paired_systems SET provisioning_hold=FALSE WHERE id=? AND provisioning_hold=TRUE`, systemID)
	return err
}

// ResumeProvisioning lifts a hold without the evidence a reconciliation would give.
// It exists for connectors whose remote cannot be listed at all, where no reconciliation
// can ever produce that evidence; it is an operator's decision to accept what was in the
// capsule, and the audit row is the record of it. It does not revive the queue the
// restore closed out.
func (s *Store) ResumeProvisioning(systemID string, audit *AuditEvent) error {
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM paired_systems WHERE id=?)`, systemID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return sql.ErrNoRows
		}
		return releaseProvisioningHoldTx(tx, systemID)
	})
}

// HeldConnectors names the connectors whose outbound provisioning is waiting on a
// reconciliation.
func (s *Store) HeldConnectors() ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM paired_systems WHERE provisioning_hold=TRUE AND status<>'disabled' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}
