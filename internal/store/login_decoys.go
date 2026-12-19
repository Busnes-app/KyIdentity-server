package store

import (
	"database/sql"
	"strings"
)

// attemptTable is a table of password-attempt counters shaped like login_failures: a key
// column, a source, a count and the time of the last attempt, with (key, source) as the
// primary key. The statements are built once, so both tables run the same SQL with only
// the names changed.
type attemptTable struct {
	reserveSQL, accountWideSQL string // ReserveFailedLogin, RecordAccountWideFailure
	reserveCTE, accountCTE     string // their Postgres steps in ReservePasswordAttempt
}

var (
	// failureCounters is login_failures, keyed by account.
	failureCounters = newAttemptTable("login_failures", "user_id")
	// decoyCounters is login_decoys, keyed by a per-process HMAC of the name tried: what a
	// login/start whose name finds no account that may sign in counts instead, so that it
	// runs the same statements as a member's. It has no foreign key and no reader.
	decoyCounters = newAttemptTable("login_decoys", "decoy_id")
)

func newAttemptTable(table, key string) attemptTable {
	r := strings.NewReplacer("{t}", table, "{k}", key)
	return attemptTable{
		reserveSQL: r.Replace(`
		INSERT INTO {t} ({k}, source, failures, last_failure_at)
		VALUES (?, ?, 1, ?)
		ON CONFLICT({k}, source) DO UPDATE SET
			failures = CASE WHEN {t}.last_failure_at <= ? THEN 1 ELSE {t}.failures + 1 END,
			last_failure_at = excluded.last_failure_at
		WHERE {t}.last_failure_at <= ? OR {t}.failures < ?
		RETURNING failures`),
		accountWideSQL: r.Replace(`
		INSERT INTO {t} ({k}, source, failures, last_failure_at)
		VALUES (?, ?, 1, ?)
		ON CONFLICT({k}, source) DO UPDATE SET
			failures = CASE WHEN {t}.failures < ? AND {t}.last_failure_at <= ? THEN 1 ELSE {t}.failures + 1 END,
			last_failure_at = excluded.last_failure_at`),
		// @allowed is the rate-limit condition, filled in per call.
		reserveCTE: r.Replace(`reserve AS (INSERT INTO {t} ({k}, source, failures, last_failure_at)
		SELECT ?, ?, 1, ? WHERE @allowed
		ON CONFLICT({k}, source) DO UPDATE SET
			failures = CASE WHEN {t}.last_failure_at <= ? THEN 1 ELSE {t}.failures + 1 END,
			last_failure_at = excluded.last_failure_at
		WHERE {t}.last_failure_at <= ? OR {t}.failures < ?
		RETURNING failures)`),
		accountCTE: r.Replace(`account AS (INSERT INTO {t} ({k}, source, failures, last_failure_at)
		SELECT ?, ?, 1, ? WHERE EXISTS(SELECT 1 FROM reserve)
		ON CONFLICT({k}, source) DO UPDATE SET
			failures = CASE WHEN {t}.failures < ? AND {t}.last_failure_at <= ? THEN 1 ELSE {t}.failures + 1 END,
			last_failure_at = excluded.last_failure_at)`),
	}
}

// migrateLoginStartWork (schema version 56) makes every login/start do the same writes:
//   - login_decoys has login_failures' columns, types and key, without the foreign key to
//     users (a decoy names no account). Its source is an iphash bucket token or "*", never
//     an address.
//   - opaque_logins.deferred_audit carries a refused start's audit row (EncodeDeferredAudit,
//     already in its stored form: no raw address, no name) until the handle goes.
//   - opaque_deferred_audits holds those rows once their handle is deleted, keyed by the
//     handle, until SweepOpaqueLogins writes them to audit_events. The trigger
//     opaque_logins_deferred_audit copies the row on every delete, whoever runs it: this
//     binary's sweep, and also an older replica's TakeOpaqueLogin or sweep during a rolling
//     update, which know nothing of the column and would otherwise drop the row unseen.
func migrateLoginStartWork(tx *sql.Tx) error {
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS login_decoys (
		decoy_id TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		failures INTEGER NOT NULL DEFAULT 0,
		last_failure_at DATETIME NOT NULL,
		PRIMARY KEY (decoy_id, source)
	)`); err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('opaque_logins') WHERE name='deferred_audit')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(`ALTER TABLE opaque_logins ADD COLUMN deferred_audit TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS opaque_deferred_audits (handle_hash TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS opaque_logins_deferred_audit AFTER DELETE ON opaque_logins
 WHEN OLD.deferred_audit <> ''
 BEGIN INSERT INTO opaque_deferred_audits(handle_hash, body) VALUES (OLD.handle_hash, OLD.deferred_audit); END;`)
	return err
}

func migrateLoginStartWorkPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS login_decoys (
    decoy_id TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    failures BIGINT NOT NULL DEFAULT 0,
    last_failure_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (decoy_id, source)
  );
ALTER TABLE opaque_logins ADD COLUMN IF NOT EXISTS deferred_audit TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS opaque_deferred_audits (handle_hash TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE OR REPLACE FUNCTION opaque_logins_deferred_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 INSERT INTO opaque_deferred_audits(handle_hash, body) VALUES (OLD.handle_hash, OLD.deferred_audit); RETURN NULL; END $$;
CREATE TRIGGER opaque_logins_deferred_audit AFTER DELETE ON opaque_logins FOR EACH ROW
 WHEN (OLD.deferred_audit <> '') EXECUTE FUNCTION opaque_logins_deferred_audit();`)
	return err
}
