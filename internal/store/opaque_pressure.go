package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"
)

const opaquePressureSchema = `CREATE TABLE IF NOT EXISTS opaque_login_failures (name_hash TEXT NOT NULL, domain TEXT NOT NULL, source TEXT NOT NULL, seen_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_opaque_login_failure_seen ON opaque_login_failures(seen_at);`

func migrateOpaqueLoginPressure(tx *sql.Tx) error {
	for _, col := range []string{"pow_name", "pow_domain", "pow_source"} {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('opaque_logins') WHERE name=?)`, col).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE opaque_logins ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(opaquePressureSchema)
	return err
}

func migrateOpaqueLoginPressurePostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE opaque_logins ADD COLUMN IF NOT EXISTS pow_name TEXT NOT NULL DEFAULT '',
		ADD COLUMN IF NOT EXISTS pow_domain TEXT NOT NULL DEFAULT '', ADD COLUMN IF NOT EXISTS pow_source TEXT NOT NULL DEFAULT '';` + opaquePressureSchema)
	return err
}

// OpaquePressure uses only the typed name and the source at start, never account existence
// or the address that presented the handle at finish. An empty source omits address pricing.
type OpaquePressure struct{ NameHash, Domain, Source string }

func (s *Store) RecordOpaqueFailure(ctx context.Context, p OpaquePressure, at time.Time) error {
	if p.NameHash == "" {
		return nil
	}
	_, err := s.atomicDB().ExecContext(ctx, `INSERT INTO opaque_login_failures(name_hash, domain, source, seen_at) VALUES(?,?,?,?)`,
		p.NameHash, p.Domain, p.Source, at.Unix())
	return err
}

// opaqueSweepBatch bounds the handles one sweep transaction retires, and the deferred audit
// rows it writes, so a backlog is worked off in commits that each fit the pass's deadline
// instead of one that never does.
var opaqueSweepBatch = 1000

// SweepOpaqueLogins retires expired and spent handles and reports an abandoned login once,
// even when two sweepers race. Deleting a handle moves the audit row it carries into
// opaque_deferred_audits (trigger opaque_logins_deferred_audit, schema version 56), whoever
// deletes it; each batch then writes rows from there to audit_events and deletes them, so a
// row is written once whether this binary or an older replica removed its handle. For each
// batch the pressure events, the removal of the sealed state and the audit rows commit
// together. It works batch by batch until one comes back short or ctx ends, and returns the
// audit rows written (for the console mirror, audit.Logger.Committed) with done true only
// once nothing expired and no deferred row is left. A failed batch rolls back alone: its
// handles, and the rows they carry, stay for the next sweep.
func (s *Store) SweepOpaqueLogins(ctx context.Context, now, before time.Time) (recorded []*AuditEvent, done bool, err error) {
	for {
		events, more, err := s.sweepOpaqueBatch(ctx, now, before, opaqueSweepBatch)
		recorded = append(recorded, events...)
		if err != nil {
			return recorded, false, err
		}
		if !more {
			return recorded, true, nil
		}
		if err := ctx.Err(); err != nil {
			return recorded, false, err
		}
	}
}

// sweepOpaqueBatch retires at most limit expired handles, oldest first, then writes at most
// limit deferred audit rows; more is true when either step filled its limit.
func (s *Store) sweepOpaqueBatch(ctx context.Context, now, before time.Time, limit int) ([]*AuditEvent, bool, error) {
	const insert = `INSERT INTO opaque_login_failures(name_hash, domain, source, seen_at)
		SELECT pow_name, pow_domain, pow_source, expires_at `
	const batch = `SELECT handle_hash FROM opaque_logins WHERE expires_at<=? ORDER BY expires_at, handle_hash LIMIT ?`
	tx, err := s.atomicDB().BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var retired int
	if s.postgres {
		// Row locks settle a race: each expired handle is deleted, and reported, once; a
		// racing sweeper skips the rows this one holds. The trigger runs at the end of this
		// statement, so the next one sees the rows it moved.
		err = tx.QueryRowContext(ctx, `WITH expired AS (
			DELETE FROM opaque_logins WHERE handle_hash IN (`+batch+` FOR UPDATE SKIP LOCKED)
			RETURNING pow_name, pow_domain, pow_source, expires_at
		), pressure AS (`+insert+`FROM expired WHERE pow_name<>'' AND expires_at>?)
		SELECT COUNT(*) FROM expired`, now.Unix(), limit, before.Unix()).Scan(&retired)
	} else {
		// SQLite serializes writers. The first statement takes the write lock before selecting
		// rows, so a concurrent finish or sweeper cannot take one between the copy and delete,
		// and both statements see the same batch.
		var res sql.Result
		if _, err = tx.ExecContext(ctx, insert+`FROM opaque_logins WHERE handle_hash IN (`+batch+`) AND expires_at>? AND pow_name<>''`, now.Unix(), limit, before.Unix()); err == nil {
			// RowsAffected counts the handles alone, not the trigger's inserts.
			if res, err = tx.ExecContext(ctx, `DELETE FROM opaque_logins WHERE handle_hash IN (`+batch+`)`, now.Unix(), limit); err == nil {
				var n int64
				n, err = res.RowsAffected()
				retired = int(n)
			}
		}
	}
	if err != nil {
		return nil, false, err
	}
	events, drained, err := s.writeDeferredAudits(ctx, tx, limit)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return events, retired >= limit || drained >= limit, nil
}

// writeDeferredAudits moves at most limit rows from opaque_deferred_audits to audit_events
// in tx; drained is how many it took. On Postgres a racing sweeper skips the rows this one
// holds, and rows another transaction's trigger has not yet committed are not seen at all.
func (s *Store) writeDeferredAudits(ctx context.Context, tx *sql.Tx, limit int) (events []*AuditEvent, drained int, err error) {
	const take = `SELECT handle_hash FROM opaque_deferred_audits ORDER BY handle_hash LIMIT ?`
	lock := ""
	if s.postgres {
		lock = " FOR UPDATE SKIP LOCKED"
	}
	rows, err := tx.QueryContext(ctx, `DELETE FROM opaque_deferred_audits WHERE handle_hash IN (`+take+lock+`) RETURNING body`, limit)
	if err != nil {
		return nil, 0, err
	}
	var bodies []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, 0, err
		}
		bodies = append(bodies, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, 0, err
	}
	events = make([]*AuditEvent, 0, len(bodies))
	for _, d := range bodies {
		var e AuditEvent
		if err := json.Unmarshal([]byte(d), &e); err != nil {
			// A row this binary cannot read is logged and dropped rather than holding every
			// later row back.
			log.Printf("opaque login sweep: unreadable deferred audit row dropped: %v", err)
			continue
		}
		s.prepareAuditForWrite(&e)
		if _, err := insertAuditEvent(tx, &e); err != nil {
			return nil, 0, err
		}
		events = append(events, &e)
	}
	return events, len(bodies), nil
}

// EncodeDeferredAudit is e as PutOpaqueLogin keeps it until SweepOpaqueLogins records it.
// e must already be built (audit.Logger.Prepare): the address is its keyed hash.
func EncodeDeferredAudit(e *AuditEvent) (string, error) {
	cp := *e
	cp.ActorUsername, cp.UserAgent = "", ""
	cp.IPAddress = storedAuditIP(cp.Outcome, cp.IPAddress)
	b, err := json.Marshal(&cp)
	return string(b), err
}

func (s *Store) SweepOpaqueFailures(ctx context.Context, before time.Time) error {
	_, err := s.atomicDB().ExecContext(ctx, `DELETE FROM opaque_login_failures WHERE seen_at<=?`, before.Unix())
	return err
}

// ReadLoginPressure reads from the primary without taking an atomic write connection.
// The legacy name-only signal is included until those rows age out on upgrade.
func (s *Store) ReadLoginPressure(ctx context.Context, before, sprayBefore time.Time, limit int, add func(p OpaquePressure, at time.Time, legacy bool)) (overflow bool, err error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT name_hash, domain, source, seen_at FROM opaque_login_failures WHERE seen_at>?
		UNION ALL SELECT name_hash, domain, NULL, seen_at FROM login_spray WHERE seen_at>? LIMIT ?`,
		before.Unix(), sprayBefore.Unix(), limit+1)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for n := 0; rows.Next(); n++ {
		if n == limit {
			return true, nil
		}
		var p OpaquePressure
		var at int64
		var source sql.NullString
		if err := rows.Scan(&p.NameHash, &p.Domain, &source, &at); err != nil {
			return false, err
		}
		p.Source = source.String
		add(p, time.Unix(at, 0), !source.Valid)
	}
	return false, rows.Err()
}
