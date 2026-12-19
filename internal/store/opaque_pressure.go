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

// SweepOpaqueLogins retires expired and spent handles and reports an abandoned login once,
// even when two sweepers race. The pressure event, the handle's deferred audit row and the
// removal of the sealed state commit together; the audit rows written are returned for the
// console mirror (audit.Logger.Committed).
func (s *Store) SweepOpaqueLogins(ctx context.Context, now, before time.Time) ([]*AuditEvent, error) {
	const insert = `INSERT INTO opaque_login_failures(name_hash, domain, source, seen_at)
		SELECT pow_name, pow_domain, pow_source, expires_at `
	tx, err := s.atomicDB().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var rows *sql.Rows
	if s.postgres {
		// Row locks settle a race: each expired handle is deleted, and reported, once.
		rows, err = tx.QueryContext(ctx, `WITH expired AS (
			DELETE FROM opaque_logins WHERE expires_at<=? RETURNING pow_name, pow_domain, pow_source, expires_at, deferred_audit
		), pressure AS (`+insert+`FROM expired WHERE pow_name<>'' AND expires_at>?)
		SELECT deferred_audit FROM expired WHERE deferred_audit<>''`, now.Unix(), before.Unix())
	} else {
		// SQLite serializes writers. The first statement takes the write lock before selecting
		// rows, so a concurrent finish or sweeper cannot take one between the copy and delete.
		if _, err = tx.ExecContext(ctx, insert+`FROM opaque_logins WHERE expires_at<=? AND expires_at>? AND pow_name<>''`, now.Unix(), before.Unix()); err == nil {
			rows, err = tx.QueryContext(ctx, `DELETE FROM opaque_logins WHERE expires_at<=? RETURNING deferred_audit`, now.Unix())
		}
	}
	if err != nil {
		return nil, err
	}
	var deferred []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, err
		}
		if d != "" {
			deferred = append(deferred, d)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	events := make([]*AuditEvent, 0, len(deferred))
	for _, d := range deferred {
		var e AuditEvent
		if err := json.Unmarshal([]byte(d), &e); err != nil {
			// A row this binary cannot read is logged and dropped rather than holding every
			// later handle back.
			log.Printf("opaque login sweep: unreadable deferred audit row dropped: %v", err)
			continue
		}
		s.prepareAuditForWrite(&e)
		if _, err := insertAuditEvent(tx, &e); err != nil {
			return nil, err
		}
		events = append(events, &e)
	}
	return events, tx.Commit()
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
