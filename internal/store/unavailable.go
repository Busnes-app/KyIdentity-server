package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"

	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"
)

// IsUnavailable reports whether err is the database failing to serve, not an answer from
// it: it could not be reached or the connection broke, a lock or statement timed out, a
// transaction was rolled back as a serialization failure or deadlock, or the server is
// out of resources or shutting down. Such a failure rolled its transaction back, so
// whatever the caller presented is untouched and the same request can be retried.
//
// It is a positive list on purpose. Every refusal the store decides on (ErrRefreshInvalid,
// ErrRefreshReuse, ErrAppAccessDenied, sql.ErrNoRows, a constraint or trigger refusal, and
// any error this function does not recognise) reports false, so a caller that maps false
// to its terminal answer never turns a refused grant into a retryable one.
func IsUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pgUnavailable(pg.Code)
	}
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) || pgconn.Timeout(err) {
		return true
	}
	var lite *sqlite.Error
	if errors.As(err, &lite) {
		switch lite.Code() & 0xff {
		case 5, 6, 7, 10, 13, 14, 15:
			// BUSY, LOCKED, NOMEM, IOERR, FULL, CANTOPEN, PROTOCOL
			return true
		}
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// pgUnavailable classifies a PostgreSQL SQLSTATE. Integrity violations (class 23), raised
// exceptions (P0001), data errors and every other code the server decided on are answers.
//
// Unavailable: 55P03 lock_not_available (lock_timeout expired), 55006 object_in_use,
// 25P04 transaction_timeout, and the classes 08 connection exception, 40 transaction
// rollback (serialization failure, deadlock), 53 insufficient resources (disk full, out of
// memory, too many connections), 57 operator intervention (statement timeout, shutdown)
// and 58 system error (I/O).
func pgUnavailable(code string) bool {
	switch code {
	case "55P03", "55006", "25P04":
		return true
	}
	if len(code) != 5 {
		return false
	}
	switch code[:2] {
	case "08", "40", "53", "57", "58":
		return true
	}
	return false
}
