package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// IsUnavailable names the database failing to serve and nothing else. Every refusal the
// store decides on must read as an answer, so a caller never turns a refused grant into a
// retryable one (docs/refresh-tokens-and-reauth.md).
func TestIsUnavailableClassifiesOnlyServerFailures(t *testing.T) {
	t.Parallel()
	pg := func(code string) error { return fmt.Errorf("exec: %w", &pgconn.PgError{Code: code, Message: "m"}) }
	unavailable := map[string]error{
		"lock timeout":          pg("55P03"),
		"serialization failure": pg("40001"),
		"deadlock":              pg("40P01"),
		"connection failure":    pg("08006"),
		"statement timeout":     pg("57014"),
		"admin shutdown":        pg("57P01"),
		"disk full":             pg("53100"),
		"too many connections":  pg("53300"),
		"io error":              pg("58030"),
		"deadline":              fmt.Errorf("query: %w", context.DeadlineExceeded),
		"canceled":              context.Canceled,
		"bad conn":              driver.ErrBadConn,
		"conn done":             sql.ErrConnDone,
		"unexpected eof":        io.ErrUnexpectedEOF,
		"network":               &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")},
	}
	for name, err := range unavailable {
		if !IsUnavailable(err) {
			t.Errorf("%s (%v) is not unavailable", name, err)
		}
	}
	answers := map[string]error{
		"nil":                   nil,
		"refresh invalid":       ErrRefreshInvalid,
		"refresh reuse":         ErrRefreshReuse,
		"wrapped refresh reuse": fmt.Errorf("rotate: %w", ErrRefreshReuse),
		"app access denied":     ErrAppAccessDenied,
		"client disabled":       ErrOAuthClientDisabled,
		"needs confidential":    ErrRefreshNeedsConfidential,
		"no rows":               sql.ErrNoRows,
		"plain error":           errors.New("refresh requires an enabled confidential client"),
		"unique violation":      pg("23505"),
		"foreign key violation": pg("23503"),
		"check violation":       pg("23514"),
		"raised exception":      pg("P0001"),
		"read-only transaction": pg("25006"),
		"data corrupted":        pg("XX001"),
		"undefined column":      pg("42703"),
		"malformed sqlstate":    pg("40"),
		"invalid text":          pg("22P02"),
	}
	for name, err := range answers {
		if IsUnavailable(err) {
			t.Errorf("%s (%v) reads as unavailable", name, err)
		}
	}
}

// A real lock timeout during a refresh rotation (SQLITE_BUSY after the busy timeout,
// 55P03 after lock_timeout on Postgres) is unavailable; once the lock is gone the same
// call gets the store's answer, which is not.
func TestRefreshRotationLockTimeoutIsUnavailable(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	raw, err := OpenRawForTest(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx := context.Background()
	var release func() error
	if OnPostgresTest() {
		tx, err := raw.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `LOCK TABLE refresh_tokens IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		release = tx.Rollback
	} else {
		conn, err := raw.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			t.Fatal(err)
		}
		release = func() error { _, err := conn.ExecContext(ctx, `ROLLBACK`); return err }
	}
	_, err = s.RotateRefreshToken("no-such-token", "kydrive", "next", &IssuedToken{JTI: "j"})
	if !IsUnavailable(err) {
		t.Fatalf("rotation behind a held lock: %v, want an unavailable error", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	_, err = s.RotateRefreshToken("no-such-token", "kydrive", "next", &IssuedToken{JTI: "j"})
	if !errors.Is(err, ErrRefreshInvalid) || IsUnavailable(err) {
		t.Fatalf("rotation of an unknown token: %v, want ErrRefreshInvalid", err)
	}
}
