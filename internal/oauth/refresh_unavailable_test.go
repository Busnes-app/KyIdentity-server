package oauth

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// serverFault marks only the database failing to serve, keeps the cause reachable, and
// passes every grant refusal through unchanged.
func TestServerFaultMarksOnlyServerFailures(t *testing.T) {
	t.Parallel()
	if serverFault(nil) != nil {
		t.Fatal("serverFault(nil) is not nil")
	}
	for _, cause := range []error{&pgconn.PgError{Code: "55P03"}, fmt.Errorf("begin: %w", context.DeadlineExceeded)} {
		err := serverFault(cause)
		if !errors.Is(err, ErrTemporarilyUnavailable) || !errors.Is(err, cause) {
			t.Fatalf("serverFault(%v) = %v, want it marked and wrapping the cause", cause, err)
		}
	}
	for _, refusal := range []error{store.ErrRefreshInvalid, store.ErrRefreshReuse, store.ErrAppAccessDenied, &pgconn.PgError{Code: "23503"}, errors.New("invalid client secret")} {
		if err := serverFault(refusal); err != refusal || errors.Is(err, ErrTemporarilyUnavailable) {
			t.Fatalf("serverFault(%v) = %v, want it unchanged", refusal, err)
		}
	}
}
