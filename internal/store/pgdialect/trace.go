package pgdialect

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
)

// QueryTrace sees each statement a pool sends (BEGIN and COMMIT included) as it starts,
// on the caller's goroutine, and returns what to call when it ends. pool is "write",
// "read" or "atomic".
type QueryTrace func(pool, sql string) (end func())

var queryTrace atomic.Pointer[QueryTrace]

// TraceQueriesForTest installs trace until the returned stop is called. Test binaries
// only: production connections carry no tracer.
func TraceQueriesForTest(trace QueryTrace) (stop func()) {
	if !testing.Testing() {
		panic("pgdialect: TraceQueriesForTest outside a test binary")
	}
	queryTrace.Store(&trace)
	return func() { queryTrace.Store(nil) }
}

type tracer struct{ pool string }

type traceEndKey struct{}

func (t tracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if f := queryTrace.Load(); f != nil {
		return context.WithValue(ctx, traceEndKey{}, (*f)(t.pool, data.SQL))
	}
	return ctx
}

func (tracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if end, _ := ctx.Value(traceEndKey{}).(func()); end != nil {
		end()
	}
}

func (t tracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	if f := queryTrace.Load(); f != nil {
		return context.WithValue(ctx, traceEndKey{}, (*f)(t.pool, fmt.Sprintf("pipeline of %d statements", data.Batch.Len())))
	}
	return ctx
}

func (tracer) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}

func (tracer) TraceBatchEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchEndData) {
	if end, _ := ctx.Value(traceEndKey{}).(func()); end != nil {
		end()
	}
}
