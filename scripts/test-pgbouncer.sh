#!/usr/bin/env bash
# The PostgreSQL tests that a connection pooler can break, through a real PgBouncer set up as in
# front of a hosted server: the sessions' settings, what takes locks or happens at once, and the
# command that has to tell its own sessions from others.
# Usage: scripts/test-pgbouncer.sh. Needs Go and Docker; the container is removed.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
GOARCH=$(docker version -f '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go test -c -o "$work/store.test" ./internal/store
CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go test -c -o "$work/cmd.test" ./cmd/kyidentity
chmod 755 "$work" # the container's postgres user reads it
cat > "$work/pgbouncer.ini" <<'INI'
[databases]
* = host=127.0.0.1 port=5432 user=postgres
[pgbouncer]
listen_addr = 127.0.0.1
listen_port = 6432
unix_socket_dir =
auth_type = any
pool_mode = session
server_reset_query = DISCARD ALL
default_pool_size = 200
server_idle_timeout = 5
max_client_conn = 1000
; What it ignores never reaches PostgreSQL. A server must not rely on any of it.
ignore_startup_parameters = extra_float_digits,options,lock_timeout,idle_in_transaction_session_timeout,statement_timeout,default_transaction_read_only
log_connections = 0
log_disconnections = 0
INI
cat > "$work/run.sh" <<'RUN'
set -eu
cd "$(mktemp -d)"
initdb -A trust --locale=C --encoding=UTF8 -D d >/dev/null
pg_ctl -D d -w -l l -o "-c max_connections=300 -c max_locks_per_transaction=128 -c fsync=off" start >/dev/null
pgbouncer -q /t/pgbouncer.ini 2>bouncer & sleep 1
trap 'grep -E "WARNING|ERROR|FATAL" bouncer | cut -d" " -f5- | sort | uniq -c | sort -rn | head -20' EXIT
export KYIDENTITY_TEST_DATABASE_URL="postgres://postgres@127.0.0.1:6432/postgres?sslmode=disable" KYIDENTITY_TEST_POOLED=1
# ran PATTERN [BINARY]: runs these tests, and fails if none ran (a skipped test is no pass).
ran() {
  "/t/${2:-store}.test" -test.v -test.parallel 4 -test.timeout 15m -test.run "$1" >out 2>&1 || { grep -v "^=== " out | tail -200; exit 1; }
  grep -E "^--- (PASS|SKIP)" out
  grep -q "^--- PASS" out
}
ran '^TestPostgres(SessionSettings|ReadPoolNeverWrites|RefusedSettingClosesTheConnection)$'
ran 'Lease|Concurren|AtOnce|Race|LockWait|LockTimeout'
ran '^TestFenceStopsAtSessionsAfterTheSchemaUpdate$' cmd
RUN
image=$(sed -n 's/^ *image: \(.*library\/postgres:.*\)$/\1/p' .github/workflows/ci.yml | head -1)
docker run --rm --shm-size=256m -v "$work:/t:ro,z" --entrypoint sh "$image" -euc '
(apt-get update && apt-get install -y --no-install-recommends pgbouncer) >/tmp/apt 2>&1 || { tail /tmp/apt; exit 1; }
pgbouncer --version | head -1
exec su postgres -c "PATH=$PATH sh /t/run.sh"'
