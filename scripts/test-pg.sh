#!/bin/sh
# Run the workspace tests against a throwaway PostgreSQL 16 cluster.
#
#   scripts/test-pg.sh [cargo test args...]     (default: --workspace)
#
# Starts a cluster in a temp dir on a non-default port, exports
# APEX_TEST_DATABASE_URL (each test creates/drops its own database from it),
# runs `cargo test`, then stops the cluster and removes the temp dir.
# Environment: PG_BIN (default /usr/lib/postgresql/16/bin), TEST_PG_PORT
# (default: a free port in 54300-54899, so parallel runs coexist). When run as root the cluster is owned by `postgres` (or
# TEST_PG_USER) via runuser; cargo itself still runs as the invoking user.
set -eu

PG_BIN="${PG_BIN:-/usr/lib/postgresql/16/bin}"
PORT="${TEST_PG_PORT:-}"
PGUSER_RUN="${TEST_PG_USER:-postgres}"
[ -x "$PG_BIN/initdb" ] || { echo "test-pg: $PG_BIN/initdb not found (set PG_BIN)" >&2; exit 2; }

ROOT="$(mktemp -d "${TMPDIR:-/tmp}/apex-test-pg.XXXXXX")"
DATA="$ROOT/data"
SOCK="$ROOT/sock"
mkdir -p "$SOCK"

if [ "$(id -u)" = 0 ]; then
    chown "$PGUSER_RUN" "$ROOT" "$SOCK"
    as_pg() { runuser -u "$PGUSER_RUN" -- "$@"; }
else
    as_pg() { "$@"; }
fi

cleanup() {
    as_pg "$PG_BIN/pg_ctl" -D "$DATA" -m immediate stop >/dev/null 2>&1 || true
    rm -rf "$ROOT"
}
trap cleanup EXIT INT TERM

as_pg "$PG_BIN/initdb" -D "$DATA" -U apex --auth=trust -E UTF8 --locale=C.UTF-8 >/dev/null
started=0
for attempt in 1 2 3 4 5 6 7 8; do
    P="${PORT:-$((54300 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 600))}"
    if as_pg "$PG_BIN/pg_ctl" -D "$DATA" -w -l "$ROOT/postgres.log" \
        -o "-p $P -c listen_addresses=127.0.0.1 -c unix_socket_directories=$SOCK -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300" \
        start >/dev/null 2>&1; then
        started=1
        break
    fi
    [ -z "$PORT" ] || break
done
[ "$started" = 1 ] || { echo "test-pg: could not start PostgreSQL" >&2; cat "$ROOT/postgres.log" >&2; exit 2; }
PORT="$P"

export APEX_TEST_DATABASE_URL="postgres://apex@127.0.0.1:$PORT/postgres"
echo "test-pg: PostgreSQL 16 on 127.0.0.1:$PORT" >&2

if [ "$#" -eq 0 ]; then
    set -- --workspace
fi
cargo test "$@"
