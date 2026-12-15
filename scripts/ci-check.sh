#!/bin/sh
# fmt + clippy + tests, with a throwaway PostgreSQL for the store tests.
# Used by the Dockerfile `check` stage; must run as a non-root user.
set -eu

PGBIN=$(find /usr/lib/postgresql -mindepth 2 -maxdepth 2 -name bin | sort | tail -n 1)
PGDATA=$(mktemp -d)
"$PGBIN/initdb" -D "$PGDATA" -A trust -U postgres >/dev/null
"$PGBIN/pg_ctl" -D "$PGDATA" -w -s \
  -o "-c listen_addresses=127.0.0.1 -c fsync=off -c unix_socket_directories=$PGDATA" start
trap '"$PGBIN/pg_ctl" -D "$PGDATA" -m immediate -s stop' EXIT

export PERISCOPE_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/postgres

cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
