#!/usr/bin/env bash
# Runs the live PostgreSQL tests: the #[ignore]d tests that need a real
# database. CI runs this file (job "PostgreSQL Live Tests" in ci.yml).
#
# Use a throwaway PostgreSQL 18 server: the tests create and drop roles,
# schemas and databases. Settings, all from the environment:
#
#   PGTEST_PASSWORD       required; password of PGTEST_USER
#   PGTEST_USER_PASSWORD  required; password of the row `testuser` in the table
#                         `users` (username, password_hash as bcrypt, enabled)
#   PGTEST_HOST, PGTEST_PORT, PGTEST_USER (a superuser), PGTEST_DB
#   PGTEST_CA             CA file for TLS; cleartext without it
#
# Each group is selected by name, because other ignored tests need a test PKI
# or are child-process helpers. A filter that matches nothing makes `cargo
# test` succeed, so each group must also pass the exact number of tests given
# here: change the number when you add or remove a test. A live test outside
# these groups is not noticed: add a `live` line for it.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${PGTEST_PASSWORD:?set PGTEST_PASSWORD}"
: "${PGTEST_USER_PASSWORD:?set PGTEST_USER_PASSWORD}"

total=0

# live <expected count> <name filter> <cargo test target arguments...>
#
# One test at a time. Those in accounting::postgres share the tables in the
# schema `public` and delete each other's rows (`LIKE 'test_%'` also matches
# `testuser`). Those in accounting::pg_schema have their own schema and roles,
# but two of them GRANT on the same database, which PostgreSQL can refuse with
# "tuple concurrently updated".
live() {
    local expected=$1 filter=$2 log passed
    shift 2
    log=$(mktemp)
    echo "== $filter: expecting $expected tests"
    cargo test "$@" -- --ignored --test-threads=1 "$filter" 2>&1 | tee "$log"
    passed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed; 0 failed;.*/\1/p' "$log")
    rm -f "$log"
    if [[ "$passed" != "$expected" ]]; then
        echo "error: $filter: expected $expected tests to pass, got '${passed:-none}'" >&2
        exit 1
    fi
    total=$((total + passed))
}

live 54 accounting::pg_schema::live_tests:: -p radius-server --lib
live 6 accounting::postgres::tests:: -p radius-server --lib
live 2 test_postgres_connection_ --test postgres_tests

echo "== $total live PostgreSQL tests passed"
