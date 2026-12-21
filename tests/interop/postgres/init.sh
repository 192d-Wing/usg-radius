#!/bin/sh
# Run once by the postgres image's entrypoint on an empty data directory
# (docker-entrypoint-initdb.d), as the superuser over the local socket, in
# database POSTGRES_DB (radius). The role passwords come from the environment:
# run.sh generates them per run, so none is written in the repository.
set -eu
for v in PG_RADIUS_PASSWORD PG_ACCT_PASSWORD PG_CLEAR_PASSWORD PG_MD5_PASSWORD; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "init: $v is not set" >&2; exit 1; }
done
psql -v ON_ERROR_STOP=1 --no-psqlrc -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -v radius_pw="$PG_RADIUS_PASSWORD" -v acct_pw="$PG_ACCT_PASSWORD" \
    -v clear_pw="$PG_CLEAR_PASSWORD" -v md5_pw="$PG_MD5_PASSWORD" <<'SQL'
-- SCRAM-SHA-256 verifiers (password_encryption is scram-sha-256).
CREATE ROLE radius LOGIN PASSWORD :'radius_pw';
CREATE ROLE radius_acct LOGIN PASSWORD :'acct_pw';
CREATE ROLE radius_clear LOGIN PASSWORD :'clear_pw';
-- An MD5 verifier, so the md5 pg_hba line really sends an MD5 challenge
-- (with a SCRAM verifier the server would upgrade md5 to SCRAM). PostgreSQL
-- 18 warns that MD5 passwords are deprecated; that is the point here.
SET password_encryption = 'md5';
CREATE ROLE radius_md5 LOGIN PASSWORD :'md5_pw';
RESET password_encryption;

-- Authentication backend table, as in examples/postgres_schema.sql.
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP WITH TIME ZONE
);
GRANT SELECT, INSERT, UPDATE ON users TO radius;
-- So the probe can read ssl_groups (P3); PostgreSQL 18 restricts it to this role.
GRANT pg_read_all_settings TO radius;
GRANT USAGE ON SEQUENCE users_id_seq TO radius;

-- Accounting store: PostgresAccountingHandler::migrate creates its tables in
-- a schema radius_acct owns (first on its search_path, "$user").
CREATE SCHEMA radius_acct AUTHORIZATION radius_acct;
SQL
