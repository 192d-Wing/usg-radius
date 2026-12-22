#!/bin/sh
# Run once by the postgres image's entrypoint on an empty data directory
# (docker-entrypoint-initdb.d), as the superuser over the local socket, in
# database POSTGRES_DB (radius). The role passwords come from the environment:
# run.sh generates them per run, so none is written in the repository.
set -eu
for v in PG_RADIUS_PASSWORD PG_ACCT_PASSWORD PG_CLEAR_PASSWORD PG_MD5_PASSWORD PG_USER_PASSWORD; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "init: $v is not set" >&2; exit 1; }
done

# The backend scenario's user (26): a PHC pbkdf2-sha512 verifier of
# PG_USER_PASSWORD made here with the OpenSSL CLI, a producer independent of
# radius-server's (RustCrypto) verifier. PBKDF2-HMAC-SHA-512, 210000
# iterations, 64-octet key, 16 random salt octets; PHC B64 is standard base64
# without padding, and the salt is used as the octets it decodes to
# (tests/vectors/pbkdf2_sha512_phc_vectors.py pins that convention).
PBKDF2_ITERATIONS=210000
salt_file=$(mktemp)
openssl rand 16 > "$salt_file"
salt_hex=$(od -An -tx1 "$salt_file" | tr -d ' \n')
salt_b64=$(base64 < "$salt_file" | tr -d '=\n')
rm -f "$salt_file"
key_b64=$(openssl kdf -keylen 64 -kdfopt digest:SHA512 -kdfopt pass:"$PG_USER_PASSWORD" \
    -kdfopt hexsalt:"$salt_hex" -kdfopt iter:"$PBKDF2_ITERATIONS" -binary PBKDF2 | base64 | tr -d '=\n')
pguser_hash="\$pbkdf2-sha512\$i=$PBKDF2_ITERATIONS,l=64\$$salt_b64\$$key_b64"
# 26i: a CORRECT verifier of the same password one iteration below the
# floor (SP 800-132 5.2 policy, 210000). Only radius-server's policy check
# can refuse it, since the derived key matches the password.
weak_iterations=$((PBKDF2_ITERATIONS - 1))
weak_key_b64=$(openssl kdf -keylen 64 -kdfopt digest:SHA512 -kdfopt pass:"$PG_USER_PASSWORD" \
    -kdfopt hexsalt:"$salt_hex" -kdfopt iter:"$weak_iterations" -binary PBKDF2 | base64 | tr -d '=\n')
pgweak_hash="\$pbkdf2-sha512\$i=$weak_iterations,l=64\$$salt_b64\$$weak_key_b64"

psql -v ON_ERROR_STOP=1 --no-psqlrc -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -v radius_pw="$PG_RADIUS_PASSWORD" -v acct_pw="$PG_ACCT_PASSWORD" \
    -v clear_pw="$PG_CLEAR_PASSWORD" -v md5_pw="$PG_MD5_PASSWORD" \
    -v pguser_hash="$pguser_hash" -v pgweak_hash="$pgweak_hash" <<'SQL'
-- SCRAM-SHA-256 verifiers (password_encryption is scram-sha-256).
CREATE ROLE radius LOGIN PASSWORD :'radius_pw';
-- Accounting roles (NIST SP 800-53 AU-9), as in the header of
-- crates/radius-server/migrations/accounting/grants.sql: the owner of the
-- schema, the server's append-only writer and the role that runs the purge.
CREATE ROLE radius_acct_owner NOLOGIN;
CREATE ROLE radius_acct LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS PASSWORD :'acct_pw';
CREATE ROLE radius_acct_retention NOLOGIN;
-- Over-privileged on purpose: a member of the owner role, which radius-server
-- must refuse at startup (29ad) unless allow_privileged_role is set (29ae).
CREATE ROLE radius_acct_priv LOGIN PASSWORD :'acct_pw' IN ROLE radius_acct_owner;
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

-- Authorization attributes (attributes_query) for the backend scenario's
-- user, one per data type radius-server encodes (scenario 26a/26g):
--   Filter-Id (11) text; Session-Timeout (27) integer;
--   Tunnel-Type (64) VLAN (13) and Tunnel-Medium-Type (65) IEEE-802 (6),
--   both RFC 2868 tagged integers; Tunnel-Private-Group-ID (81) tagged text.
-- radius-server refuses a type off its allow-list, or a value that does not
-- parse as the type, and then sends an Access-Reject.
CREATE TABLE user_attributes (
    username VARCHAR(255) NOT NULL,
    attribute_type INTEGER NOT NULL,
    attribute_value TEXT NOT NULL
);
GRANT SELECT ON user_attributes TO radius;
INSERT INTO users (username, password_hash) VALUES ('pguser', :'pguser_hash');
INSERT INTO user_attributes (username, attribute_type, attribute_value) VALUES
    ('pguser', 11, 'pg-users'),
    ('pguser', 27, '3600'),
    ('pguser', 64, '13'),
    ('pguser', 65, '6'),
    ('pguser', 81, '100');
-- 26h: pgbadattr has pguser's password, but an attribute row off the
-- allow-list (raw Vendor-Specific, 26): the lookup fails, so the correct
-- password gets an Access-Reject (RFC 2865 4.2-4.3), never an Accept.
-- 26i: pgweak has a correct verifier below the iteration floor: Reject.
INSERT INTO users (username, password_hash) VALUES
    ('pgbadattr', :'pguser_hash'),
    ('pgweak', :'pgweak_hash');
INSERT INTO user_attributes (username, attribute_type, attribute_value) VALUES
    ('pgbadattr', 11, 'pg-users'),
    ('pgbadattr', 26, 'usg-interop-offlist-26h');

-- Accounting store: the shipped migrations and grants (bind-mounted by
-- compose.yaml), applied as their headers tell an operator to. The server
-- runs no DDL.
CREATE SCHEMA radius_acct AUTHORIZATION radius_acct_owner;
ALTER ROLE radius_acct SET search_path = radius_acct;
ALTER ROLE radius_acct_priv SET search_path = radius_acct;
\set acct_schema radius_acct
\set writer_role radius_acct
\set retention_role radius_acct_retention
BEGIN;
SET ROLE radius_acct_owner;
SET search_path = radius_acct;
\i /migrations/accounting/0001_accounting_tables.sql
\i /migrations/accounting/0002_append_only.sql
\i /migrations/accounting/0003_nas_identity.sql
RESET ROLE;
\i /migrations/accounting/grants.sql
COMMIT;
SQL
