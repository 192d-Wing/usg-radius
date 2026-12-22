# PostgreSQL Integration Guide

This guide covers integrating USG RADIUS with PostgreSQL for database-backed user authentication and accounting.

## Table of Contents

- [Overview](#overview)
- [Availability](#availability)
- [Quick Start](#quick-start)
- [Database Setup](#database-setup)
- [Configuration](#configuration)
- [Accounting Store](#accounting-store)
- [PostgreSQL Server Requirements](#postgresql-server-requirements)
- [Transport Security](#transport-security)
- [Bridge Socket Directory and Kubernetes](#bridge-socket-directory-and-kubernetes)
- [Migrating from the URL Form](#migrating-from-the-url-form)
- [Password Hashing](#password-hashing)
- [RADIUS Attributes](#radius-attributes)
- [Testing](#testing)
- [Performance Tuning](#performance-tuning)
- [Security Best Practices](#security-best-practices)
- [Troubleshooting](#troubleshooting)

---

## Overview

USG RADIUS supports authentication against PostgreSQL databases, enabling:

- **Centralized User Management**: Store user credentials in a database
- **Dynamic User Provisioning**: Add/remove users without restarting the server
- **Custom Attributes**: Return user-specific RADIUS attributes from the database
- **Connection Pooling**: Efficient connection reuse for better performance
- **Flexible Queries**: Customize SQL queries to match your schema
- **Stored passwords**: PBKDF2-HMAC-SHA-512 verifiers in PHC format only (see [Password Hashing](#password-hashing))
- **Encrypted transport**: Every connection uses TLS 1.3 with ML-KEM-1024 key exchange and `TLS_AES_256_GCM_SHA384`, verified against a CA you configure *(unreleased)*

---

## Availability

Set `"auth_backend": "postgres"` next to the `postgres` block and the `usg-radius` binary authenticates against the database *(unreleased)*. The selection is explicit: a `postgres` block without `auth_backend = "postgres"` is refused at load (including a file that relied on the default `users`), and so is a non-empty `users` list beside it. Exactly one backend authenticates; there is no fallback, so a database error is an Access-Reject.

At startup the server opens one TLS-bridged connection, so a wrong CA, host name, server TLS setting or role password stops the start: the server logs `Authentication backend could not be started: …` without the password and exits 1, and Kubernetes restarts the pod with backoff. `usg-radius --validate` runs the configuration checks without connecting.

What the PostgreSQL backend serves:

| Request | Result |
|---------|--------|
| PAP (User-Password) | `query` fetches the verifier; the password is checked against it (see [Password Hashing](#password-hashing)); then `attributes_query`, if set, supplies the reply attributes |
| CHAP | Access-Reject: the database holds verifiers, not the cleartext password CHAP needs (RFC 2865 §5.3) |
| Any `eap` block (EAP-TLS, EAP-TEAP) | **Refused at load.** EAP-TLS access is decided by the client certificate, so a user disabled or deleted in PostgreSQL would still be accepted: PostgreSQL would not be consulted to authorize the certificate identity. Use `auth_backend = "users"` for EAP. "Check EAP-TLS certificate identities against the PostgreSQL users table" on the [ROADMAP](../development/ROADMAP.md) would lift this |

Set `"accounting_backend": "postgres"` next to an `accounting_database` block and the binary records accounting in PostgreSQL *(unreleased)*; see [Accounting Store](#accounting-store). Applications that embed the `radius_server` library can use `PostgresAccountingHandler::connect(&AccountingDatabaseConfig)`, followed by `verify_store(false)` for the role check, and `PostgresAuthHandler::new(config)` directly; both must run inside a Tokio runtime.

TLS to PostgreSQL needs a build with the `tls` cargo feature (a default feature) on a Unix platform. Other builds refuse every configuration that does not set `allow_cleartext`.

---

## Quick Start

### 1. Set Up PostgreSQL Database

The server must meet the [PostgreSQL Server Requirements](#postgresql-server-requirements) (PostgreSQL 18 or later, OpenSSL 3.5 or later, TLS 1.3 with ML-KEM-1024).

```bash
# Create database and user (SCRAM-SHA-256 verifier)
sudo -u postgres psql <<EOF
SET password_encryption = 'scram-sha-256';
CREATE DATABASE radius;
CREATE USER radius WITH PASSWORD 'your_secure_password';
GRANT CONNECT ON DATABASE radius TO radius;
EOF

# Load schema
sudo -u postgres psql -d radius -f examples/postgres-schema.sql
```

### 2. Configure USG RADIUS

Create `config.json`:

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "secret": "${RADIUS_SECRET}",
  "auth_backend": "postgres",

  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "port": 5432,
      "database": "radius",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    },
    "max_connections": 10,
    "timeout": 10,
    "query": "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true",
    "password_hash": "pbkdf2"
  }
}
```

`host` must be the name (or IP address) in the database server certificate's subjectAltName, and `ca_path` the PEM bundle of the CA that issued that certificate.

### 3. Add a Test User

Generate a PBKDF2-HMAC-SHA-512 verifier with the script in [Password Hashing](#password-hashing), then insert it:

```bash
verifier=$(python3 make-verifier.py)   # type the password, then Enter
psql "host=db.example.mil dbname=radius user=radius sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem" \
    -v verifier="$verifier" <<'EOF'
INSERT INTO users (username, password_hash, enabled) VALUES ('testuser', :'verifier', true);
EOF
```

### 4. Start the Server

```bash
DB_PASSWORD=... RADIUS_SECRET=... usg-radius --validate config.json
DB_PASSWORD=... RADIUS_SECRET=... usg-radius config.json
```

The startup log names the backend (`Authentication backend: postgres (…)`, host, port and database only). The configuration loader expands `${DB_PASSWORD}` from the environment.

---

## Database Setup

### Schema Overview

The default schema includes three tables:

1. **users**: Store user credentials and status
2. **user_attributes**: Store per-user RADIUS attributes
3. **auth_attempts**: Log authentication attempts (optional)

### Creating the Database

```sql
-- Create database
SET password_encryption = 'scram-sha-256';
CREATE DATABASE radius;
CREATE USER radius WITH PASSWORD 'changeme';
GRANT CONNECT ON DATABASE radius TO radius;
```

### Loading the Schema

```bash
psql "host=db.example.mil dbname=radius user=postgres sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem" \
    -f examples/postgres-schema.sql
```

The schema file (`examples/postgres-schema.sql`) includes:

- Table definitions
- Indexes for performance
- Sample data
- Triggers for auto-updating timestamps
- Useful views for administration

---

## Configuration

### Basic Configuration

```json
{
  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "database": "radius",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    },
    "max_connections": 10,
    "timeout": 10,
    "query": "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true",
    "password_hash": "pbkdf2"
  }
}
```

`auth_backend` must be `"postgres"` alongside this block.

### Connection Options (`postgres.connection`, `accounting_database.connection`)

Unknown keys are refused, so a stray `sslmode` or `sslrootcert` fails the load instead of being ignored.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `host` | string | required | DNS name or IP address of the server. It is also the TLS identity: it must match a subjectAltName of the server certificate. Unix-socket paths, whitespace and control characters are refused; IPv6 literals are written without brackets. |
| `port` | integer | `5432` | TCP port. Must not be 0. |
| `database` | string | required | Database name. |
| `username` | string | required | Role to log in as. |
| `password` | string | required | Role password, used for SCRAM-SHA-256. `${VAR}` is expanded from the environment at load (see [Environment Variables](#4-use-environment-variables-for-secrets)). Held in zeroized memory and never shown in debug output or errors. |
| `ca_path` | string | required unless `allow_cleartext` | PEM bundle of the CA(s) that issue the server certificate. These are the only trust anchors: no OS or public roots are used. |
| `allow_cleartext` | bool | `false` | Lab use only: connect without TLS. Credentials and data cross the network unencrypted, the server is not authenticated, and MD5 or cleartext password authentication is not refused. Cannot be combined with `ca_path`. A warning is logged every time a pool is built. |
| `connect_timeout_secs` | integer | `10` | Bounds the TCP connect, the `SSLRequest` answer and the TLS handshake, each separately. At least 1. |
| `socket_dir` | string | system temporary directory | Parent of the TLS bridge's private socket directory. See [Bridge Socket Directory and Kubernetes](#bridge-socket-directory-and-kubernetes). |

### Authentication Backend Options (`postgres`)

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `connection` | object | required | See above. |
| `max_connections` | integer | 10 | Maximum connections in pool |
| `timeout` | integer | 10 | Seconds to wait for a pooled connection |
| `query` | string | see below | SQL query to retrieve user credentials |
| `password_hash` | string | required | Must be `"pbkdf2"` in a configuration file *(unreleased, breaking: bcrypt, argon2 and plain are refused, and there is no default)*. See [Password Hashing](#password-hashing). |
| `attributes_query` | string | null | Optional query for RADIUS attributes; see [RADIUS Attributes](#radius-attributes). |

The `url` key is no longer accepted; see [Migrating from the URL Form](#migrating-from-the-url-form).

### Accounting Store Options (`accounting_database`)

```json
{
  "accounting_database": {
    "connection": {
      "host": "db.example.mil",
      "database": "radius",
      "username": "radius_acct",
      "password": "${ACCT_DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    },
    "max_connections": 10,
    "acquire_timeout_secs": 30
  }
}
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `connection` | object | required | See above. Use a separate role from the authentication backend. |
| `max_connections` | integer | `10` | Maximum connections in pool. At least 1. |
| `acquire_timeout_secs` | integer | `30` | Seconds to wait for a pooled connection. At least 1. |
| `allow_privileged_role` | boolean | `false` | Start even though the role can change or erase accounting records. Not recommended; logged as a warning at every start. See [Startup Check](#startup-check). |

The `accounting_database_url` key is no longer accepted. The binary reads `accounting_database` only with `accounting_backend = "postgres"`, and refuses the block with any other backend; embedders pass it to `PostgresAccountingHandler::connect`. See [Accounting Store](#accounting-store).

### Default Query

```sql
SELECT username, password_hash
FROM users
WHERE username = $1 AND enabled = true
```

The query must:

- Accept username as parameter `$1`
- Return columns: `username`, `password_hash`
- Return exactly one row for valid users

### Custom Queries

You can customize queries to match your schema:

```json
{
  "postgres": {
    "query": "SELECT u.username, u.password_hash FROM users u JOIN departments d ON u.dept_id = d.id WHERE u.username = $1 AND u.enabled = true AND d.active = true"
  }
}
```

### RADIUS Attributes Query

Optionally return per-user RADIUS attributes:

```json
{
  "postgres": {
    "attributes_query": "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
  }
}
```

The attributes query must:

- Accept username as parameter `$1`
- Return columns: `attribute_type` (integer), `attribute_value` (text)

Each row is encoded by the attribute's data type; see [RADIUS Attributes](#radius-attributes) for the allowed types and value rules. A row the server cannot encode, or a failing query, makes the server send **Access-Reject** instead of the Access-Accept, audited as `auth_failure` "access-reject sent: authorization attributes unavailable". The log names the attribute type, never the value.

---

## Accounting Store

*(unreleased)* `"accounting_backend": "postgres"` makes the binary record every Accounting-Request in PostgreSQL through the same TLS bridge as the authentication backend (TLS 1.3, `TLS_AES_256_GCM_SHA384`, ML-KEM-1024, `ca_path` only).

```json
{
  "accounting_backend": "postgres",
  "accounting_database": {
    "connection": {
      "host": "db.example.mil",
      "database": "radius",
      "username": "radius_acct",
      "password": "${DB_ACCT_PASSWORD}",
      "ca_path": "/etc/radius-backend-ca/pg-ca.pem",
      "socket_dir": "/run/usg-radius/pg"
    },
    "max_connections": 10,
    "acquire_timeout_secs": 30
  }
}
```

The server never creates or changes tables. Before the first start, set up the roles and the schema ([Roles and Privileges](#roles-and-privileges), [Installing the Accounting Schema](#installing-the-accounting-schema)). If an unreleased server created the tables itself, use [Upgrading from a single role](#upgrading-from-a-single-role) instead. If the schema was installed without `0003_nas_identity.sql`, use [Upgrading from schema version 2](#upgrading-from-schema-version-2).

**Startup.** The server connects and runs a read-only check of the schema and of its own role (see [Startup Check](#startup-check)). If the connection or the check fails, the server logs `Accounting backend could not be started: accounting_backend postgres: …` (no password) and exits 1. When the check passes it logs `accounting store is append-only for the accounting_database role`. The startup log and `usg-radius --validate` print `Accounting backend: postgres (host …, port …, database …, TLS 1.3 / ML-KEM-1024)`; `--validate` does not connect, so it does not check the role.

**One transaction per event.** Each Accounting-Request writes its `radius_accounting_events` row and updates `radius_sessions` (insert or refresh the active row on Start, update it on Interim-Update, close it on Stop, close the NAS's earlier active sessions on Accounting-On and Accounting-Off) in one transaction. The transaction starts with `SET LOCAL synchronous_commit TO on`, so a role, database or server default of `off` cannot make PostgreSQL acknowledge a commit that a crash would lose, and `SET LOCAL statement_timeout = '5s'`, so a held lock or a stalled primary fails the record instead of hanging. Only after `COMMIT` returns is the Accounting-Response sent (RFC 2866 §2). If any step fails, the transaction rolls back, **no** response is sent, `accounting record not stored; no Accounting-Response (RFC 2866 §2)` is logged and `radius_accounting_records_not_stored_total` increases; the NAS retransmits and the retransmission is processed again. A byte-identical retransmission of an answered request is answered from the request cache and not stored again.

**Data notes.**

- `nas_ip` is the packet's source address and `framed_ip` the Framed-IP-Address, both stored as `INET` (bound as `$n::inet`, read with `host(…)`).
- **`radius_accounting_events` is the authoritative record**: one row for every stored request. `radius_sessions` is a summary. Take billing data from the `stop` events, and allow for resent copies. The summary can differ from the events in these cases:
  - *Stop after Accounting-On or Accounting-Off*: the Stop is stored as an event and answered, but the session was already closed, so its row keeps the counters of the last Interim-Update and no terminate cause.
  - *Start and Stop both resent as new requests, the Start without an Acct-Delay-Time* (for example on a new RadSec connection): the session has two closed rows, so totals taken from `radius_sessions` count it twice.
  - *A Start stored again after the Stop without an Acct-Delay-Time* (a replay, or a NAS that does not send the attribute): it cannot be told from a new session that reuses the id, so a second, active row is added. It stays active until the NAS's next Accounting-On or Accounting-Off, and retention never removes active rows. With an Acct-Delay-Time that puts the Start before the stop time, only the event is stored.
  - *A delayed Start that arrives after the Stop, Accounting-On or Accounting-Off that ended its session, when no Start had been stored before*: that record closed nothing, so the Start adds a row that stays active until the next Accounting-On or Accounting-Off.
  - *The NAS's source address changes during a session* (failover, NAT, redundant proxies): the Stop is stored as an event and answered, but it does not match the session row, which stays active and is never removed by retention.
- An active session is identified by the packet's source address, the NAS it names (`nas_id`) and Acct-Session-Id. `nas_id` is the first of these that is present: NAS-IP-Address (`ip:192.0.2.1`), NAS-IPv6-Address (`ipv6:2001:db8::1`), NAS-Identifier (`id:edge-1`, or `idhex:…` if it is not UTF-8 or has control characters). An address of `0.0.0.0` or `::`, or of the wrong length, is skipped. A session whose packets name no NAS has an empty `nas_id`; a NULL marks a row from before `0003`, which is matched by source address alone.
- The source address is what the shared secret authenticates; `nas_id` is only what the packet says. One client can therefore never close or change a session of another client's address, whatever it names. Behind one address, NASes are kept apart by `nas_id`, but only as far as they (or the proxy) tell the truth, and two that send the same NAS-IP-Address share a key. A NAS must name itself in the same way in every packet. Give each NAS its own client entry where you can.
- *Accounting-On* closes the active sessions of its NAS that started at least one second before it (two if it was delayed), so a resent or late Accounting-On leaves newer sessions open. This needs Acct-Delay-Time: a NAS that resends Accounting-On without it, or a replay after the request cache has expired, can close sessions that started since. *Accounting-Off* closes those that started up to its event time.
- A closed session row is never changed. A Start that reuses its id adds a new row.
- The live view `GET /api/v1/sessions` is held in memory, uses the same key and shows `nas_id`.
- PostgreSQL text cannot hold a NUL character. A NUL in User-Name or Acct-Session-Id is stored as the six characters `\u0000`, so the record is still stored and answered. The mapping is lossy: a value that literally contains `\u0000` stores the same text. The file store keeps both forms apart.
- `timestamp` in the events table is the arrival. `event_time` is the arrival minus Acct-Delay-Time, and `acct_delay_time` the attribute as sent; `start_time` and `stop_time` of a session are event times. Retention uses `timestamp` and `closed_at`, so a delay cannot make a record old enough to be purged.
- An Acct-Delay-Time over 7 days (604800), or not 4 octets long, is not believed: the record is stored with the arrival as its event time, the server logs a warning, and an Accounting-On or Accounting-Off with it closes no session. A Start with it is stored as an event only if a session with its key closed in the last 7 days.
- An Interim-Update that arrives late can overwrite newer counters in the session row, and a Stop that arrives after its id was reused closes the newer session. The events are not affected.
- Delivery is at-least-once: a COMMIT that landed but was reported as failed (for example cancelled by the statement timeout) gets no response, and the NAS's retransmission adds a second event row.

**Durability and replicas.** With several replicas, PostgreSQL is the shared store; the file store is per pod. Prefer RadSec between NAS and server: over RadSec a record that could not be stored also closes the connection, so the NAS resends it on a new one (RFC 6613 §2.6.1).

**Interop.** Scenarios 28c, 29 and 30 in [INTEROP_TESTING.md](../development/INTEROP_TESTING.md) check the rows, the refused-insert path, the outage path, the privilege split and the startup check against PostgreSQL 18.

### Roles and Privileges

*(unreleased)* The server's role can add accounting records but cannot change or erase stored events or closed sessions (NIST SP 800-53 AU-9). Three roles share the work:

| Role (name in the examples) | Used by | May do | May not do |
|------|---------|--------|------------|
| Owner (`radius_acct_owner`, NOLOGIN) | A DBA, through `SET ROLE` | Owns the schema, tables and functions; applies migrations; sets the retention period | Never used by the server |
| Writer (`radius_acct`) | The server: `accounting_database.connection.username` | Insert events; insert sessions and update active ones; read sessions and settings | DELETE, TRUNCATE, change an event or a closed session, run the purge, create objects |
| Retention (`radius_acct_retention`) | The scheduled purge | Run `radius_accounting_purge()` | Read or delete rows directly, choose the period |

A trigger on `radius_sessions` refuses every UPDATE of a closed row, from any role. It also sets `created_at`, `updated_at` and `closed_at` from the database clock.

[`grants.sql`](../../../crates/radius-server/migrations/accounting/grants.sql) grants exactly the following, after revoking everything else the two roles held on these objects. The names after the colons are psql variables:

```sql
-- The server: insert events, insert and update sessions (the trigger refuses
-- closed rows), read the schema version. No DELETE, TRUNCATE or TRIGGER. Only
-- the columns the server writes: id, created_at, updated_at and closed_at are
-- the database's, and session_id, nas_ip and nas_id are fixed once inserted.
GRANT USAGE ON SCHEMA :"acct_schema" TO :"writer_role";
GRANT SELECT ON TABLE radius_sessions TO :"writer_role";
GRANT INSERT (session_id, username, nas_ip, nas_id, framed_ip, start_time, last_update, is_active)
    ON TABLE radius_sessions TO :"writer_role";
GRANT UPDATE (username, framed_ip, start_time, last_update, is_active, stop_time, session_time,
              input_octets, output_octets, input_packets, output_packets, terminate_cause)
    ON TABLE radius_sessions TO :"writer_role";
GRANT INSERT (timestamp, event_type, session_id, username, nas_ip, framed_ip, session_time,
              input_octets, output_octets, input_packets, output_packets, terminate_cause,
              nas_id, event_time, acct_delay_time)
    ON TABLE radius_accounting_events TO :"writer_role";
GRANT USAGE ON SEQUENCE radius_accounting_events_id_seq TO :"writer_role";
GRANT SELECT ON TABLE radius_accounting_settings TO :"writer_role";

-- Retention: run the purge function, nothing else.
GRANT USAGE ON SCHEMA :"acct_schema" TO :"retention_role";
GRANT EXECUTE ON FUNCTION radius_accounting_purge() TO :"retention_role";
```

Rules for the writer role:

- It must own nothing in the database and must not have CREATE on the database or on any schema. A cluster upgraded from PostgreSQL 14 or earlier may need this, as a superuser:

  ```sql
  REVOKE CREATE ON SCHEMA public FROM PUBLIC;
  ```

- Do not make it a member of the owner role, the retention role, or any role that can delete records. Membership counts even with NOINHERIT.
- If `auth_backend = "postgres"` uses the same role, that role may only hold grants on the authentication tables, not own them. Separate roles are better.
- Reports on `radius_accounting_events` need a separate read-only role: the writer cannot read that table.

### Installing the Accounting Schema

For a new database. Use the files of the same release as the server:

| Source | Directory |
|--------|-----------|
| Container image | `/usr/share/usg-radius/migrations/accounting/` |
| Linux tarball | `migrations/accounting/`, next to the `usg-radius` binary |
| Source tree | [`crates/radius-server/migrations/accounting/`](../../../crates/radius-server/migrations/accounting/) |

The image has no `psql`. Copy the directory to a host that has it. Use the digest of the image you deploy, because a tag can be moved. The target must not exist yet: `docker cp` would put the new files in a subdirectory of an old copy, and `mkdir` stops that here:

```bash
mkdir usg-radius-sql-<version> &&
  id=$(docker create ghcr.io/192d-wing/usg-radius-server@sha256:<digest>) &&
  docker cp "$id":/usr/share/usg-radius/migrations/accounting/. usg-radius-sql-<version>/ &&
  docker rm "$id"
```

For the tarball, run `sha256sum -c` on its `.sha256` file before you extract it. That finds a damaged download, not a release that was tampered with, because both files come from the same place.

Only a trusted administrator should be able to write to the directory you run the files from: a superuser executes them. Keep the five files together, because `upgrade_single_role.sql` includes the others from its own directory.

| File | Run as | Purpose |
|------|--------|---------|
| `0001_accounting_tables.sql` | owner | The tables `radius_sessions` and `radius_accounting_events` |
| `0002_append_only.sql` | owner | Trigger, active-session index, settings table, purge function |
| `0003_nas_identity.sql` | owner | `nas_id`, `event_time` and `acct_delay_time`; active-session index and trigger with `nas_id`. Run it again whenever `0002` is run again |
| `grants.sql` | superuser (or owner) | Privileges of the writer and retention roles; run it again after every migration |
| `upgrade_single_role.sql` | superuser | Only for tables an unreleased server created itself; see [Upgrading from a single role](#upgrading-from-a-single-role) |

1. As a superuser in the accounting database, create the roles and the schema:

   ```sql
   CREATE ROLE radius_acct_owner NOLOGIN;
   CREATE ROLE radius_acct LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
   \password radius_acct
   CREATE ROLE radius_acct_retention NOLOGIN;
   CREATE SCHEMA radius_acct AUTHORIZATION radius_acct_owner;
   ALTER ROLE radius_acct SET search_path = radius_acct;
   ```

2. Save this as `install.sql` in the migrations directory:

   ```sql
   SET ROLE radius_acct_owner;
   SET search_path = radius_acct;
   \i 0001_accounting_tables.sql
   \i 0002_append_only.sql
   \i 0003_nas_identity.sql
   RESET ROLE;
   \i grants.sql
   ```

3. From that directory, run it as a superuser in one transaction (`-1`). Without `-1`, PUBLIC can execute the purge function for a moment during the first install:

   ```bash
   psql -X -1 -v ON_ERROR_STOP=1 -v acct_schema=radius_acct \
       -v writer_role=radius_acct -v retention_role=radius_acct_retention \
       -d radius -f install.sql
   ```

4. Start the server and look for `accounting store is append-only for the accounting_database role`.
5. Set a retention period and schedule the purge ([Retention](#retention)). Until then nothing is deleted.

The files can be applied again, `0002` and `0003` always together. `0002` stops, without changing anything, if the tables have the layout of an older server or carry a trigger, constraint or other object that the files did not create. Do not rename the accounting schema without running `0002` again: the purge function stores the schema's name.

### Startup Check

At every start the server checks, in this order:

1. **Schema**: both record tables, the settings table and the purge function exist in one schema, the trigger is active and unaltered, the active-session index is right, and `schema_version` is at least 3.
2. **Unexpected objects** on the two record tables: a trigger, rule, policy, foreign key, CHECK constraint, extra unique index, parent or child table, or anything that uses a function, operator or type that is not built in. Such an object could erase, change or refuse records whatever the grants say. Plain additional indexes are allowed.
3. **Missing grants** the server needs to store records.
4. **Too many privileges**: superuser, BYPASSRLS or CREATEROLE; membership of `pg_write_server_files` or `pg_execute_server_program`; the right to set `session_replication_role` or to use ALTER SYSTEM; ownership of the database, the accounting objects or any other object in the database; CREATE on the database or a schema; DELETE, TRUNCATE or TRIGGER on a record table; UPDATE on events; writing the settings or the columns the database assigns; running the purge; and access to other functions or tables of the owner that would get round the grants. Every role the login role is a member of is included, because it could `SET ROLE` to it.

Any finding stops the start. The message names each cause and the file to apply.

**`allow_privileged_role`** (default `false`) skips step 4 only. The server then starts and logs a warning with the causes at every start. **With it set, a compromised server can erase or rewrite its accounting records.** It does not skip a missing schema, unexpected objects or missing grants.

Limits of the check:

- It runs at startup only. A privilege granted later is not noticed until the next restart; audit GRANT and role changes in PostgreSQL (for example with `pgaudit`).
- It does not find SECURITY DEFINER functions of privileged roles other than the owner of the accounting tables.
- It does not compare columns, NOT NULL or row security with the shipped schema. If the owner or a superuser changes those by hand, PostgreSQL can refuse a record on every resend. Nothing is acknowledged that was not stored; watch the log and `radius_accounting_records_not_stored_total`.

What append-only does not cover, even when the check passes:

- A compromised server can still add false records, choose an event's `timestamp`, and change active sessions or close them early. An event written with an old timestamp is removed by the next purge; the timestamps of existing events cannot be changed.
- It can stop accounting: the writer can change its own password or settings such as `search_path`, and can lock session rows, which can delay the purge and other replicas.
- The owner role and superusers can erase records. Limit who can use them. If records must survive that too, replicate them to a system those roles cannot write.

### Retention

The server deletes nothing, and `accounting_retention_days` is refused at load with every backend. PostgreSQL deletes old records through `radius_accounting_purge()`.

1. Set the period, 1 to 36500 days. NULL, the default, keeps everything:

   ```sql
   SET ROLE radius_acct_owner;
   UPDATE radius_acct.radius_accounting_settings SET retention_days = 365;
   RESET ROLE;
   ```

2. Schedule the purge as the retention role, with `pg_cron` or cron, at a quiet time: it deletes in bulk.

The function deletes closed sessions by `closed_at` (database clock) and events by `timestamp` (the server's clock when the request arrived), and returns both row counts. The caller cannot influence the period or the cutoff. Active sessions are never deleted, including the stale ones listed under *Data notes*.

**With `pg_cron`** there is no network connection and no stored password. As a superuser in the database where `pg_cron` is installed:

```sql
SELECT cron.schedule_in_database(
    'usg-radius-accounting-retention', '17 3 * * *',
    'SELECT * FROM radius_acct.radius_accounting_purge()',
    'radius', 'radius_acct_retention');
```

This example was not tested. `pg_cron` opens a session as the job's role, so expect to need `ALTER ROLE radius_acct_retention LOGIN`; without a password and a matching `pg_hba.conf` line, that does not allow remote logins. Check the first runs in `cron.job_run_details`.

**With cron and `psql`**, the retention role needs LOGIN, a password and a `pg_hba.conf` line (`hostssl … scram-sha-256`):

```text
17 3 * * *  psql -X -v ON_ERROR_STOP=1 "host=db.example.mil dbname=radius user=radius_acct_retention sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem" -c "SELECT * FROM radius_acct.radius_accounting_purge()"
```

Treat that login as a sensitive credential: keep the password in a `~/.pgpass` file with mode 0600, use `sslmode=verify-full`, and share no role membership with the writer. If the database server allows only `MLKEM1024`, the OpenSSL that `psql` uses must offer that group too. This example was not tested either; interop runs the purge as the retention role through a local `psql`.

### Upgrading from schema version 2

For a database that has `0001` and `0002` but not `0003` (no column `nas_id`). The new server refuses to start on it (`accounting schema not ready: …`), and an older server cannot store a Start after the upgrade, so all replicas change together.

1. Stop every server that uses the database. NASes get no Accounting-Response until step 3 and resend; a record is lost if its NAS gives up first.
2. From the migrations directory of the new release, run `install.sql` as in [Installing the Accounting Schema](#installing-the-accounting-schema). It is one transaction and changes no stored row; it adds columns and rebuilds the index of active sessions. If you run the files one by one, run `grants.sql` last: without it the server reports missing grants.
3. Start the new server.

Sessions that were open keep a NULL `nas_id` and are still matched by source address and Acct-Session-Id. If several NASes share an address, the first Accounting-On or Accounting-Off of any of them closes all such sessions of that address.

To go back, stop the servers and run this as a superuser in the accounting database with `psql -X`, then run `0002_append_only.sql` as the owner and `grants.sql`, both of the older release, and start the older server. It gives up the NAS identities and delays stored since, so dump the two tables first. The new index fails if two NASes behind one address have an open session with the same id; close one of them (`UPDATE … SET is_active = false`) and try again.

```sql
BEGIN;
SET LOCAL ROLE radius_acct_owner;
SET LOCAL search_path = radius_acct;
DROP INDEX radius_sessions_active_nas_session;
ALTER TABLE radius_sessions DROP COLUMN nas_id;
ALTER TABLE radius_accounting_events
    DROP COLUMN nas_id, DROP COLUMN event_time, DROP COLUMN acct_delay_time;
CREATE UNIQUE INDEX radius_sessions_active_nas_session
    ON radius_sessions (nas_ip, session_id) WHERE is_active;
UPDATE radius_accounting_settings SET schema_version = 2;
COMMIT;
```

### Upgrading from a single role

An unreleased server created the accounting tables itself, so its role owns them. The new server refuses such a database. Upgrade it with [`upgrade_single_role.sql`](../../../crates/radius-server/migrations/accounting/upgrade_single_role.sql), which copies the rows into a new schema, compares them, and sets the old schema aside.

**Never hand the old objects to the owner role** with `ALTER ... OWNER TO` or `REASSIGN OWNED`. The old role could have left code on them that would then run with the owner's privileges.

**Downtime.** Accounting stops from the moment you stop the servers until the old schema is dropped and the new server has started. NASes get no Accounting-Response in that time. They resend, but a record is lost if its NAS gives up first, and a session whose Stop is lost stays active. The time was not measured on a large store; the copy and comparison read both tables several times, so rehearse on a copy of yours. To lose fewer records, let NASes fail over to a second accounting server, or run a server with `accounting_backend: "file"` meanwhile; its records are not merged into PostgreSQL.

**Before you start:**

- Use the current minor release of the PostgreSQL server and of `pg_dump`. Without the fix for CVE-2024-7348, the owner of a table can run code as the superuser who dumps it.
- **Never query the old tables as a superuser**, whatever their schema is called: views, index expressions and casts there run with the privileges of whoever reads. For the same reason, never restore the dump as a superuser into this cluster; use an isolated one.
- The schema name may have at most 59 bytes. Tables in the schema `public` must first move to a schema of their own (`ALTER TABLE ... SET SCHEMA`, both tables).
- Keep the old server's image and configuration for a rollback.

**Steps.** In the examples `radius_acct` is both the schema and the server's role.

1. Create the owner and retention roles (as a superuser):

   ```sql
   CREATE ROLE radius_acct_owner NOLOGIN;
   CREATE ROLE radius_acct_retention NOLOGIN;
   ```

2. Stop every server that uses the role, and let nothing else log in as it until step 5. If you may need the original tables as evidence, dump them now: a dump taken after the upgrade does not prove what they held.
3. As a superuser, from the migrations directory. The script opens its own transaction, so do not add `-1`:

   ```bash
   psql -X -v acct_schema=radius_acct -v writer_role=radius_acct \
       -v owner_role=radius_acct_owner -v retention_role=radius_acct_retention \
       -d radius -f upgrade_single_role.sql
   ```

   It stops, with nothing changed, if the role still has sessions, owns something outside the schema, or if the old tables are not exactly as the server created them. The message says what to do. Read the warnings: they list what the later drop also removes, and settings of the database or the role to review. Those settings stay when the database gets another owner. Note each access reported as revoked; a rollback needs the list.
4. Back up the old schema, then drop it. `DROP` lists what `CASCADE` removes, including objects outside the schema (psql shows the first 100, the server log all of them). COMMIT only if the list is right:

   ```bash
   pg_dump -Fc -n radius_acct_old -f radius_acct_old.dump radius
   psql -X radius
   ```

   ```sql
   BEGIN;
   SET LOCAL search_path = pg_catalog, pg_temp;
   DROP SCHEMA radius_acct_old CASCADE;
   COMMIT;    -- or ROLLBACK;
   ```

   The old role can no longer reach the old schema, but it still owns the tables, and they can still be deleted with the help of a role that is a member of it. The proof of the copy is the comparison before COMMIT, not this dump.
5. Remove `accounting_retention_days` from the configuration and start the new server. Before step 4 it refuses to start because its role still owns the old tables; do not set `allow_privileged_role` for this. If it reports missing tables, set the role's `search_path` as in [Installing the Accounting Schema](#installing-the-accounting-schema).
6. Set the retention period and schedule the purge ([Retention](#retention)). The old `accounting_retention_days` value is not carried over. Copied closed sessions count from their stop time, or from their last update if they have none.

The copy keeps what the old role stored, including anything it changed or forged earlier.

### Rolling Back the Upgrade

#### Before COMMIT

Nothing to do. Any error rolls everything back. Start the old server.

**For both procedures below:**

They return to a design in which the server's role can erase its records, until the upgrade is run again. `radius_acct` belongs to the old role again afterwards. Do not query the old tables as a superuser, whatever their schema is called (`radius_acct` before the upgrade and after going back, `radius_acct_old` in between): their views, index expressions and casts run with the privileges of whoever reads.

Leave the purge job disabled until the upgrade has been run again: the kept schema has no purge function, and the job would call whatever the old role puts in `radius_acct`. The old role keeps its new grants on `radius_acct_new`: it can add records there and change active sessions, but not change or delete stored events or closed sessions.

#### After COMMIT, before the drop

1. Stop every server and disable the job that runs the purge.
2. As a superuser, with `psql -X`:

   ```sql
   BEGIN;
   SET LOCAL search_path = pg_catalog, pg_temp;
   ALTER SCHEMA radius_acct RENAME TO radius_acct_new;
   DROP FUNCTION radius_acct_new.radius_accounting_purge();
   ALTER SCHEMA radius_acct_old RENAME TO radius_acct;
   ALTER SCHEMA radius_acct OWNER TO radius_acct;
   -- and a GRANT for each access the upgrade reported as revoked, for example
   -- GRANT USAGE ON SCHEMA radius_acct TO report;
   COMMIT;
   ```

   The kept purge function has to go: it looks for its tables in `radius_acct`, where the old role could prepare them, and it runs as the owner role.
3. Before starting the old server, look for records written after COMMIT by a server that was still running. Log in as the old role for this query. Do not use a superuser, not even with `SET ROLE`, which code of the old role can undo:

   ```sql
   SELECT COALESCE(max(id), 0) FROM radius_acct.radius_accounting_events;
   ```

   Then as a superuser, with that number in place of `<number>`, on the new schema only:

   ```sql
   SELECT * FROM radius_acct_new.radius_accounting_events
    WHERE id > <number> ORDER BY id;
   ```

4. Start the old server. Drop `radius_acct_new` when no record in it is needed any more, and before another upgrade.

#### After the drop

1. Stop the new server, disable the job that runs the purge, and block NAS traffic to the accounting port.
2. As a superuser, with `psql -X`:

   ```sql
   BEGIN;
   SET LOCAL search_path = pg_catalog, pg_temp;
   ALTER SCHEMA radius_acct RENAME TO radius_acct_new;
   DROP FUNCTION radius_acct_new.radius_accounting_purge();
   CREATE SCHEMA radius_acct AUTHORIZATION radius_acct;
   GRANT USAGE ON SCHEMA radius_acct_new TO radius_acct;
   GRANT SELECT ON radius_acct_new.radius_sessions,
                   radius_acct_new.radius_accounting_events TO radius_acct;
   COMMIT;
   ```

3. Start the old server once so that it creates its tables, then stop it. An event stored now takes a low id and step 4 fails on the duplicate key.
4. Log in as `radius_acct`, not as a superuser with `SET ROLE`:

   ```sql
   BEGIN;
   INSERT INTO radius_acct.radius_accounting_events
     (id, timestamp, event_type, session_id, username, nas_ip, framed_ip,
      session_time, input_octets, output_octets, input_packets, output_packets,
      terminate_cause, created_at)
   SELECT id, timestamp, event_type, session_id, username, nas_ip, framed_ip,
          session_time, input_octets, output_octets, input_packets, output_packets,
          terminate_cause, created_at
     FROM radius_acct_new.radius_accounting_events;
   SELECT setval('radius_acct.radius_accounting_events_id_seq', max(id))
     FROM radius_acct.radius_accounting_events HAVING max(id) IS NOT NULL;
   INSERT INTO radius_acct.radius_sessions
     (session_id, username, nas_ip, framed_ip, start_time, last_update, stop_time,
      input_octets, output_octets, input_packets, output_packets, session_time,
      terminate_cause, is_active, created_at, updated_at)
   SELECT DISTINCT ON (session_id)
          session_id, username, nas_ip, framed_ip, start_time, last_update, stop_time,
          input_octets, output_octets, input_packets, output_packets, session_time,
          terminate_cause, is_active, created_at, updated_at
     FROM radius_acct_new.radius_sessions
    ORDER BY session_id, is_active DESC, start_time DESC;
   COMMIT;
   ```

5. Start the old server and unblock the traffic.

The old layout holds one row per Acct-Session-Id, so where two NASes used the same id only one session row is kept (the active one, else the latest). The events keep both. Keep `radius_acct_new` until that is accepted; after the drop it is the only protected copy. Drop it before you run the upgrade again: the new server refuses a role that can write another table of the owner role, and the old role keeps its grants there.

In the first procedure, the highest id in step 3 comes from tables the old role controls. If you suspect that the role was compromised, it may be too high and hide later records: also look in `radius_acct_new` by `created_at` (UTC, set by the database) from the time of the upgrade.

**What was tested.** The upgrade and both rollback procedures were run through psql on PostgreSQL 18. In the rollbacks the old server was represented by its table definitions and SQL, not by its binary. Other PostgreSQL versions were not tested.

---

## PostgreSQL Server Requirements

The client offers exactly one TLS profile (CNSA 2.0): TLS 1.3, `TLS_AES_256_GCM_SHA384` and ML-KEM-1024 key exchange. There is no compatibility mode. A server that cannot negotiate this profile fails the handshake, and the connection is refused.

- **PostgreSQL 18 or later, built against OpenSSL 3.5 or later.** `ssl_groups` (PostgreSQL 18) is what lets the server offer the `MLKEM1024` group; PostgreSQL 17's `ssl_ecdh_curve` accepts a single EC curve only. Debian 13 "trixie" builds qualify; the interop test uses the `postgres:18-trixie` image (PostgreSQL 18.7, OpenSSL 3.5.10).
- `postgresql.conf`:

  ```ini
  ssl = on
  ssl_cert_file = 'server.crt'
  ssl_key_file = 'server.key'            # mode 0600, owned by the postgres user
  ssl_min_protocol_version = 'TLSv1.3'
  ssl_groups = 'MLKEM1024'               # other groups may follow for other clients
  ssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384'   # must at least contain this suite
  password_encryption = 'scram-sha-256'
  ```

- **Server certificate**: subjectAltName `DNS:<host>` (or `IP:<address>` if `host` is an IP literal), extended key usage serverAuth, issued by the CA in `ca_path`. Use an ECDSA P-384 or RSA ≥ 3072 key (the interop PKI uses P-384 with SHA-384).
- **Role passwords stored as SCRAM-SHA-256.** A role whose password was set while `password_encryption` was `md5` keeps an MD5 verifier; set its password again after switching.
- **`pg_hba.conf`**: TLS and SCRAM only, and nothing in cleartext:

  ```text
  # TYPE    DATABASE  USER         ADDRESS      METHOD
  hostssl   radius    radius       10.0.0.0/8   scram-sha-256
  hostssl   radius    radius_acct  10.0.0.0/8   scram-sha-256
  hostnossl all       all          all          reject
  ```

  Use `scram-sha-256`. radius-server refuses a `password` line, and an `md5` line for a role with an MD5 verifier (PostgreSQL turns `md5` into SCRAM only when the stored verifier is SCRAM-SHA-256); see [Transport Security](#transport-security).
- `log_connections = on` lets you confirm from the server side that each session is `SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, …)`.

---

## Transport Security

sqlx, the database driver, cannot be given a TLS configuration, so radius-server performs the TLS part itself with an in-process bridge:

- For each pool, the bridge listens on a private Unix socket. sqlx connects to that socket with TLS disabled; it is compiled without any TLS support.
- For each connection sqlx opens, the bridge opens a TCP connection to `host:port`, sends the PostgreSQL `SSLRequest`, reads the one-byte answer, and runs the TLS handshake with rustls and the `usg-fips-tls` aws-lc-rs provider (the same profile as RadSec and the LDAP backend). It then relays the PostgreSQL protocol in both directions.
- **TLS profile**: TLS 1.3 only, `TLS13_AES_256_GCM_SHA384` only, ML-KEM-1024 only, no session resumption (every connection is a full handshake with full certificate verification), no 0-RTT, ALPN `postgresql`. After the handshake the negotiated version, suite and group are checked again, and the connection is closed if they are outside that list.
- **Server authentication**: the certificate chain must lead to a CA in `ca_path`, and `host` must match a subjectAltName (no common-name fallback). The database certificate is not checked for revocation.
- **No downgrade**: only the answer `S` to the `SSLRequest` proceeds. `N` (server refuses TLS), an error message (whose text is never read or shown) or any other byte ends the connection; there is no fallback to cleartext. Exactly one byte is read before the handshake, so anything a network attacker injects after `S` reaches only the TLS layer.
- **Password authentication**: until the server reports successful authentication, the bridge inspects its messages. A request for the cleartext password (`password` in pg_hba) or an MD5 hash (`md5`) is refused before sqlx can answer it, so neither the password nor its MD5 hash is ever sent. SCRAM-SHA-256 passes through unchanged. SCRAM channel binding (`SCRAM-SHA-256-PLUS`) is not used: sqlx does not support it.
- **Clean shutdown**: the bridge sends a TLS close_notify on every connection it closes, including refusals, so the server does not log `unexpected eof`. Closing the handler (`PostgresAccountingHandler::close`, or `PgTransportPool::close`) gives open connections up to 2 seconds to finish; dropping it closes them at once.
- **The local hop**: inside the process, the PostgreSQL protocol (SCRAM messages, queries and rows) crosses the Unix socket in plaintext. The socket accepts only connections from the server process itself: the socket directory is mode 0700, the socket 0600, and the peer's uid and process ID must both match.
- **Cleartext**: only with `allow_cleartext: true` and no `ca_path`. Then sqlx connects directly over TCP, the server is not authenticated, and the bridge (with its refusal of MD5 and cleartext password requests) is not involved. Use it only on a lab or loopback network.

Logs and errors name the host, port and database, never the password; error text from the server or the TLS library is escaped.

---

## Bridge Socket Directory and Kubernetes

The bridge needs a directory it can create its socket directory in (`socket_dir`, default the system temporary directory, `$TMPDIR` or `/tmp`). At start-up the bridge:

1. resolves `socket_dir` once (symlinks are followed once, and the resolved path is used from then on, so repointing a symlink later has no effect);
2. requires the resolved directory to be owned by root or by the server's uid, and **not writable by group or others unless the sticky bit is set** (as on `/tmp`, mode 1777);
3. creates a private subdirectory `usg-radius-pg-<random>` (mode 0700, exclusive create, so it cannot be pre-created or replaced by a symlink), with the socket `.s.PGSQL.<port>` (mode 0600) inside it;
4. refuses a socket path of 104 bytes or more (the macOS `sun_path` limit; keep `socket_dir` short).

Anything else is a configuration error naming `socket_dir`. The private directory is removed when the pool is closed or dropped; after a crash an empty-of-secrets directory with a dead socket may remain until the temporary directory is cleaned.

**Kubernetes.** With `readOnlyRootFilesystem: true` there is no writable `/tmp`, and a plain `emptyDir` cannot be `socket_dir` itself: the kubelet creates it owned by root, mode 0777, without the sticky bit, so the bridge refuses it. That refusal is intended, because any container that mounts the same volume could swap the socket. Use this pattern:

1. Mount a dedicated `emptyDir` (`medium: Memory`, a small `sizeLimit`) **only into the radius container**. No sidecar, debug or ephemeral container may mount it; that isolation is the actual control.
2. Create a 0700 subdirectory owned by the server's uid and point `socket_dir` at it, for example `/run/usg-radius/pg`: use an initContainer that runs as the **same** non-root `runAsUser` with no added capabilities and runs `mkdir -m 0700 /run/usg-radius/pg`, or create it in the container's own start-up. Do not run the initContainer as root, and do not `chmod 1777` the mount.
3. Alternatively, mount the emptyDir at `/tmp` and have the same-uid initContainer create a 0700 subdirectory under it. Do not point `socket_dir` at the mount root.
4. Keep `readOnlyRootFilesystem: true`.

`deploy/base/radius-deployment.yaml` implements this pattern: a memory `emptyDir` named `run` at `/run/usg-radius`, and a non-root initContainer `private-dirs` (UID/GID 999, read-only root filesystem, all capabilities dropped; named `pg-socket-dir` before the accounting persistence change) that runs `mkdir -p -m 0700 /run/usg-radius/pg /var/log/radius/accounting`. Set `postgres.connection.socket_dir`, and `accounting_database.connection.socket_dir` if PostgreSQL accounting is used, to `/run/usg-radius/pg`; each pool creates its own random 0700 subdirectory there, so the two pools share it safely. The database CA bundle goes in the optional Secret `radius-backend-ca`, mounted read-only at `/etc/radius-backend-ca` (for example `"ca_path": "/etc/radius-backend-ca/pg-ca.pem"`); see [Deployment](../deployment/DEPLOYMENT.md#ldap-or-postgresql-backend).

---

## Migrating from the URL Form

`postgres.url` and `accounting_database_url` are no longer accepted *(unreleased, breaking)*. A configuration that still has either key fails to load with a message such as:

```plain
postgres.url is no longer supported: use postgres.connection { host, port, database, username, password, ca_path } (see CHANGELOG)
```

The message does not repeat the URL, which may contain a password.

To migrate:

1. Split the URL `postgresql://USER:PASSWORD@HOST:PORT/DATABASE?...` into `connection.host`, `port`, `database`, `username` and `password`. Move the password into an environment variable and write `"password": "${DB_PASSWORD}"`.
2. Add `ca_path`: the PEM bundle of the CA that issued the database server certificate.
3. Drop every query parameter (`sslmode`, `sslrootcert`, `host=/path`, `options`, …). TLS with full verification is always on; there is no `sslmode` equivalent.
4. For accounting, replace `"accounting_database_url": "…"` with an `accounting_database` block holding the `connection` object (see [Accounting Store Options](#accounting-store-options-accounting_database)).
5. Bring the database server up to the [PostgreSQL Server Requirements](#postgresql-server-requirements), including SCRAM-SHA-256 role passwords and `hostssl … scram-sha-256` pg_hba lines.
6. Library users: `PostgresConfig.url` became `PostgresConfig.connection` (a `PgConnectionConfig`), `PostgresAccountingHandler::from_url` became `PostgresAccountingHandler::connect(&AccountingDatabaseConfig)`, and `PostgresError` gained `Config` and `Tls` variants.

Only for a lab without TLS: set `"allow_cleartext": true` and leave out `ca_path`.

---

## Password Hashing

The binary accepts exactly one stored-password format *(unreleased, breaking)*: a PHC string for PBKDF2-HMAC-SHA-512 (NIST SP 800-132), with `"password_hash": "pbkdf2"`.

```text
$pbkdf2-sha512$i=210000,l=64$<salt>$<key>
```

- `<salt>` and `<key>` are standard base64 without `=` padding. The salt is fed to PBKDF2 as the octets its base64 decodes to, not as the base64 text.
- Accepted: PHC id exactly `pbkdf2-sha512`, 210000 ≤ `i` ≤ 10000000, a salt of at least 16 octets, a derived key of at least 32 octets, and `l` equal to the key length. `i` and `l` may be left out and then mean 600000 and 32; write both. **Provision every user at exactly `i=210000`, `l=64` with a 16-octet random salt.**
- Refused before any derivation, with Access-Reject and a log line that names the rule but never the verifier: `pbkdf2-sha256`, `pbkdf2` (SHA-1), bcrypt (`$2b$…`), argon2, scrypt, plain text, a count outside the window, a short salt or key, a repeated `i` or `l`, a missing `l` with a key other than 32 octets *(unreleased)*, or a malformed string. An existing bcrypt or argon2 table therefore has to be re-provisioned (users reset their passwords, or you re-hash from a source that holds the cleartext).

Why exactly 210000 iterations: an unknown user, and a refused verifier, cost one derivation against a fixed dummy verifier at 210000 iterations, so they take as long as a wrong password for a user stored at 210000. A user stored at a higher count (for example 600000, which also applies when `i` is left out) takes measurably longer, and a party holding a NAS shared secret can then tell existing accounts from missing ones by timing.

Other properties:

- The key is derived and compared by `aws_lc_rs::pbkdf2::verify` *(unreleased)*: AWS-LC derives into a buffer that is zeroized after the derivation and compares it with the stored key in constant time.
- Derivations run off the async runtime, bounded by a semaphore sized to the CPU count. A request that cannot get a slot within 5 s gets Access-Reject, never an Accept.
- PBKDF2 and the TLS stack both use aws-lc-rs (AWS-LC) *(unreleased; PBKDF2 used the RustCrypto `pbkdf2` crate before)*. This repository builds aws-lc-rs without its `fips` feature, so neither runs in the FIPS 140-3 validated AWS-LC module. A `fips` build is on the [ROADMAP](../development/ROADMAP.md).

**Generate a verifier** (Python standard library only; the same construction as the project's independent known-answer vectors in [pbkdf2_sha512_phc_vectors.py](../../../tests/vectors/pbkdf2_sha512_phc_vectors.py)):

```python
# make-verifier.py: reads one password on stdin, prints its PHC verifier.
import base64, hashlib, os, sys

def b64(data):
    return base64.b64encode(data).decode("ascii").rstrip("=")

password = sys.stdin.readline().rstrip("\n").encode("utf-8")
salt = os.urandom(16)
key = hashlib.pbkdf2_hmac("sha512", password, salt, 210000, 64)
print("$pbkdf2-sha512$i=210000,l=64$%s$%s" % (b64(salt), b64(key)))
```

The password is read from stdin so it does not appear in the process list or shell history. The script is an example for provisioning, not shipped with the server.

---

## RADIUS Attributes

`attributes_query` rows, and LDAP `group_attribute_mapping` entries, are encoded by the attribute's data type from one allow-list *(unreleased)*. Write every value as text; the server converts it.

### Allowed Attributes and Data Types

| Data type | Encoding | Types |
|-----------|----------|-------|
| integer | strict decimal (digits only: no sign, space, units or hex) into 4 octets | 6 Service-Type (≥ 1), 7 Framed-Protocol (≥ 1), 10 Framed-Routing (0–3), 12 Framed-MTU (64–65535), 13 Framed-Compression (0–3), 27 Session-Timeout, 28 Idle-Timeout, 29 Termination-Action (0–1), 85 Acct-Interim-Interval |
| IPv4 address | dotted quad into 4 octets | 8 Framed-IP-Address, 9 Framed-IP-Netmask |
| text | 1–253 octets | 11 Filter-Id, 18 Reply-Message, 22 Framed-Route, 25 Class, 88 Framed-Pool |
| tagged integer (RFC 2868) | tag 0x01 added by the server, value 1–0xFFFFFF in 3 octets | 64 Tunnel-Type, 65 Tunnel-Medium-Type |
| tagged text (RFC 2868) | tag 0x01 added by the server, 1–252 octets | 81 Tunnel-Private-Group-ID |

Rules:

- Every other type is refused, including User-Name, User-Password, CHAP-Password, State, Proxy-State, EAP-Message, Message-Authenticator, Tunnel-Password, raw Vendor-Specific (26) and request-only types such as NAS-IP-Address.
- Values must be non-empty and within the type's range and length (lengths are counted in octets).
- Do not put the RFC 2868 tag in the value; the server always adds tag 1.
- Single-valued types (6, 7, 8, 9, 10, 12, 27, 28, 29, 64, 65, 81, 85, 88) may appear once, or repeat with the same value; two different values are refused. Filter-Id, Framed-Compression, Reply-Message, Framed-Route and Class may repeat.
- A policy that sets a single-valued attribute replaces the backend's value.

A row that breaks any rule, or a failing query, makes the reply an **Access-Reject** (see [RADIUS Attributes Query](#radius-attributes-query)).

### Adding Attributes to Users

```sql
INSERT INTO user_attributes (username, attribute_type, attribute_value) VALUES
  ('alice', 6,  '2'),            -- Service-Type = Framed        (integer)
  ('alice', 8,  '10.1.1.100'),   -- Framed-IP-Address            (dotted quad)
  ('alice', 11, 'wifi-users'),   -- Filter-Id                    (text)
  ('alice', 27, '3600'),         -- Session-Timeout = 1 hour     (integer, decimal)
  ('alice', 64, '13'),           -- Tunnel-Type = VLAN           (tag 1 added by the server)
  ('alice', 65, '6'),            -- Tunnel-Medium-Type = IEEE-802 (tag 1 added by the server)
  ('alice', 81, '100');          -- Tunnel-Private-Group-ID = VLAN 100 (tag 1 added)
```

Interop scenario 26g shows these encodings on the wire: FreeRADIUS's radclient decodes `Session-Timeout = 3600`, `Tunnel-Type:1 = VLAN`, `Tunnel-Medium-Type:1 = IEEE-802` and `Tunnel-Private-Group-Id:1 = "100"` from the Access-Accept.

### Querying Attributes

Configure the attributes query:

```json
{
  "postgres": {
    "attributes_query": "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
  }
}
```

---

## Testing

### Unit Tests

Run the PostgreSQL configuration and transport tests (no database needed):

```bash
cargo test --test postgres_tests
cargo test -p radius-server --lib -- pg_transport
```

The `pg_transport` tests run the TLS bridge against an in-process mock PostgreSQL server: CNSA-profile negotiation, refusal of non-CNSA servers, wrong CA and host name, `SSLRequest` answers other than `S`, refusal of MD5 and cleartext password requests, close_notify, and the `socket_dir` rules.

### Integration Testing

The live-database tests are ignored by default. The CI job `PostgreSQL Live Tests` runs all 62 against PostgreSQL 18, without TLS. To run them yourself, use a throwaway server, because they create and drop roles, schemas and databases:

```bash
PGTEST_HOST=127.0.0.1 PGTEST_USER=postgres PGTEST_DB=test_radius \
PGTEST_PASSWORD=... PGTEST_USER_PASSWORD=... tests/postgres-live.sh
```

`PGTEST_USER` must be a superuser, and the authentication tests need a table `users` with the row `testuser`; the job in `.github/workflows/ci.yml` shows how to create it. The script fails unless exactly the expected number of tests passes, so change the number in it when you add or remove a live test.

To run one group, call `cargo test` directly. The tests read `PGTEST_HOST`, `PGTEST_PORT`, `PGTEST_USER`, `PGTEST_PASSWORD`, `PGTEST_DB` and, for TLS, `PGTEST_CA` (without `PGTEST_CA` they use the `allow_cleartext` lab path):

```bash
PGTEST_HOST=db.example.mil PGTEST_USER=radius PGTEST_DB=radius_test \
PGTEST_PASSWORD=... PGTEST_CA=/etc/radius/pg-ca.pem \
    cargo test --test postgres_tests -- --ignored
```

```bash
# Accounting roles, retention and upgrade, then the store and its reports.
# One test at a time: they change shared tables and catalog rows.
cargo test -p radius-server --lib accounting::pg_schema -- --ignored --test-threads=1
cargo test -p radius-server --lib accounting::postgres -- --ignored --test-threads=1
```

### Interop Test Against PostgreSQL 18

`INTEROP_SUITE=pg tests/interop/run.sh` starts PostgreSQL 18 with the required TLS settings and a second server with classical groups only, and checks TLS 1.3 / `TLS_AES_256_GCM_SHA384` / ML-KEM-1024 from both ends, SCRAM-SHA-256 login through `PostgresAuthHandler`, the accounting schema and role check, and that a wrong CA, a host-name mismatch, a classical server and `md5` / `password` pg_hba methods are all refused. See scenario 18 in [INTEROP_TESTING.md](../development/INTEROP_TESTING.md).

`INTEROP_SUITE=backends tests/interop/run.sh` runs the `usg-radius` binary with `auth_backend = "postgres"` against PostgreSQL 18 (scenarios 26, 27b and 28b): PAP accept with typed attributes, wrong password, unknown user, CHAP, an off-list attribute row and a verifier below 210000 iterations each rejected, a classical-only database stopping the start, and a stopped database giving Access-Reject.

### Manual Testing

Test authentication with `radtest` against a running server:

```bash
# Install freeradius-utils
sudo apt-get install freeradius-utils  # Debian/Ubuntu
sudo yum install freeradius-utils      # RHEL/CentOS

# Test authentication
radtest testuser password123 localhost:1812 0 testing123
```

Expected output for successful auth:

```
Sent Access-Request Id 123 from 0.0.0.0:54321 to 127.0.0.1:1812 length 73
Received Access-Accept Id 123 from 127.0.0.1:1812 to 0.0.0.0:54321 length 20
```

---

## Performance Tuning

### Connection Pool Sizing

The `max_connections` parameter controls the connection pool size:

```json
{
  "postgres": {
    "max_connections": 20
  }
}
```

**Guidelines:**

- Start with 10 connections for low traffic
- Increase to 20-50 for medium traffic
- Use 50-100 for high traffic scenarios
- Monitor PostgreSQL connections: `SELECT count(*) FROM pg_stat_activity WHERE datname = 'radius';`
- Each pooled connection is one TLS session with a full handshake (no resumption); pool reuse keeps the handshake off the authentication path

### Query Optimization

**Use indexes** on frequently queried columns:

```sql
CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_enabled ON users(enabled);
CREATE INDEX idx_user_attributes_username ON user_attributes(username);
```

**Analyze query performance:**

```sql
EXPLAIN ANALYZE
SELECT username, password_hash
FROM users
WHERE username = 'testuser' AND enabled = true;
```

### Timeouts

`postgres.timeout` bounds the wait for a pooled connection; `connection.connect_timeout_secs` bounds each stage of opening a new one (TCP connect, `SSLRequest`, TLS handshake). Raise them for slow networks or high latency:

```json
{
  "postgres": {
    "connection": { "connect_timeout_secs": 20 },
    "timeout": 30
  }
}
```

---

## Security Best Practices

### 1. Use Strong Passwords

```bash
# Generate secure database password
openssl rand -base64 32
```

### 2. Limit Database Permissions

```sql
-- Revoke unnecessary permissions
REVOKE ALL ON DATABASE radius FROM radius;

-- Grant only required permissions
GRANT CONNECT ON DATABASE radius TO radius;
GRANT SELECT, INSERT ON users TO radius;
GRANT SELECT ON user_attributes TO radius;
GRANT INSERT ON auth_attempts TO radius;
```

Use a separate role for the accounting store, with only the privileges `grants.sql` gives it. The server refuses a role that could change or erase accounting records; see [Roles and Privileges](#roles-and-privileges).

### 3. Keep TLS On

TLS is the default and cannot be weakened: there is no `sslmode`. Set `ca_path` to the CA that issues the database certificate only, use `scram-sha-256` with `hostnossl all all all reject` on the server, and never set `allow_cleartext` outside a lab. See [Transport Security](#transport-security).

### 4. Use Environment Variables for Secrets

`${NAME}` in `postgres.connection.password` and `accounting_database.connection.password` is replaced with the environment variable `NAME` when the configuration loads:

```json
{
  "postgres": {
    "connection": {
      "password": "${DB_PASSWORD}"
    }
  }
}
```

```bash
export DB_PASSWORD="your_secure_password"
```

Rules (the same for `secret` and `clients[].secret`):

- Only `${NAME}` with `NAME` matching `[A-Za-z_][A-Za-z0-9_]*` is a reference. Any other `${…}`, and `$NAME` without braces, is kept literally.
- Expansion is a single pass: the value of a variable is never expanded again, so a password supplied through the environment may contain any text, including `${…}`.
- In these fields `${NAME}` is **always** an environment reference; there is no escape syntax. A password that literally contains text of the form `${NAME}` must be supplied through an environment variable (`"password": "${DB_PASSWORD}"`), not written into the file.
- An unset variable fails the load with `Environment variable not found: NAME`; the error names the variable only.

### 5. Regular Password Rotation

```sql
-- Update database password (stored as SCRAM-SHA-256 with password_encryption = 'scram-sha-256')
ALTER USER radius WITH PASSWORD 'new_secure_password';
```

### 6. Audit Logging

Enable authentication attempt logging:

```sql
-- Query to review auth attempts
SELECT
    username,
    source_ip,
    success,
    timestamp
FROM auth_attempts
WHERE timestamp > NOW() - INTERVAL '24 hours'
ORDER BY timestamp DESC;
```

With `log_connections = on` the server also records, per session, the role and the TLS protocol and cipher.

### 7. Network Security

- Use firewall rules to restrict database access to the RADIUS servers
- Keep `pg_hba.conf` limited to the RADIUS servers' addresses and the two server roles (plus the retention role, if it logs in over the network)

---

## Troubleshooting

### Configuration Errors

| Error | Cause |
|-------|-------|
| `postgres.url is no longer supported …` / `accounting_database_url is no longer supported …` | Old URL form; see [Migrating from the URL Form](#migrating-from-the-url-form). |
| `accounting_retention_days is no longer supported …` | Remove the key; retention runs in PostgreSQL. See [Retention](#retention). |
| `accounting schema not ready: …` | The migrations were not applied, or the tables were created by an older server. See [Installing the Accounting Schema](#installing-the-accounting-schema), [Upgrading from schema version 2](#upgrading-from-schema-version-2) and [Upgrading from a single role](#upgrading-from-a-single-role). |
| `… carries an object the migrations did not create: …` | See [Startup Check](#startup-check), step 2. Review the object, then drop it. |
| `the accounting_database role lacks …` | Run `grants.sql` again. |
| `the accounting_database role is not append-only: …` | The role has too many privileges. After an upgrade, the old schema is not dropped yet. See [Startup Check](#startup-check). |
| `… ca_path is required (the CA bundle that issued the PostgreSQL server certificate) …` | TLS without `ca_path`. |
| `… ca_path and allow_cleartext are mutually exclusive` | Both set; choose one. |
| `… TLS to PostgreSQL requires the tls feature on a Unix platform …` (the feature name is quoted in the real message) | Build without the `tls` feature, or a non-Unix build. |
| `… not a valid TLS server name …` | `host` is not a DNS name or IP address (for example a bracketed IPv6 literal or `host:port`). |
| `socket_dir …: writable by group or others without the sticky bit …` | See [Bridge Socket Directory and Kubernetes](#bridge-socket-directory-and-kubernetes). |
| `socket_dir …: path too long for a Unix socket …` | Use a shorter `socket_dir`. |
| `Environment variable not found: NAME` | `${NAME}` in a password, and `NAME` is not set. |

### TLS Errors

Errors are reported as `PostgreSQL TLS error: …`:

| Message | Cause |
|---------|-------|
| `TLS handshake failed: invalid peer certificate: UnknownIssuer` | The server certificate is not issued by a CA in `ca_path`. |
| `TLS handshake failed: … certificate not valid for name …` | `host` does not match a subjectAltName. Connecting by IP address needs an `IP:` SAN. |
| `TLS handshake failed: received fatal alert: HandshakeFailure` | The server cannot negotiate TLS 1.3 with ML-KEM-1024 and AES-256-GCM-SHA384: check the version (PostgreSQL ≥ 18, OpenSSL ≥ 3.5), `ssl_groups`, `ssl_min_protocol_version` and `ssl_tls13_ciphers`. |
| `server refused TLS (SSLRequest answered 'N')` | `ssl = off` on the server. |
| `server requested cleartext password authentication (code 3) …` / `server requested MD5 password authentication (code 5) …` | pg_hba uses `password` for this role, or `md5` while the role has an MD5 verifier; use `scram-sha-256` and set the password again under `password_encryption = 'scram-sha-256'`. |
| `timed out during TCP connect` / `SSLRequest` / `TLS handshake` | Network path or server load; see `connect_timeout_secs`. |

On the server side, a refused handshake shows up as `could not accept SSL connection: …` (`tlsv1 alert unknown ca`, `ssl/tls alert bad certificate`, `no suitable key share`).

### Connection Issues

**Error: "Connection refused"**

Check PostgreSQL is running and listening on the configured `port`:

```bash
sudo systemctl status postgresql
sudo ss -tlnp | grep 5432
```

**Error: "Authentication failed"**

Verify credentials over TLS:

```bash
psql "host=db.example.mil dbname=radius user=radius sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem"
```

Check `pg_hba.conf` has a `hostssl` line for the role with `scram-sha-256`:

```text
hostssl    radius    radius    10.0.0.0/8    scram-sha-256
```

Reload PostgreSQL:

```bash
sudo systemctl reload postgresql
```

### Query Issues

**Error: "User not found"**

Verify user exists:

```sql
SELECT * FROM users WHERE username = 'testuser';
```

**Error: "Query error"**

Test query manually:

```sql
SELECT username, password_hash
FROM users
WHERE username = 'testuser' AND enabled = true;
```

Enable verbose logging:

```json
{
  "log_level": "debug"
}
```

At `debug` the bridge logs each established session with its negotiated version, suite and group.

### Performance Issues

**Slow authentication:**

1. Check database performance:

```sql
SELECT * FROM pg_stat_statements
ORDER BY total_time DESC
LIMIT 10;
```

2. Verify indexes exist:

```sql
SELECT * FROM pg_indexes WHERE tablename = 'users';
```

3. Increase connection pool:

```json
{
  "postgres": {
    "max_connections": 50
  }
}
```

### Password Verification Issues

A correct password gets Access-Reject when the stored verifier is refused by policy. The server log names the rule, for example `stored verifier has fewer than 210000 PBKDF2 iterations`, `salt shorter than 16 octets` or an unsupported PHC id. Check the stored value:

```sql
SELECT username, split_part(password_hash, '$', 2) AS id, split_part(password_hash, '$', 3) AS params
FROM users WHERE username = 'testuser';
-- expected: id = pbkdf2-sha512, params = i=210000,l=64
```

bcrypt (`$2b$…`), argon2 and other PBKDF2 variants must be re-provisioned with [the verifier script](#password-hashing). The configuration itself must have `"password_hash": "pbkdf2"`; any other value fails the load.

---

## Example Configurations

### Minimal Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "secret": "${RADIUS_SECRET}",
  "auth_backend": "postgres",

  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "database": "radius",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    },
    "password_hash": "pbkdf2"
  }
}
```

### Production Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "secret": "${RADIUS_SECRET}",
  "auth_backend": "postgres",
  "strict_rfc_compliance": true,

  "log_level": "info",
  "audit_log_path": "/var/log/radius/audit.log",

  "clients": [
    {
      "name": "Access Points",
      "address": "192.168.10.0/24",
      "secret": "${AP_SECRET}",
      "enabled": true
    }
  ],

  "postgres": {
    "connection": {
      "host": "db.internal.example.mil",
      "port": 5432,
      "database": "radius",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem",
      "connect_timeout_secs": 10,
      "socket_dir": "/run/usg-radius/pg"
    },
    "max_connections": 50,
    "timeout": 15,
    "query": "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true",
    "password_hash": "pbkdf2",
    "attributes_query": "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
  },

  "request_cache_ttl": 300,
  "request_cache_max_entries": 50000,

  "rate_limit_per_client_rps": 500,
  "rate_limit_per_client_burst": 1000,
  "rate_limit_global_rps": 5000,
  "rate_limit_global_burst": 10000
}
```

---

## Migration from File-Based Users

If migrating from file-based user configuration:

### 1. Export existing users

```bash
# Extract users from config.json
jq -r '.users[] | "\(.username),\(.password)"' config.json > users.csv
```

### 2. Hash passwords

```python
import base64, csv, hashlib, os

def b64(data):
    return base64.b64encode(data).decode("ascii").rstrip("=")

with open('users.csv', newline='') as f:
    for username, password in csv.reader(f):
        salt = os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, 210000, 64)
        verifier = "$pbkdf2-sha512$i=210000,l=64$%s$%s" % (b64(salt), b64(key))
        print("%s\t%s" % (username, verifier))
```

Delete `users.csv` once the import is done: it holds the cleartext passwords.

### 3. Import into PostgreSQL

```bash
python3 hash_passwords.py | psql "host=db.example.mil dbname=radius user=radius sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem" \
    -c "\copy users (username, password_hash) FROM pstdin"
```

### 4. Update configuration

Remove the `users` list, add the `postgres` block and set `"auth_backend": "postgres"`. A `users` list beside `auth_backend = "postgres"` is refused at load.

---

## Support

- **Documentation**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius
- **Issues**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues
- **Schema Reference**: `examples/postgres-schema.sql`
- **Example Config**: `examples/configs/postgres.json`
- **Compliance status and residual gaps**: [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md) (Authentication Backends, "PostgreSQL transport and credential handling" and "PostgreSQL limitations")
