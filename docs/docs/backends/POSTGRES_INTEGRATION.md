# PostgreSQL Integration Guide

This guide covers integrating USG RADIUS with PostgreSQL for database-backed user authentication and accounting.

## Table of Contents

- [Overview](#overview)
- [Availability](#availability)
- [Quick Start](#quick-start)
- [Database Setup](#database-setup)
- [Configuration](#configuration)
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
- **Multiple Hash Algorithms**: Support for bcrypt and plain text (not recommended for production)
- **Encrypted transport**: Every connection uses TLS 1.3 with ML-KEM-1024 key exchange and `TLS_AES_256_GCM_SHA384`, verified against a CA you configure *(unreleased)*

---

## Availability

The `postgres` and `accounting_database` blocks are validated when the configuration loads, but the `usg-radius` binary does not yet build a PostgreSQL authentication or accounting handler from them. PostgreSQL is available to applications that embed the `radius_server` library:

- `PostgresAuthHandler::new(config)` for authentication;
- `PostgresAccountingHandler::connect(&AccountingDatabaseConfig)` for accounting.

Both constructors validate the configuration, open one connection at once (so a wrong CA, host name, server TLS setting or password fails construction), and must run inside a Tokio runtime.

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
    "password_hash": "bcrypt"
  }
}
```

`host` must be the name (or IP address) in the database server certificate's subjectAltName, and `ca_path` the PEM bundle of the CA that issued that certificate.

### 3. Add a Test User

```bash
# Generate bcrypt hash (using Python)
python3 -c "import bcrypt; print(bcrypt.hashpw(b'password123', bcrypt.gensalt()).decode())"

# Insert user
psql "host=db.example.mil dbname=radius user=radius sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem" <<EOF
INSERT INTO users (username, password_hash, enabled) VALUES
    ('testuser', '\$2b\$12\$YOUR_BCRYPT_HASH_HERE', true);
EOF
```

### 4. Build the Handler

Construct `PostgresAuthHandler` from the `postgres` block in your application (see [Availability](#availability)). The configuration loader expands `${DB_PASSWORD}` from the environment.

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
    "password_hash": "bcrypt"
  }
}
```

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
| `password_hash` | string | "bcrypt" | Password hashing algorithm |
| `attributes_query` | string | null | Optional query for RADIUS attributes |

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

The `accounting_database_url` key is no longer accepted. The binary validates `accounting_database` but does not read it (accounting stays in memory); embedders pass it to `PostgresAccountingHandler::connect`.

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
- Return columns: `attribute_type` (integer), `attribute_value` (string)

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

`deploy/base/radius-deployment.yaml` does not need this yet, because the binary does not build a PostgreSQL handler.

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

### Bcrypt (Recommended)

Bcrypt is the recommended algorithm for production use.

**Generate hash (Python):**

```python
import bcrypt
password = b'your_password'
hash = bcrypt.hashpw(password, bcrypt.gensalt())
print(hash.decode())
```

**Generate hash (Node.js):**

```javascript
const bcrypt = require('bcrypt');
bcrypt.hash('your_password', 10, function(err, hash) {
    console.log(hash);
});
```

**Configuration:**

```json
{
  "postgres": {
    "password_hash": "bcrypt"
  }
}
```

### Plain Text (NOT Recommended)

Plain text passwords are **not recommended** for production.

**Configuration:**

```json
{
  "postgres": {
    "password_hash": "plain"
  }
}
```

**Note**: Using plain text passwords will generate warnings in logs.

---

## RADIUS Attributes

### Common RADIUS Attributes

| Type | Attribute | Description |
|------|-----------|-------------|
| 1 | User-Name | Username |
| 6 | Service-Type | Service type (1=Login, 2=Framed, etc.) |
| 7 | Framed-Protocol | Framed protocol (1=PPP, etc.) |
| 8 | Framed-IP-Address | IP address to assign |
| 11 | Filter-Id | Filter to apply |
| 25 | Class | User class |
| 27 | Session-Timeout | Session timeout in seconds |
| 28 | Idle-Timeout | Idle timeout in seconds |

### Adding Attributes to Users

```sql
INSERT INTO user_attributes (username, attribute_type, attribute_value) VALUES
    ('john', 6, '2'),        -- Service-Type: Framed
    ('john', 27, '3600'),    -- Session-Timeout: 1 hour
    ('john', 8, '10.1.1.100'); -- Framed-IP-Address
```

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

The live-database tests are ignored by default. They read `PGTEST_HOST`, `PGTEST_PORT`, `PGTEST_USER`, `PGTEST_PASSWORD`, `PGTEST_DB` and, for TLS, `PGTEST_CA` (without `PGTEST_CA` they use the `allow_cleartext` lab path):

```bash
PGTEST_HOST=db.example.mil PGTEST_USER=radius PGTEST_DB=radius_test \
PGTEST_PASSWORD=... PGTEST_CA=/etc/radius/pg-ca.pem \
    cargo test --test postgres_tests -- --ignored
```

### Interop Test Against PostgreSQL 18

`INTEROP_SUITE=pg tests/interop/run.sh` starts PostgreSQL 18 with the required TLS settings and a second server with classical groups only, and checks TLS 1.3 / `TLS_AES_256_GCM_SHA384` / ML-KEM-1024 from both ends, SCRAM-SHA-256 login through `PostgresAuthHandler`, the accounting `migrate()`, and that a wrong CA, a host-name mismatch, a classical server and `md5` / `password` pg_hba methods are all refused. See scenario 18 in [INTEROP_TESTING.md](../development/INTEROP_TESTING.md).

### Manual Testing

Test authentication with `radtest` once your application has built the handler:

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

Use a separate role for the accounting store (`radius_acct` in the examples).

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
- Keep `pg_hba.conf` limited to the RADIUS servers' addresses and the two roles

---

## Troubleshooting

### Configuration Errors

| Error | Cause |
|-------|-------|
| `postgres.url is no longer supported …` / `accounting_database_url is no longer supported …` | Old URL form; see [Migrating from the URL Form](#migrating-from-the-url-form). |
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

**Bcrypt error:**

Verify bcrypt hash format:

```python
import bcrypt
# Should start with $2a$, $2b$, or $2y$
hash = '$2b$12$...'
```

**Plain text not working:**

Verify password_hash setting:

```json
{
  "postgres": {
    "password_hash": "plain"
  }
}
```

---

## Example Configurations

### Minimal Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "secret": "${RADIUS_SECRET}",

  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "database": "radius",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    }
  }
}
```

### Production Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "secret": "${RADIUS_SECRET}",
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
    "password_hash": "bcrypt",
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
import csv
import bcrypt

with open('users.csv', 'r') as f:
    reader = csv.reader(f)
    for username, password in reader:
        hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        print(f"INSERT INTO users (username, password_hash, enabled) VALUES ('{username}', '{hash}', true);")
```

### 3. Import into PostgreSQL

```bash
python3 hash_passwords.py | psql "host=db.example.mil dbname=radius user=radius sslmode=verify-full sslrootcert=/etc/radius/pg-ca.pem"
```

### 4. Update configuration

Remove `users` section and add `postgres` configuration.

---

## Support

- **Documentation**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius
- **Issues**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues
- **Schema Reference**: `examples/postgres-schema.sql`
- **Example Config**: `examples/configs/postgres.json`
- **Compliance status and residual gaps**: [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md) (Authentication Backends, "PostgreSQL transport and credential handling" and "PostgreSQL limitations")
