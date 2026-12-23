# Backend Integration Guide

USG RADIUS supports multiple authentication backends, allowing you to choose the best option for your infrastructure.

## Selecting the Backend (`auth_backend`)

The top-level key `auth_backend` selects **exactly one** credential backend *(unreleased)*:

| `auth_backend` | Block | Serves |
|----------------|-------|--------|
| `"users"` (default) | `users` list | PAP, CHAP, EAP-TLS, EAP-TEAP Basic-Password-Auth |
| `"ldap"` | `ldap` | PAP only. CHAP gets Access-Reject; any `eap` block is refused at load |
| `"postgres"` | `postgres` | PAP only. CHAP gets Access-Reject; any `eap` block is refused at load |

Rules, all enforced when the configuration loads (`usg-radius --validate` and at startup); each refusal names the key to change, never a value:

- **No chaining, fail closed.** Exactly one backend answers. A backend error (directory or database unreachable, query error, refused verifier) is an Access-Reject and never falls through to `users` or another backend.
- **Explicit selection.** An `ldap` or `postgres` block requires the matching `auth_backend`; a block that is present but not selected is refused, so a file that carried an ignored block before this change no longer loads silently. A non-empty `users` list beside `ldap` or `postgres` is refused.
- **EAP with LDAP is refused.** With an `eap` block the server answers every Access-Request with an EAP conversation and never consults LDAP, and EAP-TLS does not query the directory, so LDAP authorization would be silently absent. "LDAP authorization for EAP-TLS identities" on the [ROADMAP](../development/ROADMAP.md) would lift this refusal.
- **EAP-TEAP is refused with LDAP and PostgreSQL.** Basic-Password-Auth checks a stored cleartext password, which a bind-only directory or a table of PBKDF2 verifiers cannot supply. A verify-based Basic-Password-Auth is on the ROADMAP.
- **EAP with PostgreSQL is refused.** EAP-TLS access is decided by the client certificate, so a user disabled or deleted in PostgreSQL would still be accepted. "Check EAP-TLS certificate identities against the PostgreSQL users table" on the ROADMAP would lift this refusal. EAP-TLS and EAP-TEAP therefore need `auth_backend = "users"`.
- **Connect or fail.** The server connects to the directory (TLS handshake and service Bind) or the database at startup and exits 1 if it cannot; Kubernetes retries with backoff.


## Accounting Store (`accounting_backend`)

Accounting is selected separately from authentication *(unreleased)*. `accounting_backend` picks exactly one store; the server answers an Accounting-Request only after the store has durably recorded it (RFC 2866 §2), and sends **no** Accounting-Response when it could not, so the NAS retransmits.

| `accounting_backend` | Needs | Durability | Use |
|----------------------|-------|------------|-----|
| `"memory"` (default) | nothing | none: answered without storage, lost on restart | development; the live view `GET /api/v1/sessions` only |
| `"file"` | `accounting_log_path` (absolute; parent directory must exist) | one JSON Lines record per event, `sync_data` before the answer; per pod | one replica, or with the file shipped off the pod |
| `"postgres"` | `accounting_database` block | one transaction per event with `synchronous_commit = on`; shared by all replicas | several replicas, append-only records, retention in the database, reporting |

- A key of a store that is not selected is refused at load (`accounting_log_path` without `file`, `accounting_database` without `postgres`), as for `auth_backend`.
- With `postgres` the server creates no tables. Install the schema and roles first, and use a role that can add records but not erase them; the server refuses to start with any other unless `accounting_database.allow_privileged_role` is set. See [PostgreSQL Integration](POSTGRES_INTEGRATION.md#roles-and-privileges).
- Retention for `postgres` runs in the database; `accounting_retention_days` is no longer accepted with any backend. Rotate a file with an external tool such as `logrotate` with `copytruncate`.
- Connect or fail: an unusable file or database stops the start with `Accounting backend could not be started: …`.
- The file is created mode 0600 and refused if it is a symlink, a hard link, not a regular file, readable or writable by group or others, the audit log under another name, or in a directory writable by group or others without the sticky bit. String fields are escaped so a User-Name cannot add a line.
- Accounting is at-least-once: a record whose write or commit reached storage but reported an error is written again when the NAS retransmits.
- Prefer RadSec: over RadSec a record that could not be stored also closes the connection, so the NAS resends it on a new connection.

Details: [Server Configuration](../configuration/server.md#accounting_backend), [PostgreSQL Integration: Accounting Store](POSTGRES_INTEGRATION.md#accounting-store) and RFC 2866 in [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md).


## Available Backends

1. **[File-Based](#file-based-authentication)** - Simple JSON configuration
2. **[LDAP/Active Directory](#ldap-active-directory)** - Enterprise directory services
3. **[PostgreSQL](#postgresql)** - Database-backed authentication

---

## Quick Comparison

| Feature | File-Based | LDAP/AD | PostgreSQL |
|---------|------------|---------|------------|
| **Ease of Setup** | ⭐⭐⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐ |
| **Scalability** | ⭐⭐ | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| **Central Management** | ❌ | ✅ | ✅ |
| **Dynamic Updates** | ❌ | ✅ | ✅ |
| **Group Support** | ❌ | ✅ | ✅ (custom) |
| **SSO Integration** | ❌ | ✅ | ❌ |
| **Custom Attributes** | ⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| **Best For** | Testing, small deployments | Enterprise, AD environments | Custom schemas, large scale |

---

## File-Based Authentication

### Overview

Store user credentials directly in the configuration file. Best for:

- Development and testing
- Small deployments (< 50 users)
- Static user lists

### Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "secret": "testing123",

  "users": [
    {
      "username": "alice",
      "password": "password123"
    },
    {
      "username": "bob",
      "password": "secret456"
    }
  ]
}
```

### Limitations

- Requires server restart to add/remove users
- Passwords stored in config file (use environment variables)
- Not suitable for large user bases
- No centralized management

### Use Cases

✅ Development environments
✅ POC/testing
✅ Small offices (< 50 users)
✅ Static service accounts

❌ Enterprise deployments
❌ Dynamic user provisioning
❌ Environments requiring audit trails

---

## LDAP / Active Directory

### Overview

Authenticate against LDAP or Active Directory servers. Best for:

- Enterprise environments
- Centralized user management
- Single Sign-On (SSO) integration
- Existing AD infrastructure

### Configuration

**OpenLDAP:**

```json
{
  "auth_backend": "ldap",
  "ldap": {
    "url": "ldaps://ldap.example.com:636",
    "base_dn": "dc=example,dc=com",
    "bind_dn": "cn=radius-service,ou=service-accounts,dc=example,dc=com",
    "bind_password": "${LDAP_BIND_PASSWORD}",
    "search_filter": "(uid={username})",
    "attributes": ["dn", "cn", "uid", "memberOf"],
    "timeout": 10,
    "ca_path": "/etc/radius/ldap-ca.pem",
    "verify_tls": true
  }
}
```

**Active Directory:**

```json
{
  "auth_backend": "ldap",
  "ldap": {
    "url": "ldaps://dc1.corp.example.com:636",
    "base_dn": "dc=corp,dc=example,dc=com",
    "bind_dn": "CN=RADIUS Service,OU=Service Accounts,DC=corp,DC=example,DC=com",
    "bind_password": "${LDAP_BIND_PASSWORD}",
    "search_filter": "(sAMAccountName={username})",
    "attributes": ["dn", "cn", "sAMAccountName", "memberOf"],
    "timeout": 15,
    "ca_path": "/etc/radius/ldap-ca.pem",
    "verify_tls": true
  }
}
```

`${LDAP_BIND_PASSWORD}` is expanded from the environment when the configuration loads *(unreleased)*; supply it from a Kubernetes Secret. See [LDAP Integration](LDAP_INTEGRATION.md). Active Directory over LDAPS needs a CNSA 2.0 (TLS 1.3, ML-KEM-1024) TLS-terminating proxy in front of the domain controllers; see the directory server requirements there.

### Features

✅ Central user management
✅ Dynamic user updates
✅ Group membership support
✅ Password policy enforcement
✅ Integration with AD/LDAP infrastructure
✅ Secure LDAPS support

⚠️ PAP only: CHAP gets Access-Reject, and EAP (EAP-TLS or EAP-TEAP) cannot be combined with `auth_backend = "ldap"`

### Use Cases

✅ Enterprise deployments
✅ Organizations with existing AD
✅ Environments requiring SSO
✅ Large user bases (1000+ users)

❌ No LDAP infrastructure
❌ Require custom user attributes
❌ Need offline authentication

### Documentation

See [LDAP_INTEGRATION.md](LDAP_INTEGRATION.md) for detailed configuration and troubleshooting.

---

## PostgreSQL

### Overview

Store user credentials in a PostgreSQL database. Best for:

- Custom user schemas
- Complex attribute requirements
- Integration with existing databases
- Large-scale deployments

### Configuration

```json
{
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
    "password_hash": "pbkdf2",
    "attributes_query": "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
  }
}
```

Stored passwords must be PBKDF2-HMAC-SHA-512 PHC verifiers (`$pbkdf2-sha512$i=210000,l=64$…`); bcrypt, argon2 and plain text are refused. Attribute rows are encoded by data type from an allow-list, and a bad row is an Access-Reject. Every connection uses TLS 1.3 with `TLS_AES_256_GCM_SHA384` and ML-KEM-1024, verified against `ca_path` only with a host-name check, so the database server must be PostgreSQL 18 or later built with OpenSSL 3.5 or later, with SCRAM-SHA-256 passwords; MD5 and cleartext password authentication are refused. The URL form (`url`) is no longer accepted, and cleartext needs an explicit `allow_cleartext: true`. `${DB_PASSWORD}` is expanded from the environment. See [POSTGRES_INTEGRATION.md](POSTGRES_INTEGRATION.md) for the server requirements, migration from the URL form and Kubernetes guidance.

### Features

✅ Flexible schema design
✅ Custom SQL queries
✅ Dynamic user provisioning
✅ Per-user RADIUS attributes
✅ Connection pooling
✅ PBKDF2-HMAC-SHA-512 stored passwords (210000 iterations)
⚠️ PAP only (CHAP gets Access-Reject, any `eap` block refused)
✅ Audit logging support
✅ TLS 1.3 / ML-KEM-1024 transport, CA-only trust, fail closed (unreleased)

### Use Cases

✅ Custom user schemas
✅ Integration with existing databases
✅ Require flexible attributes
✅ Large deployments needing scalability
✅ Multi-tenant environments

❌ Simple deployments
❌ No database infrastructure
❌ Require LDAP integration

### Documentation

See [POSTGRES_INTEGRATION.md](POSTGRES_INTEGRATION.md) for detailed setup, schema design, and optimization.

---

## Choosing a Backend

### Decision Tree

```
Do you have < 50 static users?
├─ Yes → File-Based
└─ No → Continue

Do you use Active Directory or LDAP?
├─ Yes → LDAP/AD
└─ No → Continue

Do you need custom schemas or attributes?
├─ Yes → PostgreSQL
└─ No → PostgreSQL or LDAP/AD
```

### By Environment Type

**Development/Testing:**

- **Recommended**: File-Based
- **Alternative**: PostgreSQL (for testing DB integration)

**Small Business (< 100 users):**

- **Recommended**: File-Based or LDAP (if already using AD)
- **Alternative**: PostgreSQL

**Enterprise (100-1000 users):**

- **Recommended**: LDAP/Active Directory
- **Alternative**: PostgreSQL

**Large Scale (1000+ users):**

- **Recommended**: LDAP/AD or PostgreSQL
- **Alternative**: Hybrid (LDAP + PostgreSQL)

**SaaS/Multi-Tenant:**

- **Recommended**: PostgreSQL
- **Alternative**: Multiple LDAP instances

---

## Combining Multiple Backends

USG RADIUS supports one backend per server (`auth_backend`); a second backend block is refused at load. To use multiple backends:

### Option 1: Multiple Server Instances

Run separate USG RADIUS instances for different backends:

```bash
# LDAP instance for corporate users (its own Deployment and VIP)
usg-radius /etc/radius/ldap-config.json

# PostgreSQL instance for contractors (another Deployment and VIP)
usg-radius /etc/radius/postgres-config.json
```

### Option 2: Proxy/Load Balancer

Use a RADIUS proxy to route requests to different backends based on criteria.

### Future: Native Multi-Backend Support

Chaining (for example break-glass local users in front of a directory, falling through only on "user not found", never on a backend error) is on the [ROADMAP](../development/ROADMAP.md).

---

## Migration Guides

### File-Based → LDAP

1. Ensure users exist in LDAP with same usernames
2. Test LDAP authentication with a few users
3. Add the `ldap` block and set `"auth_backend": "ldap"`
4. Remove the `users` list (it is refused beside `ldap`) and any `eap` block
5. Restart server

### File-Based → PostgreSQL

1. Set up PostgreSQL database (see [POSTGRES_INTEGRATION.md](POSTGRES_INTEGRATION.md))
2. Hash existing passwords as PBKDF2-HMAC-SHA-512 PHC verifiers at 210000 iterations (see [Password Hashing](POSTGRES_INTEGRATION.md#password-hashing))
3. Import users into database
4. Add the `postgres` block with `"password_hash": "pbkdf2"` and set `"auth_backend": "postgres"`
5. Remove `users` section from config
6. Test authentication
7. Restart server

### LDAP → PostgreSQL

Consider if you need to migrate or can keep LDAP. If migrating:

1. Export users from LDAP
2. Set up PostgreSQL database
3. Import users with new password hashes
4. Update configuration
5. Test thoroughly before switching

---

## Performance Considerations

### File-Based

- **Pros**: No external dependencies, instant lookups
- **Cons**: Config reloads required, limited scalability
- **Best for**: < 100 users

### LDAP/AD

- **Pros**: Centralized, efficient for large user bases
- **Cons**: Network latency, LDAP server dependency
- **Considerations**:
  - Connection pooling helps performance
  - Timeout tuning important
  - LDAPS encryption overhead
- **Best for**: 100-10,000+ users

### PostgreSQL

- **Pros**: Scalable, connection pooling, query optimization
- **Cons**: Database dependency, query complexity
- **Considerations**:
  - Index username columns
  - Tune connection pool size
  - Monitor query performance
  - Use read replicas for high load
- **Best for**: 1,000-1,000,000+ users

---

## Security Comparison

| Security Feature | File-Based | LDAP/AD | PostgreSQL |
|-----------------|------------|---------|------------|
| **Password Hashing** | ❌ Plain | ✅ LDAP | ✅ PBKDF2-HMAC-SHA-512 |
| **Encrypted Transport** | N/A | ✅ LDAPS / StartTLS (TLS 1.3, ML-KEM-1024) | ✅ TLS 1.3, ML-KEM-1024 (PostgreSQL ≥ 18) |
| **Account Lockout** | ❌ | ✅ | ✅ (custom) |
| **Password Expiry** | ❌ | ✅ | ✅ (custom) |
| **2FA Support** | ❌ | ✅ (via AD) | ⚠️ (external) |
| **Audit Logging** | ⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |

---

## Example Configurations

### One Backend per Server

```json
{
  "auth_backend": "ldap",
  "ldap": { "_comment": "see LDAP Integration" }
}
```

Fallback chains between backends are not supported; see [Combining Multiple Backends](#combining-multiple-backends).

---

## Troubleshooting

### General Issues

**Problem**: Authentication fails with all backends
**Solution**:

- Check RADIUS secret matches
- Verify client IP is authorized
- Enable debug logging: `"log_level": "debug"`

### File-Based Issues

**Problem**: User not found
**Solution**: Check username spelling in config

**Problem**: Password incorrect
**Solution**: Passwords are case-sensitive, check for typos

### LDAP Issues

See [LDAP_INTEGRATION.md](LDAP_INTEGRATION.md#troubleshooting)

### PostgreSQL Issues

See [POSTGRES_INTEGRATION.md](POSTGRES_INTEGRATION.md#troubleshooting)

---

## Support & Documentation

- **Main Documentation**: [README.md](../../../README.md)
- **LDAP Guide**: [LDAP_INTEGRATION.md](LDAP_INTEGRATION.md)
- **PostgreSQL Guide**: [POSTGRES_INTEGRATION.md](POSTGRES_INTEGRATION.md)
- **Configuration Examples**: [examples/configs/](../../../examples/configs/)
- **Issue Tracker**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues

---

## Future Backend Support

Planned backends for future releases:

- **MySQL/MariaDB**: Similar to PostgreSQL
- **Redis**: High-performance caching backend
- **REST API**: Authenticate via HTTP API
- **Multi-Backend**: Chain backends with an explicit "not found" fallthrough (never on errors)
- **Custom Plugins**: Write custom authentication handlers

Vote on or request backends: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues
