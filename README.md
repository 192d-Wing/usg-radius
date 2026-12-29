# USG RADIUS Server

A RADIUS (Remote Authentication Dial-In User Service) server implementation in Rust, based on RFC 2865 and related standards. [RFC Compliance](docs/docs/protocol/RFC-COMPLIANCE.md) lists where it departs from them.

## Features

### Core Protocol

- **RFC 2865**: RADIUS authentication with PAP, CHAP and EAP
- **RFC 2866 Accounting**: Accounting-Request and Accounting-Response with session tracking
- **Authentication**: Support for Access-Request, Access-Accept, Access-Reject, and Access-Challenge
- **Accounting**: Accounting-Request and Accounting-Response on a dedicated 1813/udp socket (`accounting_port`, RFC 2866 §2) with full session lifecycle; `accounting_backend` records it in memory, in a JSON Lines file or in PostgreSQL, and the Accounting-Response is sent only after the durable write *(v0.14.0)*
- **EAP Support**: EAP-TLS (RFC 5216) and EAP-TEAP (RFC 9930, which obsoletes RFC 7170) over EAP-Message (Type 79) for 802.1X, with fragmentation, MSK/EMSK derivation and Access-Challenge multi-round flows
- **CHAP and PAP**: CHAP-Password (RFC 2865 §5.3) and User-Password authentication. A server with an `eap` block refuses PAP *(unreleased)*; CHAP still works there
- **Authentication Backends**: `auth_backend` selects one credential store: the in-memory `users` list, an LDAP directory (RFC 4511 / 4513 / 4515, `ldaps://` or StartTLS on TLS 1.3 with ML-KEM-1024) or PostgreSQL 18+ (PBKDF2-HMAC-SHA-512 verifiers, TLS 1.3 with ML-KEM-1024). LDAP and PostgreSQL serve PAP only; CHAP gets Access-Reject and EAP is refused with either (EAP needs `users`). No chaining, fail closed, connect-or-fail at startup
- **RadSec Transport**: RADIUS over mutually authenticated TLS 1.3 (RFC 6614) with ML-KEM-1024 key exchange; the default transport for config files, with `udp-insecure` as an explicit fallback. The proxy also reaches home servers over RadSec (`transport: "radsec"` per home server: one persistent connection, fixed `"radsec"` hop secret, Status-Server watchdog per RFC 6613, no UDP fallback of the link; in a pool that also has UDP home servers a login can go to one of those)
- **CoA / Disconnect**: Server-originated Change-of-Authorization and Disconnect (RFC 5176) over RadSec, triggered from the management API
- **Status Server**: RFC 5997 Status-Server with Message-Authenticator verification; Access-Accept on the authentication port, Accounting-Response on the accounting port; the proxy answers probes itself and probes its home servers the same way
- **Password Encryption**: MD5-based User-Password encryption per RFC 2865 Section 5.2
- **Packet Authentication**: Request/Response Authenticator validation
- **Strict Validation**: RFC 2865 attribute validation with strict/lenient modes

### Accounting Features (v0.4.0; persistence in the binary v0.14.0)

- **Session Lifecycle Management**: Start, interim-update, and stop session tracking
- **Store selection**: `accounting_backend` = `memory` (default, not durable), `file` (JSON Lines, mode 0600, safe open and escaped fields, per pod) or `postgres`; unused accounting keys are refused at load
- **Durable before acknowledged**: Accounting-Response only after `sync_data` (file) or a committed transaction with `synchronous_commit = on` (PostgreSQL); no response on a failure, so the NAS retransmits (RFC 2866 §2); retransmissions answered from the request cache
- **PostgreSQL Backend**: Async accounting store with connection pooling, one transaction per event, versioned SQL migrations, retention inside the database, and an append-only role: the server refuses to start with a role that could change or erase accounting records (NIST SP 800-53 AU-9). Connects over TLS 1.3 with ML-KEM-1024 to PostgreSQL 18 or later, verified against a configured CA
- **Attributes**: session, user, addresses, times, terminate cause and the octet and packet counters with gigawords; other accounting attributes (Class, NAS-Port, Called-Station-Id and more) are not stored
- **Data Export** (library API, not reachable from the binary): CSV and JSON export functionality with automatic unit conversion
  - User usage aggregation (bandwidth and session statistics)
  - Detailed session export (active and completed)
  - JSON reports with summary statistics and top users
- **Query Operations** (library API): Session lookup, user history, active sessions, statistics
- **Trait-based Design**: Extensible AccountingHandler trait for custom backends

### Security Features

- **Client Authorization**: IP/CIDR-based client validation
- **Request Deduplication**: Replay attack prevention with caching
- **Rate Limiting**: Per-client and global token-bucket rate limiting on UDP and RadSec, bounded source tracking (fails closed), in-flight request caps (UDP) and connection caps with handshake, idle and write timeouts (RadSec)
- **Message-Authenticator**: HMAC-MD5 integrity protection (RFC 2869), required on EAP requests and on replies from UDP home servers, per UDP client also on requests without EAP *(v0.15.0, off by default)*, sent on every Access reply (RFC 3579, Blast-RADIUS mitigation)
- **Management API Auth**: Mutual TLS plus IAM-style attribute-based access policy for `/api/v1/*`
- **Audit Logging**: JSON audit trail for compliance and forensics (file or stdout)
- **Structured Logging**: Configurable log levels with tracing framework

### Configuration & Operations

- **JSON Configuration**: Schema-validated configuration with comprehensive options
- **Dual-Stack Networking**: Full IPv4 and IPv6 support for all network operations
- **Async/Await**: Built on Tokio for high-performance asynchronous I/O
- **Extensible**: Trait-based handlers for custom authentication and accounting logic
- **Production Ready**: DoS protection, security hardening, monitoring capabilities

## Supported RFCs

- **RFC 2865**: Remote Authentication Dial In User Service (RADIUS) - PAP, CHAP, Access-Challenge, strict attribute validation
- **RFC 2866**: RADIUS Accounting - Accounting-Request/Response on a dedicated socket; file or PostgreSQL persistence with the Accounting-Response only after the durable write *(v0.14.0)*; limitations (not every attribute is stored, NAS identity within one source address is not authenticated) in [RFC-COMPLIANCE.md](docs/docs/protocol/RFC-COMPLIANCE.md)
- **RFC 2548**: Microsoft Vendor-Specific Attributes - MS-MPPE-Send-Key / MS-MPPE-Recv-Key on EAP Access-Accepts (WPA-Enterprise key delivery); the proxy re-encrypts them, and MS-CHAP-MPPE-Keys *(unreleased)*
- **RFC 2868**: Tunnel Attributes - Tunnel-Password codec and proxy re-encryption
- **RFC 2869**: RADIUS Extensions - Message-Authenticator, Gigaword counters
- **RFC 3579**: RADIUS Support for EAP - EAP-Message, Message-Authenticator required on EAP requests
- **RFC 3748**: Extensible Authentication Protocol (EAP) - Core framework and state machine; EAP-MD5 is not offered
- **RFC 4511 / RFC 4513 / RFC 4515**: LDAP authentication backend - search, then simple Bind as the user over `ldaps://` or StartTLS (TLS 1.3, ML-KEM-1024, directory certificate checked against `ca_path`), User-Name escaped in the search filter; PAP only
- **RFC 5176**: Dynamic Authorization Extensions - Server-originated CoA/Disconnect over RadSec; no NAS of another vendor was tested
- **RFC 5216**: EAP-TLS - Certificate-based authentication with RFC 5705 key export; the client certificate's SubjectAltName (rfc822Name, UPN, dNSName), or its Subject CN when it has none, must identify the User-Name (§5.2)
- **RFC 5997**: RADIUS Status-Server - Message-Authenticator required and verified, reply code by port, never forwarded by the proxy
- **RFC 6613**: RADIUS over TCP - connection rules applied to RadSec links from the proxy to its home servers (no retransmission over a connection, close on protocol violation, Status-Server watchdog on Identifier 0, the proxy's own Identifiers per connection) and, on the inbound listener, configurable connection limits and idle timeout with over-limit requests delayed, then discarded with the connection closed
- **RFC 6614**: RADIUS over TLS (RadSec) - TLS 1.3 mutual authentication, default transport; outbound from the proxy to `transport: "radsec"` home servers with the fixed `"radsec"` hop secret and home-server certificate revocation checking
- **RFC 9930** (obsoletes RFC 7170): EAP-TEAP - TLS tunnel and TLV protocol with Crypto-Binding and MSK derivation (inner methods with real keying material pending); the inner (Phase 2) identity is the authorized identity, a Phase 1 client certificate must name it, and anonymous outer identities (§2) are opt-in through `eap.teap_tls.allow_anonymous_identity`. Not conforming over TLS 1.3, where the key schedule of RFC 9427 is required (§1)
- **RFC 9190** (partial): EAP-TLS 1.3 - no OCSP stapling (§5.4 MUST), and the authorization policy can deny a login after the success indication (§2.5). Version-correct exporter labels, EAP-Key-Name and the §2.5 commitment message; anonymous NAIs (§2.1.8, `@realm` / `anonymous@realm` per RFC 7542 §2.4) opt-in through `eap.tls.allow_anonymous_identity` (default off, so such peers are rejected unless enabled), authorized as the certificate's mailbox SAN

See [RFC Compliance](docs/docs/protocol/RFC-COMPLIANCE.md) for the gap analysis, including what is not yet implemented (OCSP stapling, DTLS, CoA over UDP, delta CRLs, certificate hot-rotation).

## Installation

### From Source

```bash
git clone https://github.com/yourusername/usg-radius.git
cd usg-radius
cargo build --release
```

## Quick Start

1. Run the server. If `config.json` does not exist, it writes an example and exits 1
   (an existing file is never overwritten; a file that fails to load is reported and
   the server exits 1):

```bash
cargo run
```

2. Edit the generated `config.json` file. Every secret and password in it is a
   `CHANGE_ME_…` placeholder, which the server refuses until you replace it:

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "accounting_port": 1813,
  "secret": "<shared secret>",
  "clients": [
    {
      "address": "192.168.1.0/24",
      "secret": "<client secret>",
      "name": "Internal Network"
    }
  ],
  "users": [
    {
      "username": "admin",
      "password": "<admin password>",
      "attributes": {}
    }
  ],
  "verbose": false
}
```

3. Start the server again:

```bash
cargo run
```

> The steps above are for **local development**. For running in production, see
> **Deployment** below.

## Deployment (Kubernetes + Cilium)

The only supported deployment target is **Kubernetes (k3s or k8s) with the Cilium
CNI**. The server runs as a stateless `Deployment`; scaling and availability come
from the ReplicaSet, and the RADIUS VIP is exposed as a **dual-stack (IPv4 + IPv6)
L3 anycast VIP** advertised by Cilium's BGP control plane — preserving the NAS
source IP via `externalTrafficPolicy: Local` and Cilium DSR (no SNAT).

Manifests live under [`deploy/`](deploy/) (Kustomize base + `overlays/k3s` and
`overlays/k8s`). Build the multi-arch image (Iron Bank Alpine base) and apply an
overlay:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -t <registry>/usg-radius-server:<tag> --push .

kubectl apply -k deploy/overlays/k8s     # or deploy/overlays/k3s
```

See **[deploy/README.md](deploy/README.md)** for the full guide (Cilium install
values, BGP peering, dual-stack VIPs, and verification).

> Docker Compose, systemd, HAProxy, and the Redis/Valkey HA backend have been
> removed in favor of this Kubernetes-native, stateless model.

## Configuration

The server uses a JSON configuration file with full JSON Schema validation available.

### Configuration Schema

A complete JSON Schema is provided in [`config.schema.json`](config.schema.json) for IDE integration and validation.

**VSCode Integration:**

```json
{
  "$schema": "./config.schema.json"
}
```

The server refuses unknown keys, so a misspelled setting stops the start with an error that names it. Keys that start with `_` are comments. Check a file with `usg-radius --validate config.json`; see [Unknown keys and comments](docs/docs/configuration/server.md#unknown-keys-and-comments).

### Key Configuration Options

**Server Settings:**

- `listen_address`: IP address to bind to (default: "::", dual-stack)
- `listen_port`: UDP authentication port (default: 1812)
- `accounting_port`: UDP accounting port (default: 1813); `"shared"` accepts accounting on the authentication socket, `"disabled"` turns UDP accounting off
- `accounting_backend`: `memory` (default), `file` (with `accounting_log_path`) or `postgres` (with `accounting_database`; install the schema and roles first, see [PostgreSQL Integration](docs/docs/backends/POSTGRES_INTEGRATION.md#accounting-store))
- `secret`: Default shared secret for clients

**Security & Logging:**

- `log_level`: Structured logging level ("trace", "debug", "info", "warn", "error")
- `audit_log_path`: Path to JSON audit log (optional)
- `strict_rfc_compliance`: Enable strict RFC 2865 validation (default: true)

**Rate Limiting:**

- `rate_limit_per_client_rps`: Max requests/sec per client (default: 100)
- `rate_limit_per_client_burst`: Per-client burst capacity (default: 200)
- `rate_limit_global_rps`: Max requests/sec globally (default: 1000)
- `rate_limit_global_burst`: Global burst capacity (default: 2000)
- `max_concurrent_connections`: Per source IP: in-flight UDP requests, or open RadSec connections (default: 100, 0 = unlimited)
- `rate_limit_max_tracked_sources`: Source IPs the rate limiter tracks at once; new sources beyond it are dropped (default: 65536)
- `radsec_max_connections`, `radsec_handshake_timeout_secs`, `radsec_idle_timeout_secs`: RadSec connection cap and timeouts (defaults: 4096, 30 s, 300 s)
- `max_bandwidth_bps`: Deprecated and ignored (a warning is logged at load)

All limits apply on both transports; a hit is a silent discard on UDP. See [Rate limits and connection caps](docs/docs/configuration/server.md#rate-limits-and-connection-caps), including the upgrade note for RadSec peers.

**Request Deduplication:**

- `request_cache_ttl`: Cache TTL in seconds (default: 60)
- `request_cache_max_entries`: Max cached requests (default: 10000)

For complete documentation, see:

- [Server Configuration Guide](docs/docs/configuration/server.md)
- [Security Best Practices](docs/docs/security/overview.md)

## Testing with radtest

You can test the server using the `radtest` tool from FreeRADIUS. A server with an `eap` block refuses PAP with an Access-Reject *(unreleased)*, so `radtest` works only without that block.

```bash
# Install radtest (on Ubuntu/Debian)
sudo apt-get install freeradius-utils

# Test authentication
radtest admin '<admin password>' localhost 1812 '<shared secret>'
```

Expected output for successful authentication:

```
Sending Access-Request...
Received Access-Accept
```

## Architecture

### Core Components

- **Packet Module** ([src/packet/](src/packet/)): RADIUS packet encoding/decoding
  - `Code`: Packet type enumeration
  - `Packet`: Main packet structure with attributes

- **Attributes Module** ([src/attributes/](src/attributes/)): RADIUS attribute handling
  - `Attribute`: Generic attribute structure
  - `AttributeType`: Standard RADIUS attribute types

- **Auth Module** ([src/auth.rs](src/auth.rs)): Cryptographic operations
  - Request/Response Authenticator generation and verification
  - User-Password encryption/decryption

- **Server Module** ([src/server.rs](src/server.rs)): Server implementation
  - `RadiusServer`: Main server struct
  - `AuthHandler`: Trait for custom authentication logic
  - `SimpleAuthHandler`: Basic in-memory authentication

- **Config Module** ([src/config.rs](src/config.rs)): Configuration management
  - JSON-based configuration loading/saving
  - Validation

## Protocol Implementation Details

### Packet Structure

Per RFC 2865 Section 3:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Code      |  Identifier   |            Length             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                         Authenticator                         |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Attributes ...
+-+-+-+-+-+-+-+-+-+-+-+-+-
```

### Supported Packet Types

**Authentication (RFC 2865):**

- **Access-Request (1)**: Client authentication request
- **Access-Accept (2)**: Authentication successful
- **Access-Reject (3)**: Authentication failed
- **Access-Challenge (11)**: Additional authentication required (multi-round auth, EAP)

**Accounting (RFC 2866):**

- **Accounting-Request (4)**: Session accounting data (start, interim, stop)
- **Accounting-Response (5)**: Accounting acknowledgment

**Monitoring (RFC 5997):**

- **Status-Server (12)**: Liveness probe; must carry a Message-Authenticator, answered with Access-Accept on the authentication port or Accounting-Response on the accounting port (RFC 5997)

**Dynamic Authorization (RFC 5176, server-originated over RadSec):**

- **Disconnect-Request (40)** / **Disconnect-ACK (41)** / **Disconnect-NAK (42)**: Terminate a NAS session
- **CoA-Request (43)** / **CoA-ACK (44)** / **CoA-NAK (45)**: Change a live session's authorization attributes

### Authentication Flow

1. Client sends Access-Request with:
   - User-Name attribute
   - User-Password attribute (encrypted)
   - Request Authenticator (random 16 bytes)

2. Server:
   - Decrypts User-Password
   - Validates credentials
   - Generates Response Authenticator

3. Server responds with:
   - Access-Accept or Access-Reject
   - Response Authenticator (MD5 hash)
   - Optional attributes

### Password Encryption

Per RFC 2865 Section 5.2, passwords are encrypted using:

```
Encrypted = P1 XOR MD5(Secret + RA)
           P2 XOR MD5(Secret + C(1))
           ...
```

Where:

- P1, P2, ... are 16-byte blocks of the password (padded)
- RA is the Request Authenticator
- C(1), C(2), ... are the previous ciphertext blocks

## Library Usage

You can use this as a library in your own Rust projects:

```toml
[dependencies]
usg_radius = "0.1.0"
```

Example custom authentication handler:

```rust
use usg_radius::{AuthHandler, Attribute, AttributeType};
use std::sync::Arc;

struct DatabaseAuthHandler {
    // Your database connection
}

impl AuthHandler for DatabaseAuthHandler {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        // Check credentials against database
        // Return true if valid
        todo!()
    }

    fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
        // Return user-specific attributes
        vec![
            Attribute::string(
                AttributeType::ReplyMessage as u8,
                format!("Welcome, {}!", username)
            ).unwrap()
        ]
    }
}
```

## Security Considerations

1. **Secrets**: Store shared secrets securely. Consider using environment variables or secret management systems.

2. **MD5**: RADIUS uses MD5 for authentication, which is considered weak by modern standards. Consider this when deploying in security-sensitive environments.

3. **Plaintext Passwords**: The `users` list stores passwords in plaintext. In production, select `auth_backend: "ldap"` or `"postgres"` (PBKDF2-HMAC-SHA-512 verifiers) for PAP; see [Backend Integrations](docs/docs/backends/BACKEND_INTEGRATIONS.md).

4. **Network Security**: RADIUS does not encrypt the entire packet. Use VPNs or other network security measures for sensitive deployments.

5. **Port Security**: Standard RADIUS uses UDP ports 1812 (authentication) and 1813 (accounting); RadSec uses TCP 2083. Ensure proper firewall rules.

## Development

### Running Tests

```bash
cargo test
```

### Building Documentation

```bash
cargo doc --open
```

### Running with Debug Logging

```bash
RUST_LOG=debug cargo run
```

## License

This project is licensed under the Apache License 2.0 (Apache-2.0). See the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## References

- [RFC 2865 - RADIUS](https://tools.ietf.org/html/rfc2865)
- [RFC 2866 - RADIUS Accounting](https://tools.ietf.org/html/rfc2866)
- [RFC 2869 - RADIUS Extensions](https://tools.ietf.org/html/rfc2869)
- [RFC 3579 - RADIUS Support for EAP](https://tools.ietf.org/html/rfc3579)
- [RFC 3748 - Extensible Authentication Protocol](https://tools.ietf.org/html/rfc3748)
- [RFC 5176 - Dynamic Authorization Extensions](https://tools.ietf.org/html/rfc5176)
- [RFC 5216 - EAP-TLS](https://tools.ietf.org/html/rfc5216)
- [RFC 5997 - RADIUS Status-Server](https://tools.ietf.org/html/rfc5997)
- [RFC 6613 - RADIUS over TCP](https://tools.ietf.org/html/rfc6613)
- [RFC 6614 - RADIUS over TLS (RadSec)](https://tools.ietf.org/html/rfc6614)
- [RFC 7170 - EAP-TEAP](https://tools.ietf.org/html/rfc7170)

## Author

John Edward Willman V <john.willman.1@us.af.mil>

