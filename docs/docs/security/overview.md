# Security Overview

RADIUS was designed in 1997, and while widely used, it has known security limitations. This guide explains the security considerations when deploying USG RADIUS.

## RADIUS Security Model

### What RADIUS Protects

✅ **User passwords** - Encrypted in transit using MD5
✅ **Message integrity** - Response Authenticator prevents tampering
✅ **Replay protection** - Request Authenticator is random
✅ **Server authentication** - Shared secret proves server identity

### What RADIUS Does NOT Protect

❌ **Usernames** - Sent in cleartext
❌ **Attributes** - Sent in cleartext (except User-Password)
❌ **Eavesdropping** - No end-to-end encryption
❌ **Client authentication** - Clients not cryptographically authenticated
❌ **Traffic analysis** - Packet metadata visible

These weaknesses apply to the plain UDP transport (`transport: "udp-insecure"`). The default RadSec transport (RFC 6614) wraps the whole exchange in mutually authenticated TLS 1.3 and closes all five gaps; see [Transport Security (RadSec)](#transport-security-radsec) below.

## Cryptographic Weaknesses

### MD5 Hash Function

RADIUS uses MD5, which has known weaknesses:

- **Collision attacks**: MD5 collisions can be found in seconds
- **Pre-image attacks**: Theoretical weaknesses exist
- **Deprecated**: Considered cryptographically broken for many uses

**However**, for RADIUS:

- ✅ MD5 use is acceptable for password encryption (XOR with hash)
- ✅ Request/Response Authenticator use is acceptable
- ⚠️ Not suitable for password hashing; the PostgreSQL backend stores PBKDF2-HMAC-SHA-512 verifiers

### Password Encryption

User-Password encryption process:

```
Encrypted = Password XOR MD5(Secret + Authenticator)
```

**Vulnerabilities:**

1. **Offline dictionary attacks** if:
   - Shared secret is weak
   - Attacker captures traffic
   - Attacker can try password guesses

2. **Known-plaintext attacks**:
   - If attacker knows some passwords
   - Can derive information about secret

**Mitigations:**

- Use RadSec (`transport: "radsec"`) so the packet is never exposed on the wire
- Use strong shared secrets (16+ characters, random) where UDP is unavoidable
- Use network security (VPN, IPsec) for any remaining UDP legs
- Monitor for unusual traffic
- Implement account lockout policies

## Shared Secret Security

The shared secret is the foundation of RADIUS security.

### Secret Requirements

**Minimum:** 16 characters
**Recommended:** 24-32 characters
**Composition:** Random, high-entropy

### Generating Strong Secrets

```bash
# Linux/macOS - 32 random bytes, base64 encoded
openssl rand -base64 32

# Result:
vK3mNx8Qq7RzPtW5YhU2jLdF9GbSaE4c
```

```bash
# Alternative - hexadecimal
openssl rand -hex 24

# Result:
a3f9c2e1b5d8f0a6c9e4b2d7f1a5c8e3b6d9f2a5c8e1
```

### Secret Management

1. **Unique Secrets**: Different secret per client/network
2. **Secure Storage**:

   ```bash
   chmod 600 config.json
   chown radius:radius config.json
   ```

3. **No Version Control**: Add to `.gitignore`
4. **Regular Rotation**: Change every 90-180 days
5. **Secure Distribution**: Use encrypted channels
6. **Secure Deletion**: Overwrite when changing

### Secret Rotation Procedure

1. **Generate new secret**:

   ```bash
   NEW_SECRET=$(openssl rand -base64 32)
   echo "New secret: $NEW_SECRET"
   ```

2. **Update server** configuration with new secret

3. **Grace period**: Support both old and new secret (future feature)

4. **Update clients** one by one

5. **Verify** each client works with new secret

6. **Remove old secret** from server config

## Network Security

### Deployment Architectures

#### Insecure (Not Recommended)

```
[Client]──────Internet──────>[RADIUS Server]
          ❌ Cleartext
          ❌ No encryption
          ❌ Easily intercepted
```

**Problems:**

- Usernames visible
- Attributes visible
- Vulnerable to MITM
- Vulnerable to replay

#### Secure (Recommended)

```
[Client]──────VPN/IPsec──────>[RADIUS Server]
          ✓ Encrypted tunnel
          ✓ Authenticated
          ✓ Protected from eavesdropping
```

**Benefits:**

- All traffic encrypted
- Mutual authentication
- Perfect Forward Secrecy (with right config)

### VPN/IPsec for RADIUS

Wrap RADIUS in encrypted tunnel:

**IPsec Example:**

```bash
# Server-side
ipsec pki --gen > strongswanKey.pem
ipsec pki --pub --in strongswanKey.pem | ipsec pki --issue \
    --lifetime 3650 --cacert caCert.pem --cakey caKey.pem \
    --dn "C=US, O=Company, CN=radius.example.com" \
    --san radius.example.com > strongswanCert.pem
```

**OpenVPN Example:**

```
# Tunnel RADIUS through OpenVPN
server 10.8.0.0 255.255.255.0
push "route 192.168.1.100 255.255.255.255"
```

### Firewall Rules

Restrict RADIUS access:

```bash
# UFW - Allow only from specific network
sudo ufw allow from 192.168.1.0/24 to any port 1812 proto udp

# iptables - Allow only from specific IPs
sudo iptables -A INPUT -p udp --dport 1812 \
    -s 192.168.1.0/24 -j ACCEPT
sudo iptables -A INPUT -p udp --dport 1812 -j DROP
```

### Network Isolation

```
┌─────────────────────────────────────┐
│     Management Network (Isolated)   │
│                                     │
│  ┌──────────┐      ┌─────────────┐ │
│  │  RADIUS  │      │  Auth DB    │ │
│  │  Server  │──────│             │ │
│  └────┬─────┘      └─────────────┘ │
│       │                             │
└───────┼─────────────────────────────┘
        │
   ┌────┴────┐
   │ Firewall│
   └────┬────┘
        │
┌───────┼─────────────────────────────┐
│  Production Network                 │
│                                     │
│  [NAS] [VPN] [WiFi APs]             │
└─────────────────────────────────────┘
```

## Authentication Security

### Password Policies

Enforce strong passwords:

```rust
struct PasswordPolicy {
    min_length: usize,
    require_uppercase: bool,
    require_lowercase: bool,
    require_numbers: bool,
    require_symbols: bool,
}

fn validate_password(password: &str, policy: &PasswordPolicy) -> bool {
    if password.len() < policy.min_length {
        return false;
    }

    if policy.require_uppercase && !password.chars().any(|c| c.is_uppercase()) {
        return false;
    }

    // ... additional checks

    true
}
```

Recommended policy:

- Minimum 12 characters
- Mix of upper/lower/numbers/symbols
- No dictionary words
- No personal information

### Account Lockout

Prevent brute force attacks:

```rust
use std::collections::HashMap;
use std::time::{Duration, Instant};

struct FailedAttempts {
    count: u32,
    last_attempt: Instant,
}

struct RateLimiter {
    attempts: HashMap<String, FailedAttempts>,
    max_attempts: u32,
    lockout_duration: Duration,
}

impl RateLimiter {
    fn check_attempt(&mut self, username: &str) -> bool {
        let now = Instant::now();

        let entry = self.attempts.entry(username.to_string())
            .or_insert(FailedAttempts {
                count: 0,
                last_attempt: now,
            });

        // Reset if lockout duration passed
        if now.duration_since(entry.last_attempt) > self.lockout_duration {
            entry.count = 0;
        }

        // Check if locked out
        if entry.count >= self.max_attempts {
            return false;
        }

        true
    }

    fn record_failure(&mut self, username: &str) {
        let entry = self.attempts.entry(username.to_string())
            .or_insert(FailedAttempts {
                count: 0,
                last_attempt: Instant::now(),
            });

        entry.count += 1;
        entry.last_attempt = Instant::now();
    }
}
```

### Multi-Factor Authentication

RADIUS supports MFA via Access-Challenge:

```
Client               Server
  │                    │
  │ Access-Request     │
  │ (username)         │
  │───────────────────>│
  │                    │
  │ Access-Challenge   │
  │ (OTP prompt)       │
  │<───────────────────│
  │                    │
  │ Access-Request     │
  │ (OTP code)         │
  │───────────────────>│
  │                    │
  │ Access-Accept      │
  │<───────────────────│
```

Implementation (future feature):

```rust
impl AuthHandler for MFAAuthHandler {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        // 1. Check password
        // 2. Send OTP
        // 3. Verify OTP
        // Return true only if both succeed
        todo!()
    }
}
```

## Operational Security

### Logging & Audit Trail

USG RADIUS provides comprehensive logging and JSON audit trail capabilities.

#### Structured Logging

All authentication attempts are logged using the `tracing` framework:

```rust
use radius_server::log_escape::LogEscaped;

// Structured logging with fields; peer-supplied text is escaped and quoted
info!(
    username = ?LogEscaped(username),
    client_ip = %source_ip,
    request_id = request.identifier,
    "Authentication successful"
);

warn!(
    username = ?LogEscaped(username),
    client_ip = %source_ip,
    request_id = request.identifier,
    "Authentication failed"
);
```

**Log Levels:**

- `trace`: Extremely detailed debugging
- `debug`: Detailed debugging information
- `info`: Normal operational messages
- `warn`: Warning messages (failed auth, rate limits)
- `error`: Error messages

**Configuration:**

```json
{
  "log_level": "info"
}
```

Or use environment variable:

```bash
RUST_LOG=debug usg_radius
```

#### JSON Audit Trail

For compliance and forensic analysis, enable JSON audit logging:

```json
{
  "audit_log_path": "/var/log/radius/audit.log"
}
```

**Audit Events Logged:**

- `auth_attempt` - Every authentication request
- `auth_success` - Successful authentication. Written only when the Access-Accept has been built and signed *(unreleased; before, a login that policy or encoding then stopped could have one)*
- `auth_failure` - Failed authentication, and *(unreleased)* a request that was refused before the login
- `rate_limit_exceeded` - Requests dropped by a request rate limit (UDP), or RadSec connections closed because a request could not be admitted
- `unauthorized_client` - Requests from unauthorized IPs, and management-API authorization denials
- `connection_limit_exceeded` - UDP requests dropped by the in-flight cap, and RadSec connections refused by the per-peer-IP or global connection cap
- `missing_message_authenticator` *(v0.15.0)* - Access-Requests dropped because they had no Message-Authenticator and needed one (they had EAP-Message, or the client sets `require_message_authenticator`)
- `duplicate_request` - Replay attack attempts

**`details` of `auth_failure`** *(texts changed, unreleased)*. Search for `"event_type":"auth_failure"`, not for a text: the texts can change with a release, and `Invalid credentials` is no longer used.

| `details` | Meaning |
|-----------|---------|
| `access-reject sent: authentication failed or was not completed` | The login itself failed. **One text for every cause**: a wrong password, a refused EAP method, a revoked certificate, a failed LDAP or PostgreSQL server, or PAP on a server with an `eap` block. The cause is only in the log |
| `authentication failed: failure sent in the EAP tunnel, access-reject follows the peer's answer` | An EAP-TEAP login failed inside the tunnel, for example with a wrong password. The record is written when the server tells the client, so also if the client never answers. The Access-Reject that follows an answer gets no second record |
| `authorization policy denied: …` | The authorization policy denied the login |
| `access-reject sent: …` with another text | The login was good, but the server could not build the reply (keys, identity, attributes, or more than 4096 octets) |
| `access-request refused: …` | The request was malformed or incomplete, its NAS-Identifier was missing or different, its password could not be decrypted, or it had no usable User-Name |

- **Order of the log lines.** `Authentication successful` in the log comes before the authorization policy and before the reply is built, so a login can have that line and still be rejected. The audit record is the one to count.
- **Logins that end before a result.** A client that stops before the server has decided leaves only `auth_attempt`. The same holds for one that does not answer the TLS alert of a failed handshake, see [EAP-TLS](../protocol/EAP-TLS.md).
- **EAP-TEAP protocol errors.** Watch the warning `Phase 2 failed` as well. With `error_code=2001` the tunnel binding was wrong, which can mean a man in the middle; `2002` means unexpected or malformed TLVs.

**CoA and Disconnect** *(unreleased)* are written to the log, not to the audit trail; see [CoA and Disconnect](mgmt-api-auth.md#coa-and-disconnect).

**Personal data.** At `info` level the log has user names, and for CoA also session ids and MAC addresses. Set access rights and retention for the log as for the audit trail.

**Sampling of drop events.** `rate_limit_exceeded`, `connection_limit_exceeded`, `unauthorized_client` and `missing_message_authenticator` *(v0.15.0)* records for dropped requests and refused connections are sampled so that a flood cannot fill the audit sink: at most one record (and one `warn!` line) per event type per 10 s, each with `details` reporting how many similar events were suppressed since the previous record. Every event is still counted in Prometheus (see [Denial-of-Service Protection](#denial-of-service-protection)). The sampler is per event type, not per source: while one source keeps a sampler busy, another source's events of the same type are counted but not named in the audit trail. Records carry the source IP, the RADIUS Identifier and a reason label, never packet contents or secrets.

**Audit Entry Format:**

```json
{
  "timestamp": 1735596000,
  "timestamp_iso": "2025-12-30T12:00:00Z",
  "event_type": "auth_success",
  "username": "admin",
  "client_ip": "192.168.1.50",
  "client_name": "Internal Network",
  "request_id": 42,
  "server_version": "0.1.0"
}
```

**What to log:**

- ✅ Username (success and failure)
- ✅ Source IP
- ✅ Client name (from config)
- ✅ Timestamp (Unix + ISO 8601)
- ✅ Event type
- ✅ Request ID
- ✅ Server version
- ❌ Passwords (never log passwords)

**Log Rotation and Retention:**

The server runs as a Kubernetes `Deployment` (the systemd unit was removed in v0.9.0), so there is no host `logrotate` hook and no `systemctl reload`. Send the audit trail to stdout and let the cluster log pipeline handle rotation and retention:

```json
{
  "audit_log_path": "stdout"
}
```

`"stdout"` (or `"-"`) is recognized by the audit logger (`crates/radius-server/src/audit.rs`) and emits one JSON object per line, interleaved with the regular `tracing` output. From there:

- **Node level**: the container runtime (containerd) rotates `/var/log/pods/...` according to the kubelet's `containerLogMaxSize` / `containerLogMaxFiles` settings.
- **Cluster level**: ship the stream with your log collector (Fluent Bit, Vector, Promtail/Alloy, Datadog agent, etc.) and apply the 90-day retention required by your compliance program in the log store (Loki, Elasticsearch, S3, SIEM).
- **Filtering**: audit entries carry `"event_type"`; filter on it in the collector to route the audit trail to a dedicated index or bucket separate from debug logs.

If you must write to a file instead (for example a sidecar collector that tails a shared `emptyDir`), the server appends to `audit_log_path` without rotating it; the sidecar is responsible for rotation, and the server does not need to be signalled after rotation because it reopens nothing (rotate by copy-truncate).

### Monitoring

Monitor for security events:

1. **Failed login patterns**:
   - Multiple failures for same user
   - Multiple users from same IP
   - Failures outside business hours

2. **Anomaly detection**:
   - Login from unusual location
   - Login at unusual time
   - Unusual number of requests

3. **Service availability**:
   - Server uptime
   - Response time
   - Request rate

4. **Limits being hit** (Prometheus, no IP labels):
   - `radius_requests_dropped_total{reason}` (`per_source_rate`, `global_rate`, `tracker_full`, `inflight`, `unauthorized_client`, `missing_message_authenticator` *(v0.15.0)*)
   - `radius_radsec_connections_refused_total{reason}` (`connection_limit`, `global_connection_limit`)
   - `radius_radsec_connections_closed_total{reason}` (`rate_limit_timeout`, `tracker_full`, `idle_timeout`, `write_timeout`, `accounting_not_stored`, and *(unreleased)* `protocol_fault`)
   - `radius_radsec_handshake_failures_total{reason}` (`timeout`, `tls_error`, `fips_params`, `no_client_cert`)
   - `radius_radsec_frames_delayed_total`, `radius_rate_limit_inline_sweeps_total`, and the gauge `radius_rate_limit_tracked_sources`
   - Alert on `radius_radsec_connections_closed_total{reason="protocol_fault"}`: a NAS sent packets with a wrong authenticator or a wrong length, and it reconnects as often as it likes. The counter has every close. The log line `RadSec connection closed: protocol fault` appears at most once in 10 s for each NAS name, for up to 1024 names

### Incident Response

1. **Detection**: Automated alerting for suspicious activity

2. **Investigation**:

   ```bash
   # Recent auth failures (audit sink on stdout)
   kubectl -n radius logs deploy/usg-radius-server --since=1h | grep '"event_type":"auth_failure"' | tail -100

   # Specific user
   kubectl -n radius logs deploy/usg-radius-server --since=24h | grep '"username":"alice"'
   ```

   Use your log store's query language (LogQL, KQL, etc.) for anything older than the pod's local log window.

3. **Response**:
   - Lock compromised accounts
   - Block attacking IPs
   - Rotate shared secrets if compromised

4. **Recovery**:
   - Reset affected passwords
   - Review and update security policies
   - Document incident

## Compliance

### Regulatory Requirements

Different industries have different requirements:

**PCI DSS (Payment Card Industry):**

- Strong password policies
- Multi-factor authentication
- Encrypted transmission
- Access logging and monitoring
- Regular security audits

**HIPAA (Healthcare):**

- Access controls
- Audit logging
- Encryption in transit
- Risk assessments

**NIST Guidelines:**

- Follow NIST SP 800-63B for authentication
- Use strong cryptography
- Implement account lockout
- Monitor and log access

## Transport Security (RadSec)

RadSec (RADIUS over TLS, RFC 6614) shipped in v0.10.0 and is the **default transport for configuration files**. It replaces the shared-secret + source-IP trust model with mutually authenticated TLS:

- ✅ **TLS 1.3 only**, ML-KEM-1024-only key exchange (FIPS 203) via the shared `usg-fips-tls` provider; the negotiated parameters are re-checked after the handshake and the connection is dropped if anything falls outside the allow-list.
- ✅ **Mutual TLS**: every NAS presents a client certificate verified against `radsec.client_ca_path`. The certificate Common Name is the server's authenticated notion of "which switch" and is the identity used to address CoA/Disconnect requests. Give each NAS its own Common Name: two connections with the same one share one CoA entry.
- ✅ **No TLS session resumption** *(unreleased)*, on this listener and on the management API: the client certificate and its revocation status are checked on every connection. Before, a NAS or API client whose certificate had been revoked or had expired could still connect with a session ticket. Connections that are already open are not cut; restart the pod to end them.
- ✅ **Closed on protocol faults** *(unreleased)*: a wrong length or a wrong authenticator closes the connection (RFC 6613 §2.6.4).
- ✅ **Forward secrecy** from the ephemeral ML-KEM key exchange.
- ✅ Inside the tunnel the payload is standard RADIUS using the fixed secret `"radsec"` (RFC 6614 §2.3); the real protection is the TLS layer.
- ✅ Authentication, accounting, Status-Server and server-originated CoA/Disconnect (RFC 5176) share one long-lived connection per NAS on 2083/tcp. A Status-Server inside the tunnel must carry a Message-Authenticator under the fixed `"radsec"` secret or it is discarded without a reply (RFC 5997 §4.2); over UDP the same rule applies with the client's secret, on both the authentication and the accounting socket.
- ✅ **Outbound hop (proxy → home server)**: a home server configured with `transport: "radsec"` is reached over one persistent TLS 1.3 connection built with the same `usg-fips-tls` provider (ML-KEM-1024 only, `TLS_AES_256_GCM_SHA384`, parameters re-checked after every handshake, resumption disabled). The proxy presents its own client certificate (`tls.cert_path`/`tls.key_path`); the home server's chain is validated against `tls.ca_path` and must be valid for `tls.server_name`, with optional CRL/OCSP checking through the same `revocation` block used elsewhere. The hop secret is the fixed `"radsec"` (a configured `secret` is rejected), so the TLS certificates are the only authentication on that hop; the link therefore never falls back to UDP (a login can still go to a UDP home server of the same pool, see the next item), and a response is attributed to the home server by the connection it arrived on, never by source address. The connection is closed and re-established with backoff on any protocol violation (RFC 6613 §2.6.4) and after two watchdog intervals without a verified reply (RFC 3539 §3.4, mandatory: `health_check.enabled` is required for RadSec home servers). See [Proxy: RadSec to home servers](../proxy/README.md#radsec-to-home-servers-rfc-6614).
- ⚠️ **Do not mix RadSec and UDP home servers in one pool.** The link does not fall back to UDP, but the pool can: the proxy may send a login to the UDP server, where only MD5 and the shared secret protect the User-Password and the MS-MPPE keys. An attacker who blocks the TLS connection can cause this on purpose; RFC 6614 §6 describes it as a bidding-down attack. With failover *(v0.15.0)* a new login moves after 5 to 6 s when the link is down (calculated). Before, with the `failover` strategy, the attacker had to wait until the server was marked down, about 70 to 100 s. **`failover_on_timeout: false` does not prevent the downgrade**, because the normal selection uses the UDP server too. The server logs a warning at startup for each such pool, and a warning for each login that moves from RadSec to UDP *(v0.15.0)*. See [RadSec and UDP Home Servers in One Pool](../proxy/README.md#radsec-and-udp-home-servers-in-one-pool).
- ⚠️ **Secret-dependent attributes of other vendors are relayed unchanged.** The proxy re-encrypts User-Password, the MS-MPPE keys, MS-CHAP-MPPE-Keys *(the last unreleased)* and Tunnel-Password. It does not know which attributes of other vendors are encrypted with the shared secret. The NAS cannot decrypt those. If the home server is on RadSec and the NAS on UDP, they are also disclosed: they are encrypted only under the public secret `"radsec"`, and the UDP hop has no TLS. Do not let such a home server send them. Known limitation.
- ⚠️ **A login can be processed by two home servers** *(v0.15.0)*. The proxy sends a login that gets no answer to a second server of the pool, once. It cannot tell a dead server from a slow one or from one that discards the request on purpose, so a password guess that the first server throttles is checked by the second one. Lockout, throttle and discard rules must be the same on all servers of a pool, or shared by them; otherwise set `failover_on_timeout` to `false`. The User-Password is encrypted again with the second server's secret. An answer from the first server after the move is dropped. See [Failover to Another Home Server](../proxy/README.md#failover-to-another-home-server).

**Configuration** (`transport` selects the listener; `radsec` is required when `transport` is `"radsec"`):

```json
{
  "transport": "radsec",
  "radsec": {
    "listen_address": "::",
    "listen_port": 2083,
    "cert_path": "/etc/radius/radsec/server.pem",
    "key_path": "/etc/radius/radsec/server-key.pem",
    "client_ca_path": "/etc/radius/radsec/nas-ca.pem"
  }
}
```

| `transport` | Listener | Trust model | Notes |
|-------------|----------|-------------|-------|
| `"radsec"` (default for config files) | 2083/tcp, TLS 1.3 mTLS | NAS client certificate | Requires the `tls` cargo feature (built into the container image since v0.10.1) |
| `"udp-insecure"` | `listen_port`/udp (1812) | Shared secret + source IP | **Not FIPS-approved**, spoofable; logs a prominent startup warning. Only for development against legacy NASes |

Connection limits on the listener (global and per-peer-IP caps, handshake, idle and write timeouts, request rate limiting) are described under [Denial-of-Service Protection](#denial-of-service-protection).

Limitations: no DTLS (RFC 7360); no certificate hot-rotation for the listener or the proxy's outbound client certificate (restart the pod to pick up renewed certificates); no certificate pinning or TLS-PSK trust. NAS client certificates can be checked for revocation with a `radsec.revocation` block, and RadSec home-server certificates with `tls.revocation` on the home server (CRL and/or OCSP, fail-closed by default; see [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md#certificate-revocation-crlocsp--integrated)). Both use the same revocation module: CRLs and OCSP responses are trusted only when signed by the CA that issued the certificate (or, for OCSP, a delegated responder it authorized with id-kp-OCSPSigning), and every certificate in the chain except the trust anchor is checked. Stapled OCSP is ignored. Network fetches run inside the handshake, and only that handshake waits for them *(v0.14.0)*; see [Denial-of-Service Protection](#denial-of-service-protection). The proxy components run only under the `udp-insecure` NAS listener, so RadSec-in → RadSec-out proxying is not available.

## Denial-of-Service Protection

One rate limiter serves both transports (Rate Limiting under RFC 2865 in [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md) has the full statement and [Server Configuration](../configuration/server.md#rate-limits-and-connection-caps) the keys):

- **UDP**: the client is authorized first, so an unknown source creates no limiter state; then the per-source and global request rate, then an in-flight cap per source IP (`max_concurrent_connections`). Every drop at these limits is silent (no reply), so nothing is reflected at a spoofed source.
- **RadSec**: a global connection cap (`radsec_max_connections`) and a per-peer-IP cap, both taken at TCP accept before the TLS handshake; handshake, idle and write timeouts; a per-peer-IP and global request rate limit. An over-limit request waits for a token under TCP backpressure (up to 5 s) and is otherwise discarded with the connection closed, so the NAS can resend on a new connection.
- **Bounded state**: at most `rate_limit_max_tracked_sources` source IPs are tracked; when the map is full a new source is refused (fail closed) rather than admitted untracked.
- **Log and audit flood**: drop records are sampled per event type (see [JSON Audit Trail](#json-audit-trail)).
- **Slow CRL server or OCSP responder** *(v0.14.0)*: only the EAP conversations, RadSec handshakes and home-server links that need the answer wait; other logins go on. Checks that need the same CRL or OCSP answer at the same time share one request, but each decides about its own certificate. Each `revocation` block has 32 places for checks that send a request and 64 for checks that wait for one, and one certificate has at most 8 of them. `fetch_timeout_secs` limits each whole request, and a wait for another check's request ends at most 5 s after that, so a dead responder cannot use up the server's threads. (A hung DNS lookup cannot be cancelled: its thread can stay after the timeout, when the place is already free.) A check that finds no place, or waited for a request that did not end, is rejected, also with `on_error: fail_open`, because peers could otherwise cause overload to skip the check. See [Slow CRL servers and OCSP responders](../configuration/server.md#slow-crl-servers-and-ocsp-responders).
- `max_bandwidth_bps` is deprecated and ignored.
- **Refused requests** *(unreleased)*: an Access-Request that is authentic but malformed gets an Access-Reject. A request without any credentials and without a Message-Authenticator is not shown to be authentic and still gets no reply. A copy of a refused request gets the cached reject at most 8 times.
- **Forged EAP-Responses** *(unreleased)*: five EAP-Responses of the wrong Type are ignored for each conversation, so one forged packet does not end the login of another user (RFC 3579 §2.2).

**Residual risks**:

- ⚠️ **Spoofed UDP sources.** UDP has no source authentication and the limiter runs before any authenticator check. Spoofing a configured NAS's address at its per-client rate denies that NAS; spoofing authorized addresses at the global rate denies every NAS; with `rate_limit_global_rps = 0` and a broad client CIDR, spoofed sources can fill the source map so that legitimate NASes are refused as `tracker_full`. Each case fails closed. Use narrow client entries (/32, /128), keep the global limit enabled, and prefer RadSec.
- ⚠️ **Pre-handshake RadSec connections share the global cap.** An unauthenticated peer holds a `radsec_max_connections` slot from TCP accept until the handshake completes or times out. A few dozen IPv4 addresses, or one IPv6 /64 (the per-IP cap counts each address separately), can keep every slot taken so that reconnecting NASes are refused; established connections keep working. Expose the RadSec listener only to NAS networks and lower `radsec_handshake_timeout_secs` when no revocation fetch runs in the handshake.
- ⚠️ **Audit attribution under flood.** Sampling is per event type, so one flooding source can keep another source's events out of the audit trail (they are still counted).
- ⚠️ **Shared per-IP budgets.** NASes behind one NAT address, and aggregating peers (a proxy or controller carrying many NASes), share one rate budget and one connection count. RadSec peers were not rate limited before this change: raise `rate_limit_per_client_*` and `max_concurrent_connections` for such peers when upgrading. A library embedder that runs both listeners on one configuration also shares one budget per IP across UDP and RadSec.
- ⚠️ **Revocation checks can be blocked with copied certificates.** The check runs before the peer proves that it holds the private key, so a copy of a valid client certificate, even a revoked one, is enough to take places. TLS 1.2 sends client certificates in clear. One copy can use up its owner's 8 places: the owner is then rejected while the responder is slow and the answer is not cached, or for as long as the copy is used if the OCSP responder does not return the nonce, because such answers are never cached. Nine certificates fill the places for one CRL, and between 4 and 32 the places for requests; every other login or, on `radsec`, NAS handshake on that `revocation` block that needs such a place is then rejected, through every NAS and also with `fail_open`. Nobody is admitted, and checks answered by a static CRL or a cached answer are not affected.
- ⚠️ **Shared certificates.** Devices, or NASes on `radsec`, that share one certificate also share its 8 places. Give each its own certificate.
- ⚠️ **Large bursts.** If more than 65 logins at once need the same CRL that is not cached (after a restart, or when it expired), or more than 32 different certificates need an OCSP answer at once, the rest are rejected although the server that answers is healthy.
- ⚠️ **`fail_open` and slow CRLs.** `fetch_timeout_secs` covers the whole download. With `fail_open`, a CRL that needs longer is skipped and a revoked certificate can be accepted. Use `fail_closed`, or set the timeout for your largest CRL.
- ⚠️ **`fail_open` and CA certificates without cRLSign.** If a CA has two certificates with the same name and key, and the peer sends only one that does not permit CRL signing, no CRL is usable for that check. With `fail_open` a revoked certificate can then be accepted. Use `fail_closed`, or put the CA certificate that permits it in `ca_path`.
- ⚠️ **Several requests of one check add up**, each with its own timeout; there is no limit on the total.
- ⚠️ **One RadSec connection.** Requests of one connection run one after another. A login that waits for a slow responder delays every later request of that connection, CoA and Status-Server watchdog probes included; a NAS that gets no answer to its probes can close the connection, which fails all its logins in progress. Other connections are not affected.
- ⚠️ **`max_concurrent_connections` at 96 or less** (192 or less when `eap.teap_tls` has its own `revocation` block, so the default of 100 is then too low): waiting checks can use up a UDP NAS's whole in-flight allowance.
- ⚠️ **EAP-TLS over TLS 1.3 and EAP-TEAP: denied after success.** The authorization policy runs after the EAP method. If it denies the login, the supplicant already has the protected success message and can believe that it is connected until it times out. The NAS gets an Access-Reject and keeps the port closed. Accepted gap (RFC 9190 §2.5, RFC 9930 §3.1).
- ⚠️ **No OCSP stapling.** A supplicant cannot learn from the server that the certificate of the server was revoked. Accepted gap (RFC 9190 §5.4). Keep the validity of EAP server certificates short.
- ⚠️ Not implemented: TCP keepalive on accepted RadSec sockets, a rate limit on new RadSec connections, and a connection-lifetime limit (RFC 6613 §2.6, §2.6.7).

## Management API Authentication

The management API (`/api/v1/*`, including `PUT /api/v1/policy` and `POST /api/v1/coa`) is protected by an optional `mgmt` block (v0.9.0): mutual TLS on the listener plus an AWS-IAM-style attribute-based access policy with explicit-deny-wins and default-deny. **Without a `mgmt` block the API is open** and the server logs a warning at startup, so configure it before exposing the port beyond the pod network.

```json
{
  "mgmt": {
    "tls": {
      "cert_path": "/etc/radius/mgmt/server.pem",
      "key_path": "/etc/radius/mgmt/server-key.pem",
      "client_ca_path": "/etc/radius/mgmt/client-ca.pem"
    },
    "access_policy_file": "/etc/radius/access-policy.json"
  }
}
```

- `tls.client_ca_path` present ⇒ client certificates are required and verified.
- `access_policy_file` set ⇒ authorization is enforced; the policy can be hot-reloaded with `SIGHUP`, and a file that is invalid or refused leaves the current policy in force.
- A condition on a key that the request does not have counts against the caller *(v0.14.0)*: a `Deny` on a group also blocks callers without a group list. Name who is allowed instead. A policy with a statement that can never do what it says (misspelled key, unknown action, value the key cannot have) is refused *(v0.14.0, breaking)*.
- The UI's BFF accepts the signed-in user only from oauth2-proxy, proven by a shared secret *(v0.14.0)*; without the secret it sends no identity. Anything else in front of the listener must remove `X-Auth-Request-*` headers sent by the client. See [setup](mgmt-api-auth.md#the-signed-in-user-of-the-ui).
- `trust_forwarded_identity` (default `false` *(v0.14.0; `true` in 0.13.0 and earlier)*) also honors the forwarded identity headers without a client certificate. Set it to `true` only if something in front of the listener authenticates every caller; with `client_ca_path` it is not needed. Without client certificates the server warns at startup when the headers are trusted, or when the policy needs them but they are ignored, and it refuses to start if a statement needs an identity or certificate that no request can have (for example a `Deny` on a group).
- Authorization denials are written to the JSON audit log as `unauthorized_client` events. `identity_source` says whether the recorded name came from a client certificate or a header; a name the policy did not trust appears only as `unverified_user`.

See [Management API Authentication](mgmt-api-auth.md) for the policy schema, condition keys, and the BFF client-certificate setup.

## EAP Methods

- ✅ **EAP-TLS** (RFC 5216): certificate-based 802.1X with mutual TLS, MSK/EMSK derivation via RFC 5705. See [EAP-TLS](../protocol/EAP-TLS.md).
- ✅ **EAP-TLS peer identity binding** *(v0.14.0)*: the supplicant certificate must identify the User-Name the server authorizes: an rfc822Name or UPN SAN (local part exact, domain ASCII case-insensitive), a dNSName SAN (ASCII case-insensitive, no wildcards), or, only for a certificate with none of those SANs, a single Subject CN equal octet for octet. Malformed SANs, duplicate extensions and unrecognised critical extensions reject. The decision is made before the TLS 1.3 commitment message and key export, so a rejected peer never gets an MSK. Reject log lines carry a static reason code and the escaped User-Name; SAN values and CNs are never logged. See [Peer Identity Binding](../protocol/EAP-TLS.md#peer-identity-binding).
- ✅ **TLS alert on an EAP-TLS identity reject** *(v0.14.0)*: a per-session rustls verifier, run after the unchanged chain and revocation checks, ends the handshake with a fatal `access_denied` alert, sent in an EAP-TLS Request before the EAP-Failure. One alert for every reason; any reply gets Access-Reject; no keys, restart or method switch follow. See [TLS alert on an identity reject](../protocol/EAP-TLS.md#tls-alert-on-an-identity-reject).
- ✅ **TLS alert on other failed handshakes** *(v0.14.0)*: an untrusted, revoked or missing client certificate, a bad CertificateVerify or a refused ClientHello sends the TLS stack's own fatal alert the same way, for EAP-TLS and EAP-TEAP Phase 1. The outcome is always a reject. EAP-TEAP identity rejects still send no alert and give no reason. See [TLS alert on other handshake failures](../protocol/EAP-TLS.md#tls-alert-on-other-handshake-failures).
- ✅ **Re-checked TLS session resumption** *(v0.14.0)*: an EAP-TLS (TLS 1.3 and 1.2) or EAP-TEAP (TLS 1.3) session resumes only after the stored client certificate has passed the configured verifier again (chain, expiry, and revocation when `revocation` is configured, as current as the cached CRL or OCSP data) and, for EAP-TLS, matches the new conversation's User-Name. If a check fails or cannot be made, the handshake is a full one, and a certificate that is no longer acceptable is rejected there with its TLS alert. An unknown revocation status counts as a failure unless `revocation.on_error` is `fail_open`. A session is stored only when the Access-Accept is sent, lasts at most 8 hours from its full handshake, and is never shared between the two methods. EAP-TEAP Phase 2 always runs. Session secrets stay in process memory, bounded in number and wiped when dropped, except short-lived copies inside rustls. They are never logged. A `ServerConfig` passed in by a library caller never resumes. `eap.tls_session_resumption = false` turns resumption off. See [Session resumption](../protocol/EAP-TLS.md#session-resumption).
- ✅ **TLS 1.2 needs Extended Master Secret** *(v0.14.0)*: EAP-TLS and EAP-TEAP refuse a TLS 1.2 handshake without it, so no EAP key comes from a master secret that a man in the middle could share between two sessions (RFC 7627 §5.4). It cannot be turned off. See [TLS 1.2 needs Extended Master Secret](../protocol/EAP-TLS.md#tls-12-needs-extended-master-secret).
- ⚠️ **What the alert path does not cover.** A TLS error in EAP-TEAP Phase 2 sends no alert. The identity reject happens before CertificateVerify, so a logged reject does not prove the certificate holder took part, and a peer that sends someone's public certificate with a non-matching User-Name can learn from the alert description whether the certificate is trusted and unrevoked (nothing is accepted; under TLS 1.2 the alert is in clear).
- ⚠️ **The binding needs `eap.tls.require_client_cert = true`.** With the default `false`, the server requests no client certificate, so EAP-TLS is server-authenticated only and any User-Name is accepted with an MSK. With `true`, a handshake that completes without a certificate is rejected (`no_peer_certificate`).
- ⚠️ **CA trust is identity-wide.** Every CA in `eap.tls.ca_path` can assert any user's identity (and, with anonymous NAIs, a mailbox in any realm). Name constraints do not bound the Subject CN fallback, and a CA constrained only by dNSName subtrees is not restricted in the rfc822Name or UPN entries it issues (RFC 5280 §4.2.1.10 applies per name form; webpki rejects only violations of same-form rfc822Name/otherName constraints). Keep partner or narrowly trusted CAs out of the EAP-TLS bundle, or constrain them with rfc822Name/otherName subtrees.
- ⚠️ **Case of the User-Name.** Domain parts and dNSNames match case-insensitively, but on the named path the User-Name is passed to attribute lookup, policy, accounting and backends exactly as the NAS sent it (`alice@CORP.EXAMPLE` for a SAN `alice@corp.example`). Backends keyed by User-Name must compare case-insensitively, for example `lower(username) = lower($1)` in a PostgreSQL `attributes_query`, or a per-user restriction can be missed. The policy engine already compares User-Name case-insensitively, but does not ignore extra spaces.
- ⚠️ **Anonymous NAI (RFC 9190 §2.1.8)** *(v0.14.0)* is opt-in (`eap.tls.allow_anonymous_identity`, default `false`, TLS 1.3 only). The authorized identity is then the certificate's single in-realm rfc822Name/UPN (domain lowercased), never the outer `@realm`. The privacy it gives covers the access link only: the Peer-Id is returned as User-Name in the Access-Accept (in clear on UDP hops) and appears in the success log line and the audit record.
- ✅ **Log injection (CWE-117)** *(v0.14.0)*: in every module of the server, text supplied by a peer, a directory or a database (User-Name, NAS-Identifier, realm, DNs, RadSec and management client certificate names, TLS and backend error text) is escaped and limited to 512 bytes per value (a cut value ends in `...[truncated]`), so a newline or terminal escape in it cannot forge or split a log line. Structured fields are also quoted (`username="alice"`), so a space or `=` cannot forge a second field; log parsers that match the unquoted `username=alice` need updating.
- ⚠️ **Log output not covered.** Log events of libraries are not escaped by the server: `sqlx` logs PostgreSQL NOTICE and WARNING messages as the database sent them, so do not raise notices that quote a User-Name, or turn the target off (`RUST_LOG=info,sqlx::postgres::notice=off`). Configured names and file paths are written as configured. In the JSON audit log, `serde_json` escapes C0 control characters but not DEL, U+0085, U+2028, U+2029 or bidirectional characters, and values there have no length limit.
- ⚠️ **EAP-TEAP** (RFC 9930): TLS tunnel and TLV protocol with RFC-correct Crypto-Binding; inner methods producing real keying material are still pending.
- ✅ **EAP-TEAP authorizes the inner identity** *(v0.14.0)*: attribute lookup, policy, audit and the Access-Accept User-Name use the identity that authenticated inside the tunnel, never an unauthenticated outer name. With a named outer identity the inner identity must equal it; an anonymous-form name (`@realm`, `anonymous@realm`) is never itself authenticated or authorized, even if a user record carries it, so a policy rule keyed on `@realm` does not match TEAP users. A refused inner identity fails like a wrong password (one SHA-384 comparison, same Result TLV), and reject lines never name the inner identity or certificate values.
- ✅ **EAP-TEAP Phase 1 certificate bound to the inner identity** *(v0.14.0)*: with `require_client_cert` (from `eap.teap_tls`, or `eap.tls` when `teap_tls` is absent), or whenever the peer presents a certificate, the certificate must name the inner identity under the EAP-TLS SubjectAltName/CN rules. The check runs before the Crypto-Binding Request and whatever the password result, and a failure ends with Result=Failure and no MSK. A machine certificate paired with a user password is therefore rejected; certificate-only TEAP is not supported.
- ⚠️ **EAP-TEAP anonymous outer identity** *(v0.14.0)* is opt-in (`eap.teap_tls.allow_anonymous_identity`, default `false`, never inherited from `eap.tls`); the inner identity must be in the outer realm. With a required client certificate, use TLS 1.3: over TLS 1.2 the certificate is sent in clear and names exactly the identity the anonymous NAI hides, and such conversations are not rejected. As with EAP-TLS, the authorized identity crosses RADIUS hops in the Access-Accept (in clear on UDP). No Error TLV tells the peer why a TEAP attempt failed; that is deliberate, so the server is not a realm or certificate oracle.
- ✅ **Message-Authenticator** is required on every EAP Access-Request (RFC 3579 §3.1, §3.2, Blast-RADIUS / CVE-2024-3596 mitigation) and added to every Access-Accept, Access-Reject and Access-Challenge *(v0.14.0; before, only to those with EAP-Message)*.
- ⚠️ **Message-Authenticator on requests without EAP** *(v0.15.0)* is required only from UDP clients with `require_message_authenticator: true`; the default is not required. Without the key, a man in the middle can remove the attribute, and EAP-Message with it, and the server processes the altered request. A warning at startup and in `--validate` names the clients without it. Give each client its own secret: another enabled client with the same secret and without the key undoes the protection. See [require_message_authenticator](../configuration/clients.md#require_message_authenticator).
- ✅ **Home server replies** *(v0.14.0)*: the proxy verifies the Message-Authenticator before it uses or relays a reply, and drops a reply from a UDP home server that has none (CVE-2024-3596). ⚠️ With `require_message_authenticator: false` on a home server, a man in the middle can forge its replies to logins without EAP; prefer RadSec for a home server that cannot send the attribute. See [Message-Authenticator of Home Server Replies](../proxy/README.md#message-authenticator-of-home-server-replies).
- ❌ EAP-TTLS and PEAP are not planned; use EAP-TLS or EAP-TEAP.
- ✅ **MS-MPPE-Send-Key / MS-MPPE-Recv-Key** (RFC 2548 §2.4) are attached to the EAP Access-Accept, salt-encrypted under the client secret, so the NAS receives the PMK for the 802.11i 4-way handshake (since v0.11.0). The proxy re-encrypts them (and Tunnel-Password) for the NAS and re-keys User-Password / Message-Authenticator for the home server.

## Authentication Backend Selection

*(v0.14.0)* `auth_backend` (`users` | `ldap` | `postgres`) selects exactly one credential backend:

- ✅ **Fail closed, no chaining**: a backend error is an Access-Reject and never falls through to `users` or another store (interop 28a/28b: directory or database stopped → Access-Reject).
- ✅ **No silent authority change**: an `ldap` or `postgres` block that is not selected, a `users` list beside a directory backend, and any `eap` block with LDAP or PostgreSQL are refused at load. With an `eap` block the server never consults LDAP and EAP-TLS does not query the directory; with PostgreSQL the certificate alone would decide access, so a disabled database user would still get in. Accepting either combination would let an operator believe the store authorizes users when it does not.
- ✅ **Connect or fail** at startup; errors never carry a password.
- ✅ **Authorization attributes fail closed**: backend attributes are encoded by data type from an allow-list (no Vendor-Specific, so no MS-MPPE key, no Tunnel-Password, no protocol-control types); a bad row, a failed lookup or an LDAP cache miss is an Access-Reject, never an Accept without the attributes.
- ✅ **Published placeholders refused**: a shared secret, user password or backend password starting with `CHANGE_ME` fails the load, so the `deploy/base` Secret cannot run with its public defaults.
- ✅ **EAP with PostgreSQL is refused** (user decision): EAP-TLS access is decided by the client certificate, so a user disabled or deleted in PostgreSQL would still be accepted.
- ⚠️ **PAP needs the cleartext password at the server**: with LDAP or PostgreSQL every request is PAP, whose User-Password is protected on UDP only by MD5 and the shared secret. Use RadSec for PAP with a directory or database backend; on UDP keep client entries narrow (/32, /128) and secrets strong.

## LDAP Backend

The LDAP/Active Directory handler (`LdapAuthHandler`, selected with `auth_backend = "ldap"` *(v0.14.0 in the binary)*; PAP only) searches for the user with the operator's `search_filter`, then binds as the entry it found with the user's password:

- ✅ **Filter injection (CWE-90)**: User-Name is escaped per RFC 4515 §3 (`*` `(` `)` `\` NUL become `\2a` `\28` `\29` `\5c` `\00`) before it replaces `{username}`, so it can only ever be an assertion value, never a wildcard or a new filter branch (v0.14.0).
- ✅ **No unauthenticated bind**: an empty User-Name or password is rejected before any LDAP traffic; RFC 4513 §5.1.2 lets a server answer a bind with a name and an empty password as success (v0.14.0).
- ✅ **No ambiguous identity**: a search that matches more than one entry is rejected rather than binding as the first one; the bind DN always comes from the search result, never from User-Name (v0.14.0).
- ✅ **Transport**: `ldaps://`, or `ldap://` upgraded with StartTLS (`starttls = true`, RFC 4511 §4.14) before any other operation. TLS uses the RadSec profile through `usg-fips-tls` (rustls + aws-lc-rs): TLS 1.3, `TLS13_AES_256_GCM_SHA384` and ML-KEM-1024 only, resumption disabled. A refused StartTLS or a failed handshake closes the connection without a Bind; there is no cleartext fallback (v0.14.0).
- ✅ **Directory authentication**: the certificate must chain to the `ca_path` bundle (required for TLS; no OS or public roots) and match the URL host in a subjectAltName (RFC 4513 §3.1.3). `verify_tls = false` is rejected, and a build without the `tls` feature rejects every TLS URL (v0.14.0).
- ✅ **Cleartext refused by default**: a simple Bind over `ldap://` without StartTLS fails construction unless `allow_cleartext_bind = true` (RFC 4513 §5.1.3, §6.3.3). With the opt-in, a warning is logged at construction and on every cleartext Bind. A server list that mixes TLS and cleartext endpoints is always rejected, so breaking the TLS connection cannot force failover to a cleartext Bind (v0.14.0).
- ✅ **Credential handling**: `bind_password` is held in `Zeroizing` memory and prints as `<redacted>` in `Debug`, including inside the server `Config`; no error or log line carries a password. User-Name, DNs and directory error text are escaped in log fields, so CR/LF cannot forge lines (v0.14.0).
- ✅ **Attribute cache**: filled only after the user's Bind succeeds, capped by `attribute_cache_max_entries` and expired after `attribute_cache_ttl_secs` (v0.14.0).
- ✅ Shown by unit tests, an in-process fake directory, and interop scenarios 25, 27a and 28a against OpenLDAP 2.6 / OpenSSL 3.5 over `ldaps://` (TLS 1.3 / `TLS_AES_256_GCM_SHA384` logged by slapd, `*` reaching the directory as `\2A`, a classical-only directory stopping the start, no password in the server log) *(v0.14.0)*. StartTLS and Active Directory are not exercised against a real server.
- ⚠️ **Active Directory (SChannel) is not supported over `ldaps://` or StartTLS**: it cannot negotiate TLS 1.3 with ML-KEM-1024, and there is no compatibility mode. A TLS-terminating proxy in front of the domain controllers leaves the proxy-to-DC hop outside the CNSA 2.0 profile.
- ⚠️ Residual risks: the directory certificate is not checked for revocation; the negotiated TLS parameters are not checked after the handshake (ldap3 owns the stream; the offered-only parameter set is the control); directory certificates are classical (RSA/ECDSA).
- ⚠️ `allow_cleartext_bind` accepts any host, not only loopback; user Binds open a connection and TLS handshake each, outside `max_connections`.
- ⚠️ The authenticated name is not canonicalized: a User-Name in another case, or with extra spaces that the directory ignores, may authenticate and is what policy and audit see. The policy ignores case but not spaces, so a rule for one User-Name may not apply to every spelling that the directory accepts. Restrict the account in the directory instead. For library embedders only, the attribute cache is keyed by the raw User-Name and read on any Accept for that name; the binary refuses EAP with LDAP, so it cannot reach that case.
- ⚠️ ldap3's buffers holding the bind password are not zeroized (see [Secrets and Key Material in Memory](#secrets-and-key-material-in-memory)); `Config::to_file` writes `bind_password` in plaintext. Supply it as `${LDAP_BIND_PASSWORD}` from a Kubernetes Secret *(v0.14.0)*.

See [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md#4-authentication-backends--partial) for the full list.

## PostgreSQL Backend

The PostgreSQL authentication handler (`PostgresAuthHandler`) is selected with `auth_backend = "postgres"` *(v0.14.0 in the binary)*; the accounting store (`PostgresAccountingHandler`) with `accounting_backend = "postgres"` *(v0.14.0)*; see [Accounting](#accounting). Every connection they open goes through an in-process TLS bridge, because sqlx cannot be given a TLS configuration (v0.14.0):

- ✅ **Transport**: radius-server sends the PostgreSQL `SSLRequest` and runs the TLS handshake itself with the RadSec/LDAP profile through `usg-fips-tls` (rustls + aws-lc-rs): TLS 1.3, `TLS13_AES_256_GCM_SHA384` and ML-KEM-1024 only, resumption and 0-RTT off, ALPN `postgresql`. The negotiated parameters are re-checked with `enforce_fips_parameters` before any PostgreSQL byte is relayed. sqlx is compiled without TLS and reaches the bridge over a private Unix socket.
- ✅ **Server authentication**: the certificate must chain to the `ca_path` bundle (required; no OS or public roots) and match `host` in a subjectAltName (RFC 9525).
- ✅ **No downgrade**: only an `S` answer to the `SSLRequest` proceeds, read as a single unbuffered byte (CVE-2021-23222 class); the body of an error answer is never read or shown (CVE-2024-10977 class); there is no cleartext fallback.
- ✅ **Password authentication**: requests for the cleartext password or an MD5 hash are refused before sqlx answers them, so neither is ever sent; SCRAM-SHA-256 runs inside the TLS session.
- ✅ **Fail-closed configuration**: no URLs and no `sslmode`; cleartext only with `allow_cleartext` (exclusive with `ca_path`, warned about for every pool); builds without `tls`, and non-Unix builds, refuse TLS configurations.
- ✅ **Local hop**: the socket directory is 0700 (exclusive create, random name), the socket 0600, and only this process (same uid and PID) may connect. `socket_dir` is resolved once and must not be writable by other users unless sticky; see the Kubernetes guidance in [PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md#bridge-socket-directory-and-kubernetes).
- ✅ **Credential handling**: the role password is held in `Zeroizing` memory, prints as `<redacted>` in `Debug`, and never appears in errors or logs; `${VAR}` expansion is single-pass, so an environment value is never re-expanded or echoed.
- ✅ Shown by unit tests against an in-process mock server and by interop scenario 18 against PostgreSQL 18 / OpenSSL 3.5 (TLS 1.3, `TLS_AES_256_GCM_SHA384` and ML-KEM-1024 confirmed by both ends; wrong CA, host-name mismatch, a classical-groups server and `md5` / `password` pg_hba methods refused).
- ⚠️ Residual risks: no SCRAM channel binding (sqlx sends `n,,`); the database certificate is not checked for revocation; sqlx's copy of the password and the SCRAM-derived keys are not zeroized; the PostgreSQL protocol crosses the in-process socket in plaintext; `PGOPTIONS` from the environment is still read; server certificates are classical (use ECDSA P-384 or RSA ≥ 3072).
- ⚠️ PostgreSQL 18 or later built with OpenSSL 3.5 or later is required; there is no compatibility mode.
- ✅ **Stored passwords** *(v0.14.0)*: only PBKDF2-HMAC-SHA-512 PHC verifiers (`password_hash = "pbkdf2"`; 210000 ≤ i ≤ 10000000, salt ≥ 16 octets, key ≥ 32 octets), checked before any derivation (a repeated `i` or `l`, or a missing `l` with a key other than 32 octets, is refused); derived and compared in constant time by `aws_lc_rs::pbkdf2::verify`, which zeroizes the derived key after a completed derivation; concurrent derivations bounded by the CPU count with a 5 s wait before Access-Reject; an unknown user or a refused verifier costs one dummy derivation. Known-answer vectors from an independent Python producer and published PBKDF2-HMAC-SHA-512 vectors; interop 26a/26i against PostgreSQL 18.
- ⚠️ Timing equalization assumes verifiers stored at exactly 210000 iterations; at higher counts an observer holding a NAS secret can tell existing accounts from missing ones by response time.
- ⚠️ PBKDF2-HMAC-SHA-512 runs in aws-lc-rs (AWS-LC), the library the TLS stack uses *(v0.14.0; before, RustCrypto `pbkdf2`)*. This repository builds aws-lc-rs without its `fips` feature, so neither PBKDF2 nor TLS runs in the FIPS 140-3 validated AWS-LC module (CNSA 2.0 algorithm, non-validated build); a `fips` build is on the [ROADMAP](../development/ROADMAP.md).
- ⚠️ The role logs in with SCRAM-SHA-256 (SHA-256, below the CNSA 2.0 hash floor) inside the TLS 1.3 / ML-KEM-1024 bridge; its classification under the project's compliance policy is an open question.
- ⚠️ `allow_cleartext` has no TLS, no server authentication and no MD5/cleartext refusal, and is not limited to loopback hosts. Lab use only.

See [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md#4-authentication-backends--partial) ("PostgreSQL transport and credential handling", "PostgreSQL limitations").

## Accounting

*(v0.14.0)* `accounting_backend` selects `memory` (default, not durable), `file` or `postgres`. With `file` or `postgres`:

- ✅ **Fail closed (RFC 2866 §2)**: the Accounting-Response is sent only after the record is durably written (`sync_data` for the file, a committed transaction with `synchronous_commit = on` for PostgreSQL). On any failure no response is sent, an error is logged with escaped values and `radius_accounting_records_not_stored_total` increases; the NAS retransmits and the retransmission is processed again. Over RadSec the connection is closed (`radius_radsec_connections_closed_total{reason="accounting_not_stored"}`) so the NAS resends on a new one (RFC 6613 §2.6.1).
- ✅ **Authenticated before anything is written**: the Accounting-Request's Request Authenticator (RFC 2866 §3) is verified in constant time before the request cache and the store; a failure is silently discarded and nothing is cached or written.
- ✅ **Replay of answered requests**: a byte-identical retransmission from the same address and port within `request_cache_ttl` gets the cached Accounting-Response and is not recorded again. The cache key includes a SHA-384 digest over the shared secret and the whole request, compared in constant time, so a reply is never replayed under another secret.
- ✅ **File store hardening** (CWE-59, CWE-367, CWE-379, CWE-93, CWE-117): the file is created 0600 and opened with `O_NOFOLLOW`; a symlink, non-regular file, hard link, file with group or other bits, unsafe parent directory or the audit log under another name is refused at startup. Every string field is escaped, so a User-Name or Acct-Session-Id cannot forge or split a record (interop 30c, 30f).
- ✅ **SQL**: static statements with bound parameters only; one transaction per event; the accounting role is separate from the authentication role and its password is held in `Zeroizing` memory and never logged (interop 29i).
- ⚠️ **No replay protection beyond the cache** (RFC 2866): over UDP, a captured request replayed after the TTL is recorded again (a replayed Start adds an active PostgreSQL session row, leaving the closed record unchanged; a replayed Accounting-On or Accounting-Off closes the NAS's sessions, those that started since included). Use RadSec.
- ✅ **Append-only PostgreSQL records (NIST SP 800-53 AU-9)**: separate owner, writer and retention roles. The server's role can add records, but cannot delete them or change a stored event or closed session. The server refuses to start with a role that could, unless `accounting_database.allow_privileged_role` is set (warning at every start). Retention runs in the database under a separate role (interop 29r–29ae). See [PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md#roles-and-privileges).
- ⚠️ **What append-only does not cover**: a compromised server can still add false records, change or close active sessions, and stop ingest by changing its role's password or settings. The role check runs at startup only and does not find SECURITY DEFINER functions of privileged roles other than the owner. The owner role and superusers can erase records.
- ⚠️ **Session ownership**: active sessions, in PostgreSQL and in the live view, are keyed by the authenticated source address, the NAS the packet names (NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier) and Acct-Session-Id. A client cannot touch the sessions of another source address, whatever it names. The named NAS is not authenticated: behind one address (a proxy), a NAS that names another can overwrite or close that NAS's active rows. The events table keeps every request. One client entry per NAS limits this.
- ⚠️ **File store integrity**: the file is not tamper-evident against the server's own UID, and the parent directory's owner is not checked.
- ⚠️ **Availability**: a hung `sync_data` or a black-holed database connection has no client-side timeout (PostgreSQL statements are bounded at 5 s and pool acquisition by `acquire_timeout_secs`); waiting accounting requests share a NAS's UDP in-flight slots with its Access-Requests. On Kubernetes the accounting file is per pod, capped by the `logs` volume's `sizeLimit` and lost with the pod.
- ⚠️ Status-Server is still answered while the accounting store fails (deliberate; authentication still works).

## Secrets and Key Material in Memory

*(v0.14.0)* Secrets are held in types that overwrite their memory when dropped (`zeroize`). This shortens the time a secret can be recovered from freed memory; it does not remove every copy.

**Wiped on drop:**

- ✅ **Configuration**: the file text, shared secrets (server, client and home server), user passwords, the LDAP bind password, the PostgreSQL passwords, and the values read and built by `${VAR}` expansion.
- ✅ **Per request**: the client secret, decrypted User-Password, MS-MPPE and Tunnel-Password values, their keystreams and MD5 inputs, and HMAC state.
- ✅ **EAP keys**: TLS exporter output, MSK and EMSK, and the EAP-TEAP key schedule (IMSK, IMCK, S-IMCK, CMK).
- ✅ **TLS private keys** (EAP, RadSec listener and client, management API): the file text and decoded key that this server owns. rustls wipes the copy it is given.

**Not shown in output:**

- ✅ `Debug` output of the configuration redacts every secret.
- ✅ Errors from loading TLS certificate, key and CA files never contain file content. Before this change, a key file that had lost its line breaks put the whole key in the error text; for EAP that error was logged. If an older version logged such an error, treat that key as compromised and replace it.

**Not wiped:**

- ⚠️ **Private keys are not completely wiped.** The PEM decoder (`rustls-pki-types`) frees its base64 copy of the key unwiped on every load. A certificate or CA file that also contains a key leaves the same copy, so keep keys in separate files.
- ⚠️ `${VAR}` values stay in the process environment.
- ⚠️ Library internals: serde_json's buffer for values with JSON escapes, state inside the `md5` crate, parts of the HMAC state on the stack, sqlx's password copy and SCRAM keys, ldap3's request buffers, and rustls's plaintext buffer.
- ⚠️ The peer's EAP-TEAP password in the parsed inner TLV.
- ⚠️ Packet and reply buffers, including cached replies. On RadSec hops the passwords and MS-MPPE keys in them are encrypted only under the public `"radsec"` secret, so they are close to cleartext.
  - A reply is kept for `request_cache_ttl` and up to a quarter of it more (60 to 75 s by default). Relayed replies of the proxy are now kept too, counted from the answer *(v0.15.0)*; their MS-MPPE keys and Tunnel-Passwords are encrypted under the NAS's secret.
  - A request that waits in the proxy keeps its User-Password in memory, encrypted under the home server's secret, until the reply or the proxy's Access-Reject *(v0.15.0)*. If the login moves to another home server, the password is encrypted again under that server's secret, and the first packet is freed, not overwritten. When no reply comes this is 15 to 18 s by default, up to about 22 s if the reject cannot be sent, and longer with [longer timers](../proxy/README.md#time-to-the-access-reject) (calculated). The memory is then freed, not overwritten. Towards a RadSec home server that secret is the public `"radsec"`.
- ⚠️ Stored password verifiers read from PostgreSQL, the request-cache digest, and copies the compiler leaves on the stack.
- ⚠️ A key or configuration read from a pipe can leave parts behind while the read buffer grows; use regular files. A key file configured as a CRL is refused, but not wiped.
- ⚠️ Core dumps and swap are not prevented by the server. Disable core dumps and use no swap, or encrypted swap, on the host.

The evidence is compile-time type assertions and code review. No test in the suite observes memory being wiped at run time.

## Future Enhancements

Remaining security work:

1. **RadSec**: DTLS transport, certificate hot-rotation and pinning, proxying under the inbound RadSec listener, concurrent requests on one connection
2. **EAP**: EAP-TEAP inner methods with real IMSK; the RFC 9427 key schedule for EAP-TEAP over TLS 1.3; OCSP stapling; authorization before the success indication; certificate-only EAP-TEAP and machine-certificate + user-password chaining (Identity-Type Machine, several Peer-Ids); Chargeable-User-Identity (RFC 4372) for anonymous NAIs
3. **Revocation**: delta and Issuing Distribution Point CRLs, hot reload of static CRL files, CRL and OCSP material fetched ahead of the handshake (inbound and outbound)
4. **Modern Crypto for UDP**: the UDP transport is bound to MD5 by RFC 2865; prefer RadSec rather than waiting for stronger UDP primitives
5. **LDAP**: authorization (group or entry lookup) for EAP-TLS identities, check the directory certificate for revocation, restrict `allow_cleartext_bind` to loopback, bound user Binds and return group attributes with the Accept instead of through the User-Name-keyed cache, canonicalize the authenticated name, and run the integration tests against a real directory
6. **PostgreSQL**: checking EAP-TLS certificate identities against the `users` table, a FIPS build (aws-lc-rs `fips`) so that PBKDF2 and TLS run in the validated module, check the database certificate for revocation, SCRAM channel binding (needs sqlx support), TLS client-certificate authentication as an alternative to SCRAM-SHA-256, and an upstream sqlx hook for an injected rustls `ClientConfig` so the bridge can be removed
7. **Accounting**: an owner procedure for stale active sessions, an Event-Timestamp freshness window, repeating the PostgreSQL role check after startup, comparing table columns at startup, an owner check on the accounting file's parent, client-side store timeouts, and tamper-evident (HMAC-SHA-384 chained) file records
8. **Logging**: escape or drop the PostgreSQL notices that `sqlx` logs as received, and the control characters `serde_json` leaves in the audit log (CWE-117)
9. **Secrets in memory**: wipe the PEM decoder's copy of private keys, the parsed EAP-TEAP TLVs and packet buffers, replace the `md5` crate with `md-5`, and read secrets from files instead of the environment

## Security Checklist

Before deploying to production:

- [ ] RadSec transport enabled (`transport: "radsec"`) with a NAS client CA; `udp-insecure` only where unavoidable
- [ ] Proxy home servers reached over RadSec (`"transport": "radsec"` with a `tls` block and, where a CRL or OCSP responder exists, `tls.revocation`); `health_check.interval` at least 6 and below the home server's TLS idle timeout (20 for FreeRADIUS, whose default is 30); `failures_before_down` at least 2
- [ ] LDAP backend (if used) reached over `ldaps://` or StartTLS with `ca_path` set to the directory's issuing CA only, `allow_cleartext_bind` off, and a `search_filter` that matches exactly one entry per user
- [ ] `auth_backend` set explicitly; `usg-radius --validate` shows the intended backend and no unexpected warning; no `CHANGE_ME` value left
- [ ] `accounting_backend` set explicitly: `postgres` with more than one replica, or `file` shipped off the pod and rotated externally; no `memory` where accounting records are required
- [ ] PostgreSQL accounting (if used): the server's role has only the privileges from `grants.sql`, `allow_privileged_role` is not set, a retention period is set and the purge is scheduled under the retention role
- [ ] PostgreSQL users provisioned as `$pbkdf2-sha512$i=210000,l=64$…` verifiers with 16-octet random salts
- [ ] PostgreSQL backend (if used) on PostgreSQL ≥ 18 with OpenSSL ≥ 3.5 (`ssl_groups = 'MLKEM1024'`, `ssl_min_protocol_version = 'TLSv1.3'`, `scram-sha-256`, `hostnossl … reject`), `ca_path` set to the database's issuing CA only, `allow_cleartext` off, passwords supplied as `${VAR}`, and `socket_dir` on a volume mounted only into the radius container
- [ ] EAP-TLS with `eap.tls.require_client_cert: true`, `ca_path` holding only CAs trusted for every user, and client certificates whose SAN (or, without a SAN, CN) equals the User-Name the NAS sends
- [ ] `eap.tls.revocation` configured: without it a revoked certificate still logs in, and RFC 9190 §5.4 requires the check for TLS 1.3
- [ ] No NAS or script that needs PAP on a server with an `eap` block: PAP is refused there *(unreleased)*
- [ ] Backends keyed by User-Name compare it case-insensitively
- [ ] Management API protected (`mgmt.tls.client_ca_path` and `mgmt.access_policy_file` set, `mgmt.trust_forwarded_identity` not set to `true`)
- [ ] Strong shared secrets (16+ characters) for any `udp-insecure` clients
- [ ] Unique secrets per client
- [ ] `require_message_authenticator: true` on every `udp-insecure` client that sends the attribute in all its Access-Requests, and no `Message-Authenticator` warning left unexplained in `usg-radius --validate`
- [ ] Firewall rules restricting access
- [ ] Network isolation or VPN
- [ ] File permissions on config (chmod 600)
- [ ] No secrets in version control
- [ ] Private keys in their own files, not combined with certificates or CA bundles
- [ ] Core dumps disabled, and swap disabled or encrypted, on the server host
- [ ] Strong password policy
- [ ] Account lockout implemented
- [ ] Comprehensive logging enabled (`log_level: "info"`)
- [ ] JSON audit trail enabled (`audit_log_path` set to `"stdout"` or a collected file)
- [ ] Strict RFC compliance enabled (`strict_rfc_compliance: true`)
- [ ] Rate limiting configured appropriately: `rate_limit_*` and `max_concurrent_connections` raised for aggregating peers, the global limit left enabled, `radsec_handshake_timeout_secs` above the worst-case revocation fetch, `radsec_idle_timeout_secs` above the NAS watchdog interval, and no `max_bandwidth_bps` (deprecated)
- [ ] Request deduplication cache enabled
- [ ] Monitoring and alerting configured
- [ ] Incident response plan documented
- [ ] Regular security audits scheduled
- [ ] Secret rotation procedure defined
- [ ] Backup and recovery tested
- [ ] Log retention configured in the cluster log pipeline (collector + store)

## References

- [RFC 2865 - RADIUS](https://tools.ietf.org/html/rfc2865)
- [RFC 2866 - RADIUS Accounting](https://tools.ietf.org/html/rfc2866)
- [RFC 3579 - RADIUS EAP Support](https://tools.ietf.org/html/rfc3579)
- [RFC 5176 - Dynamic Authorization Extensions (CoA/Disconnect)](https://tools.ietf.org/html/rfc5176)
- [RFC 5216 - EAP-TLS](https://tools.ietf.org/html/rfc5216)
- [RFC 6613 - RADIUS over TCP](https://tools.ietf.org/html/rfc6613)
- [RFC 6614 - RADIUS over TLS (RadSec)](https://tools.ietf.org/html/rfc6614)
- [RFC 9190 - EAP-TLS 1.3](https://tools.ietf.org/html/rfc9190)
- [RFC 9930 - EAP-TEAP (obsoletes RFC 7170)](https://www.rfc-editor.org/rfc/rfc9930)
- [NIST SP 800-63B - Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)

## Next Steps

- [Server Configuration](../configuration/server.md)
- [Client Configuration](../configuration/clients.md)
- [Management API Authentication](mgmt-api-auth.md)
- [Monitoring and Logging](monitoring.md) (future)
