# Server Configuration

This guide covers the configuration of the USG RADIUS server.

## Configuration File

USG RADIUS uses JSON for configuration. The default configuration file is `config.json` in the working directory.

### Specify Custom Config File

```bash
cargo run -- /path/to/custom-config.json
# or
usg_radius /path/to/custom-config.json
```

## Configuration Structure

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "accounting_port": 1813,
  "secret": "testing123",
  "auth_backend": "users",
  "clients": [],
  "users": [],
  "verbose": false,
  "log_level": "info",
  "audit_log_path": "/var/log/radius/audit.log",
  "strict_rfc_compliance": true,
  "request_cache_ttl": 60,
  "request_cache_max_entries": 10000,
  "rate_limit_per_client_rps": 100,
  "rate_limit_per_client_burst": 200,
  "rate_limit_global_rps": 1000,
  "rate_limit_global_burst": 2000,
  "eap": {
    "enable_tls": true,
    "enable_teap": false,
    "session_idle_timeout_secs": 120,
    "max_sessions": 4096,
    "tls": {
      "cert_path": "/etc/radius/eap/server.pem",
      "key_path": "/etc/radius/eap/server.key",
      "ca_path": "/etc/radius/eap/supplicant-ca.pem",
      "require_client_cert": true
    }
  }
}
```

The `eap` block is optional; without it the server answers EAP-Message
requests with Access-Reject. See [EAP Settings](#eap-settings). The optional
`proxy` block forwards realms to home servers over UDP or RadSec; see
[Proxy Settings](#proxy-settings).

### Unknown keys and comments

*(v0.14.0, breaking)* The server refuses a key it does not know, anywhere in
the file: it prints the error, exits 1 and leaves the file unchanged. Earlier
versions ignored most unknown keys, so a misspelled `client_ca_path` left the
management API without client certificates.

```plain
Error: Unknown configuration keys: mgmt.tls.client_ca, clients[0].secrett (remove or correct them; a key that starts with _ is a comment)
```

The error gives the block path and the key, never the value, and lists at most
20 keys. A syntax error, or a value of the wrong type before the unknown key,
is reported first, so check again after each fix. Before an upgrade, run the
**new** binary against the existing file:

```bash
usg-radius --validate /etc/radius/config.json
```

Two kinds of extra key are allowed:

- A key that starts with `_` is a comment, in any block. A setting renamed to
  `_name` therefore has no effect, and its default applies.
- `$schema` at the root of the file, for editor support with
  [`config.schema.json`](../../../config.schema.json).

```json
{
  "$schema": "./config.schema.json",
  "_comment": "Lab server",
  "clients": [
    {
      "_comment": "Core switch",
      "address": "192.0.2.10",
      "secret": "${SWITCH_SECRET}"
    }
  ]
}
```

`users[].attributes` and `ldap.group_attribute_mapping` are maps whose keys you
choose. Any key is an entry there, also one that starts with `_`, so do not put
comments directly in them.

The same rules apply to the authorization policy (the file named by the
`POLICY_FILE` environment variable) and to the
[management access policy](../security/mgmt-api-auth.md)
(`mgmt.access_policy_file`). `--validate` checks the contents of both and exits
1 if one is invalid. If it cannot read a file, for example because the path
exists only in the container, it prints a warning that the file `was not
checked` and the exit status does not change. `POLICY_FILE` is checked only if
it is set in the environment of the `--validate` command.

### Checks on the two policy files

*(v0.14.0, breaking)* Startup and `--validate` also refuse conditions that
cannot work, because a deny or reject rule with one would have no effect.

- **Management access policy**: unknown condition keys, actions and resources,
  and values or operators that do not fit the key. See
  [Statements that are refused](../security/mgmt-api-auth.md#statements-that-are-refused).
- **Authorization policy**: a condition on an attribute that the server does not
  read, an `in_cidr` value that is not an address or range, and a pattern that
  does not compile. The attributes
  are `User-Name`, `NAS-IP-Address`, `NAS-IPv6-Address`, `NAS-Identifier`,
  `NAS-Port-Type`, `Called-Station-Id`, `Calling-Station-Id`, `Service-Type`,
  `Framed-Protocol`, `EAP-Type` and `Filter-Id`, in any case.
- **Authorization policy, reply values**: every value in every profile must fit
  its attribute, also in a reject profile and in one that no rule uses.

  | Attribute | Accepted value |
  |---|---|
  | `Session-Timeout`, `Idle-Timeout` | Whole number from 0 to 4294967295 |
  | `Tunnel-Type`, `Tunnel-Medium-Type` | Whole number from 0 to 16777215 |
  | `Termination-Action` | `Default` or `0`, `RADIUS-Request` or `1` |
  | `Tunnel-Private-Group-ID` | Text of 1 to 252 octets |
  | `Filter-Id`, `Class`, `Reply-Message`, and the profile's `reply_message` | Text of 1 to 253 octets |

`PUT /api/v1/policy` and `POST /api/v1/policy/dry-run` answer `400` to an
authorization policy that fails these checks. The `PUT` keeps the current one.

### When a condition cannot be decided

*(v0.14.0, breaking)* The authorization policy decides on the attributes that
the NAS sends. The server cannot tell whether a condition is met if the
attribute it tests is

- **missing** from the request,
- **repeated**, with instances that give different results, or
- **malformed**: a wrong length, no value, text that is not UTF-8, or text with
  a control character (a NUL at the end, for example).

This holds for every operator, `not_equals` included. The user is then accepted
**only if the reply is the same whatever the unclear value was**:

- A reject rule that cannot be decided counts as met. The user is rejected.
- An accept rule that cannot be decided is skipped. If a later rule or the
  `default_profile` accepts with the same attributes and the same
  `reply_message`, the user is accepted. If the reply would differ, for example
  in the VLAN, the user is rejected.
- A policy set whose own condition cannot be decided is treated in the same way:
  the user is accepted only if the reply does not depend on that set.

A condition that does not affect the result does no harm. In an `all`, one part
that is false makes the whole condition false, even if another part is unclear.
In an `any`, one part that is true makes it true.

`EAP-Type` is an exception. A login without EAP has no EAP type, and the server
knows that, so `EAP-Type` `equals` anything is false and `not_equals` is true.

The log line `Authorization policy denied access` and the audit record name the
policy set, the rule, the attribute and the cause, for example
`Called-Station-Id missing`. They never contain the value.

#### Allowing for a NAS that does not send an attribute

The condition type `present` is true if the request carries the attribute,
whatever its value. It can always be decided. Use it to say that a missing
attribute is normal. In this policy wireless users get VLAN 20 and all others get
VLAN 10. A NAS that does not send `NAS-Port-Type` gets VLAN 10. Without the
`present` condition its users would be rejected, because the VLAN is unclear.

```json
{
  "policy_sets": [
    {
      "id": "all",
      "name": "All users",
      "rules": [
        {
          "id": "wireless",
          "name": "Wireless",
          "condition": {
            "type": "all",
            "conditions": [
              { "type": "present", "attribute": "NAS-Port-Type" },
              {
                "type": "attr",
                "attribute": "NAS-Port-Type",
                "operator": "contains",
                "value": "wireless"
              }
            ]
          },
          "profile": "guest"
        },
        {
          "id": "others",
          "name": "All others",
          "condition": { "type": "always" },
          "profile": "staff"
        }
      ]
    }
  ],
  "authz_profiles": [
    {
      "id": "guest",
      "name": "Guest VLAN",
      "effect": "accept",
      "attributes": [
        { "name": "Tunnel-Type", "value": "13" },
        { "name": "Tunnel-Medium-Type", "value": "6" },
        { "name": "Tunnel-Private-Group-ID", "value": "20" }
      ]
    },
    {
      "id": "staff",
      "name": "Staff VLAN",
      "effect": "accept",
      "attributes": [
        { "name": "Tunnel-Type", "value": "13" },
        { "name": "Tunnel-Medium-Type", "value": "6" },
        { "name": "Tunnel-Private-Group-ID", "value": "10" }
      ]
    }
  ]
}
```

!!! warning
    `present` in front of a restriction switches the restriction off for every
    request without the attribute. Use it only if you know which NASes leave the
    attribute out, and name them in the rule, for example with a second condition
    on `NAS-Identifier`, if the restriction matters.

#### Testing a policy

`POST /api/v1/policy/dry-run` and **Simulate** on the UI's Policy page give the
decision that the server would take for a sample request. The body of the API
request has two members: `policy`, the policy document, and `request`, the sample.
A repeated attribute is a list of strings. An empty string stands for a malformed
value. A `request` looks like this:

```json
{
  "attributes": {
    "NAS-Identifier": "switch-01",
    "Called-Station-Id": ["staff", "guest"]
  }
}
```

Leave an attribute out to see what happens if a NAS does not send it. If the
user is rejected and a condition could not be decided, the answer lists it under
`undecided`, with the policy set, the rule and the attributes.

### Policies without policy sets

*(v0.14.0, breaking)* `default_profile` also applies if `policy_sets` is
empty, so a policy with only a reject profile as default rejects every user. With
no policy set and no `default_profile` the policy is not applied, and every
authenticated user is accepted. If such a policy has profiles, the server logs a
warning at startup and after a `PUT`, and `--validate` prints it.

### Limits of the authorization policy

- **It relies on what the NAS sends.** A NAS can send any value. Prefer rules
  that accept known values, and end with a reject profile as `default_profile`.
- **Some conditions never match but are not refused.** `NAS-Port-Type`,
  `Service-Type`, `Framed-Protocol` and `EAP-Type` are compared by name: write
  `Wireless-802.11`, not `19`. A type without a name in the server is compared as
  its number; this includes the wireless types 22 to 24, which
  `contains wireless` does not match. Write an IPv6 address under `equals` in its
  short form (`2001:db8::1`), or use `in_cidr`. Use `in_cidr` only on the two
  address attributes. Test each reject rule with a request that it must reject.
- **`Filter-Id` does not belong in an Access-Request** (RFC 2865 §5.44). A
  condition on it can normally not be decided, so do not use one.
- **`User-Name` is compared as the user typed it**, ignoring case. An LDAP
  directory may also ignore extra spaces, so a rule for one `User-Name` may not
  apply to every spelling that the directory accepts. Do not rely on such a rule
  alone to restrict a user; restrict the account in the directory.
- **Replies are compared as they are written.** `Default` and `0` for
  `Termination-Action` count as different replies.
- **`reply_message` is for logins without EAP.** *(v0.14.0)* RFC 3579 §2.6.5
  forbids Reply-Message beside EAP-Message, so an EAP login never gets it, nor a
  `Reply-Message` in `attributes`. The rest of the profile is sent. The server
  logs at debug level that it left the text out. The dry-run still shows it, and
  two accept profiles that differ only in the text still count as different
  replies.
- If a profile lists `Session-Timeout`, `Idle-Timeout`, `Termination-Action` or a
  tunnel attribute twice, only the last one is sent.
- If the reply would be longer than 4096 octets, the user gets an Access-Reject
  *(unreleased; before, no reply)*.
- If the policy denies an EAP-TLS login over TLS 1.3 or an EAP-TEAP login, the device has
  already been told that the login worked, and can wait until it times out. The NAS
  gets the Access-Reject and keeps the port closed. Known gap, see
  [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md).

## Server Settings

### listen_address

The IP address the server binds to.

- **Type**: String (IP address)
- **Default**: `"::"`
- **Valid values**:
  - `"::"` - Dual-stack: Listen on all IPv6 and IPv4 interfaces (recommended)
  - `"0.0.0.0"` - IPv4-only: Listen on all IPv4 interfaces
  - `"127.0.0.1"` - IPv4 localhost only
  - `"::1"` - IPv6 localhost only
  - `"192.168.1.10"` - Specific IPv4 interface
  - `"fe80::1"` - Specific IPv6 interface

**Example:**

```json
{
  "listen_address": "::"
}
```

!!! tip
    Use `"::"` for dual-stack production deployments (accepts both IPv4 and IPv6).
    Use `"127.0.0.1"` or `"::1"` for localhost-only testing.

### listen_port

The UDP port for authentication traffic (Access-Request, and Status-Server
answered with Access-Accept). Accounting has its own socket, see
[`accounting_port`](#accounting_port).

- **Type**: Integer
- **Default**: `1812`
- **Valid range**: 1-65535
- **Standard ports**:
  - 1812: RADIUS authentication (RFC 2865)
  - 1813: RADIUS accounting (RFC 2866)
  - 1645/1646: Legacy RADIUS ports

**Example:**

```json
{
  "listen_port": 1812
}
```

!!! warning
    Changing from standard port 1812 requires configuring all clients to use the custom port.

### accounting_port

Where Accounting-Request (RFC 2866) is accepted over UDP. The default binds a
second UDP socket on `listen_address:1813` next to the authentication socket,
so a NAS sends accounting to the standard port and gets its Accounting-Response
back from source port 1813. A Status-Server received on this socket is answered
with Accounting-Response (RFC 5997 §4.2).

- **Type**: Integer (1-65535) or one of the strings `"shared"`, `"disabled"`
- **Default**: `1813`
- **Forms**:
  - An integer: bind a dedicated accounting socket on that port. The same
    `listen_address` is used, so dual-stack (`"::"`) binding applies to both
    sockets. Accounting-Request arriving on the authentication port is
    silently discarded (one warn-level log line, no reply).
  - `"shared"`: no second socket; Accounting-Request is accepted on the
    authentication socket. This is the behaviour of releases before the
    accounting socket existed.
  - `"disabled"`: no second socket; Accounting-Request over UDP is discarded.

Access-Request on the accounting socket is always discarded. A failure to
bind the accounting socket is fatal, like a failure to bind the
authentication socket.

**Example:**

```json
{
  "listen_port": 1812,
  "accounting_port": 1813
}
```

**Validation:**

- `0` is rejected: `accounting_port cannot be 0 (use "disabled" or "shared")`
- A value equal to `listen_port` is rejected: `accounting_port 1812 must differ from listen_port`
- Any string other than `"shared"` or `"disabled"` fails to parse

!!! note
    Ignored under `transport = "radsec"`: authentication, accounting and
    Status-Server share the single TLS connection on 2083/tcp (RFC 6614 §2.5).

!!! warning "Migration"
    Earlier releases bound only `listen_port` and accepted accounting there.
    With the default `accounting_port: 1813`, a NAS still sending
    Accounting-Request to the authentication port gets no reply and
    retransmits. Either point the NAS's accounting server at 1813, or set
    `"accounting_port": "shared"` until every NAS has moved. The shipped
    `examples/configs/*.json` and the Kubernetes manifest set the key
    explicitly.

### secret

The top-level `secret` field is retained for configuration compatibility.
The UDP listener requires at least one enabled entry in `clients` and uses
the secret of the first matching enabled entry. Scope each entry to the NAS
address or CIDR and set its secret explicitly, for example through `${NAS_SECRET}`.
RadSec authenticates NAS connections using TLS certificates.


### verbose

Enable verbose logging.

- **Type**: Boolean
- **Default**: `false`

**Example:**

```json
{
  "verbose": true
}
```

When enabled, logs include:

- All packet details
- Attribute contents
- Authentication decisions
- Cryptographic operations

!!! warning
    Verbose mode may log sensitive information. Use only for debugging.

### log_level

Structured logging level (replaces verbose flag).

- **Type**: String
- **Default**: `"info"`
- **Valid values**: `"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"`

**Example:**

```json
{
  "log_level": "debug"
}
```

**Environment Override:**

```bash
RUST_LOG=debug usg_radius
```

### audit_log_path

Path to JSON audit log file for compliance and forensics.

- **Type**: String (optional)
- **Default**: `null` (disabled)
- **Format**: JSON lines

**Example:**

```json
{
  "audit_log_path": "/var/log/radius/audit.log"
}
```

When enabled, logs all security events in JSON format:

- Authentication attempts, successes, failures
- Rate limit violations and connection-limit refusals (`connection_limit_exceeded`)
- Unauthorized client attempts
- Duplicate request detection

Rate-limit, connection-limit and unauthorized-client records for dropped
requests are sampled: at most one per event type per 10 s, each carrying the
number of events suppressed since the previous one. The Prometheus counters
count every event.

!!! tip
    Use `logrotate` to manage audit log rotation and retention.

### strict_rfc_compliance

Enable strict RFC 2865 compliance validation.

- **Type**: Boolean
- **Default**: `true` (recommended)

**Example:**

```json
{
  "strict_rfc_compliance": true
}
```

When enabled:

- ✅ Enforces required attributes (User-Name, User-Password/CHAP-Password)
- ✅ Validates enumerated values (Service-Type 1-13, etc.)
- ✅ Type-specific validation (string UTF-8, integer/IPv4 lengths)
- ✅ Rejects malformed packets

When disabled (lenient mode):

- ⚠️ Only enforces critical requirements
- ⚠️ Allows invalid enumerated values for compatibility
- ⚠️ Use only if you have non-compliant RADIUS clients

!!! danger "Security Recommendation"
    Keep strict mode enabled unless you have legacy clients that don't comply with RFC 2865.

### request_cache_ttl

Request deduplication cache time-to-live in seconds.

- **Type**: Integer
- **Default**: `60`
- **Valid range**: 1-3600

**Example:**

```json
{
  "request_cache_ttl": 60
}
```

Prevents replay attacks by caching request authenticators. Within the TTL a
byte-identical retransmission of an answered Access-Request or
*(v0.14.0)* Accounting-Request (a NAS that lost the reply), from the same
address and port, gets the cached reply again, unchanged (RFC 5080 §2.2.2), and
an Accounting-Request is not recorded a second time; other duplicates are
dropped. An Accounting-Request that got no response (its record could not be
stored) is removed from the cache, so its retransmission is processed again.
After the TTL a copy is new again: an accounting replay is then recorded
again. Keep the TTL longer than your NASes' retransmission
schedule.

*(v0.15.0)* This includes Access-Requests that the proxy forwarded. For
these the TTL counts from the answer, not from the request: until the answer
the request is remembered and its retransmissions are dropped, so that it is not
forwarded a second time. `request_cache_max_entries` still applies to them.

The cached replies are not encrypted further and not wiped from memory. An
Access-Accept can carry MS-MPPE keys and Tunnel-Passwords, encrypted under the
NAS's shared secret. A reply is kept for the TTL and up to a quarter of it more,
60 to 75 seconds by default; for a proxied request from the answer. A shorter
TTL shortens this time.

### request_cache_max_entries

Maximum number of cached requests for deduplication. Each entry holds at most
one cached reply (≤ 4096 octets), so the cache uses at most about 4 KiB per
entry.

- **Type**: Integer
- **Default**: `10000`
- **Valid range**: 100-1000000

**Example:**

```json
{
  "request_cache_max_entries": 10000
}
```

### rate_limit_per_client_rps

Maximum requests per second per source IP. Applies to every request code
(Status-Server and accounting included) on both transports: UDP datagrams
and RadSec request frames. See [Rate limits and connection caps](#rate-limits-and-connection-caps)
for what happens when it is exceeded.

- **Type**: Integer
- **Default**: `100`
- **Valid range**: 0 (unlimited) - 10000

**Example:**

```json
{
  "rate_limit_per_client_rps": 100
}
```

### rate_limit_per_client_burst

Burst capacity for per-client rate limiting. `0` admits nothing from any
source (fail closed); it does not mean unlimited.

- **Type**: Integer
- **Default**: `200`
- **Valid range**: 0-20000

**Example:**

```json
{
  "rate_limit_per_client_burst": 200
}
```

### rate_limit_global_rps

Maximum requests per second globally (all clients).

- **Type**: Integer
- **Default**: `1000`
- **Valid range**: 0 (unlimited) - 100000

**Example:**

```json
{
  "rate_limit_global_rps": 1000
}
```

### rate_limit_global_burst

Burst capacity for global rate limiting.

- **Type**: Integer
- **Default**: `2000`
- **Valid range**: 0-200000

**Example:**

```json
{
  "rate_limit_global_burst": 2000
}
```

### max_concurrent_connections

Concurrent units of work per source IP, enforced on both transports:

- **UDP**: requests from one source IP being processed at the same time
  (in flight). A request over the cap is silently discarded.
- **RadSec**: open TCP/TLS connections from one peer IP, counted from TCP
  accept (before the TLS handshake). A connection over the cap is closed at
  accept with nothing sent.

On UDP, keep it above 96 when supplicant certificates are checked over the
network. When `eap.teap_tls` has its own `revocation` block, keep it above 192:
**the default of 100 is then too low**. That many logins of one NAS can wait for
a slow CRL server or OCSP responder, and they count as in flight; at a lower cap
they can block the NAS's other requests. See
[Slow CRL servers and OCSP responders](#slow-crl-servers-and-ocsp-responders).

- **Type**: Integer
- **Default**: `100`
- **Valid range**: 0 (unlimited) and up

A library embedder that runs both listeners on one `ServerConfig` shares one
count per IP between them; the `radius-server` binary runs one transport per
process.

```json
{
  "max_concurrent_connections": 100
}
```

### rate_limit_max_tracked_sources

Maximum number of source IPs the request rate limiter tracks at once. A
source whose bucket has refilled is swept (every 30 s, and at most once per
second when the map is full) and costs nothing to forget. A new source that
finds the map full after a sweep is dropped as `tracker_full` until space is
freed: the limiter fails closed rather than admitting an untracked source.
Each entry is about 100 octets, so the default bounds the map at roughly
6.5 MiB. On UDP only sources that pass client authorization are tracked.

- **Type**: Integer
- **Default**: `65536`
- **Valid range**: 1 and up (`0` is rejected at load)

```json
{
  "rate_limit_max_tracked_sources": 65536
}
```

### radsec_max_connections

RadSec only. Maximum concurrent TCP connections across all peers, counted
from accept (before the TLS handshake). A connection over the cap is closed
at accept with nothing sent. The per-peer-IP cap is
`max_concurrent_connections`.

- **Type**: Integer
- **Default**: `4096`
- **Valid range**: 1 and up (`0` is rejected at load)

Connections that have not yet completed the handshake hold a slot too, so
unauthenticated peers that open TCP connections and send nothing can fill it
for up to `radsec_handshake_timeout_secs`. Expose the RadSec listener only to
NAS networks.

### radsec_handshake_timeout_secs

RadSec only. Seconds from TCP accept to a completed TLS handshake; a slower
handshake is closed and its slots released. CRL/OCSP revocation fetches for
the NAS certificate (`radsec.revocation`) run inside the handshake, so keep
this above their worst-case total. The timeout cannot interrupt a fetch that is
running. Without revocation fetching it can be
lowered to shorten how long a silent peer holds a slot.

- **Type**: Integer (seconds)
- **Default**: `30`
- **Valid range**: 1 and up (`0` is rejected at load)

### radsec_idle_timeout_secs

RadSec only. Seconds an established connection may go without a complete
inbound RADIUS frame before it is closed and its slots released (RFC 6613
§2.6.7). Partial frames and the server's own writes do not reset it. While a
server-originated CoA/Disconnect awaits its ACK/NAK, the close is held until
that request's timeout plus 1 s.

- **Type**: Integer (seconds)
- **Default**: `300`
- **Valid range**: 1 and up (`0` is rejected at load)

Keep it well above the NAS's Status-Server watchdog interval (RFC 3539: 30 s
by default). Values below about 60 s are accepted but close conformant NASes
whose only traffic in quiet periods is their watchdog. A very large value
effectively disables the reclamation of connections whose peer vanished.

```json
{
  "radsec_max_connections": 4096,
  "radsec_handshake_timeout_secs": 30,
  "radsec_idle_timeout_secs": 300
}
```

### max_bandwidth_bps (deprecated)

Accepted so existing configuration files still load, **ignored**, and
reported with a warning at load. Bandwidth throttling is not implemented: the
per-client request rate already bounds a client's traffic (at most
`rate_limit_per_client_rps` requests of at most 4096 octets each per second,
after an initial burst). Remove the key.

### Rate limits and connection caps

**Order of checks on UDP**, all before the packet is decoded or any
authenticator is checked:

1. Client authorization. A source that is not a configured client is
   silently discarded and creates no rate-limiter state.
2. Request rate: the source's own bucket, then the global bucket (or
   `tracker_full`). Silently discarded.
3. In-flight cap (`max_concurrent_connections`). Silently discarded.

No reply is ever sent for a dropped UDP request, so the NAS retransmits or
fails over by its own rules.

**On RadSec**:

| Limit | Behaviour on a hit |
|-------|--------------------|
| `radsec_max_connections`, then `max_concurrent_connections` per peer IP | TCP connection closed at accept, before any TLS byte |
| `radsec_handshake_timeout_secs` | Connection closed, slots released |
| Request rate (per peer IP, then global) | The frame waits for a token while the connection is not read (TCP backpressure), up to 5 s per frame. If it still cannot be admitted, or the source map is full, the frame is discarded and the connection closed; the NAS resends on a new connection (RFC 6613 §2.6.1, §2.6.4). CoA/Disconnect-ACK/NAK replies are exempt |
| `radsec_idle_timeout_secs` | Connection closed |
| A write to the peer taking more than 30 s (fixed) | Connection closed |
| A protocol fault: a wrong `Length`, attribute length, Message-Authenticator or Request/Response Authenticator *(unreleased)* | Connection closed (RFC 6613 §2.6.4), counted as `protocol_fault`. The log has at most one line per NAS in 10 s |

**Logging and metrics.** Every drop is counted in Prometheus
(`radius_requests_dropped_total{reason}`,
`radius_radsec_connections_refused_total{reason}`,
`radius_radsec_connections_closed_total{reason}`,
`radius_radsec_handshake_failures_total{reason}`,
`radius_radsec_frames_delayed_total`). The `warn!` line and the audit record
(`rate_limit_exceeded`, `unauthorized_client`, `connection_limit_exceeded`)
are sampled to one per event type per 10 s, with the number suppressed since
the previous one. Access-Requests without a needed Message-Authenticator are
reported the same way, as `missing_message_authenticator` *(v0.15.0)*; see
[require_message_authenticator](clients.md#require_message_authenticator).

!!! warning "Upgrading"
    RadSec peers were not rate limited before, and `max_concurrent_connections`
    was not enforced. A peer that carries many NASes over one address (a proxy
    or a wireless controller) is now held to 100 requests/s with a burst of 200
    and to 100 connections; NASes behind one NAT address share one budget.
    Raise `rate_limit_per_client_rps`, `rate_limit_per_client_burst` and
    `max_concurrent_connections` for such peers and watch
    `radius_requests_dropped_total` and
    `radius_radsec_connections_closed_total` after the upgrade.

### auth_backend

*(v0.14.0)* Selects the one credential backend.

- **Type**: `"users"` | `"ldap"` | `"postgres"`
- **Default**: `"users"` (the in-memory `users` list)

| Value | Needs | Serves |
|-------|-------|--------|
| `"users"` | `users` list (may be empty: every request is then rejected) | Without an `eap` block: PAP and CHAP. With one: EAP-TLS, EAP-TEAP and CHAP, but **no PAP** *(unreleased; before, PAP got an EAP challenge there and never worked)*. For PAP and EAP run two servers |
| `"ldap"` | `ldap` block ([LDAP Integration](../backends/LDAP_INTEGRATION.md)) | PAP only; no `eap` block |
| `"postgres"` | `postgres` block ([PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md)) | PAP only; no `eap` block |

There is no chaining: a backend error is an Access-Reject, never a fallback to another store. CHAP against `ldap` or `postgres` gets Access-Reject (no cleartext password). At startup the server connects to the directory or database and exits 1 if it cannot.

**Refused at load** (message names the key, never a value):

| Configuration | Why |
|---------------|-----|
| `auth_backend` `ldap` / `postgres` without that block | Nothing to connect to |
| An `ldap` or `postgres` block not selected (including a `postgres` block with the default `users`) | The operator would believe the block is used |
| A non-empty `users` list with `ldap` or `postgres` | Only one store authenticates |
| Both `ldap` and `postgres` blocks | Only one store authenticates |
| Any `eap` block with `ldap` | With an `eap` block the server refuses PAP, the only login that LDAP can check, and EAP-TLS does not query the directory, so LDAP authorization would be silently absent |
| Any `eap` block with `postgres` | EAP-TLS access is decided by the client certificate, so a user disabled or deleted in PostgreSQL would still be accepted (EAP-TEAP Basic-Password-Auth would also need a stored cleartext password) |
| `postgres.password_hash` other than `"pbkdf2"` | Only PBKDF2-HMAC-SHA-512 verifiers are accepted |

### accounting_backend

*(v0.14.0)* Selects the one store that records accounting. An
Accounting-Response is sent only after the store has recorded the request
(RFC 2866 §2); when it cannot, the server sends **no** response, logs
`accounting record not stored; no Accounting-Response (RFC 2866 §2)`,
increments `radius_accounting_records_not_stored_total` and lets the NAS
retransmit. Over RadSec it also closes the connection, so the NAS resends on a
new one.

- **Type**: `"memory"` | `"file"` | `"postgres"`
- **Default**: `"memory"`

| Value | Needs | Records |
|-------|-------|---------|
| `"memory"` | nothing | Nothing durable: the live session view only (`GET /api/v1/sessions`), per pod, lost on restart. Every valid request is answered |
| `"file"` | `accounting_log_path` | One JSON Lines record per event, flushed with `sync_data` before the answer. Per pod |
| `"postgres"` | `accounting_database` ([PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md#accounting-store)) | One transaction per event, `synchronous_commit = on`, 5 s statement timeout; the schema and the role are checked at startup |

At startup the server opens the file or connects to the database and exits 1
if it cannot (`Accounting backend could not be started: …`). The startup log
and `usg-radius --validate` print `Accounting backend: …` without credentials.

**accounting_log_path** (`file` only): absolute path of the JSON Lines file.
The parent directory must already exist (it is not created) and must not be
writable by group or others unless the sticky bit is set; `0700` owned by the
server's user is recommended. The file is created with mode `0600`. Refused at
startup: a symlink, a non-regular file, a hard link, an existing file with any
group or other permission bit (`run chmod 600`), and the `audit_log_path` file
under another name. Each line holds `timestamp`, `event` (`start`,
`interim_update`, `stop`, `accounting_on`, `accounting_off`), `session_id`,
`username`, `nas_ip` (the packet's source address), `framed_ip` and the
counters. *(v0.14.0)* It also holds `nas_id`, the NAS the packet names
(`ip:…`, `ipv6:…`, `id:…` or `idhex:…`, left out if it names none),
`acct_delay_time` as sent, and `event_time`, which is `timestamp` (the
arrival) minus that delay. Lines written before have none of the three.
Control characters,
U+2028 and U+2029 are escaped, so a value cannot add a line. The server never
rotates or truncates the file: rotate it externally, for example with
`logrotate` and `copytruncate`.

**accounting_database** (`postgres` only): see
[PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md#accounting-store-options-accounting_database).

The server creates no tables: install the schema and roles first. It refuses to
start if its role could change or erase accounting records.

**accounting_database.allow_privileged_role**: boolean, default `false`. Starts
the server even though its role could change or erase records, with a warning at
every start. Not recommended: a compromised server could then erase its
accounting trail (NIST SP 800-53 AU-9). It does not skip a missing schema,
missing grants or unexpected objects on the tables. See
[Startup Check](../backends/POSTGRES_INTEGRATION.md#startup-check).

**accounting_retention_days** is no longer accepted. Retention runs in
PostgreSQL; see [Retention](../backends/POSTGRES_INTEGRATION.md#retention).

```json
{
  "accounting_backend": "file",
  "accounting_log_path": "/var/log/radius/accounting/accounting.jsonl"
}
```

**Refused at load** (message names the key, never a value):

| Configuration | Message starts with |
|---------------|---------------------|
| `file` without `accounting_log_path` | `accounting_backend is "file" but accounting_log_path is not set` |
| `postgres` without `accounting_database` | `accounting_backend is "postgres" but no accounting_database block is configured` |
| `accounting_log_path` with another backend | `accounting_log_path is set but accounting_backend is "…"` |
| `accounting_database` with another backend | `an accounting_database block is set but accounting_backend is "…"` |
| `accounting_retention_days` with any backend | `accounting_retention_days is no longer supported: retention runs in PostgreSQL` |
| A relative path or one without a file name | `accounting_log_path must be an absolute path to a file` |
| The same string as `audit_log_path` | `accounting_log_path must differ from audit_log_path` |
| `file` on a non-Unix platform | `accounting_backend = "file" needs a Unix platform (O_NOFOLLOW)` |

!!! warning "Breaking change"
    `accounting_log_path` and `accounting_database` used to be parsed and
    ignored. A configuration that sets one of them without selecting the
    matching `accounting_backend` no longer loads. `accounting_retention_days`
    is refused with every backend.

Accounting is at-least-once: a record whose write or commit reached storage
but reported an error is recorded again when the NAS retransmits. Limitations
are listed under RFC 2866 in
[RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md).

## EAP Settings

The optional `eap` object enables EAP-TLS (RFC 5216) and/or EAP-TEAP
(RFC 9930) and bounds the server's per-conversation EAP state. It needs a
binary built with the `tls` cargo feature (the release binary and the
container image are); a binary built without it refuses a configuration that
has an `eap` block. `examples/configs/eap-tls-revocation.json` shows the
complete block for EAP-TLS, and `examples/configs/eap-teap.json` an EAP-TEAP
tunnel whose client certificate is bound to the inner identity.
At least one of `enable_tls` and `enable_teap` must be set, or the
server refuses to start. The in-memory `users` list is the credential
store for TEAP's inner Basic-Password-Auth, and any `eap` block is refused
with `auth_backend` `ldap` or `postgres` (see [auth_backend](#auth_backend)).

```json
{
  "eap": {
    "enable_tls": true,
    "enable_teap": false,
    "session_idle_timeout_secs": 120,
    "max_sessions": 4096,
    "tls_session_resumption": true,
    "tls": {
      "cert_path": "/etc/radius/eap/server.pem",
      "key_path": "/etc/radius/eap/server.key",
      "ca_path": "/etc/radius/eap/supplicant-ca.pem",
      "require_client_cert": true,
      "allow_anonymous_identity": false,
      "revocation": {
        "mode": "crl_only",
        "on_error": "fail_closed",
        "crl": { "static_files": ["/etc/radius/eap/supplicant-ca.crl"] }
      }
    },
    "teap_tls": {
      "cert_path": "/etc/radius/eap/server.pem",
      "key_path": "/etc/radius/eap/server.key",
      "require_client_cert": false,
      "allow_anonymous_identity": false
    }
  }
}
```

### eap.tls

TLS material for EAP-TLS, and for the EAP-TEAP tunnel (Phase 1) when
`eap.teap_tls` is absent. Required when the `eap` block is present.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `cert_path` | String | required | PEM server certificate chain presented to supplicants |
| `key_path` | String | required | PEM private key for `cert_path` |
| `ca_path` | String | none | PEM CA bundle used to verify supplicant certificates |
| `require_client_cert` | Boolean | `false` | Require and verify a supplicant certificate and bind it to the User-Name. Required for EAP-TLS. TEAP can use a server-authenticated tunnel and authenticate the peer in Phase 2. When `eap.teap_tls` is absent this also applies to the EAP-TEAP tunnel, where the certificate must name the inner identity *(v0.14.0)* |
| `revocation` | Object | none | CRL/OCSP checking of supplicant certificates; requires `require_client_cert: true` and `ca_path`, and a binary built with the `revocation` feature. Fields as in `examples/configs/eap-tls-revocation.json`. Behaviour when a CRL server or responder is slow: [below](#slow-crl-servers-and-ocsp-responders) |
| `allow_anonymous_identity` | Boolean | `false` | *(v0.14.0)* Accept an anonymous outer identity (`@realm`, `anonymous@realm`) on TLS 1.3 EAP-TLS, RFC 9190 §2.1.8, and authorize the certificate's single rfc822Name/UPN mailbox in that realm instead (returned as User-Name in the Access-Accept). Requires `eap.server_status`, `require_client_cert: true` and `ca_path`. EAP-TLS only: EAP-TEAP never inherits it, even when `eap.teap_tls` is absent. Under `eap.teap_tls` the key has the EAP-TEAP meaning described there |

The TLS stack is rustls with aws-lc-rs: TLS 1.2 and 1.3, no DTLS. A TLS 1.2
supplicant must offer Extended Master Secret *(v0.14.0)*; no setting turns
this off ([details](../protocol/EAP-TLS.md#tls-12-needs-extended-master-secret)).

**Peer identity** *(v0.14.0)*. With `require_client_cert: true`, a
conversation is accepted only if the supplicant certificate identifies the
User-Name: an rfc822Name or UPN SAN equal to `local@domain` (local part exact,
domain case-insensitive), a dNSName SAN equal to a host-name User-Name
(case-insensitive), or, only when the certificate has none of those SANs, a
single Subject CN equal to the User-Name. A handshake that ends without a
client certificate is rejected (`no_peer_certificate`). Each reject is logged
with a reason code; see
[EAP-TLS: Peer Identity Binding](../protocol/EAP-TLS.md#peer-identity-binding).
The accepted User-Name reaches backends as the NAS sent it, so a backend keyed
by User-Name should compare case-insensitively. Every CA in `ca_path` can
assert any user's identity.

**`allow_anonymous_identity`** *(v0.14.0)*. Off by default. With the option
off, an anonymous outer identity is rejected (`anonymous_identity_disabled`);
a deployment serving RFC 9190 peers that hide their identity must enable it.
With it on, a TLS 1.3 conversation whose User-Name is `@realm` or
`anonymous@realm` (`anonymous` in any case; the realm an ASCII domain with at
least two labels) is accepted when the certificate carries exactly one
distinct rfc822Name or UPN whose domain equals the realm. That mailbox (domain
lowercased) is the identity the server looks attributes up for, evaluates
policy on, audits, and returns as the Access-Accept User-Name. Other outer
forms (`anon@realm`, encrypted usernames) are treated as named identities.
Rejects: `anonymous_realm_missing`, `anonymous_realm_invalid`,
`anonymous_requires_tls13` (TLS 1.2), `anonymous_no_peer_id` (no eligible
rfc822Name/UPN, for example a CN-only certificate),
`anonymous_realm_mismatch`, `anonymous_peer_id_ambiguous`. The NAS must reuse
the Access-Accept User-Name in its Accounting-Requests to account by the
Peer-Id (there is no Chargeable-User-Identity support), and the Peer-Id
travels in the Access-Accept in clear on UDP hops. Do not set `strip_realm`
on a proxy realm that carries anonymous NAIs. The startup line
`EAP-TLS enabled` states whether anonymous NAI is allowed.

### eap.server_status

Configured EAP-TLS offers TLS 1.2 by default. To also offer TLS 1.3, set
`eap.server_status.issuer_path` to the PEM file for the self-signed trust anchor
that directly issued the server leaf. Supply only the leaf in `eap.tls.cert_path`.
Set `eap.server_status.response_path` to a DER OCSP response signed by that
issuer. The response must name the issuer as responder by name, use a SHA-256
CertID for the configured leaf, report Good status, and include a current
`nextUpdate`. The TLS provider staples status for the leaf, so this profile
accepts a chain with one non-anchor certificate.

This profile requires a build with `revocation` and fail-closed
`eap.tls.revocation` for the supplicant chain. It rechecks peer status on
resumption. Provision a fresh server staple and restart before `nextUpdate`.
The process refuses to start with invalid status and refuses new or resumed
handshakes once the loaded staple expires. If the configuration enables
anonymous EAP-TLS identities, it must also set `eap.server_status`.
Embedders supplying their own TLS template or raw configuration are responsible
for configuring certificate status and revocation for their TLS profile.

### eap.teap_tls

Optional TLS material for the EAP-TEAP tunnel, with the same keys as
`eap.tls`. Use it when EAP-TLS must require (and revocation-check) supplicant
certificates while TEAP authenticates the tunnel with the server certificate
only and the user with a password inside it; `require_client_cert: false`
makes the tunnel server-authenticated. Omitted, TEAP shares `eap.tls`,
including its `require_client_cert` but never its `allow_anonymous_identity`
(a startup `info!` line says so when that key is on). The same validation
applies (a `revocation` block needs `require_client_cert: true` and
`ca_path`).

TEAP selects its key derivation from the negotiated TLS version. Peers that
implement RFC 9427 can use TLS 1.3. The bundled wpa_supplicant 2.12 interop
fixtures select TLS 1.2 for TEAP because that peer uses the earlier key
schedule. TLS 1.2 exposes a Phase 1 client certificate on the access link.

**Identity** *(v0.14.0)*. EAP-TEAP authorizes the identity that
authenticated inside the tunnel (the Basic-Password-Auth username), not the
outer User-Name. With a named outer identity the inner username must equal
the User-Name exactly, octet for octet, including the realm's case
(`inner_identity_mismatch` otherwise). A refused inner identity fails like a
wrong password.

**`require_client_cert`** *(v0.14.0)*. The Phase 1 client certificate
must identify the inner username, by the same SubjectAltName and Subject CN
rules as
[EAP-TLS peer identity](../protocol/EAP-TLS.md#peer-identity-binding). A
certificate for another user is rejected (`san_mismatch`, `cn_mismatch`), so
a **machine certificate paired with a user password is rejected**; keep
`require_client_cert: false` for password-only TEAP. A handshake that ends
without a required certificate is rejected (`no_peer_certificate`). The
inner method always runs: certificate-only TEAP is not supported.

**`allow_anonymous_identity`** *(v0.14.0)*. Off by default. With it on,
an outer User-Name `@realm` or `anonymous@realm` (same forms and realm
syntax as EAP-TLS) is accepted, and the inner username must be a
`local@domain` mailbox whose domain equals the realm (ASCII
case-insensitive, no subdomains; `anonymous_realm_mismatch`,
`inner_identity_invalid` otherwise). That inner identity is what the server
looks attributes up for, evaluates policy on, audits, and returns as the
single Access-Accept User-Name. It needs `eap.enable_teap` but not client
certificates. With it off, an anonymous outer identity never authenticates
over EAP-TEAP (`anonymous_identity_disabled`). With `require_client_cert` as well, use TLS 1.3: over TLS 1.2 the
client certificate is sent in clear and names the identity the anonymous
NAI hides, and such conversations are not rejected. The same privacy limits
as the EAP-TLS anonymous mode apply (the inner identity crosses RADIUS hops
in the Access-Accept; no Chargeable-User-Identity; no `strip_realm` on
routes that carry anonymous NAIs).

The server uses the default EAP-TEAP configuration; the User-Name realm
does not select one. See
[RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md#rfc-9930---tunnel-eap-teap-version-1-obsoletes-rfc-7170)
for the remaining limits (no Error TLV with the Failure, no Identity-Type
Outer TLV required).

### Slow CRL servers and OCSP responders

*(v0.14.0)* This applies to every `revocation` block: `eap.tls`,
`eap.teap_tls`, `radsec` and the `tls` block of a RadSec home server. It
matters only when a check needs the network (`crl.fetch`, on by default, or an
OCSP `mode`). Static CRLs and cached answers need no request.

| Key | Default | Meaning |
|-----|---------|---------|
| `on_error` | `fail_closed` | What happens when the status cannot be determined: `fail_closed` rejects, `fail_open` accepts and logs a warning. A revoked certificate is always rejected, and so is a check that finds no place or waited for a request that did not end (both below) |
| `crl.fetch_timeout_secs` | `5` | Longest time for one CRL download, from connect to the end of the body |
| `ocsp.fetch_timeout_secs` | `5` | The same for one OCSP request |

**Who waits.** Only EAP conversations, RadSec handshakes and home-server links
whose certificate check needs the answer. Requests of one RadSec connection run one
after another, so there a waiting login also delays the later requests, CoA and
Status-Server probes of the same connection.

**Checks share requests.** When several checks need the same CRL at the same
time, the first one downloads it and the others wait for it. The same holds for
OCSP requests about the same certificate. Each check still decides about its own
certificate. If the request fails, it has failed for all who waited, and
`on_error` decides for each. The next login tries again.

**How long.** One check can need several requests: OCSP, then each CRL URL, for
each certificate in the chain. They run one after another and their timeouts add
up. Keep the sum below the NAS's RADIUS timeout. A check that waits for another
check's request waits at most `fetch_timeout_secs` plus 5 seconds, counted from
the start of that request. If the request has still not ended, or the check that
sent it crashed, the waiting checks are rejected, **also with `fail_open`**.

**The timeout covers the whole request.** Before, it started again with every
read of the body. Set `crl.fetch_timeout_secs` high enough for your largest CRL.
A CRL that needs longer is skipped, and `on_error` decides:

- with `fail_open`, a revoked certificate can be accepted;
- with `fail_closed`, logins that need this CRL are rejected.

**Three limits.** Each `revocation` block has a fixed number of places. They
cannot be configured.

| Limit | Places | `limit` in the log |
|-------|--------|--------------------|
| Checks that send a request | 32 | `requests` |
| Checks that wait for another check's request | 64 | `waiting` |
| Places of one certificate, both kinds together | 8 | `certificate` |

So 65 logins with different certificates can share one CRL download: one sends
the request and 64 wait. EAP-TEAP uses the block, and the places, of `eap.tls`
when `eap.teap_tls` is absent.

A check that finds no place is refused and the certificate rejected, **also with
`fail_open`**; otherwise peers could fill the places to skip the check. An EAP
peer gets a TLS alert in an Access-Challenge, then the NAS gets Access-Reject
with EAP-Failure. A RadSec handshake fails, and the NAS or the link has to
connect again. The server logs `revocation check refused: too many are waiting
for a CRL server or OCSP responder`. The field `limit` names the limit, and
`peer` the kind of certificate (`EAP or RadSec client`, or `home server`). The
line is sampled for each limit and does not name the certificate.

**Risks that remain.** The limits only reject logins. They never admit one.

- **A copied certificate can lock out its owner.** The check runs before the
  peer proves that it has the private key, so a copy of the certificate is
  enough to take its 8 places, even if it is revoked. The owner is then rejected
  while the CRL server or OCSP responder is slow and the answer is not cached.
  Some OCSP responders do not return the nonce. Their answers are never cached,
  so there the owner can be locked out for as long as the copy is used.
- **Several copied certificates can block others.** Nine fill all places for one
  CRL. The 32 places for requests need 32 certificates with one request each, or
  at least 4 if each has several requests open. Other logins, or NAS handshakes
  for `radsec.revocation`, that need such a place are then rejected.
- **Devices that share one certificate share its 8 places.** The same holds for
  NASes with one certificate. Give each device its own certificate.
- **Very large bursts.** If more than 65 logins need the same uncached CRL at
  once, for example after a restart, the rest are rejected even when the CRL
  server is healthy. With OCSP this happens when more than 32 different
  certificates need an answer at once, because each needs a request of its own.
- **Hanging DNS.** A DNS lookup that hangs cannot be cancelled. Its thread can
  stay after `fetch_timeout_secs`, when its place is already free.
- **`max_concurrent_connections` too low.** At 96 or less (192 or less with a
  separate `eap.teap_tls.revocation`), waiting logins can use up a NAS's whole
  allowance (see [max_concurrent_connections](#max_concurrent_connections)).

Static CRLs (`crl.static_files` with `crl.fetch: false`, `mode: "crl_only"`)
avoid all of this, but are read only at startup.

### eap.enable_tls

Offer EAP-TLS (EAP Type 13).

- **Type**: Boolean
- **Default**: `false`

### eap.enable_teap

Offer EAP-TEAP (EAP Type 55).

- **Type**: Boolean
- **Default**: `false`

When both methods are enabled the server proposes TEAP first; a supplicant
configured for EAP-TLS answers with an EAP-Nak listing Type 13 and is switched
to EAP-TLS (RFC 3748 §5.3.1), once per conversation. TEAP with
Basic-Password-Auth interoperates with wpa_supplicant 2.12 (see
[RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md#rfc-9930---tunnel-eap-teap-version-1-obsoletes-rfc-7170));
supplicants must validate the server certificate (`ca_cert` / `domain_match`),
since the password is protected by the tunnel alone.

!!! warning "EAP-TEAP is opt-in"
    `enable_teap` defaults to `false`. TEAP's only inner method is
    Basic-Password-Auth, which compares the password the supplicant sends
    inside the TLS tunnel against the password stored for that user in
    `users`. A user without a stored password (unknown user, or a backend
    that does not supply cleartext passwords, such as PostgreSQL or LDAP) is
    always rejected; an empty stored or supplied password is always rejected.
    Enable TEAP only where the in-memory `users` list is the credential store.

### eap.session_idle_timeout_secs

Seconds an EAP conversation may go without a packet from the peer before
its state (the EAP session plus its EAP-TLS / EAP-TEAP TLS context) is
evicted. The reaper runs on every incoming EAP packet, so the timeout holds
on a quiet server too. An evicted conversation fails closed: the next
Access-Request carrying its State is answered with Access-Reject +
EAP-Failure and allocates nothing.

- **Type**: Integer (seconds)
- **Default**: `120`
- **Validation**: must be at least 1 (`eap.session_idle_timeout_secs must be at least 1`)

Conversations are also released as soon as they reach Access-Accept or
Access-Reject, so this only governs abandoned ones. Set it above the
supplicant's longest retransmission interval (wpa_supplicant and Windows
retry within 30 s; eapol_test within 10 s).

### eap.tls_session_resumption

*(v0.14.0)* Whether a supplicant may resume its TLS session when it
reauthenticates: EAP-TLS over TLS 1.3 and 1.2, and the EAP-TEAP tunnel over
TLS 1.3.

- **Type**: Boolean
- **Default**: `true`
- **Validation**: any other type is refused
  (`eap.tls_session_resumption must be true or false`)

A session is resumed only after its client certificate, if it has one, has been
checked again (chain, expiry, revocation), and for EAP-TLS also its match with
the User-Name. EAP-TEAP checks the identity in Phase 2, which always runs. A
session is resumed for at most 8 hours after its full handshake; that limit is
fixed. EAP-TLS with `require_client_cert = false` never resumes, because there
is no certificate to check.

When the setting is `false`, every handshake is a full one: the server stores
no session and sends no session ID or ticket. RFC 9427 §4 lets an operator
choose this by policy; it costs more CPU and round trips per reauthentication.
The server logs the effective value at startup, and `--validate` prints it. See
[Session resumption](../protocol/EAP-TLS.md#session-resumption).

A misspelled `tls_session_resumption` is refused at load, like every
[unknown key](#unknown-keys-and-comments); it does not leave resumption on.

### eap.max_sessions

Maximum number of live EAP conversations. When the store is full and a new
conversation starts, the least recently used one is evicted (and fails
closed as above). Continuations of live conversations never evict anything.

- **Type**: Integer
- **Default**: `4096`
- **Validation**: must be at least 1 (`eap.max_sessions must be at least 1`)

Each conversation holds a rustls connection plus at most 64 KiB of fragment
reassembly, so the default bounds EAP state to a few hundred MiB in the worst
case. Size it together with `rate_limit_per_client_rps` and
`rate_limit_global_rps`: a peer within the rate limits can still fill the
store and displace in-progress conversations once the cap is reached.
Evictions are logged at debug level and counted in the
`radius_eap_sessions_evicted_total{reason="idle"|"capacity"}` metric.

## Proxy Settings

The optional `proxy` object routes realms to pools of home servers. The full
reference (realms, pools, strategies, retry, health checks, statistics) is
[RADIUS Proxy](../proxy/README.md), with `cache_ttl`, `proxy_timeout` and the
`retry` keys under
[Retry and Timeout Handling](../proxy/README.md#retry-and-timeout-handling);
this section covers the per-home-server keys and their validation. The proxy runs only under the `udp-insecure` NAS
listener; the block is validated when the configuration loads, so a bad home
server stops the server before it binds a socket.

```json
{
  "proxy": {
    "enabled": true,
    "pools": [
      {
        "name": "branch",
        "strategy": "failover",
        "servers": [
          {
            "name": "branch-udp",
            "address": "10.0.1.10:1812",
            "secret": "${BRANCH_UDP_SECRET}",
            "timeout": 5,
            "max_outstanding": 100
          }
        ]
      },
      {
        "name": "home",
        "strategy": "failover",
        "servers": [
          {
            "name": "home-radsec",
            "address": "10.0.1.11:2083",
            "transport": "radsec",
            "tls": {
              "ca_path": "/etc/radius/proxy/home-ca.pem",
              "cert_path": "/etc/radius/proxy/proxy.pem",
              "key_path": "/etc/radius/proxy/proxy.key",
              "server_name": "radius2.home.example.com"
            },
            "timeout": 5,
            "max_outstanding": 200
          }
        ]
      }
    ],
    "realms": [
      { "name": "branch", "match": { "type": "suffix", "pattern": "branch.example.com" }, "pool": "branch" },
      { "name": "home", "match": { "type": "suffix", "pattern": "home.example.com" }, "pool": "home" }
    ],
    "health_check": { "enabled": true, "interval": 20, "timeout": 5, "failures_before_down": 3, "successes_before_up": 2 },
    "retry": { "max_retries": 2, "retry_interval": 1, "failover_on_timeout": true }
  }
}
```

### proxy.retry

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `max_retries` | Integer | `2` *(v0.15.0; v0.14.0: 3)* | Retries before the NAS gets an Access-Reject, at all home servers together. `0` rejects at the first timeout, without failover |
| `retry_interval` | Integer | `1` *(v0.15.0; v0.14.0: 5)* | Seconds between checks for timeouts |
| `failover_on_timeout` | Boolean | `true` | *(v0.15.0; before, without effect)* Send a login that its home server does not answer to another usable server of the pool: once, at the second timeout (10 to 12 s with the default timers, calculated), or at the first one if `max_retries` is `1` or the RadSec link is down. A request with a State never moves. `false`: every retry goes to the same server |

- **Existing files change on upgrade**, because the default was already `true`. Set
  `failover_on_timeout` to `false` to get the old retries back.
- A slow server and the second one can both process a login: two MFA prompts, two
  lockout counts. Lockout, throttle and discard rules must be the same on all
  servers of a pool, or shared by them. See
  [Failover to Another Home Server](../proxy/README.md#failover-to-another-home-server).
- Use one transport for each pool. In a pool with `radsec` and `udp` servers a
  login can go to UDP, also with `failover_on_timeout` `false`. See
  [RadSec and UDP Home Servers in One Pool](../proxy/README.md#radsec-and-udp-home-servers-in-one-pool).

### proxy.health_check

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `enabled` | Boolean | `true` | Probe the home servers with Status-Server (RFC 5997). Must be `true` with a `radsec` home server |
| `interval` | Integer | `30` | Seconds between two rounds of probes. At least 1; at least 6 with a `radsec` home server *(unreleased)*. For FreeRADIUS over RadSec use 20, because it closes a connection after 30 idle seconds |
| `timeout` | Integer | `10` | Seconds to wait for the reply to a probe, 1 to 60 *(limits unreleased)* |
| `failures_before_down` | Integer | `3` | Failed probes in a row that mark a server Down. At least 1 *(unreleased)*; use at least 2. With 1, a server that always answers later than `timeout` changes between Up and Down with every round. With 2 that happens if its answers take more than about 40 s |
| `successes_before_up` | Integer | `2` | Answered probes in a row that mark a server Up. At least 1 *(unreleased)* |

A value outside these limits is refused at load *(unreleased; before, it was accepted and the
checks could not work)*. How a server gets Up and Down is described under
[Health Checks](../proxy/README.md#health-checks).

### proxy.pools[].servers[]

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `address` | String | required | `ip:port` of the home server (an IP literal; no default port) |
| `transport` | `"udp"` \| `"radsec"` | `"udp"` | Plain UDP RADIUS, or RadSec (RFC 6614): one persistent mutually authenticated TLS 1.3 connection |
| `secret` | String | none | Shared secret. Required and non-empty for `udp`; must be absent for `radsec`, whose hop secret is the fixed `"radsec"` (RFC 6614 §2.3) |
| `tls` | Object | none | Required for and only allowed with `radsec` |
| `tls.ca_path` | String | required | PEM CA bundle the home server's certificate must chain to |
| `tls.cert_path` | String | required | PEM client certificate chain the proxy presents (leaf first) |
| `tls.key_path` | String | required | PEM private key for `tls.cert_path` |
| `tls.server_name` | String | required | DNS name or IP literal the home server's certificate must be valid for; also sent as SNI |
| `tls.revocation` | Object | none | CRL/OCSP checking of the home server's certificate; same fields as `eap.tls.revocation` and `radsec.revocation` (`mode`, `on_error`, `crl`, `ocsp`); needs a binary built with the `revocation` feature. See [Slow CRL servers and OCSP responders](#slow-crl-servers-and-ocsp-responders) |
| `timeout` | Integer | `30` | Request timeout in seconds; for `radsec` also the TCP connect and TLS handshake deadline, which cannot interrupt a running CRL or OCSP request. Must be > 0 |
| `max_outstanding` | Integer | `100` | Requests in flight to this server; ≤ 255 for `radsec` (RFC 6613 §2.6, §2.6.5) |
| `require_message_authenticator` | Boolean | `true` for `udp` | *(v0.14.0)* Drop an Access-Accept, Access-Reject or Access-Challenge without a Message-Authenticator (CVE-2024-3596). Set `false` only for a home server that cannot send it. Must be absent for `radsec`. See [Message-Authenticator of Home Server Replies](../proxy/README.md#message-authenticator-of-home-server-replies) |
| `status_server` | Boolean | `true` | *(unreleased)* Set `false` for a UDP home server that does not support Status-Server: it gets no probe and always counts as Up. Not allowed for `radsec`, where the probe is the watchdog of the connection |
| `name` | String | none | Label used in logs and statistics |

### Validation rules

- `transport: "radsec"` requires a binary built with the `tls` cargo feature (the release binary and the container image are); otherwise the configuration is refused (fail closed).
- A RadSec home server needs a `tls` block with non-empty `ca_path`, `cert_path`, `key_path` and a `server_name` that parses as a DNS name or IP address. A UDP home server must not have a `tls` block.
- `secret` is required for `udp` and rejected for `radsec`.
- `require_message_authenticator` *(v0.14.0)* is rejected for `radsec`, with either value: TLS protects that hop.
- `max_outstanding > 255` is rejected for `radsec`: one RadSec connection carries at most 256 outstanding requests, with one Identifier reserved for the Status-Server watchdog.
- `proxy.health_check.enabled` must be `true` when any home server uses `radsec`; the Status-Server probe is the RFC 6613 §2.6 / RFC 3539 §3.4 watchdog of the connection (two intervals without any verified reply close and reopen it). `health_check.interval` must then be at least 6 *(unreleased)* (RFC 3539 §3.4.1).
- `tls.revocation` is validated as the other `revocation` blocks are; a binary without the `revocation` feature refuses it.
- `proxy.default_realm` *(v0.14.0)*: `"local"`, or the exact name of a pool to proxy unmatched requests to. Any other value is refused, and so is a pool name that is also the `name` of a realm entry with a different pool; see [Default Realm](../proxy/README.md#default-realm).
- `proxy.realms[]` *(v0.14.0)*: a `match.pattern` that is empty or contains non-ASCII or control bytes is refused, and so is `@` (or a space) in an `exact` or `suffix` pattern; so are two rules of the same `match.type` whose patterns are equal ignoring ASCII case (`exact`, `suffix`) or byte-identical (`regex`), and two entries whose `name`s differ only in case. A `suffix` pattern needs at least two labels (`edu` is refused, RFC 7542 §3), and a `regex` pattern must not name a code point above U+007F through an escape; a regex not anchored with `^...$` loads with a warning. Realms are matched ASCII case-insensitively, `suffix` on label boundaries; see [Realm Matching](../proxy/README.md#realm-matching).
- Keep `health_check.interval` below the home server's TLS idle timeout (FreeRADIUS `idle_timeout`, 30 s by default: use 20, because the interval varies by up to 2 s); the probe is what keeps the connection open, and an idle close costs the next request `proxy_timeout` plus up to one `retry.retry_interval` of latency (5 to 6 s by default).

Typical errors:

```plain
Error: proxy: Home server 'home-radsec': secret must not be set with transport = "radsec" (RFC 6614 §2.3 fixes the hop secret to "radsec")
Error: proxy: Home server 'home-radsec': transport = "radsec" requires a tls block (ca_path, cert_path, key_path, server_name)
Error: proxy: Home server 'home-radsec': max_outstanding 1000 exceeds 255; one RadSec connection carries at most 256 outstanding requests with one Identifier reserved for the Status-Server watchdog (RFC 6613 §2.6, §2.6.5)
Error: proxy: pool 'home' home server 'home-radsec': RadSec home servers require health_check.enabled: the Status-Server probe is the RFC 6613 §2.6 watchdog (RFC 3539 §3.4) of the connection
Error: proxy: pool 'home' home server 'home-radsec': health_check.interval is 5, but RadSec home servers require at least 6: it is the watchdog interval of the connection (RFC 6613 §2.6, RFC 3539 §3.4.1)
Error: proxy: Home server 'home-radsec': status_server = false is only allowed with transport = "udp"; over RadSec the Status-Server probe is the watchdog of the connection (RFC 6613 §2.6)
```

## Complete Configuration Example

### Basic Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "accounting_port": 1813,
  "secret": "SecureSharedSecret2024!",
  "clients": [
    {
      "address": "192.168.1.0/24",
      "secret": "NetworkSecret123!",
      "name": "Internal Network"
    },
    {
      "address": "10.0.0.1",
      "secret": "VPNSecret456!",
      "name": "VPN Gateway"
    }
  ],
  "users": [
    {
      "username": "admin",
      "password": "Admin!Pass123",
      "attributes": {}
    },
    {
      "username": "john.doe",
      "password": "UserPass456!",
      "attributes": {}
    }
  ],
  "verbose": false
}
```

### Production Configuration

```json
{
  "listen_address": "::",
  "listen_port": 1812,
  "accounting_port": 1813,
  "secret": "ProductionDefaultSecret2024!Change",
  "clients": [
    {
      "address": "192.168.100.0/24",
      "secret": "WirelessAPSecret!2024",
      "name": "Wireless Access Points",
      "enabled": true
    },
    {
      "address": "10.20.30.40",
      "secret": "VPNGatewaySecret!2024",
      "name": "Primary VPN Gateway",
      "enabled": true
    },
    {
      "address": "10.20.30.41",
      "secret": "VPNGatewaySecret!2024",
      "name": "Backup VPN Gateway",
      "enabled": true
    },
    {
      "address": "172.16.0.0/16",
      "secret": "InternalNASSecret!2024",
      "name": "Internal Network Access Servers",
      "enabled": true
    }
  ],
  "users": [],
  "verbose": false,
  "log_level": "info",
  "audit_log_path": "/var/log/radius/audit.log",
  "strict_rfc_compliance": true,
  "request_cache_ttl": 60,
  "request_cache_max_entries": 10000,
  "rate_limit_per_client_rps": 100,
  "rate_limit_per_client_burst": 200,
  "rate_limit_global_rps": 1000,
  "rate_limit_global_burst": 2000
}
```

!!! note
    For PAP, production systems should select `auth_backend: "ldap"` or `"postgres"` rather than storing passwords in the `users` list. See [auth_backend](#auth_backend).

## Configuration Validation

The server validates configuration on startup:

### Valid Configuration

```plain
✓ Valid listen address: 0.0.0.0
✓ Valid port: 1812
✓ Valid secret (16+ characters)
✓ All clients have valid addresses
✓ All clients have valid secrets
✓ All users have usernames
```

### Invalid Examples

**Empty Secret:**

```json
{
  "secret": ""
}
```

```plain
Error: Secret cannot be empty
```

**Invalid Port:**

```json
{
  "listen_port": 0
}
```

```plain
Error: Port cannot be 0
```

**Accounting port of 0:**

```json
{
  "accounting_port": 0
}
```

```plain
Error: accounting_port cannot be 0 (use "disabled" or "shared")
```

**Accounting port equal to the authentication port:**

```json
{
  "listen_port": 1812,
  "accounting_port": 1812
}
```

```plain
Error: accounting_port 1812 must differ from listen_port
```

**Invalid IP Address:**

```json
{
  "listen_address": "999.999.999.999"
}
```

```plain
Error: Invalid listen address: 999.999.999.999
```

**EAP session bounds:**

```json
{
  "eap": {
    "session_idle_timeout_secs": 0,
    "tls": { "cert_path": "server.pem", "key_path": "server.key" }
  }
}
```

```plain
Error: eap.session_idle_timeout_secs must be at least 1
```

`eap.max_sessions: 0` is rejected the same way, and `eap.tls.revocation`
without `require_client_cert: true` and `ca_path` is rejected because there
would be no supplicant certificate to check. The same goes for
`eap.tls.allow_anonymous_identity` *(v0.14.0)*, and
`eap.teap_tls.allow_anonymous_identity` without `eap.enable_teap`, where it
would have no effect:

```plain
Error: eap.tls.allow_anonymous_identity requires eap.tls.require_client_cert = true and eap.tls.ca_path (the Peer-Id comes from the client certificate)
Error: eap.teap_tls.allow_anonymous_identity has no effect without eap.enable_teap
```

## Environment Variables

Environment variable expansion is supported in the fields below using `${VAR_NAME}` syntax.

**Supported Fields:**

- `secret` (default shared secret)
- `clients[].secret` (per-client secrets)
- `users[].password` *(v0.14.0)*
- `proxy.pools[].servers[].secret` (proxy home-server secrets) *(v0.14.0)*
- `ldap.bind_password` (LDAP service account) *(v0.14.0)*
- `postgres.connection.password` and `accounting_database.connection.password` (PostgreSQL role passwords; see [PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md)) *(v0.14.0)*

Every secret-bearing key now expands; an unset variable, or one that expands to an empty value, stops the load with an error naming the key, never a value. Before this change `users[].password` and `proxy.pools[].servers[].secret` were taken literally, so a `${VAR}` written there (as in the example configurations `small-business.json`, `eap-teap.json` and `docker.json`) was used as the literal password or secret.

**Placeholders refused** *(v0.14.0)*: after expansion, a value that starts with `CHANGE_ME` in `secret`, `clients[].secret`, `users[].password`, `proxy.pools[].servers[].secret` (disabled pools included), `ldap.bind_password`, `postgres.connection.password` or `accounting_database.connection.password` fails the load with `<key> is still a CHANGE_ME placeholder: …`. The shipped `deploy/base` Secret uses such placeholders, so it does not start until they are replaced.

**Rules** *(v0.14.0)*:

- Only `${NAME}` with `NAME` matching `[A-Za-z_][A-Za-z0-9_]*` is a reference. Any other `${…}` (for example `${1x}` or `${a-b}`), an unterminated `${`, and `$NAME` without braces are kept as literal text.
- Expansion is a single pass from left to right: the value of a variable is inserted as is and never expanded again, so a secret supplied through the environment may contain any characters, including `${…}`.
- In these fields `${NAME}` is **always** an environment reference; there is no escape syntax. A secret that must literally contain text of the form `${NAME}` has to be supplied through an environment variable (write `"secret": "${RADIUS_SECRET}"` and put the real value in `RADIUS_SECRET`), not written into the file.

**Syntax:**

```json
{
  "secret": "${RADIUS_SECRET}",
  "clients": [
    {
      "address": "192.168.1.0/24",
      "secret": "${CLIENT_NETWORK_SECRET}",
      "name": "Internal Network"
    }
  ]
}
```

**Usage:**

```bash
# Set environment variables
export RADIUS_SECRET="MyVerySecureSecret2024!"
export CLIENT_NETWORK_SECRET="NetworkSecret123!"

# Start server (variables are expanded on startup)
usg_radius
```

**Error Handling:**

If an environment variable is referenced but not set, the server will fail to start. The error names the variable only, never the surrounding secret text:

```plain
Error: Environment variable not found: RADIUS_SECRET
```

!!! tip "Best Practices"
    - Use environment variables in containerized deployments (Docker, Kubernetes)
    - Never commit `.env` files with real secrets to version control
    - Validate environment variables are set before starting the server
    - Use secret management systems (HashiCorp Vault, AWS Secrets Manager) in production

## Reloading Configuration

Currently, configuration changes require a server restart:

```bash
# Stop server (Ctrl+C)
# Edit config.json
# Start server
cargo run --release
```

!!! info "Future Feature"
    Hot reloading of configuration (SIGHUP) is planned for a future release.

## Configuration Best Practices

### Security

1. **File Permissions**: Restrict access to config file

   ```bash
   chmod 600 config.json
   chown radius:radius config.json
   ```

2. **Secret Management**:
   - Generate secrets using cryptographic random generators
   - Never commit config files with real secrets to version control
   - Use `.gitignore` to exclude `config.json`

3. **Separate Secrets**: Use different secrets for each client

4. **Regular Rotation**: Change secrets periodically

### Reliability

1. **Backup**: Keep backups of configuration

   ```bash
   cp config.json config.json.backup
   ```

2. **Version Control**: Track config structure (not secrets) in Git

   ```bash
   cp config.json config.example.json
   # Remove real secrets from config.example.json
   git add config.example.json
   ```

3. **Validation**: Test config changes before deploying

   ```bash
   usg-radius --validate config.json
   ```

### Performance

1. **Specific Binding**: Bind to specific interface when possible
2. **Client Networks**: Use CIDR notation for client networks
3. **Minimal Verbosity**: Disable verbose logging in production

## Troubleshooting

### Server Won't Start

**Problem**: `Error: Permission denied`

**Solution**: Port below 1024 requires elevated privileges

```bash
sudo cargo run --release
# or use capabilities
sudo setcap 'cap_net_bind_service=+ep' target/release/usg_radius
```

---

**Problem**: `Error: Address already in use`

**Solution**: Another process is using port 1812 or 1813. The server binds
both the authentication socket (`listen_port`) and, by default, the
accounting socket (`accounting_port`); either one failing to bind stops
startup.

```bash
sudo lsof -i :1812 -i :1813
# Stop the conflicting process, change the port, or set
# "accounting_port": "shared" / "disabled" if 1813 is taken on purpose
```

### Configuration Errors

**Problem**: `Error: Could not load config file`

**Solution**: Check file path and permissions


The server prints the load or validation error and exits 1; it never modifies an existing config file. Only when the file does not exist does it write an example (with every secret and password a `CHANGE_ME` placeholder) and exit 1, so edit it before starting again. `usg-radius --validate <file>` reports the same errors without starting.

```bash
ls -l config.json
# Ensure file exists and is readable
```

---

**Problem**: `Error: Unknown configuration keys: ...`

**Solution**: Correct the spelling or remove the key. See
[Unknown keys and comments](#unknown-keys-and-comments).

---

**Problem**: `Error: Invalid configuration`

**Solution**: Validate JSON syntax

```bash
# Use a JSON validator
cat config.json | python -m json.tool
```

## Next Steps

- [Client Configuration](clients.md)
- [User Management](users.md)
- [Security Best Practices](../security/overview.md)
