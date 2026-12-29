# RADIUS Proxy

The usg-radius server includes a full-featured RADIUS proxy implementation for forwarding authentication requests to upstream RADIUS servers, over plain UDP or over RadSec (RFC 6614). Accounting-Request is answered locally and not proxied.

## Overview

The proxy module enables realm-based routing of RADIUS requests to different home server pools. This is essential for organizations that need to:

- Route requests for different domains to different authentication backends
- Load balance requests across multiple RADIUS servers
- Implement failover for high availability
- Create hierarchical RADIUS infrastructure

## Architecture

```
NAS → Proxy Server → Router → Pool (Load Balancer) → Home Servers
                              ↑
                           Realms
```

### Components

1. **Router**: Makes routing decisions based on username realm
2. **Realm**: Pattern matching for username@realm or DOMAIN\username formats
3. **HomeServerPool**: Load balancing across multiple home servers
4. **HomeServer**: Upstream RADIUS server configuration (`transport` `udp` or `radsec`)
5. **ProxyHandler**: Request forwarding and response correlation
6. **ProxyCache**: Tracks in-flight requests using Proxy-State attributes
7. **RetryManager**: Handles timeouts and retry logic
8. **RadSec link** (`proxy/radsec_client.rs`): one persistent TLS connection per `transport: "radsec"` home server, with reconnect and the RFC 6613 watchdog

The proxy components run under the `udp-insecure` NAS listener only; under an inbound `transport: "radsec"` listener the server runs the RadSec accept loop and does not start the proxy.

## Configuration

### Basic Example

```json
{
  "proxy": {
    "enabled": true,
    "cache_ttl": 30,
    "max_outstanding": 1000,
    "proxy_timeout": 5,
    "default_realm": "local",

    "pools": [
      {
        "name": "corporate_pool",
        "strategy": "round_robin",
        "servers": [
          {
            "address": "10.0.1.10:1812",
            "secret": "shared_secret_1",
            "timeout": 30,
            "max_outstanding": 100,
            "name": "corporate-radius-1"
          },
          {
            "address": "10.0.1.11:1812",
            "secret": "shared_secret_2",
            "timeout": 30,
            "max_outstanding": 100,
            "name": "corporate-radius-2"
          }
        ]
      },
      {
        "name": "guest_pool",
        "strategy": "least_outstanding",
        "servers": [
          {
            "address": "10.0.2.10:1812",
            "secret": "guest_secret",
            "timeout": 30,
            "max_outstanding": 100,
            "name": "guest-radius"
          }
        ]
      }
    ],

    "realms": [
      {
        "name": "corporate",
        "match": {
          "type": "suffix",
          "pattern": "corp.example.com"
        },
        "pool": "corporate_pool",
        "strip_realm": true
      },
      {
        "name": "guest",
        "match": {
          "type": "exact",
          "pattern": "GUEST"
        },
        "pool": "guest_pool",
        "strip_realm": true
      }
    ],

    "retry": {
      "max_retries": 2,
      "retry_interval": 1,
      "failover_on_timeout": true
    }
  }
}
```

### RadSec to home servers (RFC 6614)

A home server is reached over RadSec instead of UDP by setting `transport` to
`"radsec"` and giving it a `tls` block. There is no `secret`: RFC 6614 §2.3
fixes the shared secret on a RADIUS/TLS hop to the string `"radsec"`, and the
certificates are what authenticate the hop. Everything the proxy re-keys
between the NAS secret and the home-server secret (User-Password and
Message-Authenticator on the request leg; Response Authenticator, MS-MPPE keys,
Tunnel-Password and Message-Authenticator on the response leg) is keyed by
`"radsec"` on that hop.

```json
{
  "proxy": {
    "enabled": true,
    "pools": [
      {
        "name": "home_radsec",
        "strategy": "failover",
        "servers": [
          {
            "name": "home-radius-1",
            "address": "10.0.1.10:2083",
            "transport": "radsec",
            "tls": {
              "ca_path": "/etc/radius/proxy/home-ca.pem",
              "cert_path": "/etc/radius/proxy/proxy.pem",
              "key_path": "/etc/radius/proxy/proxy.key",
              "server_name": "radius1.home.example.com",
              "revocation": {
                "mode": "crl_only",
                "on_error": "fail_closed",
                "crl": { "static_files": ["/etc/radius/proxy/home-ca.crl"] }
              }
            },
            "timeout": 5,
            "max_outstanding": 200
          }
        ]
      }
    ],
    "health_check": { "enabled": true, "interval": 20, "timeout": 5 }
  }
}
```

A complete file is [`examples/configs/proxy-radsec-upstream.json`](../../../examples/configs/proxy-radsec-upstream.json).

**Keys** (`proxy.pools[].servers[]`):

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `transport` | `"udp"` \| `"radsec"` | `"udp"` | Transport to this home server |
| `secret` | String | none | UDP: required, non-empty. RadSec: must be absent (the hop secret is the fixed `"radsec"`) |
| `require_message_authenticator` | Boolean | `true` for `udp` | *(v0.14.0)* Drop an Access-Accept, Access-Reject or Access-Challenge without a Message-Authenticator (CVE-2024-3596). Set `false` only for a home server that cannot send it. Must be absent for `radsec` |
| `tls.ca_path` | String | required for RadSec | PEM CA bundle the home server's certificate must chain to |
| `tls.cert_path` | String | required for RadSec | PEM client certificate chain the proxy presents (leaf first) |
| `tls.key_path` | String | required for RadSec | PEM private key for `cert_path` |
| `tls.server_name` | String | required for RadSec | DNS name or IP literal the home server's certificate must be valid for; also sent as SNI |
| `tls.revocation` | Object | none | CRL/OCSP checking of the home server's certificate — the same block as `eap.tls.revocation` and `radsec.revocation`; needs a binary built with the `revocation` feature |
| `address`, `timeout`, `max_outstanding`, `name` | | as for UDP | `address` is `ip:port` (no default port); `timeout` is also the TCP connect and TLS handshake deadline (it cannot interrupt a running CRL or OCSP request); `max_outstanding` ≤ 255 for RadSec |

**Validation** (at config load; the server does not start otherwise):

- `transport: "radsec"` needs a binary built with the `tls` cargo feature (the release binary and the container image are).
- A RadSec home server needs a `tls` block with all four paths/names non-empty and a `server_name` that parses as a DNS name or IP address; a `tls` block on a UDP home server is an error.
- `secret` is required for UDP and rejected for RadSec.
- `require_message_authenticator` is rejected for RadSec.
- `max_outstanding` must be ≤ 255 for a RadSec home server: one TCP connection carries at most 256 outstanding requests, and Identifier 0 is reserved for the watchdog (RFC 6613 §2.6, §2.6.5).
- `health_check.enabled` must be `true` when any home server uses RadSec: the Status-Server probe is the RFC 6613 §2.6 / RFC 3539 §3.4 watchdog of the connection. `health_check.interval` must then be at least 6 *(unreleased)*, and `status_server: false` is refused.
- `tls.revocation` is validated like the other `revocation` blocks (a binary without the `revocation` feature refuses it).

**Behaviour**:

- **One persistent connection per RadSec home server**, opened at startup by a link task and kept open. The TLS client is the same `usg-fips-tls` provider the RadSec listener uses: TLS 1.3 only, ML-KEM-1024-only key exchange, `TLS_AES_256_GCM_SHA384`, session resumption disabled (every reconnect is a full handshake with full certificate and revocation checks), no ALPN. After every handshake the negotiated version, suite and group are re-checked and the connection is dropped if anything is outside the allow-list. A home server that cannot negotiate these parameters never connects; the link does not fall back to UDP. A login can still go to a UDP home server if the pool has one, see [RadSec and UDP Home Servers in One Pool](#radsec-and-udp-home-servers-in-one-pool).
- **Mutual authentication**: the proxy presents `tls.cert_path`; the home server's chain is validated against `tls.ca_path` (RFC 5280, EKU serverAuth) and must be valid for `tls.server_name`. With `tls.revocation` the home server's certificate is also checked against static CRLs, CRL Distribution Points or OCSP, fail-closed by default. A stapled OCSP response is ignored; revocation is decided by the block alone. With `crl.fetch` or an OCSP mode the requests run inside the handshake. Only this link waits for them; other links and requests go on *(v0.14.0)*. `timeout` cannot interrupt a running request, so the handshake can take `timeout` plus the fetch timeout of every CRL and OCSP request the chain needs. With `on_error: fail_open`, a CRL that takes longer than `crl.fetch_timeout_secs` to download is skipped, and a revoked home-server certificate can be accepted. See [Slow CRL servers and OCSP responders](../configuration/server.md#slow-crl-servers-and-ocsp-responders).
- **Framing**: the RADIUS packets are written as-is and delimited by their `Length` field (RFC 6614 §3.4). The connection is closed, and reopened with backoff, when the home server breaks the protocol (RFC 6613 §2.6.4): a `Length` outside 20..=4096, a packet that does not decode, a response whose Response Authenticator or Message-Authenticator fails or that has EAP-Message without Message-Authenticator, or a probe reply whose Response Authenticator or Message-Authenticator fails. A response that matches no outstanding request is discarded and the connection kept.
- **Correlation**: responses are matched by Proxy-State exactly as over UDP; the home server is identified by the connection the response arrived on, not by source address, so a UDP datagram can never answer a request sent over RadSec.
- **Retries** follow RFC 6613 §2.6.1: a request is never retransmitted over the connection it was sent on. If it times out while that connection is still up it is not written again there; if the link is down or has reconnected the request is resent on the new connection. A new login can also move to another home server of the pool *(v0.15.0)*, see [Failover to Another Home Server](#failover-to-another-home-server). After `retry.max_retries` the NAS receives the signed Access-Reject as today.
- **Reconnect**: on any error, EOF or protocol violation the link reconnects with exponential backoff (500 ms doubling to 30 s, ±25 % jitter; reset once a connection has lived 10 s). While the link is down a forwarded request fails fast (`LinkDown`), stays in the proxy cache and is resent, or moved to another home server of the pool *(v0.15.0)*, at the first scan after `proxy_timeout`; nothing is queued inside the link. Pool selection uses the health state, so a down link is skipped only once probes have marked the server Down. See [Dead Home Servers and Lost Connections](#dead-home-servers-and-lost-connections).
- **Watchdog**: Status-Server probes travel over the same connection (see [Health Checks](#health-checks)); after two intervals without any verified reply the link closes the connection and reconnects (RFC 3539 §3.4.1). The reply to a login counts as well as the reply to a probe *(unreleased; before, only probes counted, so a home server that did not answer Status-Server lost its connection again and again)*. Each interval varies by up to 2 s. There is no TCP keepalive, so this is also how a half-dead peer is detected: with the default timers 56 to 64 s after the first probe without an answer (calculated).
- **Identifiers**: forwarded requests use Identifiers 1 to 255 of the connection and the probe always uses 0 (RFC 6613 §2.6.5); see [Identifiers on the Upstream Hop](#identifiers-on-the-upstream-hop).
- **CoA / Disconnect from the home server** down the connection is answered with CoA-NAK / Disconnect-NAK, `Error-Cause` 406 (RFC 6614 §2.5); the proxy does not relay dynamic authorization to the NAS.
- **Logs**: `RadSec link established` (server, address, TLS version, suite, key-exchange group) and `RadSec link lost` (server, address, reason, frames dropped) at `info`. Neither line carries frame bytes or key material.

#### Message-Authenticator of Home Server Replies

*(v0.14.0; before, only the Response Authenticator was checked.)* The
Response Authenticator is a plain MD5 digest. A man in the middle on a UDP hop
can turn an Access-Reject into an Access-Accept that still passes it
(Blast-RADIUS, CVE-2024-3596). So the proxy checks a reply to an
Access-Request as follows, under the home server's secret:

| Message-Authenticator | EAP login (EAP-Message in the request or the reply) | Login without EAP |
|-----------------------|------------------|---------------------|
| Valid | relayed | relayed |
| Wrong, not 16 octets, or more than one | dropped | dropped |
| Missing, UDP | dropped | dropped; relayed with `require_message_authenticator: false` |
| Missing, RadSec | dropped if the reply has EAP-Message | relayed (TLS protects the hop) |

- A reply that is not an Access-Accept, Access-Reject or Access-Challenge is
  dropped as well.
- Over UDP, a request with EAP-Message makes it an EAP login even if the reply
  has none, because a man in the middle can take EAP out of the request. A home
  server without EAP support that answers with a bare Access-Reject is
  therefore not heard; the NAS gets the proxy's own Access-Reject later.
- A dropped reply changes nothing: the request keeps waiting for the genuine
  reply, is retried, and ends in an Access-Reject to the NAS after
  `retry.max_retries`. On RadSec the connection is closed too, except for an
  unexpected code (RFC 6613 §2.6.4).
- The log has a warning, `Response from home server not accepted; dropping
  it`, with the home server and the reason. `No Message-Authenticator in
  response from home server` on every PAP or CHAP login means that the home
  server does not send the attribute: upgrade it (FreeRADIUS 3.0.27 or 3.2.5,
  or later; usg-radius 0.14.0 or later), use RadSec, or set the key to
  `false`. **The health check does not show this**: the home server stays up.
- With `false` the server logs a warning for that home server at startup.
- Every forwarded Access-Request and every relayed reply gets a
  Message-Authenticator for its hop, also if the original had none.

#### Identifiers on the Upstream Hop

*(v0.14.0; before, the NAS's Identifier was forwarded unchanged and two
NASes using the same one collided at the home server.)* A home server tells
requests from one address and port apart by their Identifier (RFC 2865 §3).
The proxy sends the requests of many NASes from one UDP socket or RadSec
connection, so it gives each forwarded request an Identifier of its own and
puts the NAS's Identifier back in the reply. The Request Authenticator is not
changed.

- A home server address on UDP has 256 Identifiers, shared by every pool that
  lists it. A RadSec connection has 255; 0 is for Status-Server.
- A retransmission by the proxy is the same packet with the same Identifier.
- A reply must carry the forwarded request's Identifier and valid
  authenticators. One with another Identifier is dropped, and the request keeps
  waiting for the right one.
- A pool skips a server without a free Identifier if it has another one.
- **When no server of the pool has one** the request is not forwarded, not
  answered and not authenticated locally, and the log has `No available
  servers in pool` (for `default_realm`: `No available servers in the default
  realm's pool`). The NAS's retransmission is tried again. The same applies
  when every server is down or at its `max_outstanding`. When the
  `max_outstanding` of the `proxy` block is reached, the request is dropped in
  the same way and the log has `Proxy cache full`.
- On RadSec, an Identifier whose request got no reply stays out of use for up
  to 60 s, because the home server may still answer it. A late reply or a new
  connection frees it.
- A UDP home server's `max_outstanding` above 256 has no effect beyond 256 and
  is warned about at startup. List the home server under a second address or
  use more servers if 256 requests in flight are not enough.

Keep `health_check.interval` below the home server's TLS idle timeout (FreeRADIUS `idle_timeout`, 30 s in its template: use 20): the probe is what keeps the connection warm, and an idle close costs the next request `proxy_timeout` plus up to one `retry_interval` of latency (5 to 6 s by default).

Interop: `tests/interop/run.sh` scenario 17 drives EAP-TLS and PAP through the proxy to FreeRADIUS 3.2.7 over RadSec (TLS 1.3, ML-KEM-1024, mutual certificates) and checks FreeRADIUS's own log for the connection, the negotiated parameters, the client certificate and the port the requests arrived on; see [INTEROP_TESTING.md](../development/INTEROP_TESTING.md).

## Features

### Realm Matching

The realm is the part of the User-Name after the last `@`, or before the
first `\` (see Username Formats). Rules are tried in order and the first
match wins. Three match types are supported:

1. **Exact**: the whole realm equals the pattern
   - Pattern: `"CORPORATE"`
   - Matches: `CORPORATE\john`, `corporate\john`, `john@Corporate`
   - Doesn't match: `CORPORATE_LOCAL\john`

2. **Suffix**: the realm is the pattern or a subdomain of it, on a label
   boundary
   - Pattern: `"example.com"`
   - Matches: `user@example.com`, `user@Sub.Example.COM`
   - Doesn't match: `user@example.org`, `user@evilexample.com`
   - A pattern starting with `.` (`".example.com"`) matches subdomains only,
     not `example.com` itself

3. **Regex**: a regular expression tested against the realm alone
   - Pattern: `"^.*\\.example\\.com$"`
   - Matches: `user@sub.example.com`, `user@SUB.EXAMPLE.COM`
   - Doesn't match: `user@example.com` (no subdomain)

**Case.** *(v0.14.0; before, `exact` and `suffix` compared octets and
were case-sensitive.)* All three types compare realms ASCII
case-insensitively: RFC 7542 §3 permits case-insensitive matching where the
realm is entirely ASCII, and only the ASCII letters fold (RFC 4343 §3), so
`user@FreeRADIUS.Test` is routed by a rule for `freeradius.test`. Nothing
forwarded changes case: the User-Name goes to the home server exactly as the
NAS sent it, or, with `strip_realm`, as its local part with its case intact.

**Regex rules.** Patterns are compiled case-insensitive. Escape classes keep
their meaning (`\d` is not `\D`), and a pattern that must be case-sensitive
can opt out with `(?-i)`, for example `"(?-i)^CORP$"`. A regex matches
anywhere in the realm unless it is anchored, so `example\.com$` also matches
`evilexample.com`: always anchor with `^...$`, and write
`"^(.*\\.)?example\\.com$"` for a domain and its subdomains (or use a `suffix`
rule, which is label-aligned). A pattern that is not anchored at both ends
still loads and keeps its meaning; the server logs a warning at startup that
names the realm entry *(v0.14.0)*. Write patterns in ASCII. One that names a
code point above U+007F through an escape, such as `\x{212A}` (KELVIN SIGN),
is refused *(v0.14.0)*, because it would match ASCII realms under the regex
engine's Unicode case rules.

**Non-ASCII realms and IDN.** A realm is compared only if it is 1–253 octets
of printable ASCII. A realm with a non-ASCII byte (a U-label such as
`bücher.example`), a control character or a space matches **no rule, not even
a catch-all regex such as `.*`**, and takes the `default_realm` path, which
is local authentication when `default_realm` is unset or `"local"`. On a
proxy-only node, set `default_realm` to the pool such realms are meant for (see
[Default Realm](#default-realm)).
*(v0.14.0; before, a catch-all regex forwarded them.)* Internationalized
realms are supported as A-labels only (`xn--bcher-kva.example`), in the rule
and in the User-Name; the proxy does not convert U-labels to A-labels. RFC
7542 §3 asks for UTF-8 realms to be normalized and matched, so this is a
local restriction; it keeps Unicode look-alikes (U+212A KELVIN SIGN, U+017F
LONG S) from folding onto ASCII realms.

**Single-label rules.** RFC 7542 §3 forbids routing on a single label such as
a top-level domain, so `suffix` patterns need at least two labels: `edu` and
`.edu` are refused *(v0.14.0)*. Write the partner's own domain
(`example.edu`), or send everything else to a roaming federation with
`default_realm`. `exact` rules may have one label, because they also match the
`DOMAIN\user` form; such a rule also routes `user@DOMAIN`, which RFC 7542 §3
forbids. The proxy cannot tell which realms a regex covers, so a
TLD-wide regex such as `"^.*\\.edu$"` still loads; do not use one.

**Refused at load.** `ProxyConfig` validation (at startup and with
`--validate`) refuses:

- an empty pattern of any type (an empty `suffix` would match every realm);
- non-ASCII or control bytes in any pattern, and spaces in `exact` and
  `suffix` patterns (write IDN realms as A-labels);
- a `suffix` pattern with fewer than two labels or with an empty label (`edu`,
  `.edu`, `a..edu`);
- a `regex` pattern that names a code point above U+007F through an escape;
- a `default_realm` that is neither `"local"` nor a pool name, or that names a
  pool while a realm entry of the same `name` uses a different pool;
- `@` in an `exact` or `suffix` pattern: the realm is taken after the last
  `@`, so such a rule could never match (write `example.com`, not
  `@example.com`);
- two rules of the same type whose patterns are equal ignoring ASCII case
  (`exact`, `suffix`) or byte-identical (`regex`): the second could never
  match. Two regexes that differ only in the case of a literal both load, and
  the first wins;
- two realm entries whose `name`s differ only in case.

The error names the realm entry and never repeats the pattern, for example
`proxy: Invalid realm pattern: realm 'partner': suffix pattern contains '@'; ...`.
A configuration that loaded on an earlier release may need these entries
fixed before it starts.

### Default Realm

`default_realm` decides what happens to a request whose realm matches no rule,
or that has no realm:

- `"local"` or absent: authenticate locally;
- a **pool name**, compared exactly: proxy to that pool, with the User-Name
  unchanged (`strip_realm` belongs to a realm entry, and none matched).

*(v0.14.0; before, the value was checked against pool names but looked up
among realm entry names, so a pool without a realm entry of the same name
rejected every such request.)*

### Username Formats

The proxy supports two standard username formats:

- **Suffix format**: `user@realm` (RFC 2865)
- **Prefix format**: `REALM\user` (Windows domain format)

The suffix format is tried first. A User-Name that ends in `@` has no suffix
realm, so `DOM\user@` has the realm `DOM` and the user part `user@`; routing
and stripping agree on this *(v0.14.0)*.

### Realm Stripping

When `strip_realm` is enabled, the realm is removed before forwarding:

- `user@corp.example.com` → `user`
- `GUEST\john` → `john`

This is useful when the home server doesn't need the realm information. The
local part keeps its case byte for byte (`Alice@USG.Test` → `Alice`).

Stripping departs from RFC 7542 §3, which says intermediate nodes MUST NOT
modify the identifiers they forward; RFC 2865 §2.3 allows it as local policy.
Enable `strip_realm` only toward home servers you control, never toward a
roaming partner or another proxy that routes on the realm.

A User-Name whose user part is empty (`@corp.example.com`, `GUEST\`) is
forwarded unchanged, because stripping it would leave an empty User-Name,
which RFC 2865 §5.1 forbids *(v0.14.0; before, an empty User-Name was
forwarded)*. Do not enable `strip_realm` on a realm that carries anonymous
EAP-TLS identities (RFC 9190 §2.1.8): `anonymous@corp.example.com` would reach
the home server as `anonymous` and be rejected (`anonymous_realm_missing` when the home server allows anonymous identities).

**User-Name in the Access-Accept** *(unreleased)*. If the home server sends the
stripped name back, the NAS gets the User-Name that it sent (`john` becomes
`GUEST\john` again). Another User-Name from the home server is relayed as it is.
If the longer name does not fit in the reply, the stripped one stays, and the log has
a warning.

### Load Balancing Strategies

Four load balancing strategies are available. The strategy chooses the home
server for each new login. The later requests of an EAP or one-time-code login go
to the server that sent the challenge, with every strategy *(v0.15.0; before,
the strategy chose again for each request, so EAP often failed with
`round_robin`, `random` and a busy `least_outstanding` pool)*. See
[Conversations Stay on One Server](#conversations-stay-on-one-server).

#### 1. Round Robin (round_robin)

Distributes new logins evenly across all available servers in order.

**Use case**: Equal distribution when all servers have similar capacity

**Example**:

```json
{
  "strategy": "round_robin"
}
```

#### 2. Least Outstanding (least_outstanding)

Sends a new login to the server with the fewest pending requests.

**Use case**: Optimal load distribution when servers have different capacities

**Example**:

```json
{
  "strategy": "least_outstanding"
}
```

#### 3. Failover (failover)

Uses the first server that is up and has a free place. The next server gets new
logins when the health check has marked the first one down, or when it is full.
A login that the first server does not answer can move earlier, see
[Failover to Another Home Server](#failover-to-another-home-server). That works
with all four strategies.

**Use case**: Primary/backup server configuration

**Example**:

```json
{
  "strategy": "failover",
  "servers": [
    {
      "address": "primary.example.com:1812",
      "secret": "secret1"
    },
    {
      "address": "backup.example.com:1812",
      "secret": "secret2"
    }
  ]
}
```

#### 4. Random (random)

Randomly selects a server for each new login.

**Use case**: Simple load distribution with unpredictable patterns

**Example**:

```json
{
  "strategy": "random"
}
```

### Retry and Timeout Handling

The proxy includes automatic retry logic:

```json
{
  "retry": {
    "max_retries": 2,
    "retry_interval": 1,
    "failover_on_timeout": true
  }
}
```

**Parameters**:

- `proxy_timeout`: Seconds without a reply until an attempt has timed out (default: 5 *(v0.15.0; v0.14.0: 30)*). A key of the `proxy` block
- `max_retries`: Maximum number of retry attempts (default: 2 *(v0.15.0; v0.14.0: 3)*). With 0 the first timeout ends in the Access-Reject
- `retry_interval`: Seconds between retry checks (default: 1 *(v0.15.0; v0.14.0: 5)*). Used as 1 to 86400
- `failover_on_timeout`: Move a login that gets no answer to another home server of the pool, once (default: true) *(v0.15.0; before, accepted without effect)*. With `false` every retry goes to the same server. See [Failover to Another Home Server](#failover-to-another-home-server)

**Behavior**:

1. Request times out after `proxy_timeout` seconds
2. The request is sent again to the same home server. At the second timeout a new login goes to another usable home server of the pool, if there is one *(v0.15.0)*
3. After `max_retries` exhausted, send Access-Reject to NAS
4. NAS receives reject with message: "Request timed out after maximum retries". An EAP login gets an EAP-Failure instead of the message *(EAP-Failure v0.15.0)*
5. Over a RadSec home server a timed-out request is **not** retransmitted on the connection it was sent on (RFC 6613 §2.6.1); it is resent there only if the link is down or has since reconnected, and otherwise waits for the move to another home server or for the reject above
6. If the reject cannot be sent, the proxy tries again at the next checks, five times in all, and then gives up *(v0.15.0)*
7. A NAS that lost the answer and sends the same request again gets the same answer again, whether it came from the home server or from the proxy *(v0.15.0)*. See [`request_cache_ttl`](../configuration/server.md#request_cache_ttl)

**`cache_ttl`** *(changed, v0.15.0)*: the upper limit in seconds for
`proxy_timeout` and `retry_interval` (default: 30). A request that reaches it is
sent again or rejected. Before, it was dropped without an answer, and
`cache_ttl` had to be above `proxy_timeout` plus `retry_interval`; that is no
longer needed.

| Setting | Effect |
|---------|--------|
| `cache_ttl` below `proxy_timeout` or `retry_interval` | that timer is shortened to `cache_ttl` |
| `cache_ttl` 0 | no upper limit |
| `proxy_timeout` 0 | every check counts as a timeout |
| `retry_interval` 0 | checked every second. Before, no request was retried or rejected |
| `proxy_timeout` and `cache_ttl` both very large, or `cache_ttl` 0 with a very large `proxy_timeout` | a request without a reply waits as long as configured |

These values load, and the server logs a warning at startup when a timer is 0
or is shortened.

**No answer at all**: a request that the proxy refuses to forward (five or more
Proxy-States, or a packet that gets larger
than 4096 octets) is dropped, and so are its retransmissions until
`request_cache_ttl` has passed. A User-Password that the proxy cannot decrypt gets an
Access-Reject *(unreleased; before, it was dropped too)*. For a full proxy see
[Identifiers on the Upstream Hop](#identifiers-on-the-upstream-hop).

#### Time to the Access-Reject

A home server that never answers costs between (`max_retries` + 1) ×
`proxy_timeout` and (`max_retries` + 1) × (`proxy_timeout` + `retry_interval`)
seconds. With the defaults this is 15 to 18 s *(v0.15.0)*, within the 5 to
30 s that RFC 5080 §2.2.1 recommends. These times and those below are
calculated; one interop run over UDP measured 15.5 s. If the reject cannot be
sent at once, it can take up to about 22 s.

A reply is relayed until the reject, whichever copy of the request it answers.
After the reject it is dropped. If the login has moved to another home server,
only the reply of that server is relayed.

**Places in use**: a request without a reply holds its place in
`max_outstanding`, of the home server and of the `proxy` block, and its
Identifier until the reject. This includes requests that a working home server
silently discards. With the defaults, and if the requests do not move to another
home server, a steady rate of such requests uses up a home server:

| Home server | What runs out | Requests per second |
|-------------|---------------|---------------------|
| UDP | the 100 places of `max_outstanding` | about 6 |
| RadSec | the 255 Identifiers, which stay out of use for 60 s after the reject or the move | about 3.3 |

The home server still passes its health check, but the proxy forwards nothing
more to it, and without another server in the pool new logins get no answer.
Limit the requests of each client with the
[rate limits](../configuration/server.md#rate_limit_per_client_rps). On UDP a
higher `max_outstanding` allows more places, up to 256.

A login that moves gives its place back after 10 to 12 s and then holds one at
the second home server.

**Files that set only some of the timers** *(v0.15.0)*: the other timers get
the new defaults, so the time to the reject changes.

| File sets | With the old defaults (30, 3, 5) | With the new defaults (5, 2, 1) |
|-----------|----------------------------------|---------------------------------|
| no timer | 120 to 140 s | 15 to 18 s |
| `proxy_timeout` 10 | 40 to 60 s | 30 to 33 s |
| `proxy_timeout` 30 | 120 to 140 s | 90 to 93 s |
| `max_retries` 0 | 30 to 35 s | 5 to 6 s |
| `max_retries` 3 | 120 to 140 s | 20 to 24 s |
| `max_retries` 5 | 180 to 210 s | 30 to 36 s |
| `retry_interval` 5 | 120 to 140 s | 15 to 30 s |
| `max_retries` 3, `retry_interval` 5 | 120 to 140 s | 20 to 40 s |
| `proxy_timeout` 30, `retry_interval` 5 | 120 to 140 s | 90 to 105 s |
| all three | no change | no change |

Remove the old keys to get the defaults, or set all three. The old values are
`proxy_timeout` 30, `max_retries` 3 and `retry_interval` 5.

#### Failover to Another Home Server

*(v0.15.0; before, `failover_on_timeout` had no effect.)* When a home server
does not answer a login, the proxy sends the login to another home server of the
same pool. This works with all four strategies.

| Setting or state | The login moves | Access-Reject if the second server is silent too |
|------------------|-----------------|--------------------------------------------------|
| default timers | at the second timeout, after 10 to 12 s | after 15 to 18 s |
| `max_retries` 1 | at the first timeout, after 5 to 6 s | after 10 to 12 s |
| the RadSec link of the first server is down | at the first timeout, after 5 to 6 s | after 15 to 18 s |
| `max_retries` 0 | never | after 5 to 6 s |
| `failover_on_timeout` false | never | after 15 to 18 s |

These times are calculated. Two interop runs with a silent first server over UDP
measured 11.0 s until the Access-Accept, and 11.0 s for a complete EAP-TLS login.

- A login moves once, and never back. If two of three home servers are dead, it can
  still end in the reject.
- The second server must be up, must have a free place and a free Identifier, and
  must have another address than the first. A RadSec server must be connected. The
  strategy of the pool chooses among these servers. If there is none, the request
  stays, and the next timeout looks again.
- The move is one of the `max_retries`, so the time to the reject stays the same,
  and a login is still sent at most `max_retries` + 1 times in all.
- **A NAS that gives up before the move does not profit.** For a NAS that waits
  less than about 12 s, set `max_retries` to 1. Then a server that needs more than
  5 s loses the login to the second one.
- Every new login that the strategy gives to the dead server waits like this until
  the health check has marked it down.
- One dead server passes on at most about 10 logins per second with the default
  `max_outstanding` of 100, or about 20 with `max_retries` 1 or when its RadSec link
  is down (calculated). The other servers need room for them.

**After an upgrade**: the default was already `true`, so existing files change
without an edit. Pools with one home server do not change. In other pools a login
that waits more than 10 s for its server now moves. A server that needs 10 to 15 s
can so lose logins that succeeded before. To get the old retries back, set
`failover_on_timeout` to `false`. A longer `proxy_timeout` moves the login later.

**Two servers can process one login.** The proxy cannot tell a dead server from a
slow one, or from one that discards the request on purpose.

- The user can get two MFA prompts, and a wrong password can count towards the
  lockout on both servers. The servers cannot detect the duplicate.
- A late answer of the first server is dropped, also if it is an Access-Accept.
- A login that the first server throttles or discards is tried at the second one.
  Lockouts, throttles and discard rules must be the same on all servers of a pool,
  or shared by them. Otherwise set `failover_on_timeout` to `false`.

#### Conversations Stay on One Server

*(v0.15.0)* An EAP or one-time-code login is a conversation of several requests.
The home server names it in the State attribute of its Access-Challenge, and
another server normally does not know that State. So the proxy remembers which
server sent the challenge and sends the next request there. This does not depend
on `failover_on_timeout`.

- **A conversation never moves.** If its server dies, the login is rejected after 15
  to 18 s, and the user or device starts again. The new login can move.
- If the health check has already marked the server down, the strategy chooses
  another one. That one normally rejects the login at once. Servers that share
  their sessions can continue it.
- If the server is up but full, the request is dropped, and the NAS's
  retransmission is tried again.

Limits:

- The proxy remembers the last 32,768 challenges, for all NASes together, each for
  300 s. An EAP login has several challenges. When the memory is full, the oldest
  one is forgotten, and the log has a warning, at most one a minute.
- The memory belongs to one server process. It is lost at a restart and not shared
  between replicas.
- Only a State from an Access-Challenge is remembered. A State from an
  Access-Accept (used with Termination-Action), a CoA-Request or a
  Disconnect-Request is not.

A request whose State is not remembered goes to a server that the strategy
chooses, as before, and does not move either.

#### RadSec and UDP Home Servers in One Pool

**Use one transport for each pool.** In a pool with both, a login can go to a UDP
server. There only the shared secret protects the password and the reply. An
attacker who blocks the TLS connection can cause this on purpose. RFC 6614 §6
describes this as a bidding-down attack.

- With failover, a new login moves to the UDP server after 5 to 6 s when the RadSec
  link is down, and after 10 to 12 s when the link is up but the server is silent.
- **`failover_on_timeout` false does not prevent it.** The strategy also gives new
  logins to the UDP server: always with `round_robin`, `random` and
  `least_outstanding`, and with `failover` when the RadSec server is marked down
  or full.

The server logs a warning at startup for each such pool, and a warning for each
login that moves from a RadSec to a UDP server.

#### Slow Home Servers

A home server that needs more than 15 s, for example for an MFA push or a slow
directory, can lose the login with the default timers. In a pool with another
usable server this limit is 10 s *(v0.15.0)*, because the login then moves.
Over UDP the server also gets the same request again after 5 to 6 s and, if the
login does not move, after 10 to 12 s. If it does not detect duplicates, one login
can cause three MFA prompts, or one wrong password can count three times towards a
lockout. More retries make this worse. Use a longer `proxy_timeout` and no retries,
which also turns failover off:

```json
{
  "cache_ttl": 60,
  "proxy_timeout": 60,
  "retry": {
    "max_retries": 0,
    "retry_interval": 1
  }
}
```

The reject then comes after 60 to 61 s.

- `cache_ttl` must be at least `proxy_timeout`. Its default would shorten the 60 s
  to 30 s.
- Nothing is sent again, so one lost UDP datagram costs the login.
- This is above the 5 to 30 s of RFC 5080 §2.2.1, because a person needs time to
  answer the prompt. It helps only if the NAS waits that long too; many give up
  after about 30 s (RFC 5080 §2.2.2).
- The timers apply to all home servers of the proxy.
- For a RadSec home server raise `max_retries` instead: 11 gives 60 to 72 s. The
  request is sent again only on a new connection, and with 0 retries a lost
  connection costs the login. In a pool with more than one server also set
  `failover_on_timeout` to `false`, or the login moves after 10 to 12 s.

#### Dead Home Servers and Lost Connections

A timeout does not mark a home server as down; only failed health checks do. The
timeouts of a login come first *(v0.15.0)*. A new login can then
[move to another home server](#failover-to-another-home-server); a request of a
conversation cannot:

| Failure | Noticed after | Until then |
|---------|---------------|------------|
| Home server dead | about 70 to 100 s (three failed probes) | the pool still selects it. A new login moves after 10 to 12 s; without another usable server it is rejected. Its conversations are rejected |
| RadSec connection dead, but not closed (for example, a firewall lost its state) | about 56 to 96 s (two intervals without a reply; calculated) | requests are not sent again on it (RFC 6613 §2.6.1). A new login moves after 10 to 12 s; without another usable server, and in a conversation, most are rejected |
| RadSec link lost | at once | the pool still selects it. A new login moves at its first timeout, after 5 to 6 s; without another usable server, and in a conversation, it is rejected if the link is not back within about 8 s |

The times are for the default health check. A lower `health_check.interval`
shortens the first two, and a lower `failures_before_down` the first.

**The reject is final for the NAS** (RFC 5080 §2.6.1): it does not ask its second
RADIUS server for this login. With longer timers, a NAS that gives up before the
reject sees no answer and can change to the second server.

**Revocation checks on a RadSec link** (`crl.fetch` or OCSP) run in every
reconnect and can take longer than those 8 s. Use static CRLs or raise
`max_retries`. Do not set `on_error: fail_open` for this: it weakens the check of
the home server's certificate.

### Proxy Loop Detection

The proxy implements RFC 2865 loop detection using Proxy-State attributes:

- A request that already has 5 or more Proxy-State attributes is not forwarded and not answered. RFC 2865 §4.1 asks for a reply here; known limitation
- The log has `Proxy loop detected`
- Prevents infinite forwarding loops in proxy chains

## Security Considerations

### Shared Secrets

Each home server has its own shared secret. The proxy:

1. Receives request from NAS (authenticated with NAS secret)
2. Forwards request to home server (authenticated with home server secret)
3. Receives response from home server
4. Recalculates response authenticator with NAS secret
5. Forwards response to NAS

This ensures proper authentication at each hop.

### RadSec Hop

For a `transport: "radsec"` home server the shared secret is the fixed `"radsec"` of RFC 6614 §2.3 and authenticates nothing: anyone on the TLS connection is the home server. The security of that hop is the TLS layer —

- mutual X.509 authentication (the proxy's client certificate, the home server's chain against `tls.ca_path` and `tls.server_name`, optional revocation checking);
- TLS 1.3 with ML-KEM-1024 and AES-256-GCM-SHA384 only, re-checked after every handshake, resumption disabled;
- no fallback of the link to UDP: a link that cannot be established stays down. The login then moves to another home server of the pool *(v0.15.0)* or ends in the signed timeout reject. If the pool also has UDP servers, the login can go there without TLS, see [RadSec and UDP Home Servers in One Pool](#radsec-and-udp-home-servers-in-one-pool);
- responses attributed to the home server by the authenticated connection, never by source address; the Response Authenticator under `"radsec"` is still verified before any attribute is touched, and a failure closes the connection (RFC 6613 §2.6.4).

Keep the proxy's client key readable by the server process only (`chmod 600`); it is read when the link is built and never logged.

### Encrypted Attributes of Other Vendors

The proxy re-encrypts User-Password, MS-MPPE-Send/Recv-Key, MS-CHAP-MPPE-Keys
*(unreleased)* and Tunnel-Password for the next hop. **Attributes of other vendors that
are encrypted with the shared secret are relayed unchanged**, and the NAS cannot
decrypt them. If the home server is on RadSec and the NAS on UDP, they are also
disclosed: over RadSec the secret is the public word `radsec`, and the UDP hop has no TLS.
Configure such a home server not to send them. Known limitation.

### Request Correlation

Requests are correlated using Proxy-State attributes:

- Unique 16-byte key (timestamp + counter)
- Prevents response spoofing
- A request without a reply ends in a timeout (see [Retry and Timeout Handling](#retry-and-timeout-handling))

### Client Authorization

The proxy respects the main server's client authorization:

- NAS must be in authorized clients list
- Per-client secrets supported
- IP-based authorization

## Troubleshooting

### No Response from Home Server

**Symptoms**: Request times out, retry manager sends Access-Reject

**Solutions**:

1. Verify home server address and port
2. Check firewall rules (allow UDP 1812/1813)
3. Verify shared secret matches
4. Check home server is running and responsive

### RadSec Link Not Established

**Symptoms**: No `RadSec link established` line for the home server; `RadSec link lost` or a `warn` with a TLS error repeating with growing intervals; requests to that pool end in the timeout Access-Reject

**Solutions**:

1. The home server must offer TLS 1.3 with the `MLKEM1024` group and `TLS_AES_256_GCM_SHA384` (FreeRADIUS: `tls_min_version = "1.3"`, `ecdh_curve = "MLKEM1024"` in the listener's `tls` block, OpenSSL ≥ 3.5); a "no suitable key share" on the home server means the group is missing
2. Its certificate must chain to `tls.ca_path`, carry EKU serverAuth and be valid for `tls.server_name`
3. It must accept the proxy's client certificate (`tls.cert_path`) and have the proxy as a TLS client with secret `radsec`
4. With `tls.revocation`: the CRL must cover the home server's issuer and be fresh, or the responder reachable; the default policy fails closed
5. Allow TCP 2083 (or the configured port) through the firewall
6. If the link is established but drops every `interval`: the home server's idle timeout is shorter than `health_check.interval`; lower the interval

### Wrong Routing Decisions

**Symptoms**: Requests routed to wrong pool or rejected

**Solutions**:

1. Check realm match patterns; rules are tried in order and the first match wins
2. Verify realm extraction: the `Routing request` debug line shows `realm="..."`, and `realm=""` when the User-Name has no realm
3. Test regex patterns independently, anchored (`^...$`) and case-insensitively, as the proxy compiles them
4. Check default_realm setting
5. A realm with non-ASCII characters (a U-label), a control character or a space matches no rule; the debug log records only its length. Configure and send IDN realms as A-labels (`xn--...`)

### Login Accepted by the Home Server, Rejected at the NAS

**Symptoms**: The home server logs an accepted login; the proxy logs `Max retries exceeded, sending Access-Reject`

**Solution**: The reply came after the reject and was dropped, which the proxy logs only at `debug`. Set longer timers, see [Slow Home Servers](#slow-home-servers). If the proxy logged `Home server did not answer, sending the request to another one` before, the login had moved, and the second home server decided or did not answer; see [Failover to Another Home Server](#failover-to-another-home-server)

### High Latency

**Symptoms**: Slow authentication responses

**Solutions**:

1. Check `proxy_timeout` (default: 5): a lost datagram is sent again only after it. Logins that take 10 to 12 s point to a home server that does not answer; the log names it in `from=`
2. Use `least_outstanding` strategy for better load distribution
3. Add more home servers to pool
4. Check network latency to home servers

### Cache Full Errors

**Symptoms**: ProxyError::CacheFull in logs

**Solutions**:

1. Increase `max_outstanding` setting
2. Reduce `proxy_timeout` or `max_retries` if they are above the defaults of 5 and 2 (requests without a reply clear faster)
3. Check for slow home servers causing backlog

## Monitoring

### Runtime Statistics API

Get real-time proxy statistics via the `get_proxy_stats()` method:

```rust
if let Some(stats) = server.get_proxy_stats() {
    println!("Total Requests: {}", stats.total_requests);
    println!("Total Responses: {}", stats.total_responses);
    println!("Total Outstanding: {}", stats.total_outstanding);

    // Per-pool statistics
    for pool in &stats.pools {
        println!("Pool {}: {} servers ({} available)",
            pool.name, pool.total_servers, pool.available_servers);

        // Per-server statistics
        for server in &pool.servers {
            println!("  {}: {} req, {} resp, {} outstanding ({})",
                server.name, server.requests_sent,
                server.responses_received, server.outstanding,
                server.state);
        }
    }

    // Export as JSON
    let json = stats.to_json()?;
}
```

**ProxyStats Structure**:

- `total_requests`: Total requests across all pools
- `total_responses`: Total responses across all pools
- `total_outstanding`: Total outstanding requests
- `total_timeouts`: Total timeouts across all servers
- `pools`: Array of pool statistics

**Per-Pool Statistics**:

- Pool name, strategy, server counts
- Total requests/responses/outstanding for the pool
- Array of server statistics

**Per-Server Statistics**:

- Server name, address, state (Up/Down/Dead)
- Requests sent, responses received, timeouts, outstanding
- Time since last response
- Health check statistics (total checks, successes, failures, consecutive counts)

*Available in v0.7.3+*

### Home Server Statistics

Each home server tracks operational statistics:

```rust
pub struct HomeServerStats {
    pub requests_sent: u64,
    pub responses_received: u64,
    pub timeouts: u64,
    pub outstanding: u64,
}
```

### Pool Statistics

Each pool provides aggregate statistics:

```rust
pub struct PoolStats {
    pub total_servers: usize,
    pub available_servers: usize,
    pub servers_with_capacity: usize,
    pub total_requests: u64,
    pub total_responses: u64,
    pub total_outstanding: u64,
}
```

### Logging

The proxy logs routing decisions and errors:

```
INFO  Routing decision: Proxy to corporate_pool
DEBUG Selected home server: corporate-radius-1
INFO  Request forwarded to home server
INFO  Response forwarded to NAS
INFO  Home server did not answer, sending the request to another one from=corporate-radius-1 from_transport=udp home_server=corporate-radius-2 transport=udp
WARN  Home server did not answer, sending the request to another one, without TLS from=home-radsec from_transport=radsec home_server=home-udp transport=udp
WARN  Max retries exceeded, sending Access-Reject
INFO  RadSec link established server=home-radius-1 address=10.0.1.10:2083 version=Some(TLSv1_3) suite=Some(TLS13_AES_256_GCM_SHA384) group=Some(MLKEM1024)
INFO  RadSec link lost server=home-radius-1 address=10.0.1.10:2083 reason="closed by peer" dropped_frames=0
```

## Advanced Configuration

### Multiple Realms to Same Pool

```json
{
  "realms": [
    {
      "name": "corp_suffix",
      "match": {"type": "suffix", "pattern": "corp.example.com"},
      "pool": "corporate_pool"
    },
    {
      "name": "corp_prefix",
      "match": {"type": "exact", "pattern": "CORP"},
      "pool": "corporate_pool"
    }
  ]
}
```

### Regex with Subdomains

```json
{
  "match": {
    "type": "regex",
    "pattern": "^.*\\.(us|eu)\\.example\\.com$"
  }
}
```

Matches: `user@office.us.example.com`, `user@dc.eu.example.com`

### Health Checks

Automatic health monitoring using RFC 5997 Status-Server packets:

```json
{
  "health_check": {
    "enabled": true,
    "interval": 30,
    "timeout": 10,
    "failures_before_down": 3,
    "successes_before_up": 2
  }
}
```

**Parameters**:

- `enabled`: Enable health checking (default: true). **Required** (`true`) when any home server uses `transport: "radsec"`: the probe is the RFC 6613 §2.6 watchdog of that connection, and the configuration is rejected otherwise
- `interval`: Health check interval in seconds (default: 30). For RadSec home servers it must be at least 6 *(unreleased)*; keep it below the home server's TLS idle timeout so the probe keeps the connection warm
- `timeout`: Health check timeout in seconds (default: 10, at most 60)
- `failures_before_down`: Consecutive failures before marking server Down (default: 3). Use at least 2: with 1, a home server that always answers later than `timeout` changes between Up and Down with every round. With 2 that happens if its answers take more than about 40 s. A larger `timeout` helps too
- `successes_before_up`: Consecutive successes before marking server Up (default: 2)

**How It Works**:

1. Background task sends Status-Server (RFC 5997) packets at configured intervals, each with a random Request Authenticator and a Message-Authenticator computed under that home server's secret (the fixed `"radsec"` for a RadSec home server). Over UDP each probe uses an ephemeral socket and a random Identifier; over RadSec the probe travels on the home server's persistent TLS connection with Identifier 0, which no forwarded request uses
2. Counts the probe as healthy only if the reply carries the same Identifier, its Response Authenticator (and Message-Authenticator, when present) verifies under the home server's secret, and its code is Access-Accept, Accounting-Response (accounting-port home servers) or Access-Reject (which RFC 5997 §2 permits). Over UDP the reply must also come from the probed address; over RadSec the TLS peer authentication stands in for that check. Any other datagram is skipped and the probe fails only when its deadline passes without a verified reply. Over RadSec a verified reply that comes later still counts as a sign of life *(unreleased)*
3. Tracks consecutive failures and successes per server
4. Automatically transitions server states: Up ↔ Down ↔ Dead
5. Down/Dead servers can recover automatically after enough successful checks
6. Atomic statistics tracking (lock-free) for all health checks
7. On a RadSec link the probe is also the connection's **application-layer watchdog** (RFC 6613 §2.6, RFC 3539 §3.4, RFC 5997 §4.3): a reply whose Response Authenticator or Message-Authenticator fails closes the connection, and so does a silence of two intervals; the link then reconnects with backoff. A link that is down fails the probe immediately

**State Transitions** *(changed, unreleased)*. N is `failures_before_down`, M is `successes_before_up`:

| State | What happens | New state |
|-------|--------------|-----------|
| Up | N failed probes in a row | Down |
| Up | the same, but it is a UDP server that has answered requests and never a probe | stays Up; one warning in the log |
| Down or Dead | M answered probes in a row | Up |
| Down | a verified reply to a request, also a late one | Up, at the end of the next round |
| Down | N more failed probes, UDP server that has never answered a probe | Up, for a trial |

- **Home servers without Status-Server.** RFC 5997 does not require a server to
  support it. Such a UDP server stays in use. Set `status_server` to `false` for it, and
  it gets no probe and always counts as Up. Before, it was marked Down for good.
- **RadSec** has no trial and no exception, because RFC 6613 §2.6 requires the
  probes. A RadSec home server that never answers Status-Server can go Down when
  there are no logins.
- After a reconnect the link is used at once. RFC 3539 §3.4.1 asks for three answered
  probes first; known limitation.
- Unit tests only; the interop run has no slow home server.

*Available in v0.7.1+*

## Performance

### Benchmarks

Tested configuration:

- 3 home servers in pool
- Round-robin strategy
- 1000 max outstanding requests

Results:

- 5000 req/s sustained throughput
- <2ms proxy overhead
- 99.9% success rate with proper home server capacity

### Tuning Recommendations

**High Throughput**: raise the limit of the `proxy` block, and
`max_outstanding` of each home server with it. The default timers are short
enough.

```json
{
  "max_outstanding": 10000
}
```

**MFA or slow directories**: see [Slow Home Servers](#slow-home-servers).

## RFC Compliance

The proxy implementation follows:

- **RFC 2865**: RADIUS protocol (Proxy-State handling, an Identifier of the proxy's own per forwarded request, User-Password re-encrypted per hop as octets, 128 at most)
- **RFC 7542 §3 / RFC 4343 §3**: realms compared ASCII case-insensitively on label boundaries, User-Name forwarded unchanged *(v0.14.0)*; U-label realms match no rule, single-label `suffix` rules are refused, and `strip_realm` departs from §3 (see Realm Matching and Realm Stripping)
- **RFC 2548 / RFC 2868 / RFC 3579**: MS-MPPE keys, MS-CHAP-MPPE-Keys *(unreleased)*, Tunnel-Password and Message-Authenticator re-keyed per hop. Each key is re-keyed on its own and stays in place *(unreleased)*
- **RFC 2865 §2, §5.24**: a login that gets no answer goes to an alternate server of the pool, and a State goes back to the server that sent it *(v0.15.0)*
- **RFC 5997**: Status-Server probes to home servers (on by default, `status_server: false` turns them off for one); Status-Server to the proxy answered locally, never forwarded
- **RFC 6614**: RadSec to `transport: "radsec"` home servers (TLS 1.3, mutual certificates, fixed `"radsec"` secret, `Length`-delimited packets, CoA/Disconnect NAK with Error-Cause 406)
- **RFC 6613 / RFC 3539**: connection rules on those links (no retransmission over a connection, close on protocol violation, Status-Server watchdog on the reserved Identifier 0, at most 255 requests in flight)

See [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md) for the statement of record.

## See Also

- [Configuration Reference](../configuration/server.md)
- [Examples](../examples/)
- [API Documentation](../api/overview.md)
