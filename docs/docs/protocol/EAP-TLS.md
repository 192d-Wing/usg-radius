# EAP-TLS (Type 13) - RFC 5216

EAP-TLS is one of the most secure EAP methods, providing certificate-based mutual authentication using TLS. It is widely used in enterprise wireless networks (802.1X/WPA-Enterprise) and provides strong cryptographic protection.

## Overview

EAP-TLS implements the Transport Layer Security (TLS) protocol within EAP to provide:

- **Mutual Authentication**: Both client and server authenticate using X.509 certificates
- **Strong Cryptography**: TLS 1.2/1.3 with modern cipher suites
- **Key Derivation**: Generates Master Session Key (MSK) and Extended MSK (EMSK) for wireless encryption
- **Perfect Forward Secrecy**: When using ephemeral key exchange (DHE/ECDHE)
- **Resistance to Attacks**: Protection against man-in-the-middle, replay, and dictionary attacks

## Implementation Status

### ✅ Completed Features

- **EAP-TLS Packet Structure**: Complete packet parsing and encoding with flags (L/M/S)
- **Fragmentation**: Automatic fragmentation and reassembly for large TLS records (>16KB)
- **MSK/EMSK Derivation**: RFC 5216 compliant key derivation using TLS PRF
- **Session Management**: `EapTlsContext` for managing handshake state and buffers
- **Certificate Loading**: Support for PEM-encoded certificates and private keys
- **Certificate Validation**: X.509 parsing and validity period checking
- **Test Coverage**: 30+ comprehensive unit tests

### 🔄 In Progress

- **TLS Handshake**: Integration with rustls for actual TLS 1.2/1.3 handshakes
- **Server Integration**: RADIUS server authentication handler
- **Client Certificates**: Full mutual TLS support

## Usage

### Basic Example

```rust
use radius_proto::eap::eap_tls::*;

// Load server certificate and key
let cert_config = TlsCertificateConfig::simple(
    "/path/to/server.pem".to_string(),
    "/path/to/server-key.pem".to_string(),
);

// Load certificates
let certs = load_certificates_from_pem(&cert_config.server_cert_path)?;
let key = load_private_key_from_pem(&cert_config.server_key_path)?;

// Validate the certificate
validate_cert_key_pair(&certs[0], &key)?;

// Create EAP-TLS context for a session
let mut ctx = EapTlsContext::new();

// Process EAP-TLS Start packet (from authenticator)
let start_packet = EapTlsPacket::start();
let eap_request = start_packet.to_eap_request(1);

// Client would respond with TLS ClientHello...
// (Full TLS handshake integration coming soon)
```

### Certificate Configuration

#### Server-Only Authentication (No Client Certificate)

```rust
let config = TlsCertificateConfig::simple(
    "/etc/radius/certs/server.pem".to_string(),
    "/etc/radius/certs/server-key.pem".to_string(),
);
```

#### Mutual TLS (Client Certificate Required)

```rust
let config = TlsCertificateConfig::new(
    "/etc/radius/certs/server.pem".to_string(),
    "/etc/radius/certs/server-key.pem".to_string(),
    Some("/etc/radius/certs/ca.pem".to_string()),
    true, // require_client_cert
);
```

### Handling Fragmentation

EAP-TLS automatically handles fragmentation of large TLS records:

```rust
let mut ctx = EapTlsContext::new();

// Queue large TLS data for transmission (e.g., ServerHello + Certificate)
let tls_handshake_data = vec![/* ... large TLS records ... */];
ctx.queue_tls_data(tls_handshake_data, 1015); // At most 1015 bytes of Type-Data

// Send fragments one at a time
while ctx.has_pending_fragments() {
    if let Some(fragment) = ctx.get_next_fragment() {
        let eap_packet = fragment.to_eap_request(identifier);
        // Send eap_packet in RADIUS Access-Challenge
    }
}
```

The server sends EAP packets of at most 1020 octets, header included. If the NAS sends
a Framed-MTU, they are at most that value less 4 octets (RFC 3579 §2.4) *(unreleased)*.
There is no configuration key for the size.

### Receiving Fragmented Messages

```rust
let mut ctx = EapTlsContext::new();

// Process incoming EAP-TLS packet
let tls_packet = EapTlsPacket::from_eap_data(&eap_data)?;

// Process and reassemble
if let Some(complete_data) = ctx.process_incoming(&tls_packet)? {
    // All fragments received, complete_data contains the full TLS message
    println!("Received complete TLS message: {} bytes", complete_data.len());

    // Process TLS handshake message
    // (Integration with rustls coming soon)
}
```

### Key Derivation

After successful TLS handshake, derive MSK and EMSK:

```rust
// Set handshake parameters (extracted from TLS connection)
ctx.master_secret = Some(master_secret_from_tls);
ctx.client_random = Some(client_random_from_tls);
ctx.server_random = Some(server_random_from_tls);

// Derive session keys
ctx.derive_session_keys()?;

// Get keys for RADIUS attributes (MS-MPPE keys)
if let Some(msk) = ctx.get_msk() {
    println!("MSK: {} bytes", msk.len()); // 64 bytes
    // radius_proto::MppeKeys::from_msk(msk) splits it into MS-MPPE-Recv-Key
    // (MSK[0..32]) and MS-MPPE-Send-Key (MSK[32..64]); `to_attributes` encrypts
    // them per RFC 2548 §2.4 for the Access-Accept. The server does this
    // automatically when an EAP handler returns `AuthResult::Accept { msk }`.
}

if let Some(emsk) = ctx.get_emsk() {
    println!("EMSK: {} bytes", emsk.len()); // 64 bytes
    // EMSK is reserved for future use
}
```

## Certificate Generation

### Generate Self-Signed Server Certificate (Testing)

```bash
# Generate private key
openssl genrsa -out server-key.pem 2048

# Generate self-signed certificate
openssl req -new -x509 -key server-key.pem -out server.pem -days 365 \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=radius.example.com"
```

### Generate CA and Server Certificate (Production)

```bash
# 1. Generate CA private key
openssl genrsa -out ca-key.pem 4096

# 2. Generate CA certificate
openssl req -new -x509 -key ca-key.pem -out ca.pem -days 3650 \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=CA"

# 3. Generate server private key
openssl genrsa -out server-key.pem 2048

# 4. Generate server certificate signing request (CSR)
openssl req -new -key server-key.pem -out server.csr \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=radius.example.com"

# 5. Sign server certificate with CA
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem \
    -CAcreateserial -out server.pem -days 365

# 6. Verify certificate
openssl verify -CAfile ca.pem server.pem
```

### Generate Client Certificate (Mutual TLS)

```bash
# 1. Generate client private key
openssl genrsa -out client-key.pem 2048

# 2. Generate client CSR
openssl req -new -key client-key.pem -out client.csr \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=user@example.com"

# 3. Sign client certificate with CA
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca-key.pem \
    -CAcreateserial -out client.pem -days 365

# 4. Create PKCS#12 bundle for distribution to client
openssl pkcs12 -export -out client.p12 -inkey client-key.pem \
    -in client.pem -certfile ca.pem
```

The certificate above carries its identity in the Subject CN only, which the
server accepts because it has no SubjectAltName. To put the identity in the
SubjectAltName (the usual form for enterprise PKIs), sign with an extension
file. The SAN must equal the User-Name the NAS sends (see
[Peer Identity Binding](#peer-identity-binding)):

```bash
cat > client-ext.cnf <<'CNF'
extendedKeyUsage = clientAuth
subjectAltName = email:user@example.com
# or a Microsoft UPN:
# subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com
CNF
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca-key.pem \
    -CAcreateserial -out client.pem -days 365 -extfile client-ext.cnf
```

## Protocol Flow

### EAP-TLS Authentication Sequence

```
Client (Supplicant)          Authenticator          RADIUS Server
      |                            |                        |
      |---- EAPOL-Start ---------->|                        |
      |                            |                        |
      |<--- EAP-Request/Identity --|                        |
      |                            |                        |
      |---- EAP-Response/Identity ->                        |
      |                            |--Access-Request------->|
      |                            |  (EAP-Response/Identity)|
      |                            |                        |
      |                            |<--Access-Challenge-----|
      |                            |  (EAP-Request/TLS-Start)|
      |<--- EAP-Request/TLS-Start -|                        |
      |     (S flag set)           |                        |
      |                            |                        |
      |---- EAP-Response/TLS ----->|                        |
      |     (ClientHello)          |--Access-Request------->|
      |                            |  (EAP-Response/TLS)    |
      |                            |                        |
      |                            |<--Access-Challenge-----|
      |                            |  (EAP-Request/TLS)     |
      |<--- EAP-Request/TLS -------|  (ServerHello,         |
      |     (L flag, fragmented)   |   Certificate,         |
      |                            |   ServerKeyExchange,   |
      |                            |   CertificateRequest,  |
      |                            |   ServerHelloDone)     |
      |                            |                        |
      |---- EAP-Response/TLS ----->|                        |
      |     (ACK - empty)          |--Access-Request------->|
      |                            |  (EAP-Response/TLS)    |
      |                            |                        |
      |     ... (more fragments as needed) ...              |
      |                            |                        |
      |---- EAP-Response/TLS ----->|                        |
      |     (Certificate,          |--Access-Request------->|
      |      ClientKeyExchange,    |  (EAP-Response/TLS)    |
      |      CertificateVerify,    |                        |
      |      ChangeCipherSpec,     |                        |
      |      Finished)             |                        |
      |                            |                        |
      |                            |<--Access-Challenge-----|
      |                            |  (EAP-Request/TLS)     |
      |<--- EAP-Request/TLS -------|  (ChangeCipherSpec,    |
      |     (L flag, fragmented)   |   Finished)            |
      |                            |                        |
      |---- EAP-Response/TLS ----->|                        |
      |     (ACK - empty)          |--Access-Request------->|
      |                            |  (EAP-Response/TLS)    |
      |                            |                        |
      |                            |<--Access-Accept--------|
      |                            |  (EAP-Success,         |
      |<--- EAP-Success -----------|   MS-MPPE-Keys)        |
      |                            |                        |
```

## EAP-TLS Flags

The first byte of EAP-TLS Type-Data contains flags:

```
 0 1 2 3 4 5 6 7
+-+-+-+-+-+-+-+-+
|L M S R R R R R|
+-+-+-+-+-+-+-+-+
```

- **L (Length included)** - Bit 7 (0x80): TLS Message Length field is present
- **M (More fragments)** - Bit 6 (0x40): More fragments to follow
- **S (Start)** - Bit 5 (0x20): TLS handshake start
- **R (Reserved)** - Bits 0-4: Must be zero

### Flag Combinations

| Flags | Meaning                                    |
|-------|--------------------------------------------|
| `0x00` | Unfragmented final packet                 |
| `0x20` | TLS Start (initiates handshake)            |
| `0x40` | Fragmented, more to come (not first)       |
| `0x80` | Unfragmented with length. Accepted from the peer; the server does not send it *(unreleased)* (RFC 9190 §2.1.9) |
| `0xC0` | First fragment of fragmented message       |

### Known Gaps

- **No OCSP stapling**, a MUST of RFC 9190 §5.4 for servers that support TLS 1.3
  (accepted gap).
- **Revocation is checked only with an `eap.tls.revocation` block.** RFC 9190 §5.4
  requires the check with TLS 1.3. Without the block a revoked certificate still logs in,
  and the server does not warn.
- **Over TLS 1.3 a login can be denied after its success indication**: the authorization
  policy runs after the handshake (accepted gap). The NAS keeps the port closed, but the
  supplicant may wait until it times out.
- **An alert or other data in place of the acknowledgement ends the login**
  *(unreleased)*, and so does data behind the Finished message. Tested with eapol_test and
  unit tests only; **no Windows or Apple supplicant was tested**. If such a device fails
  after an upgrade, look for `peer did not acknowledge the commitment message` in the log.

See [RFC-COMPLIANCE.md](RFC-COMPLIANCE.md) for details.

## Peer Identity Binding

*(v0.14.0)* During a full TLS handshake, again after every handshake, and
always before the TLS 1.3 commitment
message (RFC 9190 §2.5) and key export, the server checks that the client
certificate identifies the RADIUS User-Name it will authorize and account by
(RFC 5216 §5.2, RFC 9190 §2.2). The check runs when
`eap.tls.require_client_cert = true` (then a missing certificate is rejected
with `no_peer_certificate`) or when the peer presents a certificate. With the
default `require_client_cert = false` the server asks for no certificate and
EAP-TLS is server-authenticated only: any User-Name is accepted. Set it to
`true` for EAP-TLS.

The matcher is `match_peer_identity` in
[peer_identity.rs](../../../crates/radius-proto/src/eap/peer_identity.rs).
`TlsIdentityRule` in
[tls_identity_verifier.rs](../../../crates/radius-proto/src/eap/tls_identity_verifier.rs)
applies it to the User-Name, and runs at two points. *(v0.14.0)* First
it runs inside the handshake, through a per-session rustls client
verifier, when the client's Certificate message arrives (see
[TLS alert on an identity reject](#tls-alert-on-an-identity-reject)). After
the handshake it runs again from `continue_eap_tls` in
[eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs), as defence in
depth. A resumed handshake carries no certificate; the server then applies the
rule to the stored one before it agrees to resume, and again afterwards (see
[Session resumption](#session-resumption)).

### Matching rules (named identities)

| User-Name shape | Compared with | Rule |
|-----------------|---------------|------|
| `local@domain` (one `@`, both parts non-empty) | SAN rfc822Name, SAN UPN (otherName 1.3.6.1.4.1.311.20.2.3, `[0] EXPLICIT UTF8String`) | Local part exact and case-sensitive; domain ASCII case-insensitive (RFC 5280 §7.5). No wildcards |
| No `@` (a host name) | SAN dNSName | Whole string, ASCII case-insensitive (RFC 6125 §6.4.1); IDNs as A-labels only; `*` never matches |
| Anything, when the certificate has **no** rfc822Name, dNSName or UPN entry | Subject CN | The subject must hold exactly one CN, equal to the User-Name octet for octet |

- One matching SAN entry is enough; there is no substring, prefix, realm-stripping or decoration handling.
- If the certificate has any rfc822Name, dNSName or UPN entry, the CN is never used, even when it equals the User-Name (`san_mismatch`). URI, SRV, iPAddress, directoryName and other otherName entries do not count, so a device certificate with only a URI SAN and a CN is matched by its CN.
- A non-ASCII User-Name never matches a SAN, and a non-ASCII UPN never matches. The UPN local part is case-sensitive, unlike Active Directory.
- A certificate is rejected outright if it has a duplicate extension, a critical extension that is unrecognised or does not parse, a SubjectAltName that does not parse or is empty, an rfc822Name or dNSName with non-ASCII or control octets (for example an embedded NUL), or a malformed UPN.
- Domains compare case-insensitively, but the User-Name is passed to attribute lookup, policy, accounting and backends exactly as the NAS sent it. If a backend is keyed by User-Name, compare case-insensitively there (for example `lower(username) = lower($1)`).
- A proxy in front of this server that rewrites or strips the realm makes the match fail.
- Every CA in `eap.tls.ca_path` can assert any identity. Name constraints do not limit the CN fallback, and a CA constrained only to DNS names can still issue rfc822Name or UPN entries. Put only CAs you trust for every user in the bundle.

### Session resumption

*(v0.14.0)* A supplicant that reauthenticates can resume its TLS session and
skip the certificate exchange, for EAP-TLS over TLS 1.3 and TLS 1.2, and for
the EAP-TEAP tunnel over TLS 1.3. rustls itself re-checks nothing on a
resumption, so the server checks the stored session first:

| Check | EAP-TLS | EAP-TEAP |
|-------|---------|----------|
| At most 8 hours since the original full handshake; resuming does not renew it | ✅ | ✅ |
| Stored client certificate chain: trust, validity dates, revocation when `revocation` is configured | ✅ | ✅ when there is one; without one, only where no client certificate is required |
| Certificate matches the User-Name of the new conversation | ✅ before resuming, and again after the handshake | In Phase 2, against the inner identity |

If a check fails, or cannot be made, the server does not resume. It runs a full
handshake, and a certificate that is no longer acceptable is rejected there with
its TLS alert. Policy and attributes are evaluated on every authentication.

- **When a session is stored.** Only when the Access-Accept is sent. A login
  that fails or is abandoned, or that policy or a failed attribute lookup
  rejects, leaves nothing to resume (RFC 9427 §3). A session is taken out of
  the store while it is in use, so an attempt that fails also ends it.
- **Where.** In memory, in each server process: another replica, or a restarted
  one, runs a full handshake. Each method has its own store of at most 4096
  sessions, and 4 per certificate (for EAP-TEAP without a certificate, per inner
  identity). EAP-TLS sessions never resume as EAP-TEAP or the reverse
  (RFC 9427 §4). There are no stateless tickets and no 0-RTT.
  An expired session cannot be used, but it is wiped from memory only when a
  later EAP packet arrives (checked at most once a minute).
- **EAP-TEAP Phase 2 always runs**, so a changed or removed password takes
  effect at once. RFC 9427 §4 and §5.1 allow this over TLS 1.3. Over TLS 1.2
  RFC 9930 §3.5 says that a resumed session bypasses Phase 2, so the server
  does not resume there and runs a full handshake.
- **Revocation** is as current as the cached CRL or OCSP data
  (`cache_ttl_secs`), and a fail-open policy accepts an unknown status, both as
  on a full handshake. A failed re-check is followed by a full handshake, so
  the whole revocation check can run twice, each time with a timeout per
  certificate and per CRL or OCSP request. A re-check refused because too many
  checks are waiting ([below](#slow-crl-server-or-ocsp-responder)) discards
  the session, also with fail-open. OCSP answers that do not echo the
  nonce are not cached, so with such a responder every resumption asks again.
- **TLS 1.2** needs Extended Master Secret for a resumption as for a full
  handshake ([below](#tls-12-needs-extended-master-secret)).
  Resumption over TLS 1.2 has no forward secrecy: whoever steals a stored
  session from the server's memory and has recorded its logins can derive their
  keys. Use TLS 1.3 where the supplicants allow it.
- **Turning it off.** `eap.tls_session_resumption = false` makes every
  handshake a full one for both methods
  ([server.md](../configuration/server.md#eaptls_session_resumption)).
- **Library callers.** Resumption needs an `EapTlsConfigTemplate`. A raw
  `ServerConfig` never resumes, whatever its own settings, because rustls does
  not give access to its client verifier.

### Anonymous outer identity (RFC 9190 §2.1.8)

TLS 1.3 encrypts the client certificate, so a supplicant can hide its
permanent identity by sending an anonymous NAI as its outer identity
(wpa_supplicant `anonymous_identity`). This is **opt-in**:
`eap.tls.allow_anonymous_identity` (default `false`; requires
`require_client_cert = true` and `ca_path`; EAP-TLS only, never inherited by
EAP-TEAP). See [server.md](../configuration/server.md#eaptls).

With the option on:

- Recognised anonymous forms are `@realm` and `anonymous@realm` (`anonymous` in any case). The realm must be an ASCII LDH domain with at least two labels and no trailing dot. Any other username, such as `anon@realm` or an encrypted username, is a named identity and must equal a certificate SAN. Realm-less forms (`anonymous`, `@`) are rejected.
- TLS 1.3 only; TLS 1.2 is rejected (`anonymous_requires_tls13`).
- The certificate must carry exactly one distinct rfc822Name or UPN mailbox whose domain equals the realm (ASCII case-insensitive, no subdomains). That mailbox, with its domain lowercased, is the **Peer-Id**. The Subject CN and dNSName entries never qualify.
- The server authorizes the Peer-Id, not the outer identity: attribute lookup, policy and the success audit record use it, and the Access-Accept carries exactly one User-Name set to it (RFC 2865 §5.1), which the NAS should use for accounting.

With the option off (the default), an anonymous outer identity is rejected
(`anonymous_identity_disabled`); a deployment serving RFC 9190 peers that hide
their identity must enable it.

Limits: there is no Chargeable-User-Identity (RFC 4372), so a NAS that ignores
the Access-Accept User-Name accounts as `@realm`; the Peer-Id crosses the
RADIUS hops in the Access-Accept (in clear on UDP) and appears in the server's
success log line and audit record, so privacy covers the access link only; do
not set `strip_realm` on a proxy route that carries anonymous NAIs. EAP-TEAP
has its own opt-in, `eap.teap_tls.allow_anonymous_identity` *(v0.14.0)*:
there the authorized identity is the inner (Phase 2) identity, which must be
in the outer realm, and a Phase 1 client certificate must name it, using the
same SubjectAltName/CN matcher as above. See
[server.md](../configuration/server.md#eapteap_tls).

wpa_supplicant example:

```text
network={
    key_mgmt=WPA-EAP
    eap=TLS
    identity="alice@example.com"
    anonymous_identity="@example.com"
    ca_cert="/etc/certs/ca.pem"
    client_cert="/etc/certs/alice.pem"
    private_key="/etc/certs/alice.key"
}
```

The certificate for this supplicant needs `subjectAltName = email:alice@example.com`
(or the same value as a UPN).

### TLS alert on an identity reject

This section covers the identity check. For every other failed handshake see
[TLS alert on other handshake failures](#tls-alert-on-other-handshake-failures).

*(v0.14.0)* When the identity check rejects a full handshake, TLS 1.3 or
TLS 1.2, named or anonymous, the server ends the handshake with a fatal
`access_denied` alert (RFC 5216 §2.1.3, RFC 9190 §2.1.4 and Figure 6):

```text
Peer                                       Server
EAP-Response/EAP-TLS (Certificate, ...) ->
                                        <- EAP-Request/EAP-TLS (TLS alert access_denied)
EAP-Response/EAP-TLS (anything)         ->
                                        <- EAP-Failure (in Access-Reject)
```

- The binary builds each conversation's rustls `ServerConfig` from the realm's
  `EapTlsConfigTemplate`: the same crypto provider, TLS versions and server
  certificate as before, with the client verifier wrapped
  in a `TlsIdentityBindingVerifier` that knows this conversation's User-Name.
  The wrapper first runs the configured chain and revocation checks, then the
  identity rule; only an identity mismatch makes rustls send `access_denied`.
- TLS 1.3: the alert is encrypted under the server's application traffic
  key. TLS 1.2: it is the plaintext record `15 03 03 00 02 02 31`, sent
  before ChangeCipherSpec. Both are fragmented like any EAP-TLS message.
- Whatever the peer sends back (an ACK, more TLS data, a new ClientHello, a
  Nak, a malformed packet) gets Access-Reject + EAP-Failure. There is no
  restart and no method switch, and no MSK, EAP-Key-Name or commitment
  message is produced.
- Every reason code maps to the same alert, so the peer learns no more than
  from the Access-Reject. The reason is in the server log only.
- This adds one Access-Challenge round trip to each identity reject.
- wpa_supplicant 2.12 built with OpenSSL (the interop harness) logs the alert as
  `SSL: SSL3 alert: read (remote end reported an error):fatal:access denied`
  and `EAP: Status notification: remote TLS alert (param=access denied)`.

Limits:

- The reject happens on the Certificate message, before CertificateVerify
  proves that the peer holds the private key. A logged identity reject
  therefore does not show that the certificate's holder took part. And a peer
  that sends someone's public certificate with a non-matching User-Name can
  tell from the alert description (`access_denied`, or `unknown_ca`,
  `certificate_revoked`, ...) whether the certificate is trusted and
  unrevoked. Under TLS 1.2 the alert is in clear, so the NAS sees it too.
- Library callers that register a ready-made `ServerConfig`
  (`configure_tls_with_server_config`, `configure_tls_with_client_auth`) get
  the post-handshake check only, with no alert.
- A TLS 1.2 peer that sends ClientHello and Certificate together, without
  waiting for ServerHelloDone, receives the server's ServerHello …
  ServerHelloDone flight ahead of the alert in the same EAP-TLS Request. Only
  public handshake data is included. Conforming peers, wpa_supplicant among
  them, do not send such a flight.
- EAP-TEAP sends no alert on its identity rejects. They are Phase 2 decisions
  and end with the protected Result=Failure (RFC 9930 §3.6.6), which looks the
  same as a wrong password.

### TLS alert on other handshake failures

*(v0.14.0)* When the TLS stack itself refuses a full handshake, the server
sends the fatal alert rustls queued, in the same exchange as above: the alert
in an EAP-TLS Request, one Response of any kind, then Access-Reject with
EAP-Failure. (As always, a Response with a stale Identifier is discarded, and an
EAP-Response/Identity starts a new conversation.)

| Failure | Alert |
|---------|-------|
| Certificate from a CA not in `ca_path` | `unknown_ca` (48) |
| Certificate signed by another key under a trusted CA's name | `decrypt_error` (51) |
| Certificate expired | `certificate_expired` (45) |
| Certificate revoked | `certificate_revoked` (44) |
| Revocation status undeterminable, `on_error` `fail_closed` | `certificate_unknown` (46) |
| Too many revocation requests waiting, any `on_error` | `certificate_unknown` (46) |
| No certificate although `require_client_cert` is on | `certificate_required` (116) |
| CertificateVerify signature wrong | `decrypt_error` (51) |
| No common TLS version, cipher suite or group | `handshake_failure` (40) or `protocol_version` (70) |
| TLS 1.2 without Extended Master Secret | `handshake_failure` (40) |

- The table lists the common cases; rustls picks the alert. Over TLS 1.2 it
  also sends `certificate_required`, which RFC 5246 does not define.
- The alert is encrypted when TLS 1.3 keys exist; a refused ClientHello and
  every TLS 1.2 failure before ChangeCipherSpec get a plaintext record.
- No alert is sent when the peer sent the fatal alert itself (for example
  because it does not trust the server certificate), when the EAP-TLS packet is
  invalid before TLS sees it, or when a TLS message in mid-handshake is empty or
  truncated. Those get Access-Reject at once. The same holds when the
  conversation was evicted while its certificate check was waiting.
- A peer that never answers the alert is dropped by the EAP session's idle
  timeout. The `auth_failure` audit record is written with the Access-Reject, so
  for such a peer only the log line below records the failure.
- The server logs `continue_eap_tls: TLS processing error` with the cause and the
  escaped User-Name at error level, and `sent TLS alert before EAP-Failure` with
  `alert="from_tls_stack"` at debug level (`alert="access_denied"` for an
  identity reject). A client without Extended Master Secret gets its own
  warning instead of the error line ([below](#tls-12-needs-extended-master-secret)).
- EAP-TEAP does the same for a failed Phase 1 handshake (RFC 9930 §3.9.2). TLS
  errors in Phase 2 send no alert.

### TLS 1.2 needs Extended Master Secret

*(v0.14.0)* The server refuses a TLS 1.2 handshake if the supplicant does not
offer the Extended Master Secret extension (RFC 7627), for EAP-TLS and
EAP-TEAP. Without the extension an attacker in the middle can make two TLS
sessions share one master secret, so RFC 7627 §5.4 forbids deriving EAP keys
from it. TLS 1.3 does not have this problem and does not use the extension.

- **Who is affected.** Only supplicants that use TLS 1.2 with a TLS library
  from before the extension, or with the extension turned off. OpenSSL offers it
  since version 1.1.0. There is no setting to accept the others: update
  the TLS library, or enable TLS 1.3 on the supplicant.
- **What the supplicant sees.** The fatal alert `handshake_failure` and,
  when it answers the alert, EAP-Failure. No keys are exported.
- **What the server logs.** One warning per refused login, with
  `reason="extended_master_secret_missing"`, the session ID and the method
  (`EAP-TLS` or `EAP-TEAP`). The User-Name is not in this line. The
  `auth_failure` audit record has it, but is written only when the supplicant
  answers the alert. wpa_supplicant 2.12 does so for EAP-TLS and not for
  EAP-TEAP, so its refused EAP-TEAP logins have no audit record, and the
  warning identifies them only by session ID.

To find affected supplicants before an upgrade, capture EAP traffic and look for
a ClientHello without extension type 23 (`extended_master_secret`) whose
`supported_versions` extension (type 43) is absent or does not list TLS 1.3
(0x0304). The version field alone does not tell: TLS 1.3 clients also put
0x0303 there.

### Slow CRL server or OCSP responder

*(v0.14.0)* With `crl.fetch` or an OCSP mode, the certificate check may need
network requests. Static CRLs and cached answers need none.

- **Who waits.** Only conversations whose certificate check needs the answer.
  Those that need the same CRL or OCSP response at the same time share one
  request. Other EAP-TLS and EAP-TEAP logins go on. The exception is RadSec: requests of
  one connection run one after another, so a waiting login delays the later
  requests of that connection.
- **During the wait.** Retransmissions and other packets of the same
  conversation get no reply. If the conversation is evicted meanwhile (idle
  timeout or `eap.max_sessions`), it ends with Access-Reject when the check
  returns.
- **How long.** Each request may take up to `fetch_timeout_secs`, from connect
  to the end of the body, and a wait for the request of another login up to 5 s
  more, counted from the start of that request. One check can need several
  requests, and their times add up. Then `on_error` decides. If the request of
  another login does not end in that time, the logins that wait for it are
  rejected, also with `on_error: fail_open`.
- **Limits.** At most 32 logins send a request and 64 wait for one, and one
  client certificate has at most 8 of these places (EAP-TEAP shares the places
  of EAP-TLS unless `eap.teap_tls` is set). A login that finds no place is
  refused, also with `on_error: fail_open`: the NAS relays a TLS alert to the
  peer in an Access-Challenge, then gets Access-Reject with EAP-Failure. The
  user can try again at once.

[Server Configuration](../configuration/server.md#slow-crl-servers-and-ocsp-responders)
has the settings and the risks that remain.

### Reason codes

A rejected conversation gets an Access-Reject with EAP-Failure, preceded by
the TLS alert above. The server logs
`continue_eap_tls: peer identity verification failed` once per reject with one
of these codes and the escaped User-Name; certificate values
are never logged. An accept logs `peer identity verified` with `matched_by`
(`rfc822_name`, `upn`, `dns_name` or `subject_cn`) and `anonymous`.

| Code | Meaning |
|------|---------|
| `no_peer_certificate` | `require_client_cert = true` (or the anonymous path) and no client certificate |
| `identity_invalid` | User-Name empty, longer than 253 octets, or containing control characters |
| `san_mismatch` | The certificate has an rfc822Name, dNSName or UPN entry and none equals the User-Name |
| `cn_absent` / `cn_ambiguous` / `cn_invalid` / `cn_mismatch` | No matchable SAN, and the subject has no CN, more than one CN, an unusable CN, or a CN that differs |
| `certificate_unparsable` | The end-entity certificate does not parse |
| `duplicate_extension` | An extension appears twice (RFC 5280 §4.2) |
| `unknown_critical_extension` | A critical extension is unrecognised or does not parse (RFC 5280 §4.2) |
| `san_malformed` / `san_entry_invalid` / `upn_malformed` | The SubjectAltName extension, one of its entries, or a UPN is malformed |
| `anonymous_identity_disabled` | Anonymous outer identity while `allow_anonymous_identity` is off |
| `anonymous_realm_missing` / `anonymous_realm_invalid` | Anonymous identity without a realm, or with a realm that is not an ASCII LDH domain of two or more labels |
| `anonymous_requires_tls13` | Anonymous identity on a TLS 1.2 conversation |
| `anonymous_no_peer_id` | No rfc822Name or UPN eligible as a Peer-Id (for example a CN-only certificate) |
| `anonymous_realm_mismatch` | Eligible mailboxes exist, none in the outer realm |
| `anonymous_peer_id_ambiguous` | More than one distinct mailbox in the outer realm |

## Security Considerations

### Certificate Validation

Always validate certificates properly:

1. **Check validity period** - Ensure certificate is not expired
2. **Verify chain of trust** - Validate up to trusted root CA
3. **Check revocation** - Use CRL or OCSP when possible
4. **Verify hostname** - Match CN/SAN to expected server name
5. **Check key usage** - Ensure certificate allows TLS server authentication

### Private Key Protection

- Store private keys with restricted permissions (chmod 600)
- Never commit private keys to version control
- Consider using Hardware Security Modules (HSM) for production
- Rotate certificates regularly (before expiration)

### Cipher Suite Selection

Prefer modern cipher suites with:

- Forward secrecy (ECDHE/DHE)
- AEAD encryption (GCM/ChaCha20-Poly1305)
- Strong key sizes (2048-bit RSA minimum, prefer 256-bit ECDSA)

Avoid:

- Export ciphers
- NULL encryption
- MD5 and SHA1 (prefer SHA256+)
- SSLv3, TLS 1.0, TLS 1.1

## Troubleshooting

### Common Issues

**1. Certificate Load Failure**

```
Error: IoError("Failed to open certificate file '/path/to/cert.pem': ...")
```

Solution: Check file path and permissions

**2. Certificate Parse Error**

```
Error: CertificateError("Failed to parse certificates: ...")
```

Solution: Ensure file is valid PEM format, verify with `openssl x509 -in cert.pem -text`

**3. Certificate Expired**

```
Error: CertificateError("Certificate has expired (not after: ...)")
```

Solution: Regenerate certificate or update system time

**4. Valid certificate rejected after the handshake**

The log shows `peer identity verification failed` with a `reason`. Look the
code up in [Reason codes](#reason-codes). The usual causes are a SAN that
differs from the User-Name the NAS sends (`san_mismatch`), a CN-only
certificate whose CN differs (`cn_mismatch`), and an anonymous outer identity
with `allow_anonymous_identity` off (`anonymous_identity_disabled`).

**5. Fragmentation Issues**

If large certificates fail to transmit:

- Set Framed-MTU on the NAS; the server then sends smaller EAP packets *(unreleased)*
- Check MTU settings on network
- Verify authenticator supports fragmentation

## Performance

### Benchmarks

Typical performance metrics (on modern hardware):

- **Packet Parsing**: ~50ns per packet
- **Fragmentation**: ~2µs for 16KB message
- **Key Derivation**: ~100µs for MSK/EMSK

### Optimization Tips

1. **Reuse TLS sessions** - Reduce handshake overhead
2. **Pre-load certificates** - Load once at startup
3. **Tune fragment size** - Set Framed-MTU on the NAS to match the network MTU
4. **Use ECDSA** - Faster than RSA for same security level

## References

- [RFC 5216](https://tools.ietf.org/html/rfc5216) - EAP-TLS Authentication Protocol
- [RFC 3748](https://tools.ietf.org/html/rfc3748) - Extensible Authentication Protocol (EAP)
- [RFC 3579](https://tools.ietf.org/html/rfc3579) - RADIUS Support For EAP
- [RFC 2865](https://tools.ietf.org/html/rfc2865) - RADIUS Protocol
- [RFC 2548](https://tools.ietf.org/html/rfc2548) - Microsoft Vendor-Specific RADIUS Attributes (MS-MPPE)
- [RFC 9190](https://tools.ietf.org/html/rfc9190) - EAP-TLS 1.3
- [RFC 7542](https://tools.ietf.org/html/rfc7542) - The Network Access Identifier
- [RFC 5280](https://tools.ietf.org/html/rfc5280) - X.509 certificate and CRL profile

## Next Steps

- [Configuration Examples](../configuration/) - Server configuration for EAP-TLS
- [RADIUS Integration](../backends/) - Backend authentication setup
- [Security Best Practices](../security/) - Hardening your deployment
- [Troubleshooting Guide](../deployment/) - Common issues and solutions
