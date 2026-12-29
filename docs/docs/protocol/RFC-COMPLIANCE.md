# RFC Compliance Gap Analysis

This document identifies gaps between the current USG RADIUS implementation and full RFC compliance.

## Summary

**Scope**: Reflects **v0.15.0** and the unreleased changes after it, marked *(unreleased)* (audited against commit 276b8cc; the rate-limiting statements revised in document 3.11 for the v0.14.0 rate-limit enforcement, the PostgreSQL statements in document 3.12 for the v0.14.0 PostgreSQL TLS transport, the EAP-TLS peer identity statements in document 3.13 for the v0.14.0 SubjectAltName binding and anonymous NAI, the EAP-TEAP identity statements in document 3.14 for the v0.14.0 inner-identity authorization and Phase 1 certificate binding, the authentication-backend statements in document 3.15 for the v0.14.0 wiring of the LDAP and PostgreSQL backends into the binary, and the proxy realm-matching statements in document 3.16 for the v0.14.0 case-insensitive realm matching, and the PostgreSQL password-verification statements in document 3.17 for the v0.14.0 move of PBKDF2 to aws-lc-rs, the EAP-TLS identity-reject statements in document 3.18 for the v0.14.0 TLS `access_denied` alert, the statements on alerts for failed EAP-TLS and EAP-TEAP Phase 1 handshakes in document 3.26, the accounting statements in document 3.19 for the v0.14.0 accounting persistence, the log-output statements in document 3.20 for the v0.14.0 log escaping, the statements on secrets in memory in document 3.21 for the v0.14.0 wiping of secrets on drop, the statements on PostgreSQL accounting roles, retention and session keys in document 3.22 for the v0.14.0 append-only accounting role, and the proxy Identifier, User-Password and realm-rule statements in document 3.28), and the v0.15.0 proxy changes in documents 3.40 and 3.42 to 3.44; items not yet in a release are marked *(unreleased)*.

**Overall Status**: Production use is supported for **EAP-TLS and EAP-TEAP (Basic-Password-Auth) with the users listed in the configuration file (`users`), and PAP against an LDAP directory or a PostgreSQL user store selected by `auth_backend` *(v0.14.0)*, over RadSec or UDP, with in-memory, file or PostgreSQL accounting selected by `accounting_backend`** *(file and PostgreSQL accounting v0.14.0)*, plus server-originated CoA/Disconnect over RadSec and certificate revocation checking. Other deployments are blocked by the following, each described in its section below:

- with LDAP or PostgreSQL the binary authenticates PAP only: CHAP gets Access-Reject, EAP-TEAP is refused at load with either backend, and any `eap` block is refused with either backend, so EAP-TLS and EAP-TEAP need `auth_backend = "users"` (see Authentication Backends);
- the RADIUS proxy runs only behind a UDP (`udp-insecure`) NAS hop; a `proxy` block under inbound RadSec is silently ignored;
- a server with an `eap` block refuses PAP *(unreleased; before, PAP logins there got an EAP challenge and never worked)*.

**Requirements that are not met** (MUST level). Accepted by the project owner on 2026-12-28, each described in its section: no OCSP stapling (RFC 9190 §5.4); a login can be denied after the protected success indication (RFC 9190 §2.5, RFC 9930 §3.1); EAP-TEAP uses the TLS 1.2 key schedule also over TLS 1.3 (RFC 9930 §1). Known limitations are marked ⚠️ in each section.

**Implemented**: Core RADIUS authentication (RFC 2865, PAP + CHAP), Accounting (RFC 2866) on a dedicated 1813/udp socket, persisted to a file (JSON Lines, `sync_data` before the reply) or to PostgreSQL (one transaction per event with `synchronous_commit = on`) selected by `accounting_backend`, with the Accounting-Response sent only after the durable write (RFC 2866 §2), retransmissions answered from the cached Accounting-Response, append-only PostgreSQL records for the server's role (NIST SP 800-53 AU-9, checked at startup) and retention inside PostgreSQL by a separate role *(v0.14.0)*, Message-Authenticator (RFC 2869 / RFC 3579), EAP-TLS (RFC 5216 / RFC 9190) with the peer identity bound to the certificate's SubjectAltName (rfc822Name, UPN, dNSName) or, for certificates without one, the Subject CN (RFC 5216 §5.2) *(v0.14.0)*, a fatal TLS alert before the EAP-Failure when a full handshake fails, `access_denied` when that binding rejects it (RFC 5216 §2.1.3, RFC 9190 §2.1.4; EAP-TEAP Phase 1: RFC 9930 §3.9.2) *(v0.14.0)*, and anonymous NAIs over TLS 1.3 (RFC 9190 §2.1.8, opt-in) *(v0.14.0)*, EAP-TEAP (RFC 9930, Basic-Password-Auth inner method, interoperable with wpa_supplicant) with the inner (Phase 2) identity as the authorized identity, a Phase 1 client certificate bound to it, and anonymous outer identities (RFC 9930 §2, opt-in) *(v0.14.0)*, EAP-Nak method negotiation (RFC 3748 §5.3.1), MS-MPPE key delivery (RFC 2548), RadSec (RFC 6614), Status-Server (RFC 5997), CoA/Disconnect (RFC 5176), certificate revocation checking (RFC 5280 CRL, RFC 6960 OCSP) for EAP-TLS supplicant and RadSec NAS certificates, with CRL/OCSP signatures verified and RadSec home-server certificates checked *(v0.14.0)*, RADIUS proxy with secret re-keying on both legs and a UDP upstream leg, or a RadSec (RFC 6614 / RFC 6613) upstream leg *(v0.14.0)*, per home server (proxy only behind a UDP NAS hop), with realms compared ASCII case-insensitively on label boundaries (RFC 7542 §3) *(v0.14.0)*, per-source and global request rate limiting on UDP and RadSec with bounded source tracking (`rate_limit_max_tracked_sources`, fail closed), an in-flight request cap per source IP (UDP) and per-peer-IP and global connection caps with handshake, idle and write timeouts (RadSec) *(v0.14.0)*, one authentication backend chosen by `auth_backend` (`users`, LDAP per RFC 4511 / 4513 / 4515, or PostgreSQL with PBKDF2-HMAC-SHA-512 verifiers), with no chaining, connect-or-fail at startup and backend authorization attributes encoded by data type from one allow-list *(v0.14.0)*
**Partial**: TLS session resumption for EAP-TEAP *(v0.14.0: the tunnel resumes over TLS 1.3 only, and Phase 2 always runs; RFC 9930 §3.5 bypasses it)*; EAP-TEAP inner methods that derive keying material (EAP-MSCHAPv2, inner EAP-TLS); certificate revocation (no delta or partitioned CRLs, no hot reload of static CRLs); LDAP and PostgreSQL authentication *(v0.14.0: wired into the binary through `auth_backend`; PAP only, CHAP gets Access-Reject; any `eap` block refused with either backend)*; accounting persistence *(v0.14.0: the file store is per pod; `memory` acknowledges without durable storage; NASes behind one source address are told apart only by the NAS attributes they send; `radius_sessions` is a summary that can miss final counters, hold a session twice or show an ended one as active; the PostgreSQL role check runs at startup only; a request with a malformed integer attribute is never answered; replays after the cache TTL are recorded again)*; PostgreSQL connections use TLS 1.3 / ML-KEM-1024 and need PostgreSQL ≥ 18 *(v0.14.0)*, with no SCRAM channel binding and no revocation check of the database certificate; EAP-TLS identity binding (ASCII and A-label comparison only, no Unicode; UPN local part compared case-sensitively; the anonymous NAI mode is off by default, TLS 1.3 only, recognises only `@realm` and `anonymous@realm`, and has no Chargeable-User-Identity); EAP-TEAP identity binding (no certificate-only TEAP; a machine certificate paired with a user password is rejected; on a named outer identity the inner identity must equal it octet for octet; no Error TLV with the Failure; with a Phase 1 client certificate the anonymous outer identity hides nothing over TLS 1.2; the User-Name realm does not select the TEAP configuration) *(v0.14.0)*; NAS identification (NAS-IPv6-Address alone not accepted); proxy realm routing (ASCII and A-label realms only, U-label realms match no rule; TLD-wide regex rules accepted; `strip_realm` departs from RFC 7542 §3)
**Missing**: OCSP stapling, RFC 9427 key derivation for EAP-TEAP over TLS 1.3, legacy tunneled EAP methods (TTLS/PEAP), DTLS transport, UDP-originated CoA, bandwidth throttling (`max_bandwidth_bps` is deprecated: accepted, ignored and warned about at load *(v0.14.0)*)

**Major Milestones Completed** (versions before v0.8.0 are not tagged in git; labels follow CHANGELOG.md where it has an entry, see Version History):

- ✅ v0.2.0: CHAP, strict/lenient attribute validation, dual-stack networking
- ✅ v0.3.0: Client validation, request deduplication, per-client secrets, per-source request rate limiting, audit logging, Message-Authenticator
- ✅ v0.4.0: RADIUS accounting, with file and PostgreSQL handlers and CSV/JSON exports as library API (the binary kept accounting in memory until the v0.14.0 `accounting_backend` change)
- ✅ v0.5.0: EAP-TLS with production key extraction (RFC 5216)
- ✅ v0.6.0: PostgreSQL and LDAP authentication backends (library API; not built by the binary until the v0.14.0 `auth_backend` change), health checks, Prometheus metrics
- ✅ v0.7.x: RADIUS proxy, EAP-TEAP Phase 1+2, CRL/OCSP module (`revocation` feature)
- ✅ v0.9.0: Kubernetes-only deployment, management API mTLS + ABAC, live session index
- ✅ v0.10.0: RadSec transport (RFC 6614), server-originated CoA/Disconnect (RFC 5176), Message-Authenticator required on EAP requests
- ✅ v0.10.1: Container image built with the `tls` feature (RadSec / EAP-TLS fix)
- ✅ v0.11.0: MS-MPPE-Send/Recv-Key (RFC 2548) on EAP Access-Accepts, RFC 9190 TLS 1.3 exporter labels + EAP-Key-Name, RFC 7170 §5.2 IMCK/CMK and §5.4 MSK, Vendor-Specific and Tunnel-Password codecs, proxy re-keying of User-Password / Message-Authenticator / MS-MPPE / Tunnel-Password
- ✅ v0.12.0: CRL/OCSP revocation checking wired into EAP-TLS and RadSec client-certificate verification (`revocation` block, fail-closed default), EAP-Failure on EAP Access-Rejects (exceptions: see RFC 3748), interop harness (24 assertions incl. a revoked supplicant) running in CI
- ✅ v0.13.0: EAP-TEAP (RFC 9930) interoperable with wpa_supplicant (Crypto-Binding TLV, key schedule, fragmentation, EAP-Nak negotiation, `eap.teap_tls`), bounded EAP session store, Basic-Password-Auth fails closed, `eap.enable_teap` off by default; Status-Server per RFC 5997 with conformant health probes; dedicated 1813/udp accounting socket (`accounting_port`); interop harness at 67 assertions
- ✅ v0.14.0: RadSec upstream to home servers (RFC 6614 / RFC 6613), CRL/OCSP signature verification and whole-chain checks, RFC 5080 retransmission replay, Message-Authenticator verified before the duplicate cache and proxy routing, CSPRNG EAP State bound to the NAS, constant-time CHAP, LDAP filter escaping and TLS 1.3 / ML-KEM-1024 transport, enforced request rate, in-flight and connection limits on UDP and RadSec, TLS 1.3 / ML-KEM-1024 transport to PostgreSQL, EAP-TLS SubjectAltName identity binding and opt-in anonymous NAI (RFC 9190 §2.1.8), EAP-TEAP inner-identity authorization with the Phase 1 certificate bound to it and opt-in anonymous outer identity (RFC 9930 §2, §3.7), LDAP and PostgreSQL authentication backends selected by `auth_backend` with PBKDF2-HMAC-SHA-512 stored passwords and typed, allow-listed authorization attributes; ASCII case-insensitive proxy realm matching on label boundaries; a TLS alert before the EAP-Failure on failed EAP-TLS and EAP-TEAP Phase 1 handshakes; TLS session resumption for both only after a re-check; accounting persistence selected by `accounting_backend` (file or PostgreSQL, Accounting-Response only after the durable write, Accounting-Response replay, append-only PostgreSQL records with in-database retention); an authorization policy that accepts only if the reply does not depend on a missing, contradictory or malformed attribute; interop harness at 402 assertions across scenarios 1–17, 19–24 and 31–39 plus 60 host-side checks, 40 PostgreSQL TLS checks (scenario 18) and 135 backend checks against OpenLDAP and PostgreSQL 18 (authentication scenarios 25–28, accounting scenarios 28c, 29 and 30), 637 in all
- ✅ *(v0.15.0)*: one answer to the NAS when a home server's reply and the proxy's timeout coincide, and an EAP-Failure in the proxy's own Access-Reject (RFC 3579 §2.6.3); per-client `require_message_authenticator` for UDP clients (RFC 5080 §2.2.2); a proxied request that gets no reply ends in the proxy's Access-Reject, and a proxied reply is sent again to a retransmitting NAS (RFC 5080 §2.2.2; exceptions under RADIUS Proxy and Request Deduplication); default proxy timers that end in the Access-Reject after 15 to 18 s (RFC 5080 §2.2.1); a login that a home server does not answer moves once to another server of the pool, and a conversation stays on the server that sent the Access-Challenge (RFC 2865 §2, §5.24); interop harness at 703 checks (scenarios 40 to 43 added)
- *(unreleased)*: results of an audit against the RFCs. An Access-Request that is authentic but cannot be accepted gets an Access-Reject; PAP is refused with an `eap` block; every EAP Access-Accept has a User-Name; only an acknowledgement completes EAP-TLS; Framed-MTU; protected failures in EAP-TEAP; no TLS resumption on RadSec and the management API; RadSec connections closed on protocol faults; home-server state from every verified reply; all reply checks and more identifiers for CoA/Disconnect; MS-CHAP-MPPE-Keys and single MS-MPPE keys re-keyed by the proxy

---

## RFC 2865 - RADIUS Protocol

### ✅ Implemented

- ✅ Packet structure (Code, Identifier, Length, Authenticator)
- ✅ Access-Request packet handling
- ✅ Access-Accept packet generation
- ✅ Access-Reject packet generation
- ✅ Access-Challenge packet generation (for EAP)
- ✅ Request Authenticator (random 16 bytes)
- ✅ Response Authenticator calculation (MD5-based)
- ✅ User-Password encryption/decryption (MD5 XOR)
- ✅ §5.2 User-Password as octets on the proxy *(v0.14.0)*: a proxied value is decrypted to bytes in a wiped buffer and re-encrypted with its padding, so any octets and any length of 1 to 8 blocks survive; a longer or unaligned value is refused in every function, and a plaintext over 128 octets is not encrypted. Known-answer vector [proxy-hop.txt](../../../crates/radius-server/testdata/proxy-hop.txt) (computed with Python's hashlib/hmac) in `both_legs_match_the_known_answer_vector`; tests `rekey_user_password_is_octet_transparent`, `user_password_length_limits`; interop scenario 34
- ⚠️ Local authentication (built-in users, LDAP, PostgreSQL) takes text passwords only: a User-Password that is not valid UTF-8 is rejected ([auth.rs](../../../crates/radius-proto/src/auth.rs))
- ✅ Basic attribute encoding/decoding
- ✅ User-Name attribute (Type 1)
- ✅ §5.1 User-Name in the Access-Accept *(v0.14.0)*: when EAP-TLS authorizes an anonymous NAI as its certificate Peer-Id (see EAP-TLS under RFC 2869), or EAP-TEAP authorizes the inner (Phase 2) identity under an anonymous outer identity (see RFC 9930), the Access-Accept carries exactly one User-Name, that authorized identity, so the NAS can account by it (§5.1 SHOULD). Any User-Name from the handler, backend or policy is removed first. It is added after policy and only if the reply is still an Access-Accept, before Proxy-State, the Message-Authenticator and the Response Authenticator, so both authenticators cover it. If the value cannot be encoded, an Access-Reject is sent *(unreleased; before, no reply)* and an `auth_failure` is audited. Tests `authorized_identity_overrides_backend_user_name`, `authorized_identity_replaces_inner_user_name_and_keeps_proxy_state`, `unencodable_authorized_identity_never_accepts` ([server.rs](../../../crates/radius-server/src/server.rs)), `eap_teap_anonymous_policy_keys_on_inner_identity` ([eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs)); interop scenarios 22a and 22b (EAP-TLS) and 24a and 24d (EAP-TEAP): eapol_test sees exactly one User-Name, directly and through the proxy
- ✅ RFC 3579 §3 (MUST) *(unreleased)*: every Access-Accept for an EAP login has a User-Name if the request had one. Without another authorized identity it is the User-Name of the request, octet for octet (`set_accept_user_name` in [server.rs](../../../crates/radius-server/src/server.rs)). Before, such an Accept had none. For EAP-TLS without a client certificate this is only an echo of a name that nobody has verified. An Access-Accept for a PAP or CHAP login gets no User-Name from this rule. Test `eap_accept_returns_the_request_user_name`; interop scenarios 4, 6, 10 and 11
- ✅ §4.1 *(unreleased)*: a reply that cannot be built becomes an Access-Reject instead of silence: an Access-Accept or Access-Challenge above 4096 octets, or an Accept whose MS-MPPE keys or identity cannot be encoded. `auth_success` is audited only when the Access-Accept is built and signed. Tests `an_accept_that_does_not_fit_becomes_a_reject`, `a_challenge_that_does_not_fit_becomes_a_reject`. ⚠️ After an Access-Challenge that did not fit, the EAP conversation stays in memory until its idle timeout
- ✅ User-Password attribute (Type 2)
- ✅ State attribute (Type 24) for multi-round authentication
- ✅ Named attribute types for the RFC 2865/2866 core (see Attribute Handling); other types carried as opaque type/value pairs
- ✅ Client validation with IP/CIDR matching
- ✅ Per-client shared secrets
- ✅ Request deduplication and replay attack prevention

### ✅ Security Features Implemented (v0.3.0+)

#### Client Validation ✅ IMPLEMENTED (v0.3.0)

**Status**: ✅ Complete
**Implementation**: Server validates source IP against authorized client list with CIDR support
**RFC**: RFC 2865 Section 3 - "A RADIUS server MUST use the source IP address of the RADIUS UDP packet to decide which shared secret to use, so that RADIUS requests can be proxied."

**Features**:

- ✅ IP address validation (single IP or CIDR notation)
- ✅ Per-client shared secrets
- ✅ Enable/disable flag for clients
- ✅ IPv4 and IPv6 support
- ✅ Backward compatibility (empty client list allows all)
- ✅ Optional per-client `nas_identifier`: an Access-Request whose NAS-Identifier is missing or different gets an Access-Reject *(unreleased; before, no reply)* (local policy; RFC 2865 §4.3, RFC 3579 §4.3.7 SHOULD). Every NAS-Identifier of the request is compared, before proxy routing

**Files**:

- [crates/radius-server/src/config.rs](../../../crates/radius-server/src/config.rs) - Client struct with IP matching
- [crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs) - Client validation and per-client secrets

---

#### Request Deduplication ✅ IMPLEMENTED (v0.3.0)

**Status**: ✅ Complete
**Implementation**: Thread-safe cache with automatic expiry and replay attack prevention
**RFC**: RFC 2865 Section 3 - the Identifier field "aids in matching requests and replies"; RFC 5080 §2.2.2

**Features**:

- ✅ Request fingerprinting (Source IP + Identifier + first 8 octets of the Request Authenticator), plus a SHA-384 digest over the length-prefixed transport shared secret and the whole request *(v0.14.0: SHA-256 before)*, compared in constant time; only the 48-octet digest is kept, never the secret (`request_digest` in [cache.rs](../../../crates/radius-server/src/cache.rs); test `request_digest_is_48_octets_and_secret_bound`)
- ✅ **Retransmitted Access-Requests get the cached reply** (RFC 5080 §2.2.2, v0.14.0): a byte-identical retransmission, under the same shared secret, of a locally answered Access-Request (PAP, CHAP, EAP) within the TTL (proxied ones: see below) is answered with the identical reply, final Access-Accept / Access-Reject included, without processing the request again. The replay re-sends bytes already computed for exactly that request (for EAP, after its Message-Authenticator was verified) and acts on nothing new; it goes only to the source address and port the original came from, at most 8 times. A duplicate still in progress, one answered with no reply, or different content (or another secret) under the same fingerprint is dropped. `radius_retransmissions_replayed_total` counter. Interop scenario 15
- ✅ **Retransmitted proxied Access-Requests get the same reply again** (RFC 5080 §2.2.2) *(v0.15.0)*: the reply that the proxy relays (Access-Accept, Access-Challenge or Access-Reject) and the proxy's own Access-Reject are kept like a local reply, and a retransmission gets the identical bytes under the same rules (same bytes, secret, address and port; at most 8 times). The home server is not asked again. A reply is kept only after its authenticators were verified, and only for the admission of the request it answers, never for a later copy of the same bytes. While the request waits in the proxy, its retransmissions are dropped (RFC 5080 §2.2.2 MUST). Code: `ReplySlot` in [cache.rs](../../../crates/radius-server/src/cache.rs), [handler.rs](../../../crates/radius-server/src/proxy/handler.rs), [retry.rs](../../../crates/radius-server/src/proxy/retry.rs). Tests `a_relayed_reply_is_sent_again_to_a_retransmitting_nas`, `a_relayed_reply_is_not_sent_for_other_bytes_or_to_another_port`, `only_the_genuine_reply_is_kept_also_when_its_send_fails`, `a_sent_reject_is_kept_for_retransmissions`, `an_answer_never_reaches_another_admission`, `a_request_forwarded_twice_keeps_the_answer_of_its_own_admission`; interop scenario 42
- ✅ Automatic cache expiry (configurable TTL, default 60s), also checked on lookup. The TTL counts from the request. For a proxied request it counts from the answer, and the request is remembered while it waits in the proxy, so that a retransmission is not forwarded a second time *(v0.15.0)*; tests `a_proxied_request_is_remembered_until_the_ttl_after_its_answer`, `a_request_pending_longer_than_the_ttl_is_forwarded_once`, `a_local_request_expires_from_its_admission`
- ✅ Thread-safe concurrent cache (DashMap); admission is atomic per fingerprint
- ✅ Configurable max entries (default 10,000); at most one cached reply (≤ 4096 octets) per entry. A full cache evicts an arbitrary entry (a v0.14.0 fix: eviction used to deadlock the request task once the cache was full)
- ✅ Packets failing Message-Authenticator verification, and Accounting-Requests failing their Request Authenticator (RFC 2866 §3), never reach the cache (RFC 5080 §2.2.2 "MUST NOT affect the cache in any way")
- ⚠️ Non-EAP Access-Requests without a Message-Authenticator have nothing to verify, unless the client sets `require_message_authenticator` *(v0.15.0)*, which discards them before the cache; so a spoofer of a client address can still fill the cache with them (bounded by the request rate limits, which apply on both transports *(v0.14.0)*; RadSec peers are also admitted by mTLS) and push out cached replies; a full cache evicts an arbitrary entry
- ⚠️ The default TTL (60 s) exceeds RFC 5080 §2.2.2's 5–30 s SHOULD; set `request_cache_ttl` to 30 or less to follow it for requests answered locally. The TTL is also the window in which a reply can be replayed
- ⚠️ A proxied request can stay in the cache longer than those 30 s, whatever the TTL is *(v0.15.0)*: the time it waits in the proxy is added, so with the defaults the entry can be about 78 s old, and up to 15 s more until the cleanup (calculated). This is deliberate. The RFC limits the time because most clients have given up after about 30 s, but here the answer itself can come later, and a request that is forgotten while it waits would be forwarded a second time
- ⚠️ Differences from RFC 2865 §3 / RFC 5080 §2.2.2 that do not affect a conformant NAS: the duplicate key is source IP + Identifier + the first 8 octets of the Request Authenticator, with the SHA-384 digest telling retransmissions from collisions (the source port is compared only for a replay, which goes back to the original address and port; a byte-identical copy of an answered request from another UDP source port is dropped without a reply until the TTL passes or the entry is evicted, and is then processed again), an older entry is not purged when its Identifier is reused with a new authenticator, although RFC 5080 §2.2.2 says that it MUST be (it ages out; a proxied one only after its answer *(v0.15.0)*, and the NAS then also gets the answer to the old request, whose Response Authenticator does not match the new one), and a reply is replayed at most 8 times
- ✅ Protection against replay attacks
- ✅ Cache statistics and monitoring
- ✅ **Retransmitted Accounting-Requests get the cached Accounting-Response** *(v0.14.0)*: the RFC 5080 §2.2.2 replay is extended to Accounting-Request. A byte-identical retransmission, under the same shared secret and from the same address and port, of an answered Accounting-Request within the TTL gets the identical Accounting-Response (whose Response Authenticator is valid for that Request Authenticator) and is never recorded a second time; at most 8 replays, counted in `radius_retransmissions_replayed_total`. An Accounting-Request that got **no** response (store failure, malformed counter, missing Acct-Session-Id / User-Name) releases its cache entry, so the NAS's retransmission is processed again, as RFC 2866 §2 expects; releasing an unanswered entry goes beyond RFC 5080's Access-Request rule and is deliberate, because no response is ever coming. Status-Server is still answered once by design (RFC 5997). Tests `answered_accounting_request_is_replayed_byte_identical`, `accounting_store_error_sends_nothing_and_releases`, `accounting_replay_requires_same_source_and_bytes`, `qa_every_status_type_releases_on_error_and_replays_after_success`; interop 29d, 29g, 29l, 30a, 30b
- ⚠️ Accounting replay limits *(v0.14.0)*: a NAS that updates Acct-Delay-Time on each retransmission sends a new request (new Identifier and Request Authenticator, RFC 2866 §4.1), whose event is recorded again (a delayed Start adds no second session once its session is closed); a byte-identical copy from another UDP source port is dropped until the TTL, then recorded again; an entry that expires or is evicted lets a later copy be recorded again; and a resend on a new RadSec connection after its cached reply was purged (RFC 6613 below) is recorded again. Accounting is therefore at-least-once, and a session whose Start and Stop are both recorded again has two rows, unless the Start had an Acct-Delay-Time, in `radius_sessions`. `// TODO(gap)` in `process_request` ([server.rs](../../../crates/radius-server/src/server.rs))
- ⚠️ Limits for proxied requests *(v0.15.0)*: a full cache can evict a waiting request, whose retransmission is then forwarded a second time. The proxy keeps its own Access-Reject just after sending it, so a retransmission that arrives in between is dropped and the next one gets the reject. A request that the proxy refuses to forward gets no answer (see RADIUS Proxy in Production Readiness)
- ⚠️ The request rate limit and the UDP in-flight cap run before the cache lookup, so while a NAS is over either limit a retransmission of an already answered Access-Request is dropped instead of being answered from the cache; the NAS gets the reply on a later retransmission. The dropped copy is never validated, so the server never establishes that it is a "valid duplicate" in the RFC 5080 §2.2.2 sense *(v0.14.0: the in-flight gate is new; the rate check already ran first)*

**Files**:

- [crates/radius-server/src/cache.rs](../../../crates/radius-server/src/cache.rs) - RequestCache implementation

---

### ✅ Rate Limiting & DoS Protection (v0.3.0)

#### Rate Limiting ✅ IMPLEMENTED (v0.3.0; enforced on both transports *(v0.14.0)*)

**Status**: ✅ Request rate limits, the in-flight request cap (UDP) and connection caps (RadSec) are enforced *(v0.14.0)*; bandwidth throttling is deprecated
**Implementation**: One `RateLimiter` shared by both transports: token buckets per source IP and global, a bounded source map, and RAII slots per source IP ([ratelimit.rs](../../../crates/radius-server/src/ratelimit.rs))

**Shared limiter**:

- ✅ Per-source (canonical source IP; an IPv4-mapped IPv6 source shares the IPv4 entry) and global token buckets with configurable RPS and burst. A tracked source is checked against its own bucket first, so a source over its own limit does not drain the global bucket; a new source needs a global token before any state is created for it
- ✅ Bounded source map: at most `rate_limit_max_tracked_sources` source IPs (default 65 536; 0 is rejected at load). Buckets that have refilled to capacity, which behave exactly like an absent entry, are swept every 30 s and, when the map is full, inline at most once per second. A new source that still finds the map full is dropped as `tracker_full` and spends no global token: the limiter fails closed instead of admitting an untracked source
- ✅ `max_concurrent_connections` (default 100, 0 = unlimited) counts concurrent units of work per source IP: in-flight requests on UDP, open connections on RadSec. Slots are released on every exit path (error return, panic, task cancellation)

**UDP** (`RadiusServer::handle_request` in [server.rs](../../../crates/radius-server/src/server.rs)), in this order and before any decode or authenticator work:

1. Client authorization (RFC 2865 §3): a source with no shared secret is silently discarded and allocates no limiter state and no global token
2. Request rate (per source, then global; or `tracker_full`): silent discard
3. In-flight cap (`max_concurrent_connections`): silent discard

No reply is sent for any of these (RFC 2865 §1.2 "silently discard"): no Access-Reject enters the RFC 5080 §2.2.2 duplicate cache, nothing is reflected at a spoofed source, and the NAS keeps its RFC 5080 §2.2.1 retransmission and failover path. A dropped packet is never decoded, verified or cached. Every request code, Status-Server and accounting included, goes through the same checks.

**RadSec** ([radsec.rs](../../../crates/radius-server/src/radsec.rs)):

- ✅ Connection caps taken at TCP accept, before any TLS byte: the global `radsec_max_connections` (default 4096), then the per-peer-IP `max_concurrent_connections`. A refused connection is closed with nothing sent (RFC 6613 §2.6.7, configurable connection limits)
- ✅ Handshake timeout `radsec_handshake_timeout_secs` (default 30 s). CRL/OCSP fetches for the NAS certificate run inside the handshake, so keep it above their worst-case total; it cannot interrupt a fetch that is running
- ✅ Idle timeout `radsec_idle_timeout_secs` (default 300 s, RFC 6613 §2.6.7), reset only by a complete inbound frame (partial bytes and the server's own writes do not reset it). While a server-originated CoA/Disconnect awaits its ACK/NAK, the idle close is held until that request's caller timeout plus 1 s, so the caller sees a timeout or the reply and not a closed connection (RFC 5176 §2.3)
- ✅ Every write to the peer (a reply or a CoA/Disconnect request) must complete within 30 s (`RADSEC_WRITE_TIMEOUT`, not configurable); a peer that stops reading has its connection closed
- ✅ A connection on which the peer breaks the protocol is closed *(unreleased)*: see RFC 6613, inbound listener
- ✅ Per-peer-IP and global request rate limit on every request frame, Status-Server included (RFC 6614 §2.1: one connection carries every code, so no code is a bypass). CoA/Disconnect-ACK/NAK frames are exempt: they answer the server's own requests (at most 256 outstanding) and are used only after their Response Authenticator verifies
- ✅ Over-limit request frame: the frame waits for a token while the connection is not read, so TCP flow control slows the peer (backpressure). The wait is bounded at 5 s per frame (`RADSEC_BACKPRESSURE_MAX_WAIT`, not configurable). If the frame cannot be admitted within the bound, the source cannot be tracked (`tracker_full`), or no token can ever arrive (zero burst), the frame is discarded and the connection closed. A request is never silently discarded on an open connection: RFC 6613 §2.6.1 forbids the NAS to retransmit over a connection that is still up, so such a request would be lost. Closing follows the RFC 6613 §2.6.4 SHOULD ("silently discard" treated as "silently discard and close the connection"), and after the close §2.6.1 lets the NAS resend on a new connection
- ✅ An `accept()` error (for example `EMFILE`) is logged (sampled), followed by a 100 ms back-off; the listener keeps running

**Logging, audit and metrics**:

- ✅ Every drop is counted exactly. The `warn!` line and the audit record are sampled: at most one per event type (`unauthorized_client`, `rate_limit_exceeded`, `connection_limit_exceeded`, `missing_message_authenticator` *(v0.15.0)*) per 10 s, each carrying the number of events suppressed since the previous one (RFC 2865 §1.2: silently discarded packets SHOULD be logged and counted). Records carry the source IP, the RADIUS Identifier and a reason label, never packet bytes, attributes or secrets
- ✅ Prometheus: `radius_requests_dropped_total{reason}` (`per_source_rate`, `global_rate`, `tracker_full`, `inflight`, `unauthorized_client`, `missing_message_authenticator` *(v0.15.0)*), `radius_radsec_connections_refused_total{reason}` (`connection_limit`, `global_connection_limit`), `radius_radsec_handshake_failures_total{reason}` (`timeout`, `tls_error`, `fips_params`, `no_client_cert`), `radius_radsec_connections_closed_total{reason}` (`rate_limit_timeout`, `tracker_full`, `idle_timeout`, `write_timeout`, `accounting_not_stored`, `protocol_fault` *(the last value unreleased)*), `radius_radsec_frames_delayed_total`, `radius_rate_limit_inline_sweeps_total`, and the gauge `radius_rate_limit_tracked_sources` (as of the last sweep). No metric carries an IP label

**Deprecated**:

- ⚠️ Bandwidth throttling is not implemented and will not be: `max_bandwidth_bps` is accepted so existing files load, ignored, and reported with a warning at load. The per-client request rate already bounds a client's traffic: at most `rate_limit_per_client_rps` requests of at most 4096 octets each per second, after an initial burst of `rate_limit_per_client_burst`

**Known deviations and residual risks**:

- ⚠️ **UDP source spoofing.** UDP has no source authentication, and the limiter runs before any authenticator check. An off-path attacker who spoofs one configured NAS's address at `rate_limit_per_client_rps` exhausts that NAS's budget; spoofing any authorized addresses at `rate_limit_global_rps` exhausts the global budget; with `rate_limit_global_rps = 0` and a broad client CIDR, spoofed sources can fill the source map so that NASes whose buckets were swept get `tracker_full`. Every case fails closed and memory stays bounded. Mitigations: narrow client entries (/32, /128), keep the global limit enabled, prefer RadSec (the default transport)
- ⚠️ **Audit sampling is per event type, not per source.** One flooding source keeps the 10 s sampler on its own address, so a second source's events of the same type can be absent from the `warn!` lines and the audit log; they are still counted, but the counters have no IP label
- ⚠️ **Pre-handshake RadSec connections share the global cap.** A connection holds a `radsec_max_connections` slot from TCP accept, before any certificate is presented, for up to `radsec_handshake_timeout_secs`. A few dozen IPv4 addresses (or one IPv6 /64, since the per-IP cap counts each /128 separately) opening silent TCP connections can keep every slot taken, so reconnecting NASes are refused with `global_connection_limit`; established connections keep working. Expose the RadSec listener only to NAS networks, and lower `radsec_handshake_timeout_secs` when no revocation fetch runs in the handshake
- ⚠️ **One per-IP budget across transports.** The limiter is keyed by IP alone, so a library embedder running the UDP and RadSec listeners on one `ServerConfig` gives a NAS one shared rate budget and one shared `max_concurrent_connections` count for both (RFC 6613 §2.6 treats transports as independent services). The `radius-server` binary runs one transport per process (`transport` is `radsec` or `udp-insecure`), so it is not affected. Sharing makes the limit stricter, not looser
- ⚠️ **Status-Server shares the request budget.** A watchdog Status-Server that arrives while the NAS's bucket is empty is delayed on RadSec (closed only if the 5 s bound passes) and dropped on UDP. RFC 5997 §4.2 allows a server to discard Status-Server when its accepted load is lower than the offered load (MAY)
- ⚠️ **No preference for requests carrying State under overload.** Drops happen before decode and are uniform across sessions, so multi-round EAP conversations complete less often near the limit on UDP (on RadSec this shows as latency or a connection close). RFC 5080 §2.2.3 recommends preferring Access-Requests with a valid State; it is guidance with no RFC 2119 keyword
- ⚠️ **Retransmissions under a limit.** See Request Deduplication: a retransmission can be dropped by the rate or in-flight gate before the RFC 5080 §2.2.2 replay
- ⚠️ `radsec_idle_timeout_secs` accepts values below the RFC 3539 watchdog interval (Twinit 30 s); a value under about 60 s closes conformant NASes whose only quiet-period traffic is their watchdog
- ⚠️ The 5 s backpressure bound applies per frame, not per connection: a burst of N buffered frames at rate r adds about N/r of latency, which can exceed the NAS's response timeout so that it closes and resends on a new connection
- ✅ A CoA/Disconnect request whose caller has stopped waiting before it is written is not sent *(unreleased; before, it was written anyway)* (test `coa_whose_caller_is_gone_is_not_sent`). ⚠️ If the caller gives up while the write is running (at most 30 s), the request still goes out
- ❌ No TCP keepalive on accepted RadSec sockets (RFC 6613 §2.6, RECOMMENDED); the idle timeout reclaims dead connections instead
- ❌ No rate limit on new RadSec connections and no connection-lifetime limit (RFC 6613 §2.6.7, SHOULD); connections are bounded by count, handshake timeout and idle timeout
- ⚠️ **Upgrade note.** RadSec peers were not rate limited before; they are now held to `rate_limit_per_client_rps` / `rate_limit_per_client_burst` (100 / 200) per peer IP and to `max_concurrent_connections` connections. The UDP in-flight cap (100 per source IP) is also new. Raise the limits for aggregating peers (a proxy or controller carrying many NASes over one address) and watch `radius_requests_dropped_total` and `radius_radsec_connections_closed_total`

**Configuration** (defaults shown; `max_bandwidth_bps` is deprecated and has no effect):

```json
{
  "rate_limit_per_client_rps": 100,
  "rate_limit_per_client_burst": 200,
  "rate_limit_global_rps": 1000,
  "rate_limit_global_burst": 2000,
  "max_concurrent_connections": 100,
  "rate_limit_max_tracked_sources": 65536,
  "radsec_max_connections": 4096,
  "radsec_handshake_timeout_secs": 30,
  "radsec_idle_timeout_secs": 300
}
```

**Files**:

- [crates/radius-server/src/ratelimit.rs](../../../crates/radius-server/src/ratelimit.rs) - Rate limiter, bounded source map, connection slots
- [crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs) - UDP admission order and `record_drop`
- [crates/radius-server/src/radsec.rs](../../../crates/radius-server/src/radsec.rs) - RadSec connection caps, timeouts and backpressure
- [crates/radius-server/src/audit.rs](../../../crates/radius-server/src/audit.rs) - Per-event-type audit sampling

---

### ✅ Proxy-State Attribute (Type 33)

**Status**: ✅ Complete
**Current**: Proxy-State attributes from the request are copied unmodified
and in order into Access-Accept, Access-Reject, Access-Challenge,
Accounting-Response and Status-Server replies (`copy_proxy_state` in
[crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs));
the proxy removes only the Proxy-State it added itself, by value.
**Required**: RFC 2865 Section 5.33 - Must be returned unmodified.
**Evidence**: integration tests `test_proxy_state_echoed_on_access_accept`,
`_access_reject`, `_access_challenge`, `_accounting_response` and
`test_proxy_state_order_preserved_with_many_values` in
`tests/integration_tests.rs`; the strip of the proxy's own Proxy-State is
asserted in `rewrite_rekeys_mppe_from_home_secret_to_client_secret`
([crates/radius-server/src/proxy/handler.rs](../../../crates/radius-server/src/proxy/handler.rs));
`status_server_echoes_proxy_state` in `server.rs`.

---

### ✅ Authentication Methods & Validation (v0.2.0 - v0.3.0)

#### 1. CHAP Support ✅ IMPLEMENTED (v0.2.0)

**RFC**: RFC 2865 Section 5.3
**Purpose**: Challenge/response password authentication (no cleartext password on the wire)
**Status**: ✅ Complete

**Features**:

- ✅ CHAP-Password attribute (Type 3) parsing (CHAP Ident + 16-byte MD5 response)
- ✅ CHAP-Challenge attribute (Type 60), falling back to the Request Authenticator as the challenge when absent (RFC 2865 §5.40)
- ✅ CHAP response verification (`MD5(Ident + password + challenge)`); the 16-octet response is compared in constant time (v0.14.0; it used `==` before), and `compute_chap_response` is pinned by an independently computed known-answer vector (`test_chap_response_known_answer` in [chap.rs](../../../crates/radius-proto/src/chap.rs))
- ✅ Validation rejects a request carrying both User-Password and CHAP-Password
- ✅ Integration tests (`test_chap_*` in `tests/integration_tests.rs`)

**Files**:

- [crates/radius-proto/src/chap.rs](../../../crates/radius-proto/src/chap.rs) - CHAP challenge/response primitives
- [crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs) - `ChapPassword` branch in Access-Request handling

---

#### 2. NAS Identification Validation ⚠️ PARTIAL

**RFC**: RFC 2865 Section 5.32
**Required**: Either NAS-IP-Address (Type 4) OR NAS-Identifier (Type 32) must be present
**Current**: ✅ Enforced in both strict and lenient mode; an Access-Request with neither gets an Access-Reject *(unreleased; before, no reply)*
**Also**: ✅ NAS-IPv6-Address (Type 95) parsing (v0.10.0)
**Gap**: ⚠️ NAS-IPv6-Address alone does not satisfy the check: an Access-Request carrying only NAS-IPv6-Address is refused (`validate_access_request`), although RFC 3162 §2.1 lets NAS-IPv6-Address stand in for NAS-IP-Address. IPv6-only NASes must also send NAS-Identifier. The refusal is now an Access-Reject *(unreleased)*, which is final: a NAS that used to time out and try its next server no longer does

**Files**:

- [crates/radius-proto/src/validation.rs](../../../crates/radius-proto/src/validation.rs) - `validate_access_request`
- [crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs) - request pipeline
- [crates/radius-server/src/access_request.rs](../../../crates/radius-server/src/access_request.rs) - `check` and `refuse`

---

#### 3. Service-Type Enforcement ✅ IMPLEMENTED (strict mode)

**RFC**: RFC 2865 Section 5.6
**Current**: ✅ Enumerated values validated for Service-Type (Type 6), Framed-Protocol (7), Framed-Routing (10), Framed-Compression (13), Login-Service (15), and Termination-Action (29); Acct-Status-Type presence is required on Accounting-Request
**Modes**: Invalid enumerations are rejected when `strict_rfc_compliance: true` (the default) and accepted for compatibility in lenient mode
**Note**: ⚠️ Strict mode accepts only Service-Type 1–13, so values registered after RFC 2865 (for example 17 Authorize-Only, RFC 5176) cause an Access-Reject *(unreleased; before, no reply)*; use lenient mode if NASes send them

**Files**:

- [crates/radius-proto/src/validation.rs](../../../crates/radius-proto/src/validation.rs) - `validate_service_type` and related validators

---

## RFC 2866 - RADIUS Accounting

### ✅ Implemented, persisted by `accounting_backend` (v0.4.0; persistence v0.14.0)

**Status**: ✅ The RFC 2866 exchange is implemented, with the limitations below (not every attribute is stored); ✅ the `radius-server` binary persists accounting to a file or to PostgreSQL selected by `accounting_backend` *(v0.14.0)*; ⚠️ the default `memory` keeps sessions in memory only
**Priority**: Production-ready with `file` or `postgres`, within the limitations below

**Features**:

- ✅ Accounting-Request (Code 4) handling
- ✅ Accounting-Response (Code 5) generation: Response Authenticator over the request's Request Authenticator with this hop's secret (RFC 2866 §3), Proxy-State copied, no other attribute
- ✅ Request Authenticator (RFC 2866 §3) verified in constant time before the request cache and before any handler; on failure the packet is silently discarded and nothing is cached or written (tests `bad_authenticator_never_reaches_store`, `bad_authenticator_writes_nothing`)
- ✅ Acct-Status-Type (Type 40) validation (Start, Stop, Interim-Update, Accounting-On, Accounting-Off); the value must be exactly 4 octets *(v0.14.0; at least 4 before)*
- ✅ **Accounting-Response only after a durable write** (RFC 2866 §2) *(v0.14.0)*. `file`: one line per event, `write_all`, `flush` and `sync_data` under one lock before the store returns. `postgres`: the session row and the event row in one transaction that starts with `SET LOCAL synchronous_commit TO on` and `SET LOCAL statement_timeout = '5s'` and is committed before the store returns. A store error, a `Failure` result or a refused attribute sends **no** response, logs `accounting record not stored; no Accounting-Response (RFC 2866 §2)` with an escaped reason and no secret, increments `radius_accounting_records_not_stored_total`, and releases the request-cache entry so the NAS's retransmission is processed again (see Request Deduplication). Over RadSec the connection is closed as well (see RFC 6613). Tests `accounting_store_error_sends_nothing_and_releases`, `accounting_failure_result_sends_nothing`, `store_failure_gets_no_response_then_retransmission_is_processed`, `qa_every_status_type_releases_on_error_and_replays_after_success`, `dev_full_pipeline_sends_no_response_and_reprocesses` (Linux only, runs in CI); interop 28c (database stopped: no Accounting-Response) and 29j–29n (insert refused by the database: no reply to the request or its retransmission, no row, both attempts logged and counted, then an answered Start once the database accepts again)
- ✅ Acct-Session-Time, the octet, packet and gigaword counters, Acct-Terminate-Cause and Framed-IP-Address must be exactly 4 octets *(v0.14.0)*; gigawords are combined as `(high << 32) | low` (RFC 2869 §5.1–5.2; KAT `gigawords_combine`; interop 29e and 30b record `4294968296`). PostgreSQL integers are converted losslessly: a value out of range is not stored, never wrapped
- ✅ Accounting-On and Accounting-Off (RFC 2866 §5.1) recorded by both stores; both close the NAS's active sessions in PostgreSQL and in the live view *(v0.14.0; Accounting-On closed none before)*. Accounting-On closes only sessions that started before it: at least 1 s before its event time, 2 s if it was delayed, so a copy that arrives late leaves later sessions open, provided the NAS updates Acct-Delay-Time. Accounting-Off closes those that started up to its event time. Tests `live_accounting_on_ends_only_earlier_sessions`, live `accounting_on_closes_only_the_nas_earlier_sessions`, `a_session_of_the_same_second_outlives_accounting_on_only`; interop 29ag, 29ai. ⚠️ A Stop that arrives after either is stored as an event and answered, but its final counters and terminate cause are not added to the closed `radius_sessions` row (test `stop_after_accounting_off_is_answered_and_stored`)
- ✅ NAS identity (RFC 2866 §5.13: an Accounting-Request carries NAS-IP-Address or NAS-Identifier) *(v0.14.0)*: the first present of NAS-IP-Address, NAS-IPv6-Address and NAS-Identifier, stored as `nas_id` with a prefix that says which. Sessions are keyed by source address, `nas_id` and Acct-Session-Id in PostgreSQL (SQL migration 3) and in the live view, whose `/api/v1/sessions` gains `nas_id`. The source address, which the Request Authenticator proves, always bounds the match, so a client cannot reach the sessions of another. Unspecified or malformed addresses are skipped. A request that names no NAS is still accepted and keyed by its source address. Tests in `accounting/origin.rs`, `live_sessions_are_keyed_by_source_nas_and_id`, live `nases_behind_one_source_keep_their_own_records`; interop 29af, 29ai, 29aj, 30g
- ✅ Acct-Delay-Time (RFC 2866 §5.2) *(v0.14.0)*: stored as `acct_delay_time`, with `event_time` = arrival − delay; session start and stop times are event times, and `timestamp` stays the arrival, which retention uses. A delayed Start whose event time is not after the stop time of a closed session with its key is stored as an event only. A delay over 7 days or not 4 octets long is not believed: the record is stored with its arrival as the event time, a warning is logged, and an Accounting-On or Accounting-Off with it closes nothing. Tests in `accounting/origin.rs`, `live_delayed_start_after_stop_is_not_shown`, `record_has_nas_identity_and_event_time`, live `a_delayed_start_of_a_closed_session_adds_no_row`, `a_delayed_start_waiting_for_the_stop_adds_no_row`, `an_absurd_delay_is_stored_and_closes_nothing`; interop 29ag, 29ah, 29aj, 30g
- ✅ Live session view (`GET /api/v1/sessions`, per pod) updated **after** the durable store, so it never shows an unrecorded event. Its semantic errors (Stop or Interim-Update for an unknown session, a repeated Start, the session limit) no longer suppress the Accounting-Response *(v0.14.0; before, a Stop for an unknown session got no answer)*. Tests `store_error_is_returned_and_live_untouched`, `live_session_not_found_is_not_fatal`, `live_duplicate_session_is_not_fatal`, `live_session_limit_is_not_fatal`, `memory_stop_for_unknown_session_is_answered`; interop 14 (Stop for a session never started, memory backend, answered)
- ✅ Interim update support. In PostgreSQL, an Interim-Update or Stop that matches no active session is still stored as an event and answered
- ✅ Backend selected by `accounting_backend` *(v0.14.0)* and built at startup, connect or fail (`Accounting backend could not be started: …`, exit 1; the startup log and `--validate` print `Accounting backend: …` without credentials):
  - `memory` (default): the in-memory `SimpleAccountingHandler` only; answers without durable storage and loses everything on restart
  - `file`: `FileAccountingHandler`, one JSON Lines record per event (`event` is `start`, `interim_update`, `stop`, `accounting_on` or `accounting_off`; *v0.14.0: `interimupdate`, `accountingon` and `accountingoff` before*). The file is created mode 0600 and opened with `O_NOFOLLOW`. Refused at startup: a symlink, a non-regular file, a hard link, an existing file with group or other permission bits (the message says `chmod 600`), a parent directory writable by group or others without the sticky bit, a missing parent (never created), and the `audit_log_path` file under another name (same device and inode, or the same canonical path). Control characters, DEL, U+0085, U+2028 and U+2029 in every string field are escaped, so a User-Name or Acct-Session-Id cannot add or split a record, and a torn line is terminated before the next record. Tests `creates_file_mode_0600`, `refuses_symlink_final_component`, `refuses_hard_linked_file`, `build_file_accounting_refuses_audit_log_alias`, `encode_line_escapes_line_separators`, `qa_concurrent_writes_never_interleave`, `file_backend_records_start_interim_stop`; interop 30a–30f (one line per event with the retransmissions replayed, forged-line and U+2028 payloads escaped, mode `600`, no forged line in the server log)
  - `postgres`: `PostgresAccountingHandler::connect(&AccountingDatabaseConfig)` through the PostgreSQL TLS bridge described under Authentication Backends (TLS 1.3, `TLS13_AES_256_GCM_SHA384`, ML-KEM-1024, `ca_path` as the only trust anchors, host name verified; cleartext only with `allow_cleartext`), then a read-only check of the schema and of the server's role. The server runs no DDL: the schema comes from the SQL files in [migrations/accounting](../../../crates/radius-server/migrations/accounting/), applied by the owner role (`migrate()` is for tests and tooling). `nas_ip` and `framed_ip` are bound as `$n::inet` and read with `host(…)` *(v0.14.0 fix: they were bound as text into `INET` columns)*. A NUL in User-Name or Acct-Session-Id, which PostgreSQL text cannot hold, is stored as the six characters `\u0000` (test `event_row_escapes_nul_in_text_columns`; interop 29p, 29q). Interop 29a–29i against PostgreSQL 18 (sessions and events rows, INET values, one event row for a replayed retransmission, the `radius_acct` role over TLS 1.3 / `TLS_AES_256_GCM_SHA384`, no password in the log)
- ✅ PostgreSQL records are append-only for the server's role *(v0.14.0)* (NIST SP 800-53 AU-9). The owner, writer and retention roles are separate. The writer has column-level INSERT and UPDATE and no DELETE or TRUNCATE, and a trigger refuses any change to a closed session. The server refuses to start if its role could change or erase records, unless `accounting_database.allow_privileged_role` is true (warning at every start). A missing schema, a missing grant or an unexpected object on the record tables stops it in every case. Live tests against PostgreSQL 18, ignored by default: `writer_cannot_change_or_erase_records`, `handler_never_touches_a_closed_record`, `startup_refuses_planted_objects`, `privileges_reachable_by_set_role_are_refused`, `each_forbidden_grant_is_detected`; interop 29o, 29r–29x, 29ac–29ae. See [PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md#roles-and-privileges)
- ✅ Retention runs in PostgreSQL *(v0.14.0)*; the server never deletes. The owner role sets `radius_accounting_settings.retention_days` (1 to 36500; NULL, the default, keeps everything), and the retention role runs `radius_accounting_purge()` on a schedule. It deletes closed sessions by `closed_at` (database clock; for sessions copied by the upgrade, the old stop time, else the last update) and events by `timestamp` (server clock). The caller cannot change the period or the cutoff. Active sessions are never purged. Live tests `purge_deletes_only_aged_closed_records`, `purge_cutoff_ignores_the_callers_timezone`, `retention_period_bounds`; interop 29y–29ab. Scheduling with `pg_cron` was not tested
- ⚠️ `radius_accounting_events` is the authoritative record, with one row for every stored request. `radius_sessions` is a summary: it can miss final counters (Stop after Accounting-On or Accounting-Off), hold a session twice (Start and Stop both resent, the Start without Acct-Delay-Time; test `resent_start_and_stop_are_answered_and_stored`) or show an ended session as active (Start resent without Acct-Delay-Time, changed source address). Take billing data from the `stop` events and allow for resent copies
- ⚠️ Limits of the append-only role: the check runs at startup only, so a privilege granted later is not noticed until the next restart; the role can still add false records, choose an event's `timestamp`, and change or close active sessions; it can stop ingest by changing its own password or `search_path`; SECURITY DEFINER functions of privileged roles other than the owner are not detected; the owner role and superusers can erase records
- ⚠️ The startup check looks for extra constraints, unique indexes, triggers and similar objects on the record tables, but does not compare columns, NOT NULL or row security with the shipped schema. If the owner or a superuser changes those by hand, PostgreSQL can refuse a record on every resend. Nothing is acknowledged that was not stored; the log and `radius_accounting_records_not_stored_total` show it
- ⚠️ Upgrading tables that an unreleased server created itself: `upgrade_single_role.sql` copies them into a new schema and compares the rows. No Accounting-Response is sent from stopping the servers until the old schema is dropped and the new server runs, and a record is lost if its NAS stops resending before that. Tested on PostgreSQL 18 only, not on a large store; the rollback was not run with the old server's binary. See [PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md#upgrading-from-a-single-role)
- ⚠️ Not answered: any other Acct-Status-Type value (e.g. 9–14 Tunnel-*, 15 Failed); Start / Stop / Interim-Update without Acct-Session-Id **or without User-Name** (RFC 2866 does not require User-Name), or with either not valid UTF-8; and *(v0.14.0)* an Acct-Status-Type, counter or Framed-IP-Address that is not exactly 4 octets. RFC 2866 §2 permits not answering a request that cannot be recorded, but each of these refusals is deterministic: the cache entry is released, every retransmission is refused again, and the record is lost once the NAS gives up. RFC 2866 §5 has a request with an invalid attribute silently discarded, while RFC 6929 §2.8 treats an invalid attribute as an unknown one. This server follows RFC 2866 for the attributes named here. It tolerates two others, as RFC 6929 §2.8 does: with a malformed Acct-Delay-Time the record is stored with its arrival as the event time, and a malformed NAS-IPv6-Address is skipped. Over RadSec a malformed counter, Acct-Session-Time or Acct-Terminate-Cause closes the connection on every resend, because the store refuses it. What validation refuses (a missing or invalid Acct-Status-Type, a missing Acct-Session-Id or User-Name, a malformed NAS-Port or Framed-IP-Address) is dropped on the open connection, short of the RFC 6613 §2.6.4 SHOULD to close it
- ⚠️ `memory` answers without durable storage, even when the live view refuses the event (for example at its session limit); deliberate, because memory mode is not a record of account
- ⚠️ The `file` store is per pod: on Kubernetes it lives on the pod's `logs` emptyDir and is lost with the pod; rotation is external (for example `logrotate` with `copytruncate`). No owner check on the parent directory: a sticky directory owned by another user is accepted, and that user can rename or unlink the file (the shipped deployment uses a 0700 directory owned by the server's UID). Records are not tamper-evident against the server's own UID
- ⚠️ Accounting is at-least-once: a `flush` or `sync_data` error after the line reached the file, or a COMMIT that landed but was reported as failed (for example cancelled by `statement_timeout`), gives no response, and the NAS's retransmission records the event a second time. Replay after the cache TTL, an Acct-Delay-Time update and a RadSec reconnect also record again (see Request Deduplication)
- ⚠️ Limits of Acct-Delay-Time: a NAS that resends without it (RFC 2866 §4.1 expects it to be updated) looks like a new event, so such an Accounting-On can close sessions that started since, and such a Start after the Stop adds a second, active session row. A Start and Stop of the same id within about 2 s of each other can be matched wrongly, because times are whole seconds. A delayed Interim-Update can overwrite newer counters in the session row, and a Stop delivered after its id was reused closes the newer session. A Stop, Accounting-On or Accounting-Off stored before any Start of the session closes nothing, and a delayed Start after it adds a row that stays active until the NAS's next Accounting-On or Accounting-Off. A Start whose delay is not believed is taken for a copy, and stored as an event only, if a session with its key closed in the last 7 days. Every copy is an event of its own. The live view recognises a delayed Start of an ended session for one hour and at most 10,000 ended sessions (the source address with the most loses its oldest first); after that it shows the session as active until the session timeout. `// TODO(gap)` in `process_request` ([server.rs](../../../crates/radius-server/src/server.rs))
- ⚠️ Limits of the NAS identity: within one source address `nas_id` is the sender's claim, so a NAS behind a proxy or an aggregating RadSec peer that names another NAS can overwrite or close that NAS's active rows. NASes behind one address that send the same NAS-IP-Address share a key even if their NAS-Identifiers differ, and a NAS that names itself differently in different packets does not match its own sessions. If the source address changes during a session (failover, NAT, redundant proxies), the Stop is stored and answered, but the session row stays active and is never purged (test `requests_from_a_new_source_address_are_answered_and_stored`). Sessions that were open when migration 3 ran are matched by source address alone, so the first Accounting-On or Accounting-Off from that address closes all of them
- ⚠️ Replay of a captured Accounting-Request (RFC 2866 has no replay protection): once the cache entry has expired (`request_cache_ttl`, 60 s by default) or been evicted, a validly signed copy sent from the NAS's address is recorded again; a replayed Start adds an active PostgreSQL session row, a replayed Start and Stop add a duplicate closed row, and a replayed Accounting-On or Accounting-Off closes the NAS's sessions, those that started since included. The closed record is not changed. Event-Timestamp (RFC 2869 §5.3) is not checked. RadSec removes the off-path observer
- ⚠️ Store latency: PostgreSQL is bounded by `acquire_timeout_secs` and the 5 s `statement_timeout`; an established connection whose network path black-holes is bounded only by TCP keepalive (`// TODO(gap)` in `begin_durable`, [postgres.rs](../../../crates/radius-server/src/accounting/postgres.rs)), and the file store's lock and `sync_data` have no timeout. A hung store holds per-NAS in-flight slots that Access-Requests from the same NAS share
- ⚠️ PostgreSQL text encoding of NUL is lossy: a wire value with NUL and a value that literally contains `\u0000` store the same text (the file store, which JSON-escapes the backslash too, is lossless)
- ⚠️ No export is reachable from the binary or the management API: CSV/JSON reports and usage queries remain library API. The CSV exports double `"` inside quoted fields but do not neutralize a leading `=`, `+`, `-` or `@`, which a spreadsheet can run as a formula (CWE-1236). The reporting queries in [postgres.rs](../../../crates/radius-server/src/accounting/postgres.rs) are covered by live tests that CI runs against PostgreSQL 18
- ⚠️ Not recorded by either store: Calling-Station-Id, Called-Station-Id, Class, NAS-Port, NAS-Port-Id, NAS-Port-Type, Service-Type, Acct-Authentic, Acct-Multi-Session-Id, Acct-Link-Count, Event-Timestamp and vendor attributes
- ⚠️ The live view (`GET /api/v1/sessions`) never fills `framed_ip` and the packet counters
- ⚠️ PostgreSQL refuses an Acct-Session-Time or Acct-Terminate-Cause of 2^31 or more, which is a legal value, so such a record is never answered. A User-Name or Acct-Session-Id with NUL octets can become longer than its column, because each NUL is stored as six characters
- ⚠️ An empty Acct-Session-Id is accepted, although RFC 2865 §5 forbids empty text; a gigaword counter without its octet counter is dropped

**Configuration** *(v0.14.0)*. `accounting_backend` selects the store; a key that belongs to a store that is not selected is refused at load, as for `auth_backend`. Messages name keys, never values:

| Key | Values | Read when |
|-----|--------|-----------|
| `accounting_backend` | `"memory"` (default) \| `"file"` \| `"postgres"` | always |
| `accounting_log_path` | absolute path to the file; the parent must exist | `file` (required) |
| `accounting_database` | block; `ca_path` required unless `allow_cleartext`; the removed `accounting_database_url` is refused with a migration message that does not echo the URL | `postgres` (required) |
| `accounting_database.allow_privileged_role` | boolean, default `false`; starts with a role that can change or erase records, with a warning at every start (not recommended) | `postgres` |

`accounting_retention_days` is refused with every backend, with a migration message (retention runs in PostgreSQL). `accounting_log_path` must also differ from `audit_log_path`; `file` needs a Unix platform.

```json
{
  "accounting_backend": "postgres",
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

### ✅ Transport (v0.13.0)

**Status**: ✅ Dedicated UDP accounting socket on 1813
**Current**: In `udp-insecure` mode the server binds a second UDP socket on `listen_address:accounting_port` (default 1813, RFC 2866 §2) next to the authentication socket, with the same dual-stack (`::`) binding and IPv4-mapped source canonicalisation. Accounting-Response leaves through the socket that received the request, so its source port is 1813. The `accounting_port` key takes three forms:

- an integer (default `1813`): a dedicated accounting socket on that port; `0` and a value equal to `listen_port` are rejected when the configuration loads, and a bind failure is fatal (the server never runs half-listening);
- `"shared"`: no second socket; Accounting-Request is accepted on the authentication socket (the behaviour before this change);
- `"disabled"`: no second socket and Accounting-Request is discarded over UDP.

**Port admission**: Each UDP socket serves only the codes assigned to it. An Access-Request on the accounting socket, and an Accounting-Request on the authentication socket when a dedicated socket is bound or accounting is disabled, are silently discarded (no Access-Reject) with a warn-level log line. RFC 2866 §2 assigns the port; the discard itself follows RFC 2865 §3 (codes a listener does not serve are silently discarded) and matches FreeRADIUS.
**RadSec**: Not affected. Authentication, accounting and Status-Server share the single TLS connection on 2083/tcp (RFC 6614 §2.5); `accounting_port` is ignored under `transport = "radsec"`.
**Migration**: A NAS that still sends accounting to the authentication port gets no Accounting-Response once the dedicated socket is bound. Move its accounting destination to 1813, or set `"accounting_port": "shared"` while NASes migrate. Library embedders: `ServerConfig::new()` keeps the single-socket (`shared`) contract; only `ServerConfig::from_config` reads the key.
**Evidence**: unit tests `dual_sockets_route_by_port`, `shared_mode_binds_one_socket`, `accounting_request_on_auth_port_is_discarded_unless_shared`, `access_request_on_accounting_port_is_discarded`, `accounting_request_with_bad_request_authenticator_is_not_answered`; interop scenario 14 (radclient Accounting-Request to usg-home:1813 answered from 1813; Access-Request to 1813 and Accounting-Request to 1812 get no reply).

**Files**:

- [crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs) - `RadiusServer::new` binds the authentication socket and, for an integer `accounting_port`, the accounting socket; `PortRole` gates the codes each socket serves; `process_request` verifies the Request Authenticator, replays or releases the cache entry, and sends the Accounting-Response only after the store succeeds (`ServerError::AccountingNotStored`, `radius_accounting_records_not_stored_total`)
- [crates/radius-server/src/config.rs](../../../crates/radius-server/src/config.rs) - `AccountingPort` (integer | `"shared"` | `"disabled"`), `AccountingBackend` (`memory` | `file` | `postgres`) and their validation
- [crates/radius-server/src/backends.rs](../../../crates/radius-server/src/backends.rs) - `build_accounting` (connect or fail; PostgreSQL `verify_store()`; audit-log alias refusal) and `describe_accounting`
- [crates/radius-server/src/main.rs](../../../crates/radius-server/src/main.rs) - the binary installs the `DurableAccounting` that `build_accounting` returns
- [crates/radius-server/src/accounting.rs](../../../crates/radius-server/src/accounting.rs) - Core accounting, `SimpleAccountingHandler` (the live view, and the whole of `memory`)
- [crates/radius-server/src/accounting/durable.rs](../../../crates/radius-server/src/accounting/durable.rs) - `DurableAccounting`: strict attribute check, durable store first, then the live view
- [crates/radius-server/src/accounting/attrs.rs](../../../crates/radius-server/src/accounting/attrs.rs) - exactly-4-octet counters, Framed-IP-Address and gigaword combination
- [crates/radius-server/src/accounting/file.rs](../../../crates/radius-server/src/accounting/file.rs) - File store (safe open, escaping, `sync_data`)
- [crates/radius-server/src/accounting/postgres.rs](../../../crates/radius-server/src/accounting/postgres.rs) - PostgreSQL store (one transaction per event, `$n::inet`, `verify_store()`; `migrate()` for tests and tooling)
- [crates/radius-server/src/accounting/pg_schema.rs](../../../crates/radius-server/src/accounting/pg_schema.rs) - Startup check of the PostgreSQL schema and role
- [crates/radius-server/migrations/accounting/](../../../crates/radius-server/migrations/accounting/) - Tables, append-only trigger, purge function, grants, and the upgrade from a single role
- [crates/radius-server/src/cache.rs](../../../crates/radius-server/src/cache.rs) - SHA-384 request digest, Accounting-Response replay, `release`, `purge_source`

---

## RFC 2869 - RADIUS Extensions

### ✅ Implemented

- ✅ Message-Authenticator attribute definition (Type 80)
- ✅ Message-Authenticator verification and generation (Section 5.14, see below)
- ✅ EAP-Message attribute (Type 79)
- ✅ EAP Support (RFC 3748 + RFC 2869 Section 5.13)
- ⚠️ EAP-MD5 (RFC 3748 §5.4) is not implemented: in builds without the `tls` feature it is the only method the EAP handler selects, but `start_eap_md5` is a stub that returns Access-Reject, and the binary refuses an `eap` block in such builds. EAP is therefore available only in `tls` builds (EAP-TLS, EAP-TEAP)

---

### ✅ EAP Support (v0.5.0)

#### EAP-TLS (RFC 5216) ✅ IMPLEMENTED (v0.5.0)

**Status**: ✅ Complete (production-ready); peer identity bound to the certificate's SubjectAltName, or to the Subject CN when it has no rfc822Name, dNSName or UPN entry *(v0.14.0)*; ⚠️ the binding runs only when `eap.tls.require_client_cert = true` or the peer presents a certificate; ⚠️ anonymous NAIs (RFC 9190 §2.1.8) are opt-in and rejected by default
**Purpose**: Certificate-based authentication for 802.1X, WiFi, VPN
**Priority**: Production-ready for enterprise deployments

**Implemented Features**:

**Protocol Layer (100%)**:

- ✅ EAP-TLS packet structure (RFC 5216)
- ✅ TLS flags handling (L/M/S bits)
- ✅ Packet parsing and encoding
- ✅ EAP-TLS Start packet
- ✅ TLS handshake data packets
- ✅ TLS acknowledgment packets, both directions: the peer's ACKs for our
  fragments, and our empty EAP-TLS Request for each non-final peer fragment
  (RFC 5216 §2.1.5; v0.12.0, verified against eapol_test with `fragment_size=300`,
  interop scenarios 8 and 9)
- ✅ Only an EAP-TLS Response without data and without the M and S bits counts as an
  acknowledgement *(unreleased)* (RFC 9190 §2.1.1, §2.5; RFC 5216 §2.1.5). A TLS
  alert, a `close_notify` or any other data in its place ends the login with an
  Access-Reject, and so does data while server fragments are pending or anything
  behind the peer's Finished message. After an error alert of the peer the server
  sends only an EAP-Failure. Before, any EAP-TLS Response completed the login, so a
  peer that refused it with an alert still got an Access-Accept with keys. Tests
  `anything_but_the_acknowledgement_ends_the_login`,
  `data_while_server_fragments_are_pending_ends_the_login`,
  `data_behind_the_finished_ends_the_login`,
  `close_notify_behind_the_finished_ends_the_login`,
  `no_request_follows_an_error_alert`; no interop evidence for the refusals, because
  eapol_test cannot send such data. **Windows and Apple supplicants were not tested**
  with this rule; EAP-TEAP allows records behind the Finished
- ⚠️ **Some TLS alerts are not seen.** During the handshake rustls does not report a
  `user_canceled` at warning level, nor, in TLS 1.2 or before the version is known,
  any warning alert, `close_notify` included. Such an alert alone in its message
  ends the login, because the server has nothing to answer. In front of handshake
  records it has no effect, also when a resumed TLS 1.2 handshake ends there and no
  acknowledgement follows. The fifth one in a row is an error. The same holds for
  EAP-TEAP, inside the tunnel too. RFC 9190 §2.5 is for TLS 1.3 and
  error alerts, and `user_canceled` is not one; RFC 5246 §7.2.2 lets a TLS 1.2 connection
  continue after a warning. Tests `rustls_hides_only_these_alerts`,
  `a_hidden_alert_alone_ends_the_login`

**Fragmentation (100%)**:

- ✅ Automatic fragmentation: an EAP packet has at most 1020 octets, its header
  included (1015 octets of Type-Data) *(unreleased; before, up to 1025)*;
  `EapAuthHandler::set_max_fragment_size`, no config key yet
- ✅ Framed-MTU (RFC 3579 §2.4 MUST NOT) *(unreleased)*: if the NAS sends one, no EAP
  packet of the conversation is larger than its value less 4 octets (the IEEE 802.1X
  header, RFC 3580 §3.10). The limit can only shrink, and it applies only after the
  request is known to belong to the conversation. A value outside 64 to 65535 (RFC
  2865 §5.12) is ignored; an attribute that is not 4 octets long is refused with the
  whole request. Tests `eap_packets_stay_within_framed_mtu`,
  `framed_mtu_only_lowers_the_limit_of_a_conversation`,
  `framed_mtu_of_a_refused_request_changes_nothing`; interop scenario 45 (EAP-TLS and
  EAP-TEAP)
- ⚠️ Departure from that MUST NOT: fragments that are already queued keep their size. A
  NAS that first sends, or lowers, Framed-MTU in the middle of a server message gets
  the rest of that message in the old size. No NAS is known to do this. Known
  limitation, `// TODO(gap)` in `apply_framed_mtu` ([eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs))
- ✅ Fragment reassembly, fail-closed: the first fragment of a fragmented
  message must carry L and a TLS Message Length of 1–65536 octets, a fragment
  may not carry the message past the announced length, a non-final fragment
  must carry data, and a peer-sent S bit is rejected (v0.12.0)
- ✅ Multi-fragment handshake support in both directions
- ✅ TLS Message Length field handling: the L bit and the length are on the first
  fragment of a fragmented message only (RFC 9190 §2.1.9 MUST NOT) *(unreleased;
  before, EAP-TLS had them on every first packet)*. From the peer, L with a length of
  0 is accepted on an empty, unfragmented message. Tests
  `l_bit_is_set_on_the_first_fragment_only`,
  `ack_with_l_bit_and_length_zero_completes_tls12`; interop scenarios 4 and 45
- ✅ More Fragments (M) flag coordination

**TLS Integration**:

- ✅ rustls 0.23 integration (TLS 1.2 and 1.3)
- ✅ Server certificate configuration
- ✅ Client certificate verification (mutual TLS)
- ✅ CA certificate chain validation
- ✅ Certificate expiry checking

**Peer Identity Binding (RFC 5216 §5.2, RFC 9190 §2.2)** *(v0.14.0)*:

The server authorizes and accounts by the RADIUS User-Name, so a client certificate must identify that User-Name ([peer_identity.rs](../../../crates/radius-proto/src/eap/peer_identity.rs), `match_peer_identity`). One rule, `TlsIdentityRule` in [tls_identity_verifier.rs](../../../crates/radius-proto/src/eap/tls_identity_verifier.rs), classifies the outer identity and calls that matcher; it runs inside the handshake through the per-session `TlsIdentityBindingVerifier` *(v0.14.0)* and again after the handshake through `EapTlsServer::bind_peer_identity` ([eap.rs](../../../crates/radius-proto/src/eap.rs)), called from `continue_eap_tls` in [eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs). Rules for a named (non-anonymous) outer identity:

- ✅ The compared identity is the RADIUS User-Name (RFC 3579 §2.1), which the conversation binding pins for the whole conversation. It is treated as an opaque NAI: 1–253 octets (RFC 2865 §5.1), no control characters, no realm stripping, no decoration removal (a decorated NAI, RFC 7542 §3.3.1, matches only the same literal string), no substring or prefix matching
- ✅ SubjectAltName rfc822Name and Microsoft UPN (otherName 1.3.6.1.4.1.311.20.2.3, a de-facto standard with no RFC; must be `[0] EXPLICIT UTF8String`) are compared with a `local@domain` identity: local part exact and case-sensitive, domain ASCII case-insensitive (RFC 5280 §7.5, RFC 4343). No wildcards
- ✅ SubjectAltName dNSName is compared with an identity without `@`: whole string, ASCII case-insensitive (RFC 6125 §6.4.1); IDNs as A-labels only (RFC 5280 §7.2); wildcards never match (stricter than RFC 6125 §6.4.3 allows); entries that are not valid LDH host names never match
- ✅ A match on any one rfc822Name, UPN or dNSName entry is enough (RFC 5216 §5.2: every exported Peer-Id is valid)
- ✅ Subject CN fallback only when the certificate has no rfc822Name, dNSName or UPN entry at all. Then the subject must hold exactly one CN (`cn_absent`, `cn_ambiguous` otherwise), and it must equal the identity octet for octet. This is RFC 5216 §5.2 / RFC 9190 §2.2 local policy, modelled on RFC 6125 §6.4.4 (RFC 9525 §6.3); unlike that rule, URI, SRV, iPAddress, directoryName and non-UPN otherName entries do **not** block the fallback, so Intune-style device certificates with a URI SAN and a CN keep working. A certificate with a matchable SAN that does not match is rejected even when its CN equals the identity (`san_mismatch`). The subject `emailAddress` attribute is never an identity
- ✅ Fail closed on unusable certificates (RFC 5280): a duplicate extension (§4.2), a critical extension that is unrecognised or does not parse (§4.2), a SubjectAltName that does not parse, is empty or has trailing bytes (§4.2.1.6 `SIZE (1..MAX)`), an rfc822Name or dNSName with non-ASCII or control octets (§4.2.1.6 IA5String, so an embedded NUL rejects), or a malformed UPN rejects the conversation, even when another entry would match
- ✅ Only a match proceeds. Every other outcome ends in an Access-Reject with EAP-Failure, before the RFC 9190 §2.5 commitment message and before `extract_keys`, so a rejected peer gets no protected success indication and no MSK (e2e tests assert no commitment and no MSK on reject). On a full handshake the decision is made inside the handshake, when the client's Certificate message arrives (below); the post-handshake check stays as defence in depth
- ✅ TLS alert on an identity reject (RFC 5216 §2.1.3, RFC 9190 §2.1.4 and Figure 6) *(v0.14.0)*. The binary builds each EAP-TLS conversation's rustls `ServerConfig` from an `EapTlsConfigTemplate`: same provider, protocol versions and certificate resolver as the base, with the configured chain/revocation verifier wrapped in a per-session `TlsIdentityBindingVerifier` that knows the User-Name. The wrapper runs the inner verifier first, so an untrusted or revoked certificate is refused exactly as before, then applies the identity rule; a mismatch returns `ApplicationVerificationFailure`, which rustls maps to a fatal `access_denied` alert (RFC 8446 §6.2: valid certificate, access control refused it). The server sends that alert record in an EAP-TLS Request (Access-Challenge): under TLS 1.3 it is encrypted under the server application traffic key, under TLS 1.2 it is the plaintext record `15 03 03 00 02 02 31` sent before ChangeCipherSpec. Whatever the peer answers (ACK, data, a new ClientHello, a Nak, a malformed packet) gets Access-Reject + EAP-Failure; no restart is allowed. One alert description is used for every reason, so the peer learns no more than from the Access-Reject; the reason code is logged only. The conversation is aborted, so no MSK/EMSK, exporter output, EAP-Key-Name, Session-Id or commitment can be produced. The alert is fragmented like any other EAP-TLS message (RFC 5216 §2.1.5). Evidence: unit tests `tls13_identity_reject_sends_encrypted_access_denied` (AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305), `tls12_alert_record_matches_rfc_layout` (vector built from RFC 5246 §6.2.1 / §7.2 constants), `anonymous_over_tls12_rejected_in_handshake`, `abort_disables_keys_and_commitment`, and `session_config_copies_template_fields` in `tls_identity_verifier.rs`; handler tests `eap_tls_any_response_after_alert_rejects`, `eap_tls_alert_response_with_stale_identifier_is_discarded`, `eap_tls_alert_fragments_at_minimum_mtu`, `eap_tls12_alert_at_minimum_mtu_is_one_request`, `eap_tls_alert_reject_releases_conversation` and `eap_tls_nak_after_alert_on_pipelined_tls12_certificate_rejects` in `eap_auth.rs`; interop scenarios 20 (named, TLS 1.3), 23a and 23b (anonymous, TLS 1.3) and 23c (anonymous over TLS 1.2), where wpa_supplicant 2.12 / OpenSSL 3.0 logs `fatal:access denied` before the EAP-Failure and never receives the commitment, plus a host-side check that usg-home sent exactly four `access_denied` alerts. There is no ciphertext known-answer vector for the TLS 1.3 alert; OpenSSL decrypting it in interop is the independent check
- ✅ With `require_client_cert = true`, a handshake that completes without a client certificate is rejected (`no_peer_certificate`) instead of skipping the binding (defence in depth: rustls' mandatory verifier already refuses it; test `eap_tls_rejects_certless_handshake_when_client_cert_required`)
- ✅ Session resumption *(v0.14.0)*, on by default: RFC 9427 §4 ("All EAP servers and peers MUST support resumption for all TLS-based EAP methods") and RFC 9190 §2.1.3 (RECOMMENDED). TLS 1.3 sessions resume by ticket, TLS 1.2 sessions by session ID (RFC 5216 §2.1.2). Evidence: `eap_tls_resumes_valid_certificate_repeatedly`, `sessions_resume_through_the_server_request_path`; interop scenarios 35b (TLS 1.3) and 35c (TLS 1.2) with OpenSSL
- ✅ RFC 9190 §5.7 *(v0.14.0)*: rustls calls no certificate verifier on a resumption, so before it agrees to resume the server checks the stored client chain with the configured verifier (path, validity, and revocation when `revocation` is configured, as current as the cached CRL or OCSP data) and matches the certificate to this conversation's User-Name or realm. Policy and attributes are evaluated on every authentication. If a check fails or cannot be made the handshake is a full one, and a reject there carries the TLS alert (§2.1.4). With `on_error: fail_open` an unknown revocation status passes, as on a full handshake, except when the check is refused at one of the three limits on waiting checks, or waited for a shared request that did not end (see Certificate Revocation): the session is then discarded and a full handshake follows, with a check of its own. Evidence: `eap_tls_revoked_or_expired_since_login_gets_full_handshake_and_alert`, `resumed_other_identity_gets_access_denied`, `anonymous_resumption_rebinds_peer_id`; unit tests only, not interop
- ✅ RFC 8446 §4.6.1 lifetime limit *(v0.14.0)*: a session resumes for at most 8 hours from the original full handshake, and a resumption does not renew it. The ticket advertises 24 hours, below the 7 days of RFC 9190 §2.1.2; a server may honour it for less. Evidence: `repeated_resumption_does_not_extend_age`
- ✅ RFC 9190 §2.1.2, §2.1.3 *(v0.14.0)*: at most one NewSessionTicket per TLS 1.3 handshake, after the client Finished; no `early_data`; `psk_dhe_ke` only; stateful, single-use tickets only
- ✅ RFC 9427 §3 and RFC 5246 §7.2 *(v0.14.0)*: a session can be resumed only once the Access-Accept is sent. One that ends in EAP-Failure is discarded, also when policy or a failed attribute lookup rejects it after the method succeeded. A TLS 1.2 session whose resumption fails is invalidated. Evidence: `policy_reject_and_failed_attribute_lookup_leave_no_session`, `failed_resumption_invalidates_session`, `decision_on_another_request_leaves_the_session_waiting`
- ✅ RFC 9427 §4 (MUST NOT) and RFC 9190 §5.11 *(v0.14.0)*: EAP-TLS and EAP-TEAP have separate session caches, also when they share `eap.tls`. Evidence: `no_resumption_across_methods`
- ✅ `eap.tls_session_resumption = false` *(v0.14.0)* turns resumption off for both methods: no ticket, an empty TLS 1.2 session ID, always a full handshake. RFC 9427 §4 lets a server "forbid resumption for administrative or other policy reasons". EAP-TLS without a client verifier (`require_client_cert = false`) never resumes, whatever the setting (RFC 9190 §5.6, §5.7). Interop scenario 35e
- Limits *(v0.14.0)*: the session cache is in memory and per process, so a restart or another replica means a full handshake. It holds 4096 sessions per method and configuration, and 4 per certificate or, for EAP-TEAP without one, per inner identity
- ✅ RFC 7627 §5.3 *(v0.14.0)*: a TLS 1.2 ClientHello without Extended Master Secret resumes nothing: it is refused before the session lookup, whatever the offered session used, and the session stays usable for its owner. A session without the extension is never stored. Evidence: `eap_tls12_session_is_not_resumed_without_the_extension`
- ✅ RFC 7627 §5.4 MUST NOT *(v0.14.0)*: no EAP key is exported from a TLS 1.2 session without Extended Master Secret, because the handshake is refused, for EAP-TLS and EAP-TEAP Phase 1. The peer gets the fatal `handshake_failure` alert of §5.2 and, when it answers, Access-Reject with EAP-Failure (wpa_supplicant 2.12 answers over EAP-TLS but not over EAP-TEAP, although RFC 9930 §3.9.2 requires the peer to answer an alert). This covers a library caller's raw `ServerConfig` too, and no setting turns it off. TLS 1.3 is not affected. The server logs `extended_master_secret_missing` with the method and without the User-Name. The rule applies to EAP only: RadSec is TLS 1.3 only, and the management API exports no keys. Evidence: `eap_tls12_requires_the_extension`, `eap_teap_tls12_requires_the_extension` (a rustls ClientHello with the extension cut out; the same peer with it is accepted with matching keys), `altered_hello_is_otherwise_valid`, `tls13_does_not_need_the_extension`, `tls12_without_extended_master_secret_exports_no_keys` (library, no exporter output after the refusal); interop scenarios 37a–37d with an OpenSSL client that does not offer the extension. Up to 0.13.0 such a handshake was accepted
- ✅ The certificate chain is verified by webpki (and the `revocation` block, if configured) before any identity check; the identity check reads the same end-entity DER
- ✅ Logging: a reject logs a static reason code and the User-Name escaped (CWE-117); an accept logs `matched_by` (`rfc822_name`, `upn`, `dns_name`, `subject_cn`). Certificate SAN values, CNs and DNs are never logged or put in errors (`EapError::CertificateError` from `verify_peer_identity` carries only the static code). Reason codes: `no_peer_certificate`, `identity_invalid`, `san_mismatch`, `cn_absent`, `cn_ambiguous`, `cn_invalid`, `cn_mismatch`, `certificate_unparsable`, `duplicate_extension`, `unknown_critical_extension`, `san_malformed`, `san_entry_invalid`, `upn_malformed`, and the `anonymous_*` codes below. A reject still logs exactly one `peer identity verification failed` line, whether it was decided in the handshake or after it; an alert adds a debug line `continue_eap_tls: sent TLS alert before EAP-Failure` with `alert="access_denied"` *(v0.14.0)*. The in-handshake verifier logs nothing itself
- ✅ Evidence: 63 unit tests in `peer_identity.rs` (named and anonymous paths) (rcgen-built and hand-built DER certificates); end-to-end tests in `eap_auth.rs` (`eap_tls_mppe_tests`) over TLS 1.3 and TLS 1.2; interop scenarios 19–21 with OpenSSL-issued certificates against eapol_test (rfc822Name SAN with a different CN accepted, SAN naming someone else rejected although the CN matches, UPN with a differently cased domain accepted) and scenario 4 as the CN-only control
- ⚠️ The binding runs only when `eap.tls.require_client_cert = true` or the peer presents a certificate. With the default `require_client_cert = false` the server requests no client certificate and accepts any User-Name server-authenticated only (pre-existing)
- ⚠️ Deviation from RFC 5216 §5.2 "SHOULD NOT require that [the identities] be identical": the server requires it, because authorization, policy, accounting and the session binding are keyed by User-Name, and RFC 9190 §2.2 forbids using an unauthenticated identity for them (its MAY-reject permits the policy). Privacy NAIs are handled by the anonymous mode below
- ⚠️ No Unicode comparison: a non-ASCII identity never matches a SAN and a non-ASCII UPN value never matches; IDNs only as A-labels
- ⚠️ The UPN local part is compared case-sensitively, although Active Directory treats UPNs case-insensitively
- ⚠️ The accepted User-Name is passed to attribute lookup, policy, accounting and backends as the NAS sent it, not canonicalized to the certificate value: `alice@CORP.EXAMPLE` matches a SAN `alice@corp.example`. Backends keyed by User-Name should compare case-insensitively (for example `lower(username) = lower($1)` in an `attributes_query`)
- ⚠️ A third-party proxy that rewrites or strips the realm in User-Name makes the match fail (fail closed)
- ⚠️ A library caller that passes a raw `ServerConfig` gets no resumption and does not meet the RFC 9427 §4 MUST *(v0.14.0)*: rustls does not give the client verifier back, so a session could not be checked again. An `EapTlsConfigTemplate` provides it. Evidence: `caller_config_cannot_enable_resumption`
- ✅ TLS alert on every other handshake the TLS stack refuses (RFC 5216 §2.1.3 SHOULD, RFC 9190 §2.1.4 MUST) *(v0.14.0)*. When rustls refuses a handshake (untrusted, revoked or undeterminable client certificate, missing required certificate, bad CertificateVerify, refused ClientHello) it queues a fatal alert, and the server sends that alert in an EAP-TLS Request through the same path as the `access_denied` alert above: encrypted once rustls encrypts, plaintext before; fragmented if needed; whatever the peer answers gets Access-Reject + EAP-Failure; no keys, commitment, restart or method switch, because the connection is dropped when the handshake fails. An unanswered alert ends with the EAP session's idle timeout, no reply. The alert is the one RFC 8446 §6.2 / RFC 5246 §7.2.2 names, with one rustls deviation: a missing required certificate gets `certificate_required` (116) over TLS 1.2 too, where RFC 5246 §7.4.6 names `handshake_failure`. No alert is sent when the peer itself sent the fatal alert, for an EAP-TLS packet that fails before TLS sees it, or for an empty or truncated TLS message in mid-handshake, which TLS does not see as an error; those get Access-Reject at once. ⚠️ A refused handshake is audited as `auth_failure` when the peer answers the alert; if it never does, only the log line records it: an error with the User-Name and cause, or, for a missing Extended Master Secret, a warning with the session ID and method and without the User-Name. Evidence: known-answer records `15 03 03 00 02 02 30` (`unknown_ca`, `non_identity_tls_error_yields_its_own_alert`) and `15 03 03 00 02 02 28` (`handshake_failure`, `eap_tls_refused_client_hello_sends_plaintext_alert`); `peer_alert_yields_no_server_alert`, `only_a_final_whole_alert_record_counts`; handler tests `eap_tls_handshake_failures_send_their_alert_then_reject` (four failure kinds, TLS 1.3 and 1.2), `eap_tls_restart_after_stack_alert_rejects`, `eap_tls_alert_after_fragmented_client_flight` and `eap_tls_unanswered_alert_is_reaped`; interop scenarios 5, 7 (`certificate revoked`), 16 (`certificate unknown`), 31a, 31b (`unknown CA`, direct and through the proxy, after a fragmented client flight), 31c and 37a (`handshake failure`), where OpenSSL 3.0 reads the alert before the EAP-Failure, plus a host-side exact count
- ⚠️ No alert is sent when the conversation was evicted (idle timeout or `eap.max_sessions`) while its certificate check was waiting and the check then fails: the peer gets Access-Reject with EAP-Failure only (RFC 9190 §2.1.4 MUST, RFC 5216 §2.1.3 SHOULD; for EAP-TEAP RFC 9930 §3.9.2 SHOULD). The verdict is not affected
- ⚠️ Library registrations through `configure_tls_with_server_config` or `configure_tls_with_client_auth` (a caller-built `Arc<ServerConfig>`) have no verifier to wrap: they keep the post-handshake check only and send no alert (`eap_tls_without_template_rejects_post_handshake_without_alert`). The binary always registers a template (`configure_tls`, `configure_tls_with_template`)
- ⚠️ The identity reject now happens on the client's Certificate message, before CertificateVerify proves possession of the private key. A logged identity reject therefore does not show that the certificate holder took part; only an accept does
- ⚠️ Because of that ordering, and because the alert names the failure, a supplicant or NAS holding only another party's public certificate can learn whether it chains to the EAP-TLS trust anchors and passes the revocation check: a trusted, unrevoked certificate with a non-matching User-Name gets `access_denied`, others get `unknown_ca`, `certificate_revoked` and so on (CWE-203). The response type no longer differs (always an Access-Challenge), but the description does, as RFC 8446 §6.2 and RFC 9190 §2.1.4 intend. Under TLS 1.3 only the TLS peer can read it; under TLS 1.2 it is in clear. Nothing is accepted, and revocation status is usually public through the CRL or OCSP
- ⚠️ A non-conforming TLS 1.2 peer that sends ClientHello and Certificate in one flight (RFC 5246 §7.4.6 says the client waits for ServerHelloDone) gets the server's ServerHello…ServerHelloDone flight in the same EAP-TLS Request, ahead of the alert, because the server forwards everything rustls wrote. It is public handshake data with no Finished and no keys, and the record stream stays valid (`eap_tls_nak_after_alert_on_pipelined_tls12_certificate_rejects`). wpa_supplicant and OpenSSL do not send such flights
- ⚠️ Every CA in `eap.tls.ca_path` is trusted to assert any identity. Name constraints do not bound the CN fallback, and a CA constrained only by dNSName subtrees can still issue rfc822Name or UPN entries for any user (RFC 5280 §4.2.1.10 constrains per name form; webpki rejects only same-form rfc822Name/otherName constraint violations). Keep only CAs trusted for every user in the bundle

**Anonymous outer identity (RFC 9190 §2.1.8, RFC 7542 §2.4)** *(v0.14.0)*:

- ✅ §2.1.8 anonymous NAI supported — **opt-in** (`eap.tls.allow_anonymous_identity`, default `false`; requires `require_client_cert = true` and `ca_path`); TLS 1.3 only; recognised forms `@realm` and `anonymous@realm` (case-insensitive `anonymous`). Configuration validation refuses the key without those two settings. Under `eap.tls` the key applies to EAP-TLS only: EAP-TEAP never inherits it, even when `eap.teap_tls` is absent (a startup `info!` says so when EAP-TEAP is enabled without `eap.teap_tls`); EAP-TEAP has its own `eap.teap_tls.allow_anonymous_identity` with different semantics (see RFC 9930) *(document 3.14; until then the key was refused under `eap.teap_tls`)*. `EapAuthHandler::set_tls_allow_anonymous_identity` refuses it for a realm without required client certificates ([config.rs](../../../crates/radius-server/src/config.rs), [eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs))
- ⚠️ With the option off (the default), an anonymous outer identity is rejected (`anonymous_identity_disabled`); a deployment serving RFC 9190 peers that hide their identity must enable it
- ✅ §2.1.7 realm rule: the realm of the outer identity must equal the domain of exactly one distinct rfc822Name/UPN mailbox in the certificate (ASCII case-insensitive, no subdomains). That mailbox, with its local part as in the certificate and its domain lowercased, is the Peer-Id (RFC 5216 §5.2). Mailboxes in other realms are ignored; two distinct in-realm mailboxes are rejected (`anonymous_peer_id_ambiguous`); none in the realm gives `anonymous_realm_mismatch`, none eligible at all gives `anonymous_no_peer_id`. Eligible entries are ASCII with one `@`, a non-empty local part that is not itself `anonymous`, no `*`, at most 253 octets. Certificate-level errors are the same as on the named path
- ✅ §2.2: the Peer-Id, never the outer identity, is what the server authorizes: attribute lookup, the policy context, the success audit record and the policy-deny audit use it, and it is returned as the single User-Name of the Access-Accept (RFC 2865 §5.1, see RFC 2865 above). The `AuthAttempt` audit record keeps the outer identity. The Peer-Id is set only by `EapTlsServer::bind_anonymous_peer` after a match against a verified chain (test `eap_tls13_anonymous_untrusted_cert_never_binds`)
- ✅ The negotiated TLS version is recorded for the in-handshake check before the client's Certificate is processed, and read again after the handshake (`is_tls13()`); an anonymous identity on TLS 1.2 is rejected (`anonymous_requires_tls13`, with the `access_denied` alert), and an unknown version fails closed with the same code (`verifier_without_version_refuses_anonymous`). RFC 5216 §2.1.4 TLS 1.2 privacy is a MAY and is not implemented
- ✅ Each conversation, resumed or not, is bound to its own outer realm: a second one in another realm gets a full handshake and `access_denied` (`anonymous_resumption_rebinds_peer_id`; with resumption off, `eap_tls_identity_mismatch_on_second_conversation_gets_access_denied`)
- ✅ RFC 7542 §2.2 realm syntax: at least two LDH labels, no trailing dot, whole identity at most 253 octets (`anonymous_realm_invalid` otherwise). Realm-less forms (`anonymous`, `@`, `anonymous@`) are rejected (`anonymous_realm_missing`). Decorated NAIs (§3.3.1) are named identities
- ✅ Rejects happen before the commitment message and key export, like the named path; reject lines carry the reason code and the escaped outer identity, never the certificate mailbox or CN; the success line and the audit record carry the Peer-Id
- ✅ Evidence: unit tests (`classify_outer_identity_forms`, `anon_*` in `peer_identity.rs`), end-to-end tests (`eap_tls13_anonymous_*`, `eap_tls12_anonymous_rejected` in `eap_auth.rs`), server tests in `server.rs`, and interop scenarios 22a (`@usg.test` directly), 22b (`anonymous@usg.test` through the proxy), 23a (wrong realm), 23b (CN-only certificate) and 23c (TLS 1.2), with host-side checks of the reason codes and that no certificate identity reaches the reject lines
- ⚠️ Other privacy-NAI forms are named identities: fixed usernames other than `anonymous` (for example `anon@realm`) and encrypted usernames (RFC 9190 §2.1.8 permits both) take the named path and must equal a certificate SAN; they are rejected with `san_mismatch` or `cn_mismatch`, not an `anonymous_*` code (RFC 9190 §2.2 policy)
- ⚠️ U-label (non-ASCII) realms are rejected (`anonymous_realm_invalid`). RFC 7542 permits them; this is a local restriction
- ⚠️ The Subject CN, subject `emailAddress` and dNSName entries never yield a Peer-Id on the anonymous path, so a certificate whose NAI is only in the subject is rejected (`anonymous_no_peer_id`); this narrows RFC 9190 §2.1.7 as §2.2 policy
- ⚠️ Accounting by the Peer-Id depends on the NAS honouring the RFC 2865 §5.1 SHOULD to reuse the Access-Accept User-Name; otherwise accounting, sessions and CoA-by-user see `@realm`. Chargeable-User-Identity (RFC 4372) is not implemented
- ⚠️ Privacy covers the access link only: the Peer-Id crosses the RADIUS hops in the Access-Accept User-Name, in clear on UDP hops, and appears in the server's success log line and audit record
- ⚠️ The outer realm does not select the TLS configuration. EAP-TLS uses the default registration (realm `""`), otherwise the only EAP-TLS registration, and fails closed (`not_registered`, `ambiguous_without_default`) when there is none or several without a default; it never uses an EAP-TEAP registration (`select_realm_config` in [eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs); tests `select_realm_config_is_deterministic_and_kind_scoped`, `start_eap_tls_never_uses_a_teap_config`) *(v0.14.0; before, a library caller with several realms and no default got an arbitrary registration)*. The shipped binary registers only the default

**Cryptography (100%)**:

- ✅ Production key extraction using RFC 5705 (export_keying_material)
- ✅ MSK derivation (64 bytes) - RFC 5216 Section 2.3 (TLS 1.2) / RFC 9190 Section 2.3 (TLS 1.3)
- ✅ EMSK derivation (64 bytes) - RFC 5295
- ✅ Version-correct exporter labels: `"client EAP encryption"` (TLS 1.2),
  `"EXPORTER_EAP_TLS_Key_Material"` with the `0x0D` Type-Code context (TLS 1.3)
- ✅ MS-MPPE-Recv-Key (MSK[0..32]) / MS-MPPE-Send-Key (MSK[32..64]) on the
  Access-Accept, salt-encrypted per RFC 2548 §2.4 under the client secret and
  Request Authenticator (`"radsec"` under RadSec)
- ✅ EAP-Key-Name (Session-Id, RFC 9190 §2.3) on TLS 1.3 Access-Accepts
- ⚠️ EAP-Key-Name is sent whether or not the NAS asked for it; RFC 7268 §2.2 says it SHOULD be sent only if the Access-Request had one. It is not sent for TLS 1.2 or EAP-TEAP, also when the NAS asked; such a NAS (MACsec, for example) SHOULD treat the Access-Accept as an Access-Reject. Known limitation
- ✅ RFC 9190 §2.5 commitment message (protected success indication) sent after the TLS 1.3 handshake; EAP-Success only on the peer's acknowledgement, with its Identifier echoing the peer's last EAP-Response (RFC 3748 §4.2)
- ✅ RFC 9190 §2.1.4 / §2.5 on an identity reject *(v0.14.0)*: fatal `access_denied` alert in an EAP-TLS Request (Figure 6), then only EAP-Failure; no commitment message, key export or EAP-Key-Name after the alert (see Peer Identity Binding above). Other failed handshakes send the alert rustls queued, by the same path. A session that fails its re-check is not resumed, so that reject carries the alert too
- ✅ RFC 9190 §2.5 with a ticket *(v0.14.0)*: the 0x00 commitment record follows the NewSessionTicket on full and resumed TLS 1.3 handshakes. The ticket has an EAP round of its own, because the identity is bound after the peer's acknowledgement; RFC 9190 Figure 2 sends both together. Interop scenario 35b
- ✅ Cryptographically secure session binding

**RFC 9190: open requirements**. Because of these the server does not implement RFC 9190 completely:

- ❌ **No OCSP stapling.** §5.4: "EAP-TLS servers supporting TLS 1.3 MUST implement Certificate Status Requests (OCSP stapling)". The server ignores the `status_request` of a peer. A peer that insists on a status aborts the handshake; others cannot learn from the server that its certificate was revoked. Accepted gap (project owner, 2026-12-28, for now); `// TODO(gap)` in [eap.rs](../../../crates/radius-proto/src/eap.rs)
- ❌ **A login can be denied after its success indication.** Attribute lookup and the authorization policy run after the EAP method is complete. If they deny a login (or the Access-Accept cannot be built), the NAS gets an Access-Reject with EAP-Failure, although the peer already has the TLS 1.3 commitment message. §2.5 allows only an EAP-Success after it, and RFC 3748 §4.2 has the peer discard the EAP-Failure. The same happens in EAP-TEAP after Result=Success (RFC 9930 §3.1 MUST), and when a sixth invalid EAP-Response ends a conversation after the commitment. The NAS keeps the port closed, so nobody gets access, but the peer believes that it is authenticated until it times out. EAP-TLS over TLS 1.2 is not affected. Accepted gap (project owner, 2026-12-28, until a later release); `// TODO(gap)` in `continue_eap_tls` ([eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs)) and `send_binding_and_result` ([eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs))
- ⚠️ **Revocation is not checked by default.** §5.4: the revocation status of all certificates in the chain MUST be checked when EAP-TLS is used with TLS 1.3. The server does so only with an `eap.tls.revocation` block. There is no default and no startup warning. Without the block, or another method such as very short-lived certificates, a revoked supplicant certificate still logs in
- ⚠️ **Unauthenticated peers.** With `eap.tls.require_client_cert` `false` (the default) a peer without a certificate is authorized by the User-Name it claims; §2.2 says an unauthenticated identity MUST NOT be used for authorization. Set it to `true`

**Session Management (100%)**:

- ✅ EAP state machine (RFC 3748)
- ✅ Session context tracking
- ✅ Multi-round authentication flow
- ✅ Session identifiers and buffering
- ✅ Bounded session store: conversations are released on Access-Accept /
  Access-Reject, evicted after `eap.session_idle_timeout_secs` (default 120)
  of silence, and capped at `eap.max_sessions` (default 4096, least recently
  used evicted first). The idle reaper runs on every incoming EAP packet,
  before its State is resolved, so an idle conversation is evicted whether or
  not a new one starts and its own late packet cannot revive it. An evicted
  conversation fails closed (its State is rejected without allocating
  anything). One evicted while its certificate check waits for a CRL server or
  OCSP responder gets Access-Reject when the check returns and is never
  continued, and no TLS session is stored for it *(v0.14.0)* (tests
  `conversation_evicted_during_its_check_is_rejected`,
  `evicted_conversation_is_not_accepted`); evictions are logged and counted in
  `radius_eap_sessions_evicted_total{reason}`. Configuration:
  [server.md](../configuration/server.md#eap-settings)

**RADIUS Integration (100%)**:

- ✅ EapAuthHandler for RADIUS server
- ✅ EAP-Message attribute fragmentation
- ✅ State attribute handling
- ✅ Access-Challenge generation
- ✅ Access-Accept on EAP-Success carrying MS-MPPE-Send/Recv-Key (see Cryptography)
- ✅ Integration with inner auth handlers

**Certificate Management (100%)**:

- ✅ PEM certificate loading (`rustls-pki-types` `PemObject`)
- ✅ Private key loading (RSA/ECDSA/Ed25519)
- ✅ Certificate validation (x509-parser)
- ✅ CA chain verification
- ✅ Mutual TLS configuration

**Testing (100%)**:

- ✅ Unit tests in `eap.rs` (`eap_tls_tests`) and `eap_auth.rs`
- ✅ Integration tests for handshake flow
- ✅ Interop against eapol_test (scenarios 4–9, 16 and 19–23, `tests/interop/`)

**Documentation (100%)**:

- ✅ Protocol guide ([EAP-TLS.md](EAP-TLS.md))
- ✅ Usage examples ([eap-tls-example.md](../examples/eap-tls-example.md))
- ✅ API reference
- ✅ Certificate generation guides
- ✅ Troubleshooting documentation

**Configuration Example**:

```rust
use radius_server::EapAuthHandler;
use radius_proto::eap::eap_tls::TlsCertificateConfig;
use std::sync::Arc;

// Create inner handler for fallback auth
let mut inner_handler = SimpleAuthHandler::new();
inner_handler.add_user("testuser", "testpass");

// Create EAP handler
let mut eap_handler = EapAuthHandler::new(Arc::new(inner_handler));

// Configure TLS certificates
let cert_config = TlsCertificateConfig::new(
    "server.pem".to_string(),
    "server-key.pem".to_string(),
    Some("ca.pem".to_string()), // CA for client verification
    true,                        // Require client certificate
);

eap_handler.configure_tls("", cert_config)?;
```

**Files**:

- [crates/radius-proto/src/eap.rs](../../../crates/radius-proto/src/eap.rs) - EAP-TLS implementation (1,100+ lines)
- [crates/radius-server/src/eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs) - RADIUS integration
- [docs/docs/protocol/EAP-TLS.md](../protocol/EAP-TLS.md) - Protocol documentation
- [docs/docs/examples/eap-tls-example.md](../examples/eap-tls-example.md) - Usage examples

---

#### Legacy EAP Methods (Not Planned)

**EAP-TTLS, PEAP, EAP-MSCHAPv2 (as an outer method)**: Not planned. EAP-MSCHAPv2 as a TEAP *inner* method is tracked under RFC 9930
**Rationale**:

- EAP-TLS provides superior security
- EAP-TEAP (RFC 9930, formerly RFC 7170) is the modern IETF standard that supersedes all legacy tunneled methods
- Legacy methods have known security weaknesses

**Migration Path**: EAP-TLS, or EAP-TEAP (RFC 9930, v0.13.0; off by default, enable with `eap.enable_teap`).

---

### ✅ Message-Authenticator Validation ✅ IMPLEMENTED (v0.3.0, hardened v0.10.0)

**RFC**: RFC 2869 Section 5.14, RFC 3579 Section 3.2, RFC 5080
**Purpose**: HMAC-MD5 integrity protection of the whole packet
**Status**: ✅ Complete

**Features**:

- ✅ HMAC-MD5 calculation over the packet with the attribute value zeroed
- ✅ Verified whenever present on an Access-Request; a request with an invalid value is silently discarded (no reply, RFC 3579 §3.2)
- ✅ Verified first, before the duplicate cache and before proxy routing (v0.14.0): a packet failing the check leaves no cache entry and evicts nothing (RFC 5080 §2.2.2), and the proxy never forwards it re-signed under a home server's secret (before, routing ran first, so an EAP Access-Request with a missing or invalid Message-Authenticator from a spoofed client address reached the home server validly signed). Status-Server is checked at the same point
- ✅ **Required** when EAP-Message is present; an EAP Access-Request without Message-Authenticator is silently discarded (RFC 3579 §3.1 SHOULD, "Blast-RADIUS" CVE-2024-3596 mitigation, v0.10.0), counted, and logged and audited at a sampled rate *(v0.15.0)*
- ✅ **Required on every Access-Request of a UDP client that sets `require_message_authenticator: true`** *(v0.15.0, default not required; RFC 5080 §2.2.2 MAY, RFC 5997 §7)*: a request without it is silently discarded before the duplicate cache, proxy routing and every backend. Status-Server and accounting do not use the setting. A warning at startup and in `--validate` names the enabled clients without it, and an entry whose `true` has no effect behind an earlier, wider entry. Evidence: tests in `required_message_authenticator` ([server.rs](../../../crates/radius-server/src/server.rs)); interop scenario 41
- ✅ Added to every Access-Accept, Access-Reject and Access-Challenge (RFC 3579 §3.2 requires it beside EAP-Message; on the others it answers CVE-2024-3596, *(v0.14.0)*, before only beside EAP-Message), as the first attribute; also to the Access-Reject the proxy sends when a home server does not answer
- ✅ **Verified on every home server reply to a proxied Access-Request** (RFC 3579 §3.2 client MUST, *(v0.14.0)*), over UDP and RadSec, before the pending request is consumed or anything is relayed: a wrong value, one that is not 16 octets, or a repeated attribute → silent discard, and the genuine reply is still accepted. So is EAP-Message without the attribute (§3.1 SHOULD), over UDP any reply without it to a request that had EAP-Message (a man in the middle can strip EAP from the request), and any code that does not answer an Access-Request (RFC 2865 §4.2 to §4.4)
- ✅ **Required from a UDP home server on replies without EAP too** (*(v0.14.0)*, beyond the RFCs, CVE-2024-3596): `require_message_authenticator` per home server, `true` when omitted. Compared with draft-ietf-radext-deprecating-radius-10 §4.1: the draft says the default SHOULD be `false` and allows `true`, this project chose the safe default; and the key is refused, not ignored, on a RadSec home server, where TLS protects the reply
- ✅ On every Access-Request the proxy forwards, computed under the home server's secret, also when the NAS sent none *(v0.14.0)*
- ✅ Not applied to accounting: RFC 3579 §3.3 excludes it from Accounting-Requests, RFC 2866 §5.13 lists no such attribute for an Accounting-Response, and the proxy forwards no accounting
- ✅ Evidence: vectors computed outside this codebase for both legs of the proxy, with and without the attribute (`crates/radius-server/testdata/proxy-hop*.txt`); every refused form, with and without EAP, for all three codes, each followed by the genuine reply; interop scenario 39
- ✅ Inside RadSec the fixed secret `"radsec"` is used for the HMAC per RFC 6614 §2.3
- ✅ **Required and verified on Status-Server** (RFC 5997 §4.2); absent, invalid, not 16 octets long, or present more than once → silent discard. Added to every Status-Server reply
- ✅ Verified on a health-probe reply when present (RFC 3579 §3.2) before the home server counts as alive
- ✅ HMAC-MD5 and Response Authenticator comparisons are constant-time, as is the CHAP response comparison (RFC 2865 §5.3, v0.14.0)

**Gaps**:

- ⚠️ Not required by default on non-EAP Access-Requests. For a client without `require_message_authenticator: true`, a man in the middle can remove the attribute, and EAP-Message with it, and the altered request is processed. An empty `clients` list cannot require it
- ⚠️ The setting protects a client only if no other enabled client without it has the same secret; the server does not check this
- ⚠️ Departures from draft-ietf-radext-deprecating-radius-10, which is not an RFC: no per-client "limit Proxy-State" setting (§4.1, §4.4, a MUST in the draft); no global setting beside the per-client one (§4.1, RECOMMENDED); no reply with Error-Cause 510 for debugging (§4.3.1, MAY); and with `transport: "radsec"` the key is refused at load, where §4.1 says it must not be examined
- ⚠️ With `require_message_authenticator: false`, replies of that UDP home server to logins without EAP can be forged (CVE-2024-3596); a warning at startup names it
- ⚠️ A home server that never sends the attribute passes the health check (RFC 5997 does not require it in the reply) while logins without EAP through it time out; the log names the reason

**Files**:

- [crates/radius-proto/src/message_auth.rs](../../../crates/radius-proto/src/message_auth.rs) - `calculate_message_authenticator` / `verify_message_authenticator`
- [crates/radius-server/src/server.rs](../../../crates/radius-server/src/server.rs) - verification in Access-Request handling, `add_message_authenticator` on replies
- [crates/radius-server/src/proxy/handler.rs](../../../crates/radius-server/src/proxy/handler.rs) - `authenticate_home_response` on home server replies

---

### ⚠️ Partial

#### Tunnel Attributes

**RFC**: RFC 2868 Section 3.1-3.11
**Purpose**: VPN and tunnel configuration
**Priority**: MEDIUM
**Status**: ⚠️ Partial (VLAN assignment and Tunnel-Password only)

**Implemented**: Tunnel-Password (Type 69, RFC 2868 §3.5) salt-encrypt /
decrypt codec in [crates/radius-proto/src/tunnel_password.rs](../../../crates/radius-proto/src/tunnel_password.rs),
used by the proxy to re-encrypt home-server passwords for the NAS.
Authorization policy profiles can return Tunnel-Type (64),
Tunnel-Medium-Type (65) and Tunnel-Private-Group-ID (81) on Access-Accept,
encoded as RFC 2868 tagged values with a fixed tag of 1 (VLAN assignment;
[crates/radius-server/src/policy_enforce.rs](../../../crates/radius-server/src/policy_enforce.rs)).
The two integers go from 0 to 16777215 (3 octets, §3.1) and the text has 1 to
252 octets (§3.6). A value outside these limits is refused at load; before, a
larger integer was truncated *(v0.14.0; tests
`reply_attributes_have_the_octets_of_the_rfc`,
`reply_attribute_refuses_what_does_not_fit`)*.

**Missing**: A general tagged-attribute codec, more than one tunnel group
per reply, and Types 66–68, 82, 83, 90 and 91.

---

## RFC 3748 - Extensible Authentication Protocol (EAP)

### ✅ Implemented (v0.5.0)

**Core EAP Protocol**:

- ✅ EAP packet structure
- ✅ EAP-Request/Response
- ✅ EAP-Success/Failure
- ✅ EAP-Identity exchange
- ✅ EAP state machine
- ✅ Multi-round authentication
- ✅ EAP-TLS method (Type 13)

- ✅ §4.1 Identifier: the first EAP-Request of a conversation continues the
  NAS's sequence (Identity Response Identifier + 1) rather than starting at
  0, so it never repeats the Identifier of the NAS's EAP-Request/Identity;
  every later Request increments it
- ✅ §4.2 EAP-Success / EAP-Failure Identifier echoes the peer's last
  EAP-Response
- ✅ §4.1 Identifier matching (v0.14.0): each conversation tracks
  the Identifier of its outstanding EAP-Request and accepts only an
  EAP-Response carrying it, once. A Response with any other Identifier,
  or a duplicate of one already processed that reaches the server under a
  new RADIUS Identifier, is silently discarded (no RADIUS reply) without
  advancing or refreshing the conversation; the matching Response then
  proceeds. Concurrent copies cannot both be processed
- ✅ §4.1 Type matching, RFC 3579 §2.2 *(unreleased)*: a Response with the right State,
  NAS, User-Name and Identifier, but a Type that the outstanding Request does not
  allow, is ignored. The server answers with an Access-Challenge that has Error-Cause
  202 (Invalid EAP Packet (Ignored)) and the same EAP-Request and State, so one forged
  Nak no longer ends the login of another user. Up to five are ignored for each
  conversation; the sixth gets an Access-Reject. An
  EAP-Response/Identity that fits the conversation counts as such a Response. A Nak is
  allowed only until the peer has answered the method. Known-answer vector
  [eap_invalid_response_vector.py](../../../tests/vectors/eap_invalid_response_vector.py)
  in `the_challenge_matches_the_known_answer_vector`; tests
  `an_injected_response_does_not_end_the_login`,
  `the_sixth_invalid_response_ends_the_conversation`,
  `strangers_cannot_count_against_a_conversation`,
  `an_identity_that_fits_the_conversation_does_not_replace_it`; interop scenario 15
  (third part: five wrong Responses and a sixth; fourth part: a login of eapol_test
  beside three forged Naks)
- ⚠️ A NAS that restarts EAP with an Identity, but with the old State and the
  outstanding Identifier, gets the Error-Cause 202 answer and not a new conversation
- ✅ State (RFC 2865 §5.24, RFC 5080 §2.1.1 / §2.1.2, v0.14.0): 16 octets from the
  operating system's CSPRNG (`getrandom`), fixed length, never derived from
  the User-Name or the time, constant for the whole conversation. The
  conversation is bound to the RADIUS client address that started it and to
  the request's NAS-IP-Address, NAS-IPv6-Address, NAS-Identifier and
  User-Name; a State presented by another NAS or for another user gets an
  Access-Reject and leaves the live conversation untouched. An
  EAP-Response/Identity that does not fit a live conversation, and an EAP-Start,
  start a new one, so a replayed State can neither resume nor restart one.
  An Access-Request without EAP-Message starts none *(unreleased)*: it gets an
  Access-Reject (see the PAP item below)
- ⚠️ Over RadSec the shared secret is the public `"radsec"`, so the binding
  rests on the peer IP and the NAS attributes, not on the peer's verified
  client certificate: two RadSec NASes behind one NAT address are not told
  apart. Binding the certificate identity is a follow-up
- ✅ NAS retransmissions of an Access-Request get the cached reply, the final
  Access-Accept / Access-Reject included (RFC 5080 §2.2.2; see Request
  Deduplication under RFC 2865)
- ✅ RFC 3579 §2.6.2 (v0.14.0): an Access-Request encapsulating an
  EAP-Request (role reversal), EAP-Success or EAP-Failure gets an
  Access-Reject without touching any conversation; for an EAP-Request the
  Reject carries an EAP-Response/Nak offering no method
- ✅ RFC 3579 §2.1 EAP-Start (an EAP-Message of length 2, no data) starts a
  conversation (v0.14.0; it used to be rejected), provided the request carries a
  User-Name: an Access-Request without one gets an Access-Reject *(unreleased;
  before, no reply)* before the EAP handler. Test `an_eap_start_begins_a_conversation`
- ✅ **PAP is refused when an `eap` block is configured** *(unreleased)* (RFC 2865 §2.2:
  a server that cannot perform the requested authentication MUST return an
  Access-Reject). A User-Password without EAP-Message gets an Access-Reject at once;
  before, the server answered it with an EAP challenge, so PAP never worked there.
  CHAP is verified against the `users` list as before. A PAP request that a proxy rule
  forwards is not affected. The log says `Access-Request without EAP-Message on an EAP
  server; rejecting`, with the reason. Tests `pap_is_rejected_with_the_reason_in_the_log`,
  `chap_is_verified_without_an_eap_conversation`,
  `the_handler_opens_no_conversation_without_an_eap_message`; interop scenario 44g
- ⚠️ A Response with a wrong Identifier is silently discarded at the RADIUS level too
  (no reply), as RFC 3748 §4.1 asks of the EAP authenticator. A NAS that forwards such
  packets sees a RADIUS timeout for each; the conversation is unaffected
- ⚠️ RFC 3748 §5: all implementations MUST support the Types 1 to 4. The server does not
  offer EAP-MD5 (Type 4) as an outer method, on purpose, because it derives no key and
  can be attacked offline. It never sends a Notification
- ✅ RFC 3579 §2.6.5 (MUST NOT) *(v0.14.0)*: no reply that carries
  EAP-Message has a Reply-Message. Every Access-Accept, Access-Reject and
  Access-Challenge that the server builds for an Access-Request is signed in one function
  (`sign_access_reply` in
  [server.rs](../../../crates/radius-server/src/server.rs)), which removes the
  attribute first, whatever added it: built-in text, an authorization profile,
  or the attributes of an `AuthHandler` (LDAP and PostgreSQL included, which the
  binary does not combine with EAP). It does so for every request with an
  EAP-Message, also if the reply has none. The text is not sent as an EAP
  Notification. A debug-level log line says that it was left out, without the
  text. Replies to other logins keep it. The proxy removes it from a relayed
  reply that carries EAP-Message, after it has checked the home server's
  Response Authenticator and Message-Authenticator and before it signs for the
  NAS (RFC 2865 §2.3 lets a proxy change any attribute but Proxy-State, State
  and Class), and does not put its own text in the Access-Reject for an EAP
  request that no home server answered. A relayed reply without EAP-Message is
  not changed. Tests `reply_message_is_never_sent_to_an_eap_login`,
  `rewrite_removes_reply_message_only_beside_eap_message`,
  `reject_of_an_eap_request_ends_the_eap_conversation`; interop scenarios
  23, 24b, 24c, 24e, 31, 36a–36e, 37a, 38 and 40 (31b and 40 through the proxy; its removal from
  a relayed reply is covered by the unit test only)
- ✅ RFC 3579 §3.1, §2.6.3, §2.2 *(v0.14.0)*: the EAP-Failure (or the Nak of
  §2.6.2) of every Access-Reject the server builds takes its Identifier from
  the EAP-Message attributes joined in order (`reject_eap_message` in
  [eap_reply.rs](../../../crates/radius-server/src/eap_reply.rs)), also if the
  rest of the EAP packet is malformed. Tests
  `identifier_comes_from_the_joined_eap_message`,
  `malformed_eap_message_gets_a_failure_with_its_own_identifier`,
  `access_reject_reads_the_identifier_from_every_fragment`; interop scenario 38
- ✅ RFC 3579 §2.6.3, §2.6.2 *(v0.15.0)*: the same holds for the
  Access-Reject that the proxy sends itself when no home server answered an EAP
  request (`build_reject` in
  [retry.rs](../../../crates/radius-server/src/proxy/retry.rs)). Tests
  `reject_of_an_eap_request_ends_the_eap_conversation`,
  `the_eap_failure_answers_the_request_as_the_nas_sent_it`; interop scenario 40
  (the Nak by unit test only)
- ⚠️ RFC 3579 §2.6.3 (SHOULD NOT): an Access-Reject has no EAP-Message if the
  whole EAP-Message of the request has fewer than 2 octets, because there is no
  Identifier to answer. This includes the proxy's own Access-Reject (existed
  before)
- ⚠️ A proxied EAP request that no home server answers does not always get an
  Access-Reject, and then gets no EAP-Failure either: see the timeout limits
  under RADIUS Proxy in Production Readiness (existed before)

---

## RFC 5216 - EAP-TLS Authentication Protocol

### ✅ Implemented (v0.5.0)

**Status**: ✅ Implemented over TLS 1.2 and 1.3; for TLS 1.3 see the open RFC 9190 requirements in the EAP-TLS section (peer identity bound by SubjectAltName, Subject CN only for certificates without one *(v0.14.0)*; see EAP-TLS under RFC 2869)

See EAP-TLS section under RFC 2869 for complete details.

**Key RFC 5216 Compliance**:

- ✅ Section 2.1.1: Base case (server-only and mutual authentication)
- ✅ Section 2.1.5: Fragmentation — outgoing EAP packets of at most 1020 octets,
  or less with Framed-MTU (L and TLS Message Length on the first fragment of a
  fragmented message only, M on all but the last); each
  non-final peer fragment acknowledged with an EAP-TLS Request carrying no
  data; reassembly bounded at 64 KiB and fail-closed (v0.12.0)
- ✅ Section 2.3: Key hierarchy — MSK and EMSK, 64 octets each, from the
  RFC 5705 exporter (`client EAP encryption`); TLS 1.3 uses RFC 9190 §2.3
- ✅ Section 3.1 / 3.2: Request and Response packet format — Flags (L/M/S),
  TLS Message Length only with L, TLS Data; S accepted only on our own Start
- ✅ Section 5.2: Peer-Id from the SubjectAltName (rfc822Name, dNSName, UPN), or from the subject CN when the certificate has none of those, bound to the RADIUS User-Name *(v0.14.0)*; rules and evidence under "Peer Identity Binding" in the EAP-TLS section above
- ⚠️ Section 5.2: the server requires the certificate identity to equal the User-Name, deviating from the SHOULD NOT "require that they be identical"; reason: authorization and accounting are keyed by User-Name and RFC 9190 §2.2 forbids using an unauthenticated identity for them. Anonymous outer identities are handled by the opt-in RFC 9190 §2.1.8 mode
- ✅ Section 2.1.3 *(v0.14.0)*: an identity-binding reject sends the fatal `access_denied` TLS alert in an EAP-TLS Request (SHOULD), waits for the peer's reply (MUST) and answers any reply with EAP-Failure; no restart is allowed (MAY). TLS 1.2: plaintext record `15 03 03 00 02 02 31` (known-answer test `tls12_alert_record_matches_rfc_layout`, interop scenario 23c); details and evidence under Peer Identity Binding in the EAP-TLS section
- ✅ Section 2.1.3 *(v0.14.0)*: a handshake failure that rustls detects itself (untrusted, revoked or missing certificate, bad CertificateVerify, refused ClientHello) sends rustls's own fatal alert the same way (interop scenarios 5, 7, 16, 31a–31c)
- ✅ Section 2.1.5 *(v0.14.0)*: a reassembled client message of more than 4096 octets is passed to TLS whole. Before, one `read_tls` call took at most 4096 octets and the rest was lost, so a peer with a long certificate chain could not authenticate, trusted or not (`eap_tls_client_flight_over_4096_octets`)
- ✅ Section 2.1.2 *(v0.14.0)*: a peer that offers the session ID of a TLS 1.2 session resumes it when the server's checks pass; otherwise the server chooses a new session, which the section leaves to it. Interop scenario 35c. See Peer Identity Binding above

---

## RFC 9930 - Tunnel EAP (TEAP) Version 1 (obsoletes RFC 7170)

### ✅ Implemented (Basic-Password-Auth inner method; v0.13.0)

**Status**: ✅ Interoperable with wpa_supplicant 2.12's `eapol_test` (the first
release whose TEAP follows RFC 9930): the interop harness runs EAP-TEAP with
Basic-Password-Auth over TLS 1.3 and TLS 1.2, directly and through the proxy,
plus a wrong-password case, and asserts the MS-MPPE keys match the
supplicant's own TEAP MSK (`tests/interop/`, scenarios 10–13). The key schedule
and Crypto-Binding TLV are also pinned by known-answer vectors from an
independent implementation (`tests/vectors/teap_rfc9930_vectors.py`, Python
standard library, written from the RFC text and self-checked against the
published RFC 5246 `P_SHA256` vector) in `crates/radius-proto/src/eap/eap_teap.rs`.
❌ Over TLS 1.3 the key schedule is not the one that §1 requires (see below).
**Off by default** (`eap.enable_teap`, default `false`): Basic-Password-Auth
needs the inner handler to supply the user's cleartext password, which only
the in-memory `users` list does.

- ✅ §3.1 Version negotiation: every server packet carries Version 1 in the
  Flags/Ver octet (`TeapPacket`); the peer's first response must propose
  version 1 and later packets must keep it, otherwise the conversation ends
  (fail closed). The negotiated version is echoed in the Crypto-Binding TLV's
  Received-Ver and checked there against a downgrade
- ✅ §3.2 TEAP/Start: S bit, version 1, empty TLS payload, no Outer TLVs
  (the Authority-ID TLV is optional and not sent)
- ✅ §3.10 Fragmentation, both phases and directions: outbound TLS messages
  (handshake flights and encrypted TLV messages) are fragmented to the EAP
  MTU and sent one per peer ACK; inbound non-final fragments are ACKed and
  reassembled through the same bounded, fail-closed assembler as EAP-TLS; a
  peer that sends data while server fragments are pending is rejected
- ✅ §3.10 L flag: set, with the TLS Message Length, on the first fragment of
  a fragmented message and on no other message, as for EAP-TLS
- ✅ §3.2 / §3.6.3 Phase 2 opens in the TLS message that ends the handshake
  flight: Basic-Password-Auth-Req TLV (prompt `Password`) + Identity-Type TLV
  (User); the peer answers with a Basic-Password-Auth-Resp (§4.2.15: one-octet
  Userlen / Passlen, trailing octets rejected, password compared in constant
  time over SHA-384 digests, independent of the stored password's length)
  and its Identity-Type (must be User)
- ✅ §3.6.6 / Appendix C.1 Protected termination: on inner success the server
  sends Intermediate-Result (Success), Result (Success) and the Crypto-Binding
  Request in one message; the peer must answer with Intermediate-Result
  (Success), its Crypto-Binding Response and Result (Success). The
  Crypto-Binding is verified before either result is examined (§3.1). The MSK is
  released only when the binding verified and both Results were Success
- ✅ §3.6.3, §3.9.3, §4.2.3 to §4.2.6 Protected failure *(unreleased)*: a failure in
  Phase 2 reaches the peer inside the tunnel, the keys are dropped, and the
  peer's next message gets the cleartext EAP-Failure:

  | What failed | What the server sends |
  |-------------|-----------------------|
  | Wrong password, unknown user, refused identity, certificate binding, inner EAP method | Intermediate-Result=Failure and Result=Failure, the same octets for each |
  | Wrong Identity-Type | Result=Failure |
  | Crypto-Binding invalid or missing | Result=Failure, Error 2001 (Tunnel Compromise Error) |
  | TLVs that are malformed, repeated or not allowed there | Result=Failure, Error 2002 (Unexpected TLVs Exchanged) |

  Tests `every_credential_failure_sends_the_same_octets`,
  `invalid_crypto_binding_response_fails_closed`,
  `phase2_tlv_violations_send_a_protected_failure`,
  `every_packet_after_a_failure_ends_the_conversation`; interop scenarios 13 and 24
  (credential failures only)
- ✅ §4.2.4 NAK *(unreleased)*: an unsupported mandatory TLV without a Result gets a NAK
  TLV and the login goes on; with a Result it is an error (2002). Unsupported optional
  TLVs are ignored. Tests `unsupported_mandatory_tlv_gets_a_nak_and_login_goes_on`,
  `nak_flood_ends_at_the_round_limit`
- ✅ A peer that closes the tunnel (`close_notify`) in Phase 2 gets an Access-Reject,
  also behind an otherwise valid Result=Success *(unreleased)*; before, that led to an
  Access-Accept with keys. Test `a_peer_that_closes_the_tunnel_is_rejected`; no interop
  evidence. **Windows supplicants were not tested** with this rule
- ✅ §4.2.13 Crypto-Binding TLV: 76-octet Value (Reserved, Version 1,
  Received-Ver, Flags ‖ Sub-Type, 32-octet Nonce, 20-octet EMSK Compound-MAC,
  20-octet MSK Compound-MAC); the request nonce has the LSB of its last octet
  clear and the response nonce must be the request nonce with that bit set;
  Flags = 2 (MSK Compound-MAC only) since no implemented inner method derives
  an EMSK; a response claiming an EMSK Compound-MAC (Flags 1 or 3), another
  Sub-Type, another Version/Received-Ver or another nonce is rejected
- ✅ §6.1 `session_key_seed` = TLS-Exporter("EXPORTER: teap session key seed", , 40); never from a TLS 1.2 tunnel without Extended Master Secret, which is refused (RFC 7627 §5.4, *v0.14.0*; interop scenario 37b)
- ❌ **The key schedule over TLS 1.3 is the one for TLS 1.2.** RFC 9930 §1: "When TLS 1.3 is used, the definitions of cryptographic derivations in [RFC9427] MUST be used instead". RFC 9427 §2.2 takes the seed, IMCK, MSK and EMSK from the TLS exporter, with other labels and contexts; this server uses the items §6.1 to §6.4 here for every TLS version. A TLS 1.3 peer that follows RFC 9427 finds the Compound-MAC wrong, and the login fails. wpa_supplicant 2.12, the only TLS 1.3 peer tested, uses the same schedule as this server, so the interop runs and the known-answer vectors do not show conformance here. Accepted gap (project owner, 2026-12-28); `// TODO(gap)` at `derive_session_key_seed` in [eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs)
- ✅ §6.2 IMCK[j] = TLS-PRF(S-IMCK[j-1], "Inner Methods Compound Keys",
  IMSK[j], 60), S-IMCK[j] / CMK[j] its first 40 / last 20 octets, with
  IMSK = 32 zero octets for Basic-Password-Auth (§6.2.1); the TLS-PRF is
  RFC 5246 `P_<hash>` with the hash of the negotiated cipher suite (SHA-384
  for `TLS_AES_256_GCM_SHA384` and the `*_SHA384` TLS 1.2 suites, SHA-256
  otherwise), as wpa_supplicant and hostapd select it
- ✅ §6.3 Compound-MAC = first 20 octets of HMAC-<hash>(CMK[n], BUFFER),
  BUFFER = the Crypto-Binding TLV with both MAC fields zeroed ‖ 0x37 ‖ the
  server's Outer TLVs ‖ the peer's Outer TLVs. Outer TLVs (O bit) are accepted
  on the peer's first (unfragmented) message only and enter the BUFFER
- ✅ §6.4 MSK / EMSK = first 64 octets of TLS-PRF(S-IMCK[n], "Session Key
  Generating Function" / "Extended Session Key Generating Function"); the
  MSK feeds the MS-MPPE keys (RFC 2548)
- ✅ RFC 3748 §4.2: EAP-Success echoes the Identifier of the peer's last
  EAP-Response
- ✅ RFC 3748 §5.3.1 EAP-Nak: a peer that declines the proposed method and
  lists EAP-TLS (13) or EAP-TEAP (55) is switched to that method once per
  conversation, provided it is configured and no method data was processed
  yet; so a server with both methods enabled (TEAP proposed first) serves
  EAP-TLS supplicants. A second Nak, or one that names no usable method, ends the
  conversation; a Nak after the method has begun is ignored with Error-Cause 202
  *(unreleased)*, see RFC 3748
- ✅ `eap.teap_tls`: optional TLS configuration of the TEAP tunnel (same
  schema as `eap.tls`), so the tunnel can be server-authenticated only while
  EAP-TLS keeps requiring supplicant certificates
- ⚠️ Inner methods: Basic-Password-Auth only (interop-tested; the server
  always builds `BasicPasswordAuthHandler`), with the zero IMSK of §6.2.1,
  which RFC 9930 marks NOT RECOMMENDED on its own: the tunnel is bound to the
  server certificate, not to a key the inner method derived. Inner methods
  with keying material (EAP-MSCHAPv2, inner EAP-TLS), the EMSK-based S-IMCK
  chain and method sequences are pending. The server does not offer inner
  EAP-MD5 (see the next item)
- ⚠️ **Inner EAP-MD5 (library only, v0.14.0 fix)**: `radius-proto` exports
  an `EapPayloadHandler` (§4.2.11 EAP-Payload: inner EAP-Identity +
  EAP-MD5-Challenge) that verifies the MD5 response per RFC 3748 §5.4 /
  RFC 1994 §4.1: MD5(Identifier ‖ password ‖ challenge) over the Identifier
  and 16-octet CSPRNG challenge of the Request it sent, compared in constant
  time; the challenge is verified at most once; an empty stored password
  never authenticates; a malformed Response ends the method with Failure. A
  Response whose Identifier does not match the outstanding Request is
  silently discarded (RFC 3748 §4.1) and the Request re-sent unchanged
  (§4.3); after 3 discards the method ends with Failure. An Identity-Type
  (re)start is accepted only from the initial state. EAP-MD5 derives no
  keying material, so crypto-binding uses the zero IMSK of §6.2.1 (see the
  Security Considerations). Evidence: known-answer tests only (fixed vector
  checked with Python `hashlib` and `openssl md5`, and an independent
  computation through the handler), plus negative tests
  ([eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs)); not
  interop-tested. The `radius-server` binary never constructs it (it always
  builds `BasicPasswordAuthHandler`), so it is not reachable from the shipped
  server. Before this fix the handler accepted any 16-octet response when
  the inner identity matched (fail-open, CWE-287)
- ⚠️ Inner EAP-MD5 (library only): the Identifier of the inner EAP-Identity Response is
  not checked against the Request (RFC 3748 §4.1). A failed inner method now ends in
  Intermediate-Result=Failure and Result=Failure *(unreleased)* (test
  `phase2_eap_payload_failure_sends_intermediate_result`)
- ⚠️ Not sent: Authority-ID TLV, EAP-Key-Name / Session-Id (§3.8). Not implemented although
  RFC 9930 requires it: two inner methods in sequence, and EAP-Payload in the server binary
- ⚠️ Request-Action TLVs are never carried out (§4.2.9). One with Status Failure ends the
  login (Error 2002); one with Status Success is passed over. A peer that sends the
  latter instead of its Result asks for success if the action is refused, but gets
  Result=Failure (§4.2.9, §3.6.6). It fails closed. Known limitation, `// TODO(gap)` in
  [eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs)
- ⚠️ No Error TLV beside Intermediate-Result=Failure (§4.2.11 SHOULD), on purpose: a wrong
  password, an unknown user and a refused identity must look the same. A constant code
  would not reveal more, but is not sent either. `// TODO(gap)` at `send_failure_result`
- ⚠️ A single malformed TLV, such as an Error TLV that is not 4 octets long, ends the login
  with Error 2002; §4.2.1 says it MUST be discarded. It fails closed. Known limitation
- ⚠️ An optional PAC TLV is ignored and a mandatory one gets Error 2002 (§4.2.12 SHOULD);
  a Channel-Binding TLV is ignored
- ⚠️ Outer TLVs in a fragmented packet (O with M) are refused, in the first message and
  later (§4.3.1). Outer TLVs in a later, unfragmented packet are ignored, as §4.3.1 requires
  *(unreleased)* (test `outer_tlvs_count_only_on_the_first_peer_message`)
- ✅ One `auth_failure` audit record for each login that fails in Phase 2 *(unreleased)*. It is
  written when the protected failure is sent, so a peer that then goes silent has it too, although
  it gets no Access-Reject. An answer, a retransmission or an eviction adds none. If more logins fail
  within two idle timeouts than `eap.max_sessions` allows conversations, an answer to one of the
  oldest can add a second record. Tests in
  [failure_records.rs](../../../crates/radius-server/src/eap_auth/eap_tls_mppe_tests/failure_records.rs)
- ✅ Identity: the inner (Phase 2) identity is the authorized identity, and a Phase 1 client certificate must name it; see **Identity binding** below *(v0.14.0; until document 3.14 the Phase 1 certificate was bound to no identity and TEAP authorized the outer User-Name as sent)*
- ⚠️ §3.5 in part *(v0.14.0)*: Phase 1 resumes over TLS 1.3 after the checks listed under Peer Identity Binding, but Phase 2 always runs, with Crypto-Binding. RFC 9427 §4 and §5.1 permit that. The bypass that §3.5 describes is not implemented, because the password may have been changed or disabled since, so the load on the user database remains. The Phase 1 certificate is bound to the inner identity in Phase 2, as on a full handshake. Evidence: `eap_teap_resumes_phase1_and_runs_phase2`. No interop evidence: wpa_supplicant offers no EAP-TEAP session (scenario 35d shows the full handshake)
- ⚠️ §3.5 over TLS 1.2 *(v0.14.0)*: not resumed, a departure from "All TEAP implementations MUST support resumption". §3.5 bypasses Phase 2 entirely on such a resumption, and this server never bypasses it. The peer gets a full handshake and Phase 2, as §3.5 describes for a server that does not agree to resume. Evidence: `eap_teap_tls12_is_not_resumed`
- ⚠️ RFC 9427 §3 SHOULD NOT *(v0.14.0)*: the EAP-TEAP ticket is sent before the inner authentication, because rustls sends it right after the client Finished. It resumes nothing unless the login ends in Access-Accept, which meets the MUST NOT. Evidence: `teap_ticket_before_inner_auth_is_useless`
- ℹ️ wpa_supplicant ≤ 2.11 derives the Basic-Password-Auth MSK from S-IMCK[0]
  (its pre-RFC 9930 reading of RFC 7170 §5.2) and reports an MS-MPPE key
  mismatch against this server; 2.12 and hostap master derive it from
  S-IMCK[1], as this server does. RFC 9930 is ambiguous here: §6.2.1 gives
  Basic-Password-Auth an all-zero IMSK, so that one round of §6.2.2 is run, but §6.4 also says
  "If no Inner Method has created an MSK or EMSK, the MSK and EMSK will be generated directly
  from the session_key_seed meaning S-IMCK[0] = session_key_seed". The choice of S-IMCK[1] rests
  on interoperability with wpa_supplicant 2.12
- ✅ §4.2.14 / §4.2.15 Basic-Password-Auth fails closed: a user the inner
  handler has no password for is rejected inside the tunnel (Result=Failure;
  the tunnel still completes, so an unknown user is indistinguishable from a
  wrong password), an empty expected or supplied password never matches, and
  the password comparison is constant-time. Previously a missing password was
  replaced by an empty string and an empty supplied password authenticated
  (never released; see CHANGELOG). Handler-level tests
  (`eap_teap_rejects_*` in `eap_auth.rs`) drive wrong-password,
  empty-password (known and unknown user) and empty-stored-password
  conversations to Access-Reject
- ✅ Basic-Password-Auth comparison independent of the stored password's
  length (v0.14.0; CWE-208): both passwords are hashed with SHA-384 and
  the 48-octet digests compared with `constant_time_eq`
  (`password_matches` in
  [eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs)); before, the
  raw comparison returned early on a length mismatch. The comparison runs
  exactly once per response, against an empty dummy when no password is
  stored, the username is compared with `constant_time_eq`, and the checks
  are combined without short-circuit (CWE-204), so a user without a stored
  password and a wrong inner username do the same work as a real attempt;
  fail closed is unchanged. Tests
  `test_password_matches`,
  `test_basic_password_auth_different_length_password_fails` and
  `test_basic_password_auth_new_empty_rejects_everything`
- ⚠️ Residual timing of the Basic-Password-Auth comparison: SHA-384 time
  grows per 128-octet block, so password lengths still show at that
  granularity (every password under 112 octets hashes in one compression);
  the configured username's length shows through the early return of
  `constant_time_eq` (the username is the peer's own claimed identity, not
  a secret)
- ⚠️ The peer's password is not wiped from the parsed inner TLV
  (`TeapTlv.value`) or from rustls's own plaintext buffer. The buffer between
  the two, the SHA-384 password digests and the stored password of the
  library-only `BasicPasswordAuthHandler::new` path (`expected_password`) are
  held in `Zeroizing` *(v0.14.0)*. The server's path
  (`with_password_lookup`, v0.14.0) holds the looked-up password in
  `Zeroizing` for the comparison only and does not keep it in session memory
  during Phase 1 (see Security Considerations 12)
- ✅ Phase 2 bounded per conversation: at most 32 reassembled Phase 2
  messages (`EapTeapServer::MAX_PHASE2_ROUNDS`), and a repeated Identity-Type
  TLV is a protocol error; both fail closed (`EapError::Phase2LimitExceeded`
  → Access-Reject, session released). Only a packet answered with an
  Access-Challenge refreshes the session's LRU position

**Identity binding (RFC 9930 §2, §3.7, §8.4.1)** *(v0.14.0)*:

The inner method's authenticated identity, never the outer User-Name, is what
the server authorizes, and a Phase 1 client certificate must identify that
same principal ([eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs):
`finish_inner_method`, `bind_phase1_certificate`, `authenticated_identity`;
[eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs):
`new_teap_server`, `teap_password_lookup`, `TeapIdentityRule`,
`finish_eap_teap`).

- ✅ §8.4.1 no trust in the outer identity. Named outer User-Name: the inner
  Basic-Password-Auth username must equal it, checked before the password
  lookup and again at completion (`inner_identity_mismatch`); the request
  User-Name, now equal to the authenticated identity, is authorized.
  Anonymous outer identity (below): the inner identity is authorized. In
  both cases attribute lookup, the policy context, the success and
  policy-deny audit records and the Access-Accept User-Name use the
  authenticated identity (`AuthResult::Accept.authorized_identity`, shared
  with EAP-TLS); the `AuthAttempt` audit record keeps the outer identity. A
  policy rule keyed on a realm-only User-Name such as `@usg.test` no longer
  matches TEAP users; a rule on the inner identity does (test
  `eap_teap_anonymous_policy_keys_on_inner_identity`, through
  `RadiusServer::process_request` with an audit file)
- ✅ An anonymous-form outer name never authenticates: a user record named
  `@realm` or `anonymous@realm` is refused with the option off
  (`anonymous_identity_disabled`) and as an inner identity with it on
  (`inner_identity_invalid`) (test
  `eap_teap_anonymous_disabled_never_authorizes_outer_name`)
- ✅ §3.7 / RFC 5216 §5.2 Phase 1 certificate binding: when the effective
  TEAP configuration requires a client certificate
  (`eap.teap_tls.require_client_cert`, or `eap.tls.require_client_cert` when
  `eap.teap_tls` is absent) or the peer presented one, the end-entity
  certificate must identify the inner identity, using the EAP-TLS matcher
  (`match_peer_identity`: the SubjectAltName and Subject CN rules and reason
  codes of the EAP-TLS Peer Identity Binding above; no second matcher). Only
  a match passes; a required certificate that is missing fails closed
  (`no_peer_certificate`). Binding to the inner identity, not the outer NAI,
  keeps one principal per conversation, so the single exported identity is
  accurate and a certificate for one user cannot be combined with another
  user's password
- ✅ §3.6.6 / §6.4 ordering: the binding runs when the inner method
  completes and before the Crypto-Binding Request, whether or not the
  password was right (the two results are combined without short-circuit,
  so certificate parsing reveals nothing about the password). A failed
  binding or identity refusal ends with a protected Result=Failure, no
  Crypto-Binding Request and no MSK. `authenticated_identity()` and
  `get_msk()` both require a verified Crypto-Binding and both Results
  Success, and the RADIUS handler applies the identity rule before deriving
  the MSK, so a reject on the identity path derives none (tests
  `phase1_binding_required_without_certificate_sends_failure`,
  `phase1_binding_runs_on_wrong_password`,
  `authenticated_identity_only_after_verified_binding`,
  `eap_teap_binding_runs_on_wrong_password`)
- ✅ §2 anonymous outer identity, **opt-in**:
  `eap.teap_tls.allow_anonymous_identity` (default `false`; requires
  `eap.enable_teap`; does not require client certificates, because the
  authorized identity comes from Phase 2). It is never inherited from
  `eap.tls.allow_anonymous_identity`, which keeps its EAP-TLS meaning.
  Recognised forms and realm syntax are those of the EAP-TLS anonymous mode
  (`@realm`, `anonymous@realm`; RFC 7542 §2.2 / §2.4; `anonymous_realm_missing`,
  `anonymous_realm_invalid`)
- ✅ Realm rule on the anonymous path (RFC 7542 §2.6, RFC 9930 §4.2.6 code
  1021 anticipates it): the inner identity must be a `local@domain` mailbox
  (one `@`, a non-empty local part that is not `anonymous`, 1–253 octets, no
  control characters; `mailbox_realm` in
  [peer_identity.rs](../../../crates/radius-proto/src/eap/peer_identity.rs))
  whose domain equals the outer realm, ASCII case-insensitive, no subdomains
  (`inner_identity_invalid`, `anonymous_realm_mismatch`). The inner username
  as sent is the authorized identity and becomes the single Access-Accept
  User-Name (RFC 2865 §5.1)
- ✅ No enumeration: a refused inner identity, an unknown user, an empty
  stored password and a wrong password give the same Result TLV after
  exactly one SHA-384 comparison; the password lookup runs at most once per
  conversation (tests `basic_password_lookup_refusal_does_same_work`,
  `basic_password_lookup_called_once`)
- ✅ Logging: reject lines carry a static reason code (`inner_identity_mismatch`,
  `inner_identity_invalid`, `inner_identity_missing`, the EAP-TLS binding
  codes and the `anonymous_*` codes) and the outer User-Name escaped
  (CWE-117); never the inner identity, certificate SAN/CN/DN values or
  passwords (test `eap_teap_identity_reject_log_escapes_username`). On
  success `server.rs` logs an anonymous conversation's authorized identity
  escaped; its `Authentication request received` / `Authentication
  successful` lines log the request User-Name escaped, quoted and bounded
  *(v0.14.0; see Log Output under Security Considerations)*
- ✅ Configuration selection: a TEAP conversation uses the default TEAP
  registration, otherwise the only TEAP registration, and fails closed
  (`not_registered`, `ambiguous_without_default`) otherwise; it never uses an
  EAP-TLS registration, and EAP-TLS never uses a TEAP one (`select_realm_config`;
  tests `select_realm_config_is_deterministic_and_kind_scoped`,
  `new_teap_server_without_default_requires_a_sole_registration`,
  `start_eap_tls_never_uses_a_teap_config`)
- ✅ Evidence: unit tests in `eap_teap.rs`, `peer_identity.rs`
  (`mailbox_realm_forms`) and `config.rs`; handler tests in `eap_auth.rs`
  (`eap_tls_mppe_tests`, real rustls handshakes with rcgen P-384 client
  certificates) covering the named, anonymous, optional-certificate,
  missing-certificate, malformed-certificate, UPN, CN-only and `eap.tls`
  fallback cases; interop scenarios 24a (anonymous `@usg.test` with an
  OpenSSL-issued rfc822Name certificate, Accept with exactly one User-Name,
  the inner identity, and matching MS-MPPE keys), 24b (certificate naming
  another user, rejected, `san_mismatch`), 24c (inner identity in another
  realm, rejected), 24d (`anonymous@usg.test` through the proxy, no
  certificate, Accept as the inner identity, keys re-keyed by the proxy) and
  24e (no certificate, inner identity in another realm with its correct
  password, so only the realm rule can refuse it; rejected,
  `anonymous_realm_mismatch`), with host-side checks of the reason codes and
  that no refusal line names an inner or certificate identity; the harness
  passed 242/0 on 2026-12-21. The configuration-selection tests ran within
  the same passing workspace test run
- ⚠️ No Error TLV with the Failure (RFC 9930 §4.2.6, for example 1021
  "Realm mismatch between inner and outer identity" or the client-certificate
  codes): realm mismatches, certificate mismatches and missing required
  certificates end with a bare Result=Failure, and the reason is in the
  server log only. Deliberate: distinct codes would tell a peer why an
  attempt failed and make the server a realm and certificate oracle, the
  same reason a refused identity looks like a wrong password. A supplicant
  sees only "Server rejected authentication". `// TODO(gap)` in
  `send_failure_result` ([eap_teap.rs](../../../crates/radius-proto/src/eap/eap_teap.rs))
- ✅ No TLS alert on a TEAP identity reject, by design *(v0.14.0;
  user decision)*: the Phase 1 certificate ↔ inner identity check, the
  inner/outer identity check and the anonymous refusals are Phase 2
  decisions made outside the TLS layer, so the protected Result=Failure
  exchange is the failure indication (RFC 9930 §3.6.6, §3.9 items 2–3,
  §3.9.3); §3.9.2 alerts cover TLS-layer errors only. An alert after
  Result=Failure would also be discarded by a peer whose method is DONE
  (RFC 4137; wpa_supplicant 2.12), and it would tell an identity reject
  apart from a wrong password. TEAP keeps the template's base `ServerConfig`
  with no identity verifier. Evidence: interop scenarios 13 (wrong password)
  and 24b (certificate naming another user), where the peer logs no TLS
  alert, plus a host-side check that usg-home-teapcert's only alert lines are
  those of the failed Phase 1 handshakes 31d and 31e;
  handler test `eap_teap_identity_reject_is_indistinguishable_from_wrong_password`
  (same Phase 1 Request count and Identifiers, same Phase 2 Identifiers and
  EAP lengths, both peers answer Result=Failure, neither receives an alert)
- ✅ RFC 9930 §3.9.2 (SHOULD) *(v0.14.0)*: a failed Phase 1 handshake
  (untrusted or revoked client certificate, missing required certificate, bad
  CertificateVerify, refused ClientHello) sends the fatal alert rustls queued
  in an EAP-TEAP Request; whatever the peer answers, parsed or not, gets
  Access-Reject + EAP-Failure, and no restart is allowed. Tests
  `eap_teap_phase1_failures_send_their_alert_then_reject` and
  `eap_teap_phase1_alert_fragments_and_any_answer_rejects`; interop scenarios
  31d (missing certificate; OpenSSL 3.0 has no name for the alert, so only the
  tests prove `certificate_required`), 31e (`unknown_ca`) and 37b
  (`handshake_failure` for TLS 1.2 without Extended Master Secret; the peer
  does not answer, so no EAP-Failure follows)
- ⚠️ RFC 9930 §3.9.2 (SHOULD): a TLS-layer error after Phase 1, for example a
  Phase 2 record that does not decrypt, still ends with Access-Reject +
  EAP-Failure and no alert (on the [ROADMAP](../development/ROADMAP.md))
- ⚠️ Certificate-only TEAP (§3.6 MAY: straight to the Crypto-Binding/Result
  exchange without an inner method) is not supported: an inner method always
  runs, so a peer with a Phase 1 certificate must also complete
  Basic-Password-Auth. `// TODO(gap)` in `open_phase2`
- ⚠️ **Breaking**: EAP chaining of a machine certificate (Phase 1) with a
  user password (Phase 2) is rejected (`san_mismatch` / `cn_mismatch`),
  because the certificate must name the inner identity. Supporting it needs
  Identity-Type Machine and several Peer-Ids per conversation (§3.7). Keep
  `require_client_cert = false` for password-only TEAP. `// TODO(gap)` in
  `bind_phase1_certificate`
- ⚠️ Deviation from §8.4.1 "should not attempt to compare" the outer and
  Phase 2 identities: on a named outer identity the inner identity must equal
  it octet for octet, so the realm is compared case-sensitively there
  (`alice@USG.TEST` outer with `alice@usg.test` inner is rejected,
  `inner_identity_mismatch`), while the anonymous path compares the realm
  case-insensitively. Reason: the EAP State binding, NAS accounting and CoA
  are keyed by the outer User-Name; privacy NAIs use the anonymous mode
- ⚠️ The Identity-Type Outer TLV is not required with a Phase 1 certificate
  (§8.4.1 puts that MUST on the peer; wpa_supplicant 2.12 does not send it)
- ⚠️ On the anonymous path, realm-less inner identities (`alice`) and an
  inner `anonymous@realm` are refused (`inner_identity_invalid`), subdomains
  of the outer realm do not match, and other privacy-NAI forms (`anon@realm`,
  encrypted usernames) are named identities
- ⚠️ Over TLS 1.2 the Phase 1 client certificate travels in clear, and the
  binding guarantees that it names exactly the identity the anonymous outer
  NAI is meant to hide: with `require_client_cert`,
  `allow_anonymous_identity` and a TLS 1.2 peer, the anonymous NAI gives no
  privacy. Such conversations are not rejected (unlike EAP-TLS's
  `anonymous_requires_tls13`; security does not depend on it, because the
  authorized identity comes from the encrypted Phase 2) and are not tested.
  Anonymity with a client certificate needs TLS 1.3. TLS renegotiation to
  protect the client certificate (§3.2 SHOULD support it; §3.4.1 describes
  it) is not supported (pre-existing)
- ⚠️ The User-Name realm does not select the TEAP configuration (RFC 7542 §3):
  only the default or a sole registration is used, and several realms
  without a default fail closed. Library API only; the shipped binary
  registers only the default. `// TODO(gap)` in `new_teap_server`
- ⚠️ As with EAP-TLS anonymous NAIs, privacy covers the access link only: the
  inner identity crosses RADIUS hops in the Access-Accept User-Name (in clear
  on UDP) and is logged and audited on success; accounting by it depends on
  the NAS reusing that User-Name (no Chargeable-User-Identity); `strip_realm`
  on `anonymous@realm` leaves `anonymous`, which is rejected
  (`anonymous_realm_missing`)
- ⚠️ Library contract: `EapTeapServer::authenticated_identity` trusts
  `InnerMethodHandler::get_identity`. Both shipped inner handlers return only
  a checked identity; a third-party inner handler must do the same

---

## RFC 5997 - Status-Server

### ✅ Implemented (v0.13.0)

**Status**: ✅ Server and client (health-probe) behaviour per RFC 5997 over UDP and RadSec, with the gaps below

- ✅ Status-Server (Code 12) handled on the authentication socket, the accounting socket and RadSec
- ✅ **Message-Authenticator required and verified** with the hop secret (per-client secret over UDP, `"radsec"` inside RadSec). A Status-Server without one, with an invalid one, with a value that is not 16 octets, or with more than one Message-Authenticator attribute is **silently discarded** — no reply, a warn log line without secret material (§4.2). Over RadSec a wrong value, a wrong length or a second one also closes the connection *(unreleased)*. Other attributes of the request are not validated (§3) *(unreleased; before, a request with an invalid one was dropped)*
- ✅ **Reply code follows the port** (§4.2): Access-Accept on the authentication socket and over RadSec, Accounting-Response on the accounting socket
- ✅ Reply carries a correct Response Authenticator (RFC 2865 §3 / RFC 2866 §3) and a Message-Authenticator (the §5 attribute table permits it on both reply codes; radclient and FreeRADIUS verify it when present); Proxy-State echoed unmodified and in order (RFC 2865 §5.33); nothing else — no State, EAP-Message or Reply-Message
- ✅ **The proxy never forwards Status-Server** (§3, §4.4): it is answered before any routing decision, so a NAS probing the proxy learns the proxy's liveness only
- ✅ **Home-server health probes are RFC 5997 clients**: random Request Authenticator (§3), Message-Authenticator under the home server's secret (§4.1; the fixed `"radsec"` over RadSec). Over UDP each probe uses an ephemeral socket and a random Identifier, so concurrent probes cannot mis-attribute replies, and a reply counts only if it comes from the probed address; over a RadSec link *(v0.14.0)* the probe travels on the home server's authenticated TLS connection with the reserved Identifier 0 (RFC 6613 §2.6.5), and the TLS peer authentication stands in for the source-address check. On both transports the reply must carry the probe's Identifier, its Response Authenticator must verify under that secret, and any Message-Authenticator it carries must verify too (§4.1, RFC 3579 §3.2). Access-Accept, Accounting-Response and an authenticated Access-Reject (which §2 permits a server to send) count as alive; an undecodable datagram, any other code, or a reply that fails either check is skipped and the probe keeps waiting, so the probe fails only when its deadline passes without a verified reply. Over RadSec the probe is also the RFC 6613 §2.6 / RFC 3539 §3.4 watchdog of the connection (§4.3): a reply that fails an authenticator check closes the connection, as does a silence of two watchdog intervals (see RFC 6613)
- ✅ **Up and Down from every verified reply** (§4.2, §4.5 MUST) *(unreleased)*: a home server that answers forwarded requests is not marked Down over UDP because it never answers Status-Server, which it need not support. Any verified reply, a late one too, counts as a sign of life:

  | State | What happens | New state |
  |-------|--------------|-----------|
  | Up | `failures_before_down` failed probes; UDP server that has answered a request but never a probe | Up, with one warning in the log |
  | Up | `failures_before_down` failed probes, any other server | Down |
  | Down or Dead | `successes_before_up` answered probes | Up |
  | Down | a verified reply to a request | Up, at the end of the next probe round |
  | Down | `failures_before_down` more failed probes; UDP server that has never answered a probe | Up, for a trial |

  Before, a server without Status-Server support was Down for good, and a Down server came back only by its probes. Tests `state_table_for_probe_answered_reply_seen_and_failures`, `a_reply_brings_a_down_server_back`, `a_silent_server_goes_down_and_comes_back_with_a_late_reply`, `a_forged_late_reply_is_no_sign_of_life`, `a_radsec_server_gets_no_trial_and_no_exception`; no interop evidence for a slow or silent server
- ✅ Request rate limiting (on UDP and RadSec *(v0.14.0)*) and the duplicate-request cache apply to Status-Server as to every other code. Status-Server shares the NAS's request budget instead of having its own, so after a burst of other traffic a watchdog can be dropped (UDP) or delayed by backpressure (RadSec); §4.2 allows a server to discard Status-Server when its accepted load is lower than the offered load (MAY). See Rate Limiting under RFC 2865. An identical copy within the cache TTL is dropped: clients do not retransmit Status-Server (§4.1) and get at most one reply (§3); the reply replay covers Access-Request (RFC 5080 §2.2.2) and *(v0.14.0)* Accounting-Request only
- ✅ Interop (scenario 14): radclient Status-Server to usg-home on 1812 → Access-Accept, on 1813 → Accounting-Response, to the proxy on 1812 → Access-Accept, each reply carrying a Message-Authenticator; wrong secret → no reply. `run.sh` also checks from the logs that the proxy's own probes against its home servers succeed with health checks enabled: FreeRADIUS over UDP, usg-home, and *(v0.14.0)* FreeRADIUS over RadSec (inside the TLS connection)

### ⚠️ Partial

**Gaps**:

- ⚠️ **No administrative switch.** §4.2 says servers SHOULD let an administrator globally enable or disable the acceptance of Status-Server, and SHOULD let them do so for each client. Acceptance is always on — the default the RFC recommends — and cannot be turned off; use a firewall if a deployment must not answer probes
- ⚠️ Response always indicates healthy; it is not tied to backend (LDAP/PostgreSQL) health. Kubernetes probes use the HTTP `/health/*` endpoints instead
- ⚠️ Probes are on by default when `health_check.enabled` is `true`. §4.1 has clients send Status-Server only if an administrator has said that the server supports it (SHOULD). Turn them off for one UDP home server with `status_server: false` *(unreleased)*; it then gets no probe and stays Up. Test `a_server_with_status_server_false_gets_no_probe_and_stays_up`
- ⚠️ A RadSec home server that answers logins but never a Status-Server can go Down in a quiet period, and gets no trial. RFC 6613 §2.6 requires the watchdog there
- ⚠️ With `health_check.failures_before_down` 1, a home server that answers each probe only after `timeout` changes between Up and Down with every round. With 2 the same happens if its replies take more than about 40 s with the default timers. The default of 3 is not affected. Use at least 2, or a larger `timeout`. Test `with_a_threshold_of_1_a_late_server_is_down_every_other_round` ([health.rs](../../../crates/radius-server/src/proxy/health.rs))
- ⚠️ Status-Server is still answered while the accounting store is failing *(v0.14.0; deliberate)*: §4.2 allows a server that cannot process requests to stop answering it (MAY), but authentication still works then, so the server keeps answering and only withholds the Accounting-Responses it cannot record (interop 28c). Over RadSec a failed store closes the connection anyway (see RFC 6613)

**Priority**: LOW

---

## RFC 5176 - Dynamic Authorization Extensions (CoA / Disconnect)

### ✅ Implemented (v0.10.0)

**Status**: ✅ Server-originated CoA/Disconnect over RadSec only. Tested against this codebase and known-answer vectors, **not against a NAS of another vendor**
**Trigger**: Management API `POST /api/v1/coa` (action `disconnect` | `coa`), gated by the `mgmt` mTLS + ABAC layer (`radius:SendCoA`); see [CoA and Disconnect](../security/mgmt-api-auth.md#coa-and-disconnect)

**Features**:

- ✅ Packet codes Disconnect-Request/ACK/NAK (40-42) and CoA-Request/ACK/NAK (43-45)
- ✅ Request Authenticator computed per RFC 5176 §2.3 (as for an Accounting-Request, RFC 2866 §3). Known-answer vectors from [coa_disconnect_vectors.py](../../../tests/vectors/coa_disconnect_vectors.py) *(unreleased)*
- ✅ `Error-Cause` (Type 101) values of a NAK are returned to the API caller with their names, and logged *(unreleased; before, only the first value was returned and none was logged)*
- ✅ Requests written server→NAS over the NAS's established RadSec connection; ACK/NAK correlated by Identifier
- ✅ **Reply checks** *(unreleased, except the first)*, in `accept_coa_reply` ([radsec.rs](../../../crates/radius-server/src/radsec.rs)): the Response Authenticator; the Message-Authenticator if there is one (§3.4 MUST); the kind of reply, so that a CoA-ACK cannot answer a Disconnect-Request (§2.1, §2.2); and each Event-Timestamp, which must be within 300 s (§6.3 MUST, the window is fixed). A wrong authenticator closes the connection. A reply of the wrong kind or with an old Event-Timestamp is discarded and the request stays open. Tests `coa_reply_message_authenticator_is_checked`, `coa_reply_must_answer_the_request_that_was_sent`, `coa_reply_event_timestamp_is_checked`, `discarded_coa_replies_leave_the_request_pending`, `coa_reply_faults_that_close_the_connection`
- ✅ **Session and NAS identification** (§3 SHOULD) *(unreleased)*: User-Name, NAS-IP-Address, NAS-IPv6-Address and NAS-Identifier can be sent beside Acct-Session-Id, Calling-Station-Id and NAS-Port-Id. At least one session identifier is required, because a request with only NAS attributes could end every session of the NAS (§3). Test `requests_carry_every_identifier`
- ✅ **Values that cannot be sent are refused** (§3.6) *(unreleased)*: unknown JSON keys, an identifier that is empty or longer than 253 octets, changes for a Disconnect, a `coa` without a change, and a second value of eleven attribute types that §3.6 allows only once. The API answers 400 and sends nothing. Tests `coa_refuses_bodies_it_cannot_carry_out`, `authorize_only_needs_a_state_and_nothing_else`
- ✅ **No retransmission**: over TCP the request is not sent again (RFC 6613 §2.6.1). A reply that comes after the 5 s that the caller waits is logged, with the request that it belongs to (`late_coa_answer_is_logged`)
- ✅ **Record of each request** *(unreleased)*: the log says who asked for what before the request is sent, and later what the NAS answered (`coa_is_logged_with_its_caller_before_it_is_answered`, `coa_reports_and_logs_the_outcome`)
- ✅ `NasRegistry` maps the NAS identity to its live connection: the client-certificate Subject CN, or the peer IP (`peer:<ip>`) when the certificate carries no CN
- ✅ `Termination-Action` reply attribute for silent in-place re-auth on Session-Timeout
- ✅ A change with an empty text or a tunnel integer above 16777215 is refused with 400 *(v0.14.0; before, it was sent empty or truncated)* (test `coa_refuses_changes_that_cannot_be_encoded`)

### ❌ Not Implemented

- ❌ **CoA/Disconnect over UDP** (RFC 5176 default port 3799). Only the RadSec path exists; a NAS that is not connected via RadSec cannot be reached.
- ❌ Inbound CoA/Disconnect handling (the server only originates requests; it is not a Dynamic Authorization Server for upstream systems). A CoA-Request / Disconnect-Request that a home server sends down the proxy's outbound RadSec link is answered with CoA-NAK / Disconnect-NAK, `Error-Cause` 406 (§3.5, RFC 6614 §2.5), not relayed to the NAS *(v0.14.0)*. A CoA-Request / Disconnect-Request arriving at an inbound listener (a UDP socket or the RadSec listener) is silently discarded with no NAK
- ❌ **No Event-Timestamp in requests** (§6.3 SHOULD). TLS already protects the connection against replay. A NAS that requires the attribute discards the request silently, and the API answers 504. Known limitation

### ⚠️ Partial

- ⚠️ A NAS whose clock differs by more than 300 s and that sends Event-Timestamp: its replies are discarded and the API answers 504, although the NAS has carried out the request. The log has a warning
- ⚠️ `Tunnel-Private-Group-Id` and the other tunnel changes are always sent with Tag 1. A NAS that expects no Tag may not apply them. Known limitation
- ⚠️ CoA requests can use Identifier 0, which RFC 6613 §2.6.5 reserves for Status-Server on the connections of a client. This server sends no Status-Server to a NAS, so nothing collides. Known limitation
- ⚠️ Each process knows only the NASes that are connected to it. With more than one replica the request must reach the one that has the connection, else the API answers 404
- ⚠️ **Two connections with the same NAS name share one registry entry**, and the last to connect wins: two devices with one certificate CN, or one NAS that opens a second connection (RFC 6613 §2.6.5). When the later one closes, the entry is gone and the API answers 404 although the first is still connected. Give each NAS its own CN. Known limitation, `// TODO(gap)` at `NasRegistry::register` ([coa.rs](../../../crates/radius-server/src/coa.rs))
- ⚠️ The library function `coa_request` does not check every rule of the table in §3.6: some attributes that may appear once are not limited, Originating-Line-Info and Error-Cause are not refused, and Framed-Interface-Id is not checked against Framed-IPv6-Prefix. The HTTP API is not affected, because it accepts only its own list of changes
- ⚠️ The API has no field for Chargeable-User-Identity, NAS-Port, Framed-IP-Address, Called-Station-Id or Acct-Multi-Session-Id

**Files**:

- [crates/radius-proto/src/dynauth.rs](../../../crates/radius-proto/src/dynauth.rs) - `ErrorCause` (Error-Cause values)
- [crates/radius-proto/src/packet/code.rs](../../../crates/radius-proto/src/packet/code.rs) - Codes 40–45
- [crates/radius-server/src/coa.rs](../../../crates/radius-server/src/coa.rs) - `NasRegistry` and request correlation
- [crates/radius-server/src/radsec.rs](../../../crates/radius-server/src/radsec.rs) - Bidirectional connection loop

---

## RFC 6614 - RADIUS over TLS (RadSec)

### ✅ Implemented (v0.10.0 inbound; outbound v0.14.0)

**Status**: ✅ Default transport for configuration files (`transport = "radsec"`); plain UDP is the explicit `transport = "udp-insecure"` fallback and logs a startup warning. ✅ The proxy reaches a home server over RadSec when that home server is configured with `transport = "radsec"` (v0.14.0)
**Build**: Requires the `tls` cargo feature (default features; the container image builds it since v0.10.1). A `transport = "radsec"` home server is a configuration error in a binary built without it (fail closed)

**Features (inbound listener, NAS → server)**:

- ✅ TLS 1.3 listener on 2083/tcp (default `::`, dual-stack) with ML-KEM-1024-only key exchange (FIPS 203) via `usg-fips-tls`; negotiated parameters re-checked after the handshake, fail closed
- ✅ Mutual TLS: NAS client certificate verified against `radsec.client_ca_path`; the client-cert Subject CN (or, without a CN, the peer IP) is the NAS identity for the CoA registry
- ✅ **No TLS session resumption** *(unreleased)* (§2.3 item 3, RFC 5280 §6): the listener keeps no sessions and sends no ticket, so the certificate of the NAS, its validity and its revocation status are checked on every connection. Before, a NAS whose certificate had been revoked or had expired could still connect with a ticket. Open connections are not cut when a certificate is revoked (§2.3 MAY). Tests `radsec_reconnect_verifies_the_nas_certificate_again`, `radsec_reconnect_is_refused_once_the_nas_certificate_is_revoked`; no interop evidence
- ✅ Connection and request limits *(v0.14.0)*: a global connection cap (`radsec_max_connections`, default 4096) and a per-peer-IP cap (`max_concurrent_connections`, default 100), both taken at TCP accept before any TLS byte; a handshake timeout (`radsec_handshake_timeout_secs`, default 30 s); an idle timeout (`radsec_idle_timeout_secs`, default 300 s), held while a server-originated CoA/Disconnect awaits its reply; a 30 s bound on every write to the peer; and a per-peer-IP and global request rate limit on every request frame, Status-Server included, with CoA/Disconnect-ACK/NAK exempt. An over-limit frame waits for a token (TCP backpressure, at most 5 s per frame); if it still cannot be admitted, the frame is discarded and the connection closed (RFC 6613 §2.6.4, §2.6.1). Details, residual risks and metrics under Rate Limiting (RFC 2865)
- ✅ RADIUS packets sent as-is on the stream and delimited by their own `Length` field (RFC 6614 §3.4 item 1); protocol faults close the connection (RFC 6613 §2.6.4, see below)
- ✅ Fixed shared secret `"radsec"` for Authenticator / Message-Authenticator math (RFC 6614 §2.3 item 4)
- ✅ Authentication, accounting, and Status-Server on the single connection (§2.5); a Status-Server inside the tunnel must carry a Message-Authenticator under `"radsec"` and is answered with Access-Accept (RFC 5997 §4.1, §4.2)
- ✅ Bidirectional connection used for server-originated CoA/Disconnect (RFC 5176)

**Features (outbound link, proxy → home server; v0.14.0)**:

- ✅ Per home server `transport: "udp"` (default) or `"radsec"` in `proxy.pools[].servers[]`, with a `tls` block (`ca_path`, `cert_path`, `key_path`, `server_name`, optional `revocation`). No `secret` is accepted for a RadSec home server: the hop secret is the fixed `"radsec"` (§2.3 item 4), so every re-keying step the proxy already performs (User-Password and Message-Authenticator on the request leg; Response Authenticator, MS-MPPE-Send/Recv-Key, MS-CHAP-MPPE-Keys *(unreleased)*, Tunnel-Password and Message-Authenticator on the response leg) is keyed by `"radsec"` on that hop ([crates/radius-server/src/proxy/home_server.rs](../../../crates/radius-server/src/proxy/home_server.rs))
- ✅ **One persistent TLS connection per RadSec home server** (§2.5; "as per RFC 6613", §2.3 item 1) owned by a link task, built with the same `usg-fips-tls` provider as the listener: TLS 1.3 only, ML-KEM-1024-only key exchange, `TLS_AES_256_GCM_SHA384`, session resumption disabled so every reconnect is a full handshake with full certificate verification, no ALPN; `enforce_fips_parameters` re-checks the negotiated version, suite and group before a RADIUS byte is written. Failure to connect leads to continuous retries with exponentially growing, jittered intervals (§2.3 item 1: 500 ms doubling to a 30 s cap, ±25 %) ([crates/radius-server/src/proxy/radsec_client.rs](../../../crates/radius-server/src/proxy/radsec_client.rs))
- ✅ **Mutual authentication** (§2.3 item 2) with X.509 certificates: the proxy presents `tls.cert_path`/`tls.key_path`; the home server's chain is validated per RFC 5280 against `tls.ca_path` and must be valid for `tls.server_name` (DNS name or IP literal, also sent as SNI) (§2.3 item 3). The TLS connection authenticates the home server, so a proxied response is attributed to the home server by the connection it arrived on, never by source address, and a UDP datagram can never satisfy a RadSec entry
- ✅ **Fail closed, no UDP fallback**: a TLS verification or parameter failure keeps the link down; while it is down a forwarded request stays in the proxy cache and the retry manager resends it on a new connection or, after `retry.max_retries`, answers the NAS with the signed Access-Reject it already understands (see the timeout limits under RADIUS Proxy in Production Readiness). This is about the link. A login can move to another home server of the pool *(v0.15.0)*, and that can be a UDP server: see ⚠️ Partial below
- ✅ Home-server certificate **revocation checking** through the same `revocation` block as `eap.tls.revocation` / `radsec.revocation` (static CRLs, CRL Distribution Points, OCSP, fail-closed default): a `ServerCertVerifier` adapter runs WebPKI chain/validity/name validation first, then `RevocationCheckingVerifier::check_chain` — CRL/OCSP signatures verified, every certificate but the anchor checked ([crates/radius-server/src/server_verifier.rs](../../../crates/radius-server/src/server_verifier.rs))
- ✅ Packets delimited by `Length` on the stream (§3.4 item 1) with the shared `take_frame`; **the connection is closed** on a `Length` outside 20..=4096, on a correctly framed packet that does not decode, on a proxied response whose Response Authenticator or Message-Authenticator fails or that lacks the latter beside EAP-Message *(v0.14.0)*, and on a Status-Server reply whose Response Authenticator or Message-Authenticator fails (RFC 6613 §2.6.4); it is then re-established with backoff. A response that matches no outstanding request is discarded and the connection kept (§2.6.4 permits either)
- ✅ RFC 5997 Status-Server probes travel over the same connection as the **RFC 3539 §3.4 application-layer watchdog** RFC 6613 §2.6 mandates (see RFC 6613 below); the probe has the reserved Identifier 0
- ✅ CoA-Request / Disconnect-Request arriving on the outbound link from the home server are answered with CoA-NAK / Disconnect-NAK carrying `Error-Cause` 406 (Unsupported Extension), signed under `"radsec"` (§2.5, RFC 5176 §3.5); dynamic authorization is not relayed to the NAS
- ✅ Interop (scenario 17, `tests/interop/run.sh`): eapol_test EAP-TLS and radclient PAP → usg-radius proxy → FreeRADIUS 3.2.7 (OpenSSL 3.5, Debian trixie packages) over RadSec, with a different secret on the NAS hop. FreeRADIUS's own log is the independent witness: `RADIUS/TLS - Handshake state - SSL negotiation finished successfully`, `RADIUS/TLS - send TLS 1.3 Handshake, ServerHello`, the proxy's client certificate `CN=usg-proxy`, requests for the RadSec realm received on 2083 and never on UDP 1812; the proxy's log shows `RadSec link established` with `suite=Some(TLS13_AES_256_GCM_SHA384)` and `group=Some(MLKEM1024)`; eapol_test's `MPPE keys OK: 1  mismatch: 0` proves the response-leg re-keying from `"radsec"` to the NAS secret, and the PAP Access-Accept / wrong-password Access-Reject prove the request-leg re-keying to `"radsec"` (FreeRADIUS requires Message-Authenticator on that client)

### ⚠️ Partial

- ⚠️ **A pool with RadSec and UDP home servers can send a login to UDP.** §6 describes this as a bidding-down attack, if somebody blocks the TLS connection, and says to disable the weaker transport. The proxy allows such a pool: normal selection uses its UDP servers (existed before), and a login can move there when the RadSec server does not answer, after 5 to 6 s if the link is down *(v0.15.0; calculated)*. `failover_on_timeout` false does not prevent it. The server warns at startup about each such pool and at each move from RadSec to UDP *(v0.15.0; tests `a_pool_with_both_transports_is_a_warning`, `a_login_leaves_a_server_whose_link_is_down_at_the_first_timeout`)*. Use one transport for each pool; see [RadSec and UDP Home Servers in One Pool](../proxy/README.md#radsec-and-udp-home-servers-in-one-pool)
- ⚠️ **Proxy inactive under inbound `transport = "radsec"`** (pre-existing): `main.rs` runs the RadSec accept loop and never constructs the proxy components, so RadSec-in → RadSec-out proxying is not available; the proxy, and with it the outbound link, run only when the NAS hop is `transport = "udp-insecure"`. A `proxy` block under `transport = "radsec"` is accepted and **silently ignored** (no startup warning or validation error): requests for realms meant to be proxied are then handled locally
- ⚠️ Stapled OCSP responses (RFC 6066 §8) on the home server's certificate are **ignored**; revocation is decided solely by `tls.revocation`
- ⚠️ With `crl.fetch = true` or any OCSP mode the revocation fetch runs inside the TLS handshake on every reconnect. Only that link waits: the async worker is free for other work meanwhile *(v0.14.0; test `build_server_verifier_uses_the_gate`)*. The home server's `timeout` cannot interrupt a running fetch, so a handshake can take `timeout` plus the fetch timeout of every CRL and OCSP request its chain needs (5 s more for a request that it shares with another check of the same home server). Static CRLs never wait. `// TODO(gap)` in [crates/radius-server/src/server_verifier.rs](../../../crates/radius-server/src/server_verifier.rs)
- ⚠️ No TCP keepalive on the link: a half-dead peer is detected by the watchdog (two watchdog intervals without a verified reply, see RFC 6613) or by a frame write that does not complete within the home server's `timeout` (per-frame write deadline), which closes the connection and reconnects with backoff. With the default timers a new login on it moves to another home server before that, and without one, or in a conversation, most requests are rejected *(v0.15.0)*; see [Dead Home Servers and Lost Connections](../proxy/README.md#dead-home-servers-and-lost-connections). Availability only
- ⚠️ Accounting-Request is not proxied over either transport (pre-existing)
- ⚠️ The CoA registry names a NAS by its Subject CN alone. §2.4 has the issuer and the serial number identify a client. Two CAs in `radsec.client_ca_path` could issue the same CN
- ⚠️ A CoA-Request or Disconnect-Request that arrives at the listener is discarded; §2.5 asks for a CoA-NAK or Disconnect-NAK
- ⚠️ The outbound link does not send the names of its trusted CAs (§2.3 item 3 SHOULD, trusted CA indication), and checks a home server's name only against its subjectAltName

### ❌ Not Implemented

- ❌ **DTLS** (RFC 7360)
- ❌ TLS 1.1/1.2 and the mandatory-to-implement suite `TLS_RSA_WITH_3DES_EDE_CBC_SHA` of §2.2 (intentionally excluded by the FIPS/PQ posture, inbound and outbound alike); a peer that cannot negotiate TLS 1.3 + ML-KEM-1024 + AES-256-GCM-SHA384 does not connect
- ❌ Certificate hot-rotation (listener and outbound client certificates and CA bundles are loaded at startup; rotate via pod restart)
- ❌ Certificate pinning / fingerprint-based trust (§2.3 item 3 SHOULD) and TLS-PSK (§2.3 item 2 MAY), inbound and outbound; X.509 chains to a configured CA only

**Files**:

- [crates/radius-server/src/radsec.rs](../../../crates/radius-server/src/radsec.rs) - Listener and connection loop
- [crates/radius-server/src/radsec_frame.rs](../../../crates/radius-server/src/radsec_frame.rs) - `RADSEC_SECRET`, `take_frame` and the `Length` bounds, shared by the listener and the link
- [crates/radius-server/src/proxy/radsec_client.rs](../../../crates/radius-server/src/proxy/radsec_client.rs) - Outbound link task (connect, FIPS gate, framing, demux, reconnect, CoA/Disconnect NAK)
- [crates/radius-server/src/proxy/home_server.rs](../../../crates/radius-server/src/proxy/home_server.rs) - `HomeServerTransport`, `HomeServerTlsConfig` and validation
- [crates/radius-server/src/server_verifier.rs](../../../crates/radius-server/src/server_verifier.rs) - Home-server certificate verifier (WebPKI + revocation)
- [crates/radius-server/src/config.rs](../../../crates/radius-server/src/config.rs) - `Transport` and `RadSecConfig`

---

## RFC 6613 - RADIUS over TCP (as used by RadSec)

RFC 6613 is a normative reference of RFC 6614: RadSec connections are established and used "as per RFC 6613" (RFC 6614 §2.3 item 1) and receiver behaviour on bad frames is deferred to RFC 6613 §2.6.4 (RFC 6614 §3.4). usg-radius implements no plain RADIUS/TCP listener or client (RFC 6613 is Experimental and offers no security without TLS); the rules below apply to the RadSec connections.

### ✅ Implemented (outbound link; v0.14.0)

- ✅ **No retransmission over the same connection** (§2.6.1): the proxy cache records the link connection a request was written on; the retry manager resends a timed-out request only when the link is down or has moved to a new connection, and otherwise lets the deadline run to the signed Access-Reject after `retry.max_retries` ([crates/radius-server/src/proxy/retry.rs](../../../crates/radius-server/src/proxy/retry.rs)). Modulo a reconnect racing the send: the connection generation is read just before the frame is queued, so a reconnect completing in that window can yield one extra copy on the new connection. *(v0.15.0)* A new login can also move to another home server of the pool while the first connection is up. The last paragraph of §2.6.1 allows that. §2.6.6 allows an EAP retransmission over a different connection only when the previous one is marked DOWN; this is read as subject to the rule of §2.6.1 for another server of the pool, because §2.6.6 applies the rules of §2.6.1 to EAP. The move never goes to the address and port of the first server, also not over the other transport (§2.6.1 SHOULD NOT). At the second server the request is written once per connection too. Tests `a_login_leaves_a_live_link_and_its_late_reply_keeps_the_connection`, `a_login_moves_to_a_live_link_and_is_answered_there`, `a_login_is_written_once_on_the_second_servers_link`, `a_failover_never_goes_to_the_same_address`; interop scenario 43c (from UDP to RadSec; no interop scenario moves a login away from a RadSec server)
- ✅ **Connection closed on protocol violations** (§2.6.4): bad `Length`, undecodable packet, failed Response Authenticator or Message-Authenticator on a proxied response (the latter also when missing beside EAP-Message, *(v0.14.0)*), failed Response Authenticator or Message-Authenticator on a watchdog reply; re-established with backoff. A response that matches no request (unknown Proxy-State, an Identifier other than the forwarded request's, unknown probe Identifier, a late reply to an earlier probe, a late reply to a login that has moved to another home server *(v0.15.0)*) is discarded and the connection kept
- ✅ **Application-layer watchdog** (§2.4, §2.6; RFC 3539 §3.4; RFC 5997 §4.3): Status-Server is the watchdog message on every RadSec link, so `health_check.enabled = false` with a RadSec home server is a configuration error; the connection is closed when its watchdog timer has expired twice after the first unanswered probe, and the link reconnects. Any verified reply on the connection starts the count again, also the reply to a login or a late one *(unreleased; before, only an answered probe counted, so a home server that worked but did not answer Status-Server lost its connection)* (RFC 3539 §3.4.1 [1], [4]). The timer has a jitter of ±2 s, and `health_check.interval` must be at least 6 s with a RadSec home server *(unreleased)* (§3.4.1: Twinit MUST NOT be below 6 s). With the default timers the connection closes 56 to 64 s after the first unanswered probe. A home server that answers no probe delays the next round by up to `health_check.timeout`. Tests `a_silent_connection_is_closed_after_two_intervals`, `proxied_replies_keep_a_connection_open_that_never_answers_a_probe`, `a_server_that_answers_each_probe_late_stays_up_with_its_connection`, `rounds_over_radsec_have_jitter_and_others_do_not`, `a_radsec_home_server_needs_an_interval_of_at_least_6`; no interop evidence for a silent home server ([health.rs](../../../crates/radius-server/src/proxy/health.rs))
- ✅ **Identifier management** (§2.6, §2.6.5; RFC 2865 §2.3 step 2, §3): each forwarded request gets an Identifier of the proxy's own from the connection's 1 to 255, held until the request is answered, given up or moved to another home server *(the last v0.15.0)*, and the NAS's Identifier is put back in the reply before its Message-Authenticator and Response Authenticator are computed. Identifier 0 is reserved for Status-Server (§2.6.5 SHOULD), so a full connection can still be probed; it is reused once a probe is answered or has timed out (RFC 5997 §4.1), and a late reply to an earlier probe is recognised by its Request Authenticator and skipped (test `a_late_reply_to_an_earlier_probe_does_not_close_the_connection`). A resend on a new connection keeps the Identifier (§2.6.1 MAY change it). An Identifier whose request got no reply counts as in flight for 60 s after it was given up or moved, or until a late reply or a new connection, and with none free the request is not forwarded. The same allocator serves the UDP hop, with 256 values per home server address. [identifiers.rs](../../../crates/radius-server/src/proxy/identifiers.rs); tests `two_nases_with_the_same_identifier_do_not_collide`, `two_nases_with_the_same_identifier_share_one_radsec_link`, `pools_with_the_same_udp_server_share_its_identifiers`, `forwarding_fails_closed_when_every_identifier_is_in_use`, `a_radsec_link_takes_255_requests_and_never_identifier_0`, `a_reply_under_another_identifier_is_dropped_and_the_entry_kept`, `a_retry_resends_the_same_bytes_and_keeps_the_identifier`, `probes_use_identifier_0_even_when_every_other_one_is_in_flight`; interop scenarios 32 and 33

### ✅ Implemented (inbound listener; v0.14.0)

- ✅ **Configurable connection limits** (§2.6.7): `radsec_max_connections` across all peers and `max_concurrent_connections` per peer IP, both taken at TCP accept before the TLS handshake; a refused connection is closed with nothing sent. `radsec_handshake_timeout_secs` bounds the time from accept to a completed handshake ([crates/radius-server/src/radsec.rs](../../../crates/radius-server/src/radsec.rs))
- ✅ **Configurable idle timeout** (§2.6.7): `radsec_idle_timeout_secs` (default 300 s, ten times RFC 3539's Twinit, so a NAS running the §2.6 watchdog is never idle-closed). Only a complete inbound frame resets it. The close is held while a server-originated CoA/Disconnect awaits its ACK/NAK, until that request's caller timeout plus 1 s (RFC 5176 §2.3)
- ✅ **Over-limit requests are never silently discarded on an open connection** (§2.6.1, §2.6.4): the frame waits for a rate-limit token while the connection is not read (TCP backpressure, at most 5 s per frame, `RADSEC_BACKPRESSURE_MAX_WAIT`); if it cannot be admitted, it is discarded and the connection closed, after which the NAS may resend on a new connection
- ✅ **Write bound**: every write to the peer must complete within 30 s (`RADSEC_WRITE_TIMEOUT`, not configurable); a stalled write closes the connection (`radius_radsec_connections_closed_total{reason="write_timeout"}`)
- ✅ **An Accounting-Request that could not be recorded closes the connection** *(v0.14.0)* (§2.6.1, §2.6.4): the server sends no Accounting-Response (RFC 2866 §2) and closes the connection without writing a frame, so the NAS, which must not retransmit on the same connection or on another one while the first is in the OKAY state, can resend on a new connection, where the request is processed again. Counted in `radius_radsec_connections_closed_total{reason="accounting_not_stored"}`. Test `radsec_unstored_accounting_closes_connection_and_resend_is_processed` (connection OKAY via Status-Server, then the failed store closes it with no reply, then the resend on a new connection is answered with a valid Response Authenticator)
- ✅ **Connection closed on protocol faults** *(unreleased)* (§2.6.4 MUST): a `Length` outside 20..=4096, an attribute with a bad length, a wrong, short or repeated Message-Authenticator in an Access-Request, a Status-Server or a CoA/Disconnect reply, a wrong Request Authenticator of an Accounting-Request and a wrong Response Authenticator of a CoA/Disconnect reply. Before, only the first did. The peer gets a TLS `close_notify` (at every close, for at most 1 s, RFC 8446 §6.1). Counted in `radius_radsec_connections_closed_total{reason="protocol_fault"}`; the log has at most one line per NAS in 10 s, for up to 1024 names, and further names share one line. Tests `only_protocol_faults_close_the_connection`, `protocol_faults_close_the_connection`, `other_discards_keep_the_connection`, `every_close_sends_close_notify`, `closes_are_logged_once_per_nas_and_counted_each_time`; no interop evidence
- ✅ **Cached replies are discarded with their connection** *(v0.14.0)* (§2.6.1 "any cached RADIUS response packets ... associated with that connection MUST be discarded"): when a connection that carried a request closes, the request-cache entries of that peer address are purged, so a resend of an answered request on a new connection is processed and recorded again (at-least-once). Tests `purge_source_removes_only_that_address`, part (c) of the test above

### ⚠️ Partial

- ⚠️ A home server that still works on a request more than 60 s after the proxy gave it up can see its Identifier reused, and then has more than the §2.6.5 maximum in flight. With the default timers this is 75 to 78 s after the request, or 70 to 72 s if the login moved at the second timeout *(v0.15.0; calculated)*. Its late reply carries the old Proxy-State and is dropped, so no NAS gets a wrong answer
- ⚠️ A home server that silently drops many requests can use up a connection's 255 Identifiers for up to 60 s; requests are then not forwarded to it. Only one connection per home server is opened (§2.6.5 allows more). Availability only
- ⚠️ No TCP keepalive / `TCP_USER_TIMEOUT`. A write to a peer that stops reading (TCP window closed, socket alive) cannot be pre-empted by the watchdog reset, but every frame write has a deadline (the home server's `timeout`); on expiry the connection is closed and re-established with backoff
- ⚠️ Some discards at the inbound listener leave the connection open, short of the §2.6.4 SHOULD to treat "silently discard" as "silently discard and close the connection": a missing Message-Authenticator, an EAP-Response that is discarded, a CoA/Disconnect reply with an old Event-Timestamp, and an Accounting-Request refused at validation (one whose store failed, or that the store refuses, closes the connection, see RFC 2866). A code that is unknown or not served keeps it open too, which §2.6.4 allows (MAY)
- ⚠️ Departures of the outbound watchdog from RFC 3539 §3.4.1: probes are sent in every interval, also when there is other traffic and while one is unanswered ([2]); a reopened connection is used at once and not after three answered probes ([5], `// TODO(gap)` at `close_silent_connection`); and only frames that verify count as received. Known limitations
- ⚠️ A reply to a probe that comes more than eight probes late counts as a protocol fault and closes the connection
- ⚠️ Inbound listener: no TCP keepalive on accepted sockets (§2.6 RECOMMENDED; the idle timeout reclaims dead connections instead), no rate limit on new connections and no connection-lifetime limit (§2.6.7 SHOULD). A peer that sends faults can reconnect as often as it likes; watch `reason="protocol_fault"`
- ⚠️ Inbound listener: `radsec_idle_timeout_secs` accepts values below the RFC 3539 watchdog interval; the 5 s backpressure bound is per frame, not cumulative, so a large buffered burst can be answered after the NAS's own response timeout
- ⚠️ Inbound listener: the requests of one connection run one after another (pre-existing). A request that waits, for example for a slow OCSP responder or CRL server, delays every later frame of the same connection: other users' requests, CoA/Disconnect and the NAS's Status-Server watchdog (§2.4, §2.6). A NAS whose watchdog gets no answer can take the connection for dead and close it. The server does not notice a close until the running request ends, so it goes on processing it (§2.6.1 SHOULD stop). Other connections are not affected. `// TODO(gap)` at `dispatch_inbound` in [crates/radius-server/src/radsec.rs](../../../crates/radius-server/src/radsec.rs)

**Priority**: LOW (availability; no authentication impact)

---

## Security Features

### ✅ Implemented

#### 1. Rate Limiting ✅ COMPLETE (v0.3.0; enforced on both transports *(v0.14.0)*)

**Status**: Request rate limits, the UDP in-flight cap and RadSec connection caps and timeouts are enforced; see Rate Limiting under RFC 2865 for the details and residual risks

**Features**:

- ✅ Per-source (per source IP) and global request rate limiting (token bucket algorithm) on UDP and RadSec
- ✅ Configurable RPS and burst capacity
- ✅ Bounded source tracking (`rate_limit_max_tracked_sources`, default 65 536): refilled buckets swept, a new source denied when the map is full (fail closed); on UDP, unauthorized sources are discarded before any limiter state is created
- ✅ `max_concurrent_connections` (default 100) enforced: in-flight requests per source IP on UDP, open connections per peer IP on RadSec
- ✅ RadSec: global connection cap (`radsec_max_connections`), handshake, idle and write timeouts, TCP backpressure then discard-and-close for over-limit frames
- ✅ Drops counted exactly in Prometheus; `warn!` lines and audit records sampled per event type
- ⚠️ Bandwidth throttling deprecated: `max_bandwidth_bps` is accepted, ignored and warned about at load
- ✅ Thread-safe concurrent tracking

**Protection Against**:

- ✅ Brute force attacks
- ✅ Request flooding (both transports)
- ✅ Resource exhaustion through limiter state (bounded map), in-flight work (UDP), connections (RadSec) and the log/audit sink (sampling)
- ⚠️ UDP source spoofing of an authorized NAS address can exhaust that NAS's budget or the global budget (fails closed); unauthenticated peers can hold global RadSec connection slots until the handshake timeout. See the residual risks under Rate Limiting (RFC 2865)

---

#### 2. Request Deduplication ✅ COMPLETE (v0.3.0)

**Status**: Production-ready
**Implementation**: Comprehensive replay attack prevention

See Request Deduplication section under RFC 2865 for details.

---

#### 3. Audit Logging ✅ COMPLETE (v0.3.0)

**Status**: Production-ready for the events listed

**Features**:

- ✅ Structured logging (tracing framework)
- ✅ Audit trail with JSON output
- ✅ Failed authentication tracking
- ✅ Configurable log levels
- ✅ Event types: authentication attempt / success / failure, rate limit exceeded, unauthorized client (including management-API ABAC denials), connection limit exceeded *(v0.14.0)*, missing Message-Authenticator *(v0.15.0)*, duplicate request
- ⚠️ `rate_limit_exceeded`, `unauthorized_client`, `connection_limit_exceeded` and `missing_message_authenticator` *(v0.15.0)* records for dropped requests and refused connections are sampled *(v0.14.0)*: at most one per event type per 10 s, carrying the number suppressed since the previous record. The Prometheus counters stay exact, but a source whose events fall inside another source's window is not named in the audit log
- ⚠️ Not audited: accounting events, configuration and policy changes (a SIGHUP access-policy reload or `PUT /api/v1/policy` is logged through `tracing` only), and server start/stop (the `ServerStart` / `ServerStop` event types exist but are never emitted)

**Configuration**:

```json
{
  "log_level": "info",
  "audit_log_path": "/var/log/radius/audit.log"
}
```

Set `"audit_log_path": "stdout"` (or `"-"`) to emit JSON Lines on stdout for the Kubernetes log pipeline instead of a file.

---

#### 4. Authentication Backends ⚠️ PARTIAL

**Status**: The binary builds exactly one credential backend, chosen by `auth_backend`: the in-memory `users` list (the default), LDAP or PostgreSQL *(LDAP and PostgreSQL in the binary: v0.14.0)*. LDAP and PostgreSQL authenticate PAP only

**Implemented**:

- ✅ In-memory `users` list (`SimpleAuthHandler`), selected when `auth_backend` is omitted or `"users"`, wrapped by `EapAuthHandler` when an `eap` block is configured
- ✅ LDAP/Active Directory (`auth_backend = "ldap"`, `LdapAuthHandler`) *(v0.14.0 in the binary)*: PAP; see "LDAP bind path", "LDAP transport and credential handling" and "LDAP limitations" below
- ✅ PostgreSQL (`auth_backend = "postgres"`, `PostgresAuthHandler`) *(v0.14.0 in the binary)*: PAP against PBKDF2-HMAC-SHA-512 verifiers, with authorization attributes from `attributes_query`. Connections use TLS 1.3 / ML-KEM-1024 through the in-process TLS bridge; see "PostgreSQL stored passwords" and "PostgreSQL transport and credential handling" below
- ✅ EAP-TLS certificate-based authentication

**Backend selection** *(v0.14.0)* (`validate_auth_backend` in [config.rs](../../../crates/radius-server/src/config.rs), `build_auth_handler` in [backends.rs](../../../crates/radius-server/src/backends.rs)):

- ✅ Exactly one backend authenticates. There is no chaining and no fallback: a backend error (directory or database unreachable, query error, refused verifier) is an Access-Reject and never falls through to `users` or another backend. Interop 28a/28b: with the directory or the database stopped, a correct password gets Access-Reject, not an Accept and not silence
- ✅ Refused at load (`--validate` and startup), each message naming the key to change and never a value:
  - `auth_backend` set to `ldap` or `postgres` without that block;
  - an `ldap` or `postgres` block that is not selected, including a `postgres` block with the default `users`, so a file that carried an ignored block before this change now fails to load instead of silently changing which store authenticates;
  - a non-empty `users` list with `ldap` or `postgres`;
  - `eap.enable_teap` with `ldap` or `postgres`: Basic-Password-Auth (RFC 9930 §3.6.3) is checked against a stored cleartext password, which a bind-only directory or a table of PBKDF2 verifiers cannot supply. A verify-based Basic-Password-Auth is on the [ROADMAP](../development/ROADMAP.md);
  - any `eap` block with `ldap`: with an `eap` block the server answers every Access-Request with an EAP conversation and never consults LDAP, and EAP-TLS does not query the directory, so LDAP authorization would be silently absent. "LDAP authorization for EAP-TLS identities" on the ROADMAP would lift this refusal;
  - any `eap` block with `postgres` (user decision, 2026-12-21): EAP-TLS access is decided by the client certificate, so a user disabled or deleted in PostgreSQL would still be accepted. "Check EAP-TLS certificate identities against the PostgreSQL users table" on the ROADMAP would lift this refusal;
  - `postgres.password_hash` other than `"pbkdf2"` (see "PostgreSQL stored passwords")
- ✅ Connect or fail: at startup LDAP runs the TLS handshake and the service-account Bind (`LdapAuthHandler::check_connection`) and PostgreSQL opens one TLS-bridged connection. On any error the server logs `Authentication backend could not be started: …` (no password) and exits 1. Interop 27a/27b: a directory or database server without ML-KEM-1024 stops the start
- ✅ CHAP with LDAP or PostgreSQL gets Access-Reject: neither backend can supply the cleartext password RFC 2865 §5.3 needs (interop 25e, 26d)
- ✅ The startup log and `--validate` name the backend and its endpoint (URL count and base DN, or host, port and database), never a password
- ✅ Tests: `auth_backend_*`, `teap_with_ldap_or_postgres_is_refused`, `eap_with_ldap_is_refused`, `eap_tls_with_postgres_is_refused`, `qa_both_backend_blocks_are_refused_for_every_selection`, `qa_postgres_block_with_default_backend_is_refused` and `backend_errors_never_echo_secrets` (`config.rs`); `backends.rs`; `tests/backend_selection_tests.rs` (end to end over UDP); interop scenarios 25–28 against OpenLDAP 2.6 / OpenSSL 3.5 and PostgreSQL 18 (see [INTEROP_TESTING.md](../development/INTEROP_TESTING.md))
- ⚠️ EAP-TLS and EAP-TEAP therefore work only with `auth_backend = "users"`; certificate-based access cannot be combined with a directory or database user store
- ⚠️ Backend reachability is checked at startup only: readiness is not tied to it, so a backend lost at run time gives Access-Reject while the pod stays Ready

**Authorization attributes** *(v0.14.0)* ([backend_attributes.rs](../../../crates/radius-server/src/backend_attributes.rs)):

- ✅ Attributes from PostgreSQL `attributes_query` rows and from LDAP `group_attribute_mapping` are encoded by data type from one allow-list (`BACKEND_REPLY_ATTRIBUTES`): integer 6, 7, 10, 12, 13, 27, 28, 29, 85 (strict decimal into 4 octets); IPv4 address 8, 9; text 11, 18, 22, 25, 88; RFC 2868 tagged integer 64, 65 (tag 0x01 plus 3 octets) and tagged text 81 (tag 0x01). The server always adds the tag; the stored value must not carry one
- ✅ Integer ranges where RFC 2865 / RFC 2868 define them: Service-Type and Framed-Protocol ≥ 1, Framed-Routing and Framed-Compression 0–3, Framed-MTU 64–65535, Termination-Action 0–1, Tunnel-Type and Tunnel-Medium-Type 1–0xFFFFFF; Session-Timeout, Idle-Timeout and Acct-Interim-Interval take any 32-bit value
- ✅ Every other type is refused, among them User-Name, User-Password, CHAP-Password, the NAS-* types, State, Vendor-Specific (so a backend cannot supply an MS-MPPE key), Proxy-State, Tunnel-Password, EAP-Message and Message-Authenticator. Empty, non-decimal, out-of-range and over-long values (more than 253 octets, 252 for tagged text) are refused, and so are two different values of a single-valued type (an identical repeat collapses). A single-valued attribute that a policy also sets is replaced by the policy's value
- ✅ Fail closed: an LDAP mapping that cannot be encoded is refused at load. A bad PostgreSQL row, a failed `attributes_query`, an LDAP attribute-cache miss with mappings configured, or two LDAP groups that disagree on a single-valued attribute send **Access-Reject**, never an Access-Accept without the attributes. The EAP path of the same Reject (EAP-Failure and Message-Authenticator, no MS-MPPE keys; RFC 3579 §2.6.3, §3.2) remains in the code but is unreachable from a configuration file, since the binary refuses EAP with both backends. It is audited as one `auth_failure` ("access-reject sent: authorization attributes unavailable"), and a retransmission gets the cached Reject without a second lookup (RFC 5080 §2.2.2)
- ✅ Tests: known-answer encodings (`known_answer_encodings`, for example Session-Timeout 3600 → `1b 06 00 00 0e 10`, Tunnel-Type VLAN → `40 06 01 00 00 0d`, Tunnel-Private-Group-ID "100" → `51 06 01 31 30 30`), `enumerated_and_ranged_integers_are_bounded`, `excluded_types_are_refused`, `allow_list_excludes_server_owned_types`, `empty_values_are_refused` (`backend_attributes.rs`); `reject_when_attributes_unavailable` and `qa_attribute_failure_reject_is_signed_and_echoes_request` (`server.rs`); `try_accept_attributes_fails_closed` (`ldap_auth.rs`); `attribute_rows_are_encoded_by_data_type` (`postgres_auth.rs`). Interop 26g: FreeRADIUS's radclient decodes `Session-Timeout = 3600` and the VLAN triple with tag 1 on the PostgreSQL Accept; 26h: an off-list row gets Access-Reject, logged by type, never by value; 25a: the LDAP group mapping's Filter-Id reaches the NAS
- ⚠️ Text values may contain control characters, including NUL (only the length is checked); the LDAP mapping is shown on the wire for a text attribute only

**PostgreSQL stored passwords** *(v0.14.0)* (`check_pbkdf2_phc` in [postgres_auth.rs](../../../crates/radius-server/src/postgres_auth.rs)):

- ✅ Configuration files accept only `postgres.password_hash = "pbkdf2"`, and the key is required: bcrypt, argon2 and `plain` are refused at load. The stored verifier must be a PHC string `$pbkdf2-sha512$i=<iterations>,l=<octets>$<salt>$<key>` (PBKDF2-HMAC-SHA-512, NIST SP 800-132) with 210000 ≤ i ≤ 10000000, a decoded salt of at least 16 octets and a derived key of at least 32 octets. Anything else (another PHC id such as `pbkdf2-sha256`, a count outside the window, a short salt or key, a malformed string) is refused before any derivation and gives Access-Reject; the log names the rule, never the verifier
- ✅ PHC parameters *(v0.14.0)*: `i` and `l` may be omitted and then default to 600000 and 32 (the pbkdf2 0.12.2 defaults the previous implementation used); a version field or any other parameter name is refused, and `l` must equal the stored key length. Two malformed verifiers are refused before any derivation that the previous implementation accepted for evaluation: a repeated `i` or `l` (the last value used to win), and a missing `l` with a stored key other than 32 octets (it derived 32 octets and could never match). Both still give Access-Reject at the cost of one dummy derivation; only the log line changes, to "Password verification error". Always write `i` and `l` explicitly
- ✅ The key is derived and compared by `aws_lc_rs::pbkdf2::verify` *(v0.14.0)*: AWS-LC `PKCS5_PBKDF2_HMAC` with SHA-512 derives exactly the validated `l` octets into a buffer aws-lc-rs zeroizes after a completed derivation (not after an internal AWS-LC failure, upstream behaviour), and `CRYPTO_memcmp` compares it with the stored key in constant time; any aws-lc-rs error is a Reject. The PHC string is still parsed by `password-hash` 0.5.0 (reached through `argon2`), and the password copy handed to the blocking thread is `Zeroizing`
- ✅ Concurrent derivations are bounded by a semaphore sized to the CPU count; a request that waits more than 5 s for a slot gets Access-Reject, never an Accept
- ✅ Timing equalization: an unknown user, and a refused or unusable verifier, each cost one derivation against a fixed dummy verifier at 210000 iterations, the same as a wrong password for a user stored at 210000 iterations
- ✅ Tests: known-answer vectors `pbkdf2_sha512_known_answer_vectors` (an ASCII and a UTF-8 password), produced independently by [pbkdf2_sha512_phc_vectors.py](../../../tests/vectors/pbkdf2_sha512_phc_vectors.py) (Python `hashlib`) and cross-checked with OpenSSL; correct verifiers that only the policy can refuse (`qa_correct_but_weak_verifiers_are_refused`: i = 209999, `pbkdf2-sha256`, a 15-octet salt, a 31-octet key); `qa_pbkdf2_phc_parameter_boundaries`; `qa_refused_verifiers_cost_one_derivation`; `dummy_verifier_is_policy_conformant_and_matches_nothing`. On the aws-lc-rs path *(v0.14.0)*: `pbkdf2_sha512_published_vectors` (the RFC 6070 inputs with HMAC-SHA-512, as published in CPython `test_hashlib`, with flipped-key, swapped salt/password and c − 1 negatives), the `KAT_EMPTY_PHC` (empty password) and `DEFAULTS_PHC` (no parameters) vectors from the same producer, `qa_max_salt_vector_verifies_on_aws_lc` (48-octet salt, hashlib and OpenSSL), `qa_pbkdf2_phc_edge_semantics` (20 PHC edge cases pinned against the previous implementation before the swap), `qa_stricter_rows_refuse_and_stay_equalized`, `qa_aws_lc_unspecified_is_reject` and `qa_unknown_user_and_refused_cost_one_aws_lc_derivation`. Interop 26a: a verifier built by OpenSSL authenticates against PostgreSQL 18; 26i: a correct verifier at 209999 iterations gets Access-Reject
- ⚠️ Equalization is exact only for verifiers stored at 210000 iterations. A user stored at a higher count (for example 600000, which applies when `i` is absent) costs measurably more than an unknown user, so a party holding a NAS shared secret can tell existing accounts from missing ones by timing. Provision every verifier at exactly 210000 iterations
- ⚠️ PBKDF2-HMAC-SHA-512 runs in aws-lc-rs (AWS-LC), the library the TLS stack uses *(v0.14.0; before, RustCrypto `pbkdf2`)*. This repository builds aws-lc-rs without its `fips` feature (`aws-lc-sys`, not `aws-lc-fips-sys`), so neither PBKDF2 nor TLS runs in the FIPS 140-3 validated AWS-LC module: a CNSA 2.0 algorithm in a non-validated build. A `fips` build is on the [ROADMAP](../development/ROADMAP.md); in it, PBKDF2 over a password shorter than 14 octets is not an approved service (aws-lc-rs FIPS conditions)
- ⚠️ Not tested: the 5 s semaphore timeout (the handler cannot be built without a live database); that an unknown user reaches the equalizing derivation is shown by reading the code, not by a timing assertion
- ⚠️ The library's `PostgresConfig` still accepts bcrypt, argon2 and `plain` for embedders (its `pbkdf2` value takes `pbkdf2-sha512` verifiers only, under the same policy); only configuration files are restricted

**LDAP bind path** (v0.14.0):

- ✅ User-Name escaped per RFC 4515 §3 (`*` `(` `)` `\` NUL → `\2a` `\28` `\29` `\5c` `\00`, via `ldap3::ldap_escape`) before it is substituted into `search_filter`, so a User-Name cannot widen or restructure the filter (CWE-90)
- ✅ Empty User-Name or password rejected before any LDAP traffic, and `connect_for_auth` refuses an empty DN or password, so no unauthenticated or anonymous bind (RFC 4513 §5.1.2, §6.3.1) can count as success
- ✅ A search matching more than one entry is rejected (fail closed) instead of binding as the first entry
- ✅ The user DN is taken from the search result, never built from User-Name, so no RFC 4514 DN construction is involved
- ✅ Tests: unit tests only — an RFC 4515 §3 known-answer vector, injection negatives (wildcard, parenthesis/OR injection, backslash, NUL, re-expansion of `{username}`), every hostile name parsed back with ldap3's filter parser as a single equalityMatch on the raw value, empty-credential rejection without an LDAP connection, and the 0 / 1 / 2-entry search-result selection. Interop 25d *(v0.14.0)*: a User-Name `*` with a real user's password gets Access-Reject, and OpenLDAP's log shows the filter arrived as `(uid=\2A)`

**LDAP transport and credential handling** (v0.14.0):

- ✅ `ldaps://` (TLS from the first octet) and StartTLS on `ldap://` with `starttls = true` (RFC 4511 §4.14, RFC 4513 §3): the StartTLS ExtendedRequest is the first PDU on a fresh connection (RFC 4513 §3.1.1); a non-success response or a failed handshake closes the connection with no Bind and no cleartext fallback (RFC 4511 §4.14.2 leaves the session without TLS). `ldaps://` combined with `starttls` is rejected as ambiguous
- ✅ TLS goes through rustls with the `usg-fips-tls` aws-lc-rs provider, the same profile as RadSec: TLS 1.3 only, `TLS13_AES_256_GCM_SHA384` only, ML-KEM-1024 only, no client certificate, resumption disabled; ldap3 is built with `tls-rustls-aws-lc-rs`, and native-tls / OpenSSL are no longer linked
- ✅ Directory identity (RFC 4513 §3.1.3): the certificate chain is verified by webpki against the `ca_path` bundle only (no OS or public roots), and the URL host must match a subjectAltName (no common-name fallback). `ca_path` is required for any TLS URL, and an empty bundle fails construction. `verify_tls = false` is rejected; certificate verification cannot be turned off
- ✅ A simple Bind (service and user) over `ldap://` without StartTLS is refused at construction, before any connection, unless the operator sets `allow_cleartext_bind = true` (RFC 4513 §2, §5.1.3, §6.3.3); `bind()` refuses it again as a second guard, and with the opt-in a warning is logged at construction and on every cleartext Bind (URL and DN escaped, never the password); RFC 4513 §6.2 asks a client to warn, or be configurable to refuse, when the security level is not acceptable
- ✅ A server list that mixes TLS and cleartext endpoints is rejected even with `allow_cleartext_bind`, so an attacker who breaks the TLS connection cannot push failover onto a cleartext Bind
- ✅ Builds without the `tls` feature reject every `ldaps://` and StartTLS URL (fail closed)
- ✅ URL validation: only `ldaps` and `ldap` schemes; URLs with user information or no host are rejected; IPv6 literals are rejected for TLS URLs (not a valid TLS server name). A service `bind_dn` and `bind_password` must both be set and non-empty, or both absent (RFC 4513 §5.1.2). The library `Default` URL is now `ldaps://localhost:636`
- ✅ `bind_password` is a `BindPassword` (`Zeroizing<String>`, zeroized on drop) whose `Debug` prints `<redacted>`, so `LdapConfig` and the server `Config` never show it in debug output; validation errors name the field, never the value
- ✅ The per-user attribute cache is filled only after the user's Bind succeeds, bounded by `attribute_cache_max_entries` (default 10000; expired entries evicted first, then the oldest live entry) and `attribute_cache_ttl_secs` (default 60)
- ✅ User-Name, DNs, filters, group values and directory error text are escaped in log fields and in `LdapError` messages, so CR/LF cannot forge log lines. Log fields are also quoted and bounded to 512 bytes *(v0.14.0)* (see Log Output under Security Considerations); `LdapError` messages themselves use `str::escape_debug` with no length bound
- ✅ Connect (TCP, StartTLS, handshake) and every Bind and Search are bounded by `timeout`; zero timeouts, connection limits and cache limits are rejected
- ✅ `${VAR}` in `bind_password` is expanded from the environment when the configuration loads *(v0.14.0)*; an unset variable is refused naming the variable only, and a value that expands to empty is refused (RFC 4513 §5.1.2) (`qa_ldap_bind_password_env_expanding_to_empty_is_refused`)
- ✅ `LdapConfig` validation runs inside `Config::validate`, so `--validate` reports LDAP errors prefixed `ldap:`, and every `group_attribute_mapping` entry is checked against the backend attribute allow-list at load *(v0.14.0)*
- ✅ Interop against OpenLDAP 2.6 on OpenSSL 3.5 *(v0.14.0, scenarios 25, 27a, 28a)*: the directory accepts only TLS 1.3, `TLS_AES_256_GCM_SHA384` and the `MLKEM1024` group; slapd logs TLS 1.3 / `TLS_AES_256_GCM_SHA384` on every connection from usg-radius, the service account and the user each bind with a simple Bind inside TLS, a correct password is accepted and a wrong one or an unknown user rejected, a directory offering only classical groups stops usg-radius at startup (`no suitable key share`), a stopped directory gives Access-Reject, and usg-radius's log holds neither password
- ✅ Tests: unit tests against an in-process fake directory (hand-decoded BER, ldaps and StartTLS, with a known-answer check of the StartTLS ExtendedRequest encoding on every request) — trusted certificate binds inside TLS and negotiates TLS 1.3 / AES-256-GCM-SHA384 / ML-KEM-1024 (`ldaps_trusted_certificate_binds_inside_tls`, `starttls_trusted_certificate_binds_after_upgrade`, `handler_authenticates_over_starttls_with_service_bind`); untrusted CA, wrong host name and refused StartTLS send no Bind (`ldaps_untrusted_certificate_fails_closed`, `ldaps_wrong_hostname_fails_closed`, `starttls_untrusted_certificate_fails_closed`, `starttls_wrong_hostname_fails_closed`, `starttls_refused_by_server_never_falls_back_to_cleartext`, `handler_with_service_bind_fails_closed_on_every_tls_failure`); TLS 1.2-only, X25519-only, secp384r1-only, X25519MLKEM768-only and AES-128-GCM-only servers fail (`non_cnsa_servers_fail_closed`); the offered parameter set is pinned (`tls_config_offers_only_tls13_aes256_mlkem1024`); configuration rules (`cleartext_ldap_refused_without_opt_in_and_never_connects`, `mixed_tls_and_cleartext_urls_are_rejected_in_either_order`, `verify_tls_false_is_rejected_even_with_ca_path`, `non_tls_build_rejects_ldaps_and_starttls`); Debug redaction (`bind_password_is_redacted_in_debug_and_round_trips_through_serde`, `server_config_debug_redacts_ldap_bind_password` in `tests/ldap_tests.rs`); cache ordering and bound (`attribute_cache_is_filled_only_after_successful_bind`, `attr_cache_evicts_the_oldest_live_entry`); log forging (`crlf_username_through_handler_never_forges_a_log_line`)

**LDAP limitations**:

- ⚠️ No test runs against Active Directory, and the integration tests in `tests/ldap_tests.rs` stay commented out; the interop scenarios cover OpenLDAP only. The server-side handling of the empty-password guard is not shown against a real directory, and StartTLS is tested only against the in-process fake directory (the interop directory uses `ldaps://`)
- ⚠️ Active Directory Domain Services (SChannel), and directories on OpenSSL older than 3.5, cannot negotiate TLS 1.3 with ML-KEM-1024, so they are **unsupported** over `ldaps://` and StartTLS; there is deliberately no compatibility mode (TLS 1.2, classical or ML-KEM-768 hybrid groups). A TLS-terminating proxy in front of the domain controllers leaves the proxy-to-DC hop outside the CNSA 2.0 profile
- ⚠️ The client does not offer `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, which RFC 4513 §2 makes mandatory to implement; this is a deliberate policy deviation (CNSA 2.0: TLS 1.3 only)
- ⚠️ The directory certificate is not checked for revocation (no CRL or OCSP) — `TODO(gap)` in `build_tls_config` ([ldap_auth.rs](../../../crates/radius-server/src/ldap_auth.rs)); the RadSec client's verifier with revocation support is not wired in
- ⚠️ No post-handshake check of the negotiated parameters (RFC 4513 §3.3 last item): ldap3 owns the TLS stream, so `usg_fips_tls::params::enforce_fips_parameters` cannot run as it does on RadSec — `TODO(gap)` in `build_tls_config`. The compensating control is the offered-only parameter set, which rustls enforces (RFC 8446 §4.1.3, §4.2.8) and `tls_config_offers_only_tls13_aes256_mlkem1024` pins
- ⚠️ Directory certificates are classical (RSA or ECDSA; webpki still accepts RSA-2048 and P-256); key establishment is ML-KEM-1024
- ⚠️ `allow_cleartext_bind` is not limited to loopback hosts: with it set, every Bind to a remote `ldap://` server crosses the network in cleartext (warned on every Bind)
- ⚠️ User Binds do not take a `max_connections` permit, so each Access-Request for an existing user opens its own connection and full TLS handshake outside the limit
- ⚠️ Library embedders only: the attribute cache is keyed by the raw User-Name and read on any Accept for that name, including one the LDAP handler did not produce (for example certificate-based EAP-TLS when an embedder wraps it in `EapAuthHandler`), within `attribute_cache_ttl_secs`. The binary cannot reach this case, because it refuses an `eap` block with `auth_backend = "ldap"`
- ⚠️ The authenticated identity is not canonicalized: a User-Name the directory matches case-insensitively (`ALICE` for `alice`) authenticates, and policy, accounting and audit see the raw User-Name. A directory may also ignore extra spaces; the policy ignores case but not spaces
- ⚠️ ldap3's BER buffers that hold the bind password are not zeroized, nor is serde_json's scratch buffer when the configured value contains JSON escapes, and `Config::to_file` writes `bind_password` in plaintext. The value read for `${VAR}` and the expanded string are wiped on drop *(v0.14.0)*; the process environment still holds the variable
- ⚠️ Passwords containing an interior NUL still reach the bind

**PostgreSQL transport and credential handling** (v0.14.0):

- ✅ Every pool that `PostgresAuthHandler::new` and `PostgresAccountingHandler::connect` open goes through `pg_transport::connect_pool`. On the TLS path (the default) radius-server sends the PostgreSQL `SSLRequest` itself (Int32 8, Int32 80877103; known-answer test `ssl_request_kat`) and runs the TLS handshake, then relays the protocol for sqlx, which connects to a private per-pool Unix socket in the same process with `sslmode=disable`. sqlx is built with no TLS feature, so its own TLS stack (which would offer TLS 1.2, AES-128 and non-ML-KEM groups and add the public web roots to `ca_path`) is not in the binary
- ✅ TLS goes through rustls with the `usg-fips-tls` aws-lc-rs provider and the same `ClientConfig` construction as the LDAP backend (`tls_certs::cnsa_client_config`): TLS 1.3 only, `TLS13_AES_256_GCM_SHA384` only, ML-KEM-1024 only, no client certificate, resumption disabled, no 0-RTT (RFC 8446 §2.3, §4.2.10), ALPN `postgresql` (RFC 7301), SNI for DNS names only (RFC 6066 §3). rustls aborts when the server picks a suite or group that was not offered (RFC 8446 §4.1.3, §4.2.8)
- ✅ Post-handshake check: `usg_fips_tls::params::enforce_fips_parameters` re-checks the negotiated version, suite and group before any PostgreSQL byte is relayed, and the connection is closed if they fall outside the allow-list. The bridge owns the TLS stream, so this check runs here, unlike on the LDAP path
- ✅ Server identity: the chain is verified by webpki against the `ca_path` bundle only (no OS or public roots), and `host` must match a DNS or IP subjectAltName (RFC 9525; no common-name fallback). `ca_path` is required unless `allow_cleartext` is set
- ✅ The `SSLRequest` answer is read as exactly one unbuffered byte. Only `S` proceeds, so bytes injected after `S` can reach only rustls as TLS records (CVE-2021-23222 class). The body of an `E` answer is never read or shown (CVE-2024-10977 class). `N` and every other byte are refused, with no cleartext fallback
- ✅ Authentication gate: until AuthenticationOk the bridge parses each backend message (length 4 to 64 KiB, at most 16 messages) and refuses AuthenticationCleartextPassword (code 3) and AuthenticationMD5Password (code 5) before sqlx sees them, so sqlx never sends the password or an MD5 hash. SCRAM-SHA-256 (SASL codes 10/11/12, RFC 5802 / RFC 7677) and the other codes are forwarded unmodified. An ErrorResponse during authentication is forwarded and ends the relay: nothing the server sends after it is read or relayed
- ✅ close_notify (RFC 8446 §6.1) is sent on every exit after the handshake: sqlx closing the connection, the server closing, a gate refusal, a malformed stream, an ErrorResponse, an I/O error, and the post-handshake parameter refusal. `PgTransportPool::close()` stops accepting and gives live relays up to 2 s (`CLOSE_GRACE`) to finish; a relay still open after that is aborted without close_notify, and dropping the pool without `close()` aborts its relays at once
- ✅ Local hop: the Unix socket is created in a 0700 directory with a random name, made by exclusive `mkdir` inside `socket_dir` (default: the system temporary directory); the socket is mode 0600. A local connection is accepted only if the peer's uid and PID are this process's (a missing PID is refused), and bridged connections are capped at 2 × `max_connections`. `socket_dir` is resolved once (`canonicalize`) and must be a directory owned by root or the server's uid and not writable by group or others unless the sticky bit is set; the checks, the bridge directory and the socket path sqlx re-resolves on every connect all use the resolved path, so a symlink repointed after start-up has no effect. A socket path of 104 bytes or more is refused
- ✅ Fail-closed configuration: the URL form is gone (`postgres.url` and `accounting_database_url` are refused with a migration message that does not echo the URL); the `connection` block refuses unknown keys, so `sslmode` or `sslrootcert` cannot be added; `allow_cleartext` cannot be combined with `ca_path` (not even an empty one) and logs a warning for every pool it builds; builds without the `tls` feature, and non-Unix builds, refuse every TLS configuration instead of downgrading; `host` must be a valid TLS server name and not a Unix-socket path; `connect_timeout_secs` (default 10, at least 1) bounds the TCP connect, the `SSLRequest` answer and the handshake separately
- ✅ Credentials: `password` is a `DbPassword` (`Zeroizing<String>`, `Debug` prints `DbPassword(<redacted>)`), `PgTransportPool` has no `Debug` (sqlx's connect options would print the password), and no error type holds a password; peer-supplied text in errors is escaped (`escape_debug`). Logs carry host, port and database only. `${VAR}` is expanded in both PostgreSQL `password` fields (see Configuration & Management)
- ✅ Tests: unit tests against an in-process mock PostgreSQL server on the rustls stack — the CNSA profile is negotiated (`bridge_connects_with_cnsa_profile`), the offered parameter set is pinned (`bridge_client_config_is_pinned`), TLS 1.2-only, X25519-only, X25519MLKEM768-only, AES-128-GCM-only and ChaCha20-only servers fail the handshake (`non_cnsa_servers_refused`), wrong CA and wrong host name fail (`wrong_ca_refused`, `hostname_mismatch_refused`), `N`/`E`/other answers and bytes after `S` are refused (`ssl_request_answers_other_than_s_are_refused`, `bytes_after_s_refused`), codes 3 and 5 are refused with no password sent and a clean close_notify (`gate_refuses_md5_and_cleartext`), the gate's framing bounds (`gate_*`), close_notify on refusal and on pool close (`malformed_refusal_ends_tls_with_close_notify`, `close_ends_tls_sessions_with_close_notify`, `bridge_shutdown_drains_relays_within_grace`), another process with the same uid refused on a real socket (`other_process_is_refused`), `socket_dir` rules (`socket_dir_parent_must_be_safe`, `symlinked_socket_dir_is_canonicalized_once`, `private_dir_is_exclusive_and_symlink_safe`); known-answer vectors for the `SSLRequest` and backend framing written from the PostgreSQL protocol documentation (`pg_transport/wire.rs`); configuration and redaction tests in `pg_transport`, `postgres_auth.rs`, `config.rs` and `tests/postgres_tests.rs`
- ✅ Interop (scenario 18, `INTEROP_SUITE=pg tests/interop/run.sh`): `pg_tls_probe` against PostgreSQL 18.7 / OpenSSL 3.5.10 (`postgres:18-trixie`) with `ssl_groups=MLKEM1024`, TLS 1.3 only and `scram-sha-256`. The probe and the server's `pg_stat_ssl` both report TLS 1.3, `TLS_AES_256_GCM_SHA384` and `group=Some(MLKEM1024)`; SCRAM-SHA-256 login accepts the right password and rejects a wrong one through `PostgresAuthHandler`; the accounting pool passes the schema and role check (the shipped migration files set up the database). A wrong CA, a host-name mismatch, a classical-groups server, and `password` / `md5` pg_hba methods each fail closed, and the server's log confirms no role authenticated outside TLS and the refused roles never authenticated. 40 checks (30 in the probe container, 10 host-side), all passing
- ✅ The binary opens the accounting pool through the same bridge when `accounting_backend = "postgres"` *(v0.14.0)* and checks the schema and its role at startup; PostgreSQL 18 authorized the `radius_acct` role from the `usg-radius` binary over TLS 1.3 / `TLS_AES_256_GCM_SHA384` in interop scenario 29 (29h), and the server's log held no accounting password (29i)

**PostgreSQL limitations**:

- ⚠️ No SCRAM channel binding: sqlx always sends the GS2 header `n,,` (no `SCRAM-SHA-256-PLUS`, no RFC 5929 `tls-server-end-point`). The compensating control is the CA-only, host-checked server authentication — `TODO(gap)` above `gate` in [bridge.rs](../../../crates/radius-server/src/pg_transport/bridge.rs)
- ⚠️ The database certificate is not checked for revocation (no CRL or OCSP) — `TODO(gap)` in `build_client_config` ([bridge.rs](../../../crates/radius-server/src/pg_transport/bridge.rs))
- ⚠️ sqlx keeps its own copy of the password and the SCRAM-derived keys in memory that is not zeroized — `TODO(gap)` in `connect_pool` ([mod.rs](../../../crates/radius-server/src/pg_transport/mod.rs)); the value read for `${VAR}` and the expanded string are wiped on drop *(v0.14.0)*, but the process environment still holds the variable
- ⚠️ The PostgreSQL server must be version 18 or later built with OpenSSL 3.5 or later (`ssl_groups = 'MLKEM1024'`); there is deliberately no compatibility mode (TLS 1.2, classical or ML-KEM-768 hybrid groups)
- ⚠️ `allow_cleartext` (lab use) has no TLS, no server authentication and no authentication gate, so MD5 or cleartext password authentication is possible on that path; it is not limited to loopback hosts
- ⚠️ The PostgreSQL protocol crosses the in-process Unix socket in plaintext (restricted to this process by uid and PID); the TLS bridge is available only in `tls` builds on Unix and needs a writable `socket_dir`, so a Kubernetes pod with `readOnlyRootFilesystem` needs a dedicated volume (see [POSTGRES_INTEGRATION.md](../backends/POSTGRES_INTEGRATION.md))
- ⚠️ `PGOPTIONS` in the process environment is still read by sqlx; the other `PG*` variables are overridden or unused
- ⚠️ Server certificates are classical (use ECDSA P-384 or RSA ≥ 3072; webpki still accepts RSA-2048 and P-256)
- ⚠️ Not tested: the post-handshake parameter refusal (a conformant peer cannot reach it, because the client offers only allowed parameters), a local peer with a different uid on a real socket (the pure `peer_allowed` check is tested), and the exact 104-byte socket-path boundary. No PostgreSQL direct SSL (`sslnegotiation=direct`, PostgreSQL 17+)

**Files**:

- [crates/radius-server/src/ldap_auth.rs](../../../crates/radius-server/src/ldap_auth.rs) - LDAP backend
- [crates/radius-server/src/postgres_auth.rs](../../../crates/radius-server/src/postgres_auth.rs) - PostgreSQL backend
- [crates/radius-server/src/pg_transport/mod.rs](../../../crates/radius-server/src/pg_transport/mod.rs) - PostgreSQL connection config, `connect_pool`, `DbPassword`
- [crates/radius-server/src/pg_transport/bridge.rs](../../../crates/radius-server/src/pg_transport/bridge.rs) - PostgreSQL TLS bridge (SSLRequest, TLS, auth gate, local socket)
- [crates/radius-server/src/pg_transport/wire.rs](../../../crates/radius-server/src/pg_transport/wire.rs) - `SSLRequest` and backend message framing
- [crates/radius-server/src/tls_certs.rs](../../../crates/radius-server/src/tls_certs.rs) - `cnsa_client_config`, shared by the LDAP and PostgreSQL clients

---

### ⚠️ Partial Implementation

#### Certificate Revocation (CRL/OCSP) ✅ INTEGRATED

**Status**: ✅ Wired into EAP-TLS and RadSec client-certificate verification (v0.12.0) and into the proxy's verification of RadSec home-server certificates (v0.14.0)
**RFC**: RFC 5280 (CRL), RFC 6960 (OCSP), RFC 9654 (OCSP nonce; obsoletes RFC 8954)

**Implemented** (`revocation` cargo feature of `radius-server`, which enables `radius-proto`'s; built into the container image, the release binary and the interop image):

- ✅ `revocation` config block under `eap.tls` (supplicant certificates), under `radsec` (NAS client certificates) and under `proxy.pools[].servers[].tls` (RadSec home-server certificates, checked by the proxy as a TLS client): `mode` (`crl_only` default, `ocsp_only`, `prefer_ocsp`, `both`), `on_error` (`fail_closed` default, `fail_open`; a check that is refused at a limit, or that waited for a shared request which did not end, is rejected with either, see below), `crl.static_files`, `crl.fetch` + timeout/TTL/cache/size limits, `ocsp` timeout/TTL/cache/nonce/size limits. Validated at startup; a binary without the feature rejects a config that asks for it.
- ✅ The rustls `WebPkiClientVerifier` of each listener is wrapped in `RevocationCheckingVerifier` when the block is present (chain validation first, then revocation); without the block the plain verifier is used unchanged. On the outbound RadSec link the same chain check (`RevocationCheckingVerifier::check_chain`, with the CA bundle as anchors and the link provider's signature algorithms) runs behind rustls's `WebPkiServerVerifier` (chain, validity, `server_name`, then revocation), so the home server's certificate gets the same CRL/OCSP signature verification, crlNumber tracking and whole-chain check; a stapled OCSP response is not consulted
- ✅ Static CRL files (PEM/DER) loaded at startup and matched to the certificate's issuer; CRL Distribution Points fetched over HTTP(S) with TTL cache when enabled; `thisUpdate`/`nextUpdate` freshness enforced
- ✅ **Chain**: after WebPKI validation the verifier links the end-entity certificate through the peer's intermediates to a self-issued certificate in `ca_path`, each step by issuer Name *and* signature (an intermediate the peer made up cannot stand in for the real one), and checks **every certificate except the trust anchor** against its own issuer — intermediates as well as the end entity. Peer intermediates count only if they are CA certificates (basicConstraints cA) valid at the time — WebPKI's own criteria — so an expired twin cannot hide a revoked one; certificates in `ca_path` are trusted as configured, like WebPKI's anchors. When more than one path links through intermediates (a renewal under the same Name and key, cross-certificates), every such path is checked and any revoked link rejects, whatever the peer's ordering (a node that links directly to a self-issued anchor is not extended further; see Limitations). Path building is budgeted because the peer controls the intermediates: each certificate is parsed once, each (certificate, issuer) signature verified at most once, and more than 64 signature verifications, 32 path extensions or 8 complete paths rejects the handshake regardless of `on_error`. An issuing CA placed in `ca_path` next to its root is linked to the root and checked like an intermediate; a path that cannot reach a self-issued anchor ends at the furthest configured certificate on it (so a peer appending its root behind a configured issuing CA changes nothing)
- ✅ **CRL signatures (RFC 5280 §6.3.3)**: a CRL — static file or Distribution Point alike — is used only if its issuer Name equals the issuing CA's subject, the CA's keyUsage (when present) asserts cRLSign (§4.2.1.3; tested on the issuer certificate of each check, also when the CRL is static, cached or shared and was verified for another check; test `crl_sign_is_checked_on_each_checks_own_issuer`), TBSCertList.signature equals signatureAlgorithm (§5.1.1.2), and the signature verifies with the CA's public key. Unsigned, wrongly signed or tampered CRLs are unusable and the fail policy applies (rejected under the default `fail_closed`). Verification uses the rustls `CryptoProvider`'s signature algorithms (aws-lc-rs; the listener's FIPS provider for RadSec), no second crypto implementation
- ✅ **crlNumber (RFC 5280 §5.2.3)** tracked per issuer (Name and verifying key): a CRL with a lower crlNumber than one already accepted for that issuer (or none, after a numbered one) is refused, so an older still-unexpired CRL cannot be replayed to hide a later revocation; of several static files for one issuer the highest crlNumber is consulted first. A certificate listed in a shared CRL that was accepted when it arrived is rejected even if a newer CRL has been accepted since *(v0.14.0; test `revocation_in_a_shared_crl_outlives_a_newer_crl`)*
- ✅ CRLs that cannot be processed correctly are rejected rather than misread: delta CRLs, Issuing Distribution Point (partitioned/indirect) CRLs, and unrecognized critical CRL or CRL entry extensions (§5.2, §5.3). A CRL without nextUpdate is refused (conforming issuers MUST include it, §5.1.2.5), so an old CRL cannot be current forever
- ✅ OCSP request per RFC 6960 §4.1.1 (SHA-256 CertID; issuer taken from the linked chain), byte-identical to `openssl ocsp -sha256` (known-answer test), a new random 32-octet nonce for each request sent (RFC 9654 §2.1, was RFC 8954; test `every_ocsp_request_has_its_own_nonce`), response cache keyed by the full CertID and bounded by both `nextUpdate` and `ocsp.cache_ttl_secs`. When checks of one certificate overlap, a cached answer is not replaced by one with an earlier thisUpdate, and at the same thisUpdate "revoked" stays *(v0.14.0; test `late_response_does_not_replace_a_more_recent_one`)*
- ✅ **OCSP response verification (RFC 6960 §3.2, §4.2.2.2)**: the response must be a BasicOCSPResponse with a SingleResponse for exactly the requested CertID; its signature must verify with the issuing CA's key, or with the key of a delegated responder certificate (from the response's `certs`) that the CA issued directly, that carries id-kp-OCSPSigning, whose keyUsage (if present) permits signing, that carries no unrecognized critical extension, and that is within its validity period; ResponderID byName must name the signer. id-pkix-ocsp-nocheck is honoured for the responder certificate only; without it the responder certificate is checked against the CA's CRL (modes with a CRL source) or the response is unusable (`ocsp_only`). thisUpdate may lead the local clock by at most 5 minutes; nextUpdate must not have passed, and a response without nextUpdate must have a thisUpdate no older than `ocsp.cache_ttl_secs` (§3.2 item 5, "sufficiently recent"), on first use and again on every cache hit, so a recorded response without a nonce cannot be replayed indefinitely. Unrecognized critical response or single extensions are refused (§4.4); an explicitly encoded `critical FALSE` is tolerated. A certificate in `certs` that made the signature but is not authorized only disqualifies itself (`certs` is unsigned), so an expired copy listed first does not mask the current responder certificate. Error responses (unsigned per §2.3) are never treated as an answer. When several checks share a response, the signature, CertID, nonce and the validity period of a delegated responder certificate are checked once; each check then tests for itself the revocation status of a responder certificate without nocheck and whether "good" is still current *(v0.14.0)*
- ✅ CRL and OCSP HTTP fetches read at most the configured size limit (the body is never buffered whole first) and do not follow redirects. `fetch_timeout_secs` limits the whole request, from connect to the end of the body *(v0.14.0; before, it started again at every read of the body, so a server that sent slowly could hold a handshake without limit)*
- ✅ **Slow CRL server or OCSP responder** *(v0.14.0)*: only an EAP conversation, RadSec handshake or outbound link whose own certificate check needs the answer waits, for its own request or for the same request of another check (one inbound RadSec connection excepted, see RFC 6613). No lock on EAP state is held during the check, and neither kind of wait occupies an async worker
- ✅ **Shared requests** *(v0.14.0)*: checks of one verifier that need the same CRL or OCSP response at the same time send one request, and the others wait for it ([shared.rs](../../../crates/radius-proto/src/revocation/shared.rs)). "The same" means the same URL, issuer Name and issuer key for a CRL, and the same responder URL, CertID and issuer key for OCSP. A CertID names one certificate, so OCSP requests for different certificates are never shared. Verifiers share nothing with each other
  - Only verified data is shared. Each check looks up its own certificate and tests at its own time that a CRL is current and not stale, and that an OCSP "good" is current. A "revoked" must have been current when it was verified for the request; after that it rejects every check that shares it, also with `fail_open`, even if its validity has ended meanwhile. A CRL revokes nobody unless the check that downloaded it, or the check that uses it, accepted it, and an OCSP answer counts only after the check of its responder
  - A shared OCSP answer comes from a request that was sent at most `ocsp.fetch_timeout_secs` plus 5 s before a check joined it. The nonce is compared by the check that sent the request, and a mismatch fails all that share it. An answer without a nonce is shared but not cached
  - If the request fails, it has failed for every check that waited, and `on_error` decides as for a request of their own. The failure is not remembered: the next check asks again
  - A wait ends at the latest `fetch_timeout_secs` plus 5 s after the request started. If the request has not ended by then, or the check that sent it panicked, the waiting checks are rejected in every `mode`, also with `on_error: fail_open`
- ✅ **Bound on waiting checks** *(v0.14.0)*: each verifier (`eap.tls`, `eap.teap_tls` when set, `radsec`, each RadSec home server) has 32 places for checks that send a CRL or OCSP request (`MAX_REQUESTS`) and 64 for checks that wait for the request of another (`MAX_WAITING`). One certificate holds at most 8 of these places, of both kinds together (`MAX_PER_CERTIFICATE`); requests for its intermediates and OCSP responders count against it too. The numbers are in [revocation_gate.rs](../../../crates/radius-server/src/revocation_gate.rs) and are not configurable. A check that finds no place is refused, and the certificate is rejected in every `mode` and also with `on_error: fail_open`; no other source is asked instead. Otherwise peers could fill the places to skip the check. An EAP peer gets a TLS alert, then Access-Reject with EAP-Failure; a RadSec handshake fails. The sampled warning names the limit in the field `limit` (`certificate`, `requests` or `waiting`) and never the certificate. Static CRLs and cached answers need no place and are not affected
- ✅ Fail-closed by default: an undeterminable status (no source covers the issuer, fetch/parse/freshness error, responder unreachable) rejects the client; `fail_open` accepts and logs. A positive "revoked" always rejects
- ✅ Access-Rejects that end an EAP conversation carry EAP-Failure (RFC 3579 §2.6.3), so a revoked supplicant fails promptly rather than by timeout. Exceptions: see RFC 3748
- ✅ Tests: config parsing/validation, verifier selection, static-CRL rejection with an rcgen-generated CRL (EAP-TLS verifier and RadSec listener); rcgen fixtures for a signed CRL accepted (ECDSA P-256, P-384, Ed25519), a CRL signed by the wrong key / tampered / from an issuer without cRLSign / with a mismatched signatureAlgorithm rejected, delta, IDP and unrecognized-critical-extension CRLs rejected, stale or missing crlNumber rejected, a revoked intermediate rejected (also behind an expired same-key twin, on either of two same-key paths in either order and under fail-open, and as an issuing CA in the bundle), a peer-appended root behind a configured issuing CA ignored, an expired configured issuing CA still anchoring, a peer intermediate without keyCertSign linked as WebPKI does, chain padding (complete paths, and dead-end certificates exhausting the signature budget) rejected under fail-open, a made-up intermediate refused, OCSP responses signed by the CA and by a delegated responder accepted, a responder without the EKU, an unrelated key and an impostor CA's responder rejected, responders with a non-signing keyUsage, outside their validity or with an unknown critical extension rejected, an expired copy of the responder certificate not masking the current one, CertID, ResponderID, nonce, future-thisUpdate, max-age (overflow-safe) and unknown-critical-extension cases; the bounded HTTP body reader; OpenSSL-generated known-answer fixtures (OCSP request bytes; ECDSA CA-signed, delegated-responder-signed and revoked responses; RSA PKCS#1 v1.5 and PSS responses and CRLs); and the interop harness (revoked `revoked@usg.test` fails with EAP-Failure, valid `eaptls@usg.test` succeeds, both directly and through the proxy; the valid certificate is rejected by a server whose static CRL names the CA but is signed by another key, and that server's log shows the signature failure as the reason; FreeRADIUS/eapol_test, OpenSSL-issued CRLs)
- ✅ Tests for slow servers *(v0.14.0; unit tests, not interop)*: another TLS, TEAP or PAP login finishes while a check hangs, also with one async worker (`hanging_check_holds_no_lock_other_conversations_need`, `hanging_check_does_not_occupy_an_async_worker`, `slow_responder_end_to_end`); packets of the waiting conversation are not processed (`packets_of_a_waiting_conversation_are_not_processed`); a panic in a check ends only its conversation (`panicking_check_ends_only_its_conversation`); the bounds of 32 and 64 (`bound_is_enforced_and_every_end_releases_a_place`) and of 8 (`one_certificate_cannot_fill_the_gate`), and their log lines (`refusals_are_logged_once_for_each_limit`); a refused request rejects in all four modes with both policies (`refused_network_request_rejects_in_every_mode`, `refused_ocsp_request_is_not_answered_from_a_crl`, `refused_crl_of_the_ocsp_responder_is_final`); local answers need no request (`local_answers_do_not_use_the_gate`); the limit on the whole request (`trickled_body_ends_at_the_deadline`, for CRL and OCSP); another NAS is served while one NAS's handshake waits (`slow_nas_certificate_check_delays_no_other_connection`); at the bound an EAP-TLS and an EAP-TEAP peer get `certificate_unknown`, then Access-Reject with EAP-Failure, also with `fail_open` (`login_at_the_bound_gets_an_alert_then_failure`)
- ✅ Tests for shared requests and the limits *(v0.14.0; unit tests, not interop)*:
  - Logins: 60 EAP-TLS logins with different certificates share one download and succeed, on one async worker that meanwhile finishes a PAP login (`burst_of_logins_shares_one_crl_download`); EAP-TLS and EAP-TEAP logins share a download but not its verdict (`both_methods_share_a_download_and_not_its_verdict`); a failed download ends every waiting login by `on_error`, and the next one downloads again (`failed_crl_download_ends_every_waiting_login`); the limit of 8 (`one_certificate_takes_a_bounded_share_of_the_places`) and of 64 (`login_beyond_the_waiting_places_is_rejected`). The verifiers of the EAP and RadSec listeners and of the home-server link share and bound downloads (`build_client_verifier_shares_and_bounds_downloads`, `build_server_verifier_shares_and_bounds_downloads`)
  - What is not shared: `download_is_not_shared_between_issuer_keys`, `ocsp_request_is_not_shared_between_key_algorithms`, `verifiers_share_nothing`
  - What each check decides itself: `shared_crl_is_judged_at_each_checks_own_time`, `stale_shared_crl_is_refused_for_all`, `responder_of_a_shared_answer_is_checked_by_each`, `revoked_responder_revokes_nobody`, `shared_ocsp_revocation_outlives_its_validity`
  - OCSP: `one_ocsp_request_answers_all_checks_of_the_certificate`, `nonce_of_a_shared_ocsp_request`
  - Refused, late and abandoned: `refused_wait_rejects_in_every_mode`, `abandoned_request_rejects_in_every_mode`, `unfinished_crl_of_the_ocsp_responder_is_final`, `hanging_download_ends_at_its_timeout`, `overdue_request_is_given_up_and_replaced`, `panicking_request_releases_all_who_wait`
  - Not tested: the TLS alert and the EAP-Failure at the limits of 64 and 8 and after an abandoned request (only the Access-Reject code at the two limits; the alert is tested at the limit of 32, which takes the same path); the login after a panicked request through EAP (only on the shared-request component); a RadSec handshake that shares a download (only the verifiers as built for it); an OCSP answer cached between the first look and the join, through the whole verifier; the race in which an expired cache entry is replaced while it is removed (only the removal step)

**Limitations**:

- ⚠️ **Off unless configured.** Without a `revocation` block no status is checked, and no warning is logged. RFC 9190 §5.4 (MUST) asks EAP-TLS over TLS 1.3 for a check of every certificate in the chain; a deployment without the block does not meet it
- ❌ The EAP-TLS and EAP-TEAP server staples no OCSP response for its own certificate (RFC 9190 §5.4 MUST); accepted gap, see EAP-TLS
- ⚠️ A handshake waits for its CRL/OCSP requests, each for up to `fetch_timeout_secs` (default 5 s), or up to 5 s more, counted from the start of the request, when another check sent it. One check can need several, one after another (OCSP, then each CRL URL, for each certificate of the chain), and their timeouts add up; there is no limit on the total. Size the timeout against the NAS's RADIUS timeout. Neither `radsec_handshake_timeout_secs` nor a home server's `timeout` can interrupt a running request. Static CRLs never wait
- ⚠️ `fetch_timeout_secs` must cover the whole download *(v0.14.0)*. A CRL that needs longer is not used, and `on_error` decides: with `fail_open` a revoked certificate can then be accepted; with `fail_closed` logins that need that CRL are rejected
- ⚠️ **Copied certificates can block checks.** The check runs before the peer proves that it holds the private key, so a copy of a valid client certificate, even a revoked one, is enough to take places. TLS 1.2 sends client certificates in clear. Availability only: nobody is admitted, and static CRLs avoid it
  - One copied certificate can use up its owner's 8 places. While the CRL server or OCSP responder is slow and the answer is not cached, the owner's logins that need a request are then rejected. This normally ends once an answer is cached. An OCSP responder that does not return the nonce is the exception: its answers are never cached, so there it can go on for as long as the copy is used
  - Several can block others: 9 certificates fill the places for one CRL. The 32 places for requests take 32 certificates with one request each, and at least 4 if each has several open. Other logins on that verifier, or RadSec handshakes for `radsec`, are then rejected when they need such a place, whichever NAS or CA they use, also with `fail_open`
- ⚠️ Devices that share one certificate, or NASes that do on `radsec`, also share its 8 places: when more of them connect at once and need a request, the rest are rejected
- ⚠️ A DNS lookup that hangs cannot be cancelled: its thread can stay after `fetch_timeout_secs`, when its place is already free, so a hung resolver can leave more threads waiting than there are places
- ⚠️ Large bursts are still refused in part although the CRL server or OCSP responder is healthy. For one CRL that is not cached (after a restart, or once it expired), 65 logins at once share the download, and more are rejected. For OCSP, at most 32 different certificates can be asked about at once, because their requests cannot be shared
- ⚠️ With `fail_open`, a CA certificate without cRLSign can hide a revocation. If a CA has two certificates with the same Name and key, one of them without cRLSign, and the peer sends only that one, no CRL is usable for that check, not even one already verified for the other certificate. The status is then undeterminable: `fail_closed` rejects, `fail_open` accepts. With the other CA certificate in `ca_path`, that path is checked too
- ⚠️ The validity period of a delegated OCSP responder certificate is tested only at the time of the check that sent the request, for a shared answer as for a cached one. A check that shares or reuses the answer can accept it shortly after that certificate expired, for a cached answer at most until its nextUpdate or `ocsp.cache_ttl_secs`
- ⚠️ With `max_concurrent_connections` at 96 or less (192 or less when `eap.teap_tls` has a `revocation` block of its own), waiting checks can use up a UDP NAS's whole in-flight allowance, and its other requests are then dropped. The default is 100, which is enough for one block but not for two
- ⚠️ No delta CRLs and no Issuing Distribution Point (partitioned or indirect) CRLs: such CRLs are rejected (fail policy applies), so a CA that publishes only those needs OCSP. CRL signers other than the certificate's issuer (indirect CRLs, §6.3.3 (b)) are not supported
- ⚠️ Because intermediates are checked too, every CA below the trust anchor needs a CRL (static or Distribution Point) or an OCSP responder in the configured mode; a chain that cannot be linked to `ca_path` is undeterminable (rejected under `fail_closed`)
- ⚠️ ResponderID byKey (a SHA-1 key hash) is not compared; the signer is identified by signature verification against the CA and the response's `certs`. A locally configured OCSP signing authority (§4.2.2.2 item 1) is not supported
- ⚠️ CertIDs are SHA-256 only: a responder that answers only SHA-1 CertIDs (the RFC 5019 lightweight profile) yields no usable answer (fail policy applies). The CertID hash uses RustCrypto `sha2`, not aws-lc; signatures use the rustls provider
- ⚠️ A responder that does not echo the nonce is accepted (bounded by nextUpdate, or by `ocsp.cache_ttl_secs` without one); there is no switch to require the echo. Such an answer is shared with the checks that wait for it, but never cached
- ⚠️ Path-building gaps (fix loop capped; open decisions): (1) a certificate that links directly to a self-issued anchor in `ca_path` is not also extended through other issuers, so a revoked cross-certificate the peer sends next to such an anchor — one WebPKI may validate through, e.g. when the anchor's name constraints fail — is not checked; (2) configured certificates count toward the 8-path / 32-extension budget, so a `ca_path` bundle with nine or more same-key versions of a CA, or a bridge-style (FPKI-like) bundle with three or more cross-certificate tiers, exceeds it and every handshake through it is rejected regardless of `on_error`. Keep `ca_path` to the roots (and issuing CAs) actually in use
- ⚠️ crlNumber state lives in memory: it is reset on restart, and an older CRL accepted first is superseded only once a newer one is seen
- ⚠️ Static CRL files are read once at startup (no hot reload)

**Files**:

- [crates/radius-proto/src/revocation/](../../../crates/radius-proto/src/revocation/) - CRL/OCSP module and `RevocationCheckingVerifier`
- [crates/radius-server/src/client_verifier.rs](../../../crates/radius-server/src/client_verifier.rs) - verifier selection for EAP-TLS and RadSec
- [crates/radius-server/src/server_verifier.rs](../../../crates/radius-server/src/server_verifier.rs) - verifier selection for RadSec home-server certificates (outbound link)
- [crates/radius-server/src/config.rs](../../../crates/radius-server/src/config.rs) - `RevocationConfig` and validation
- [examples/configs/eap-tls-revocation.json](../../../examples/configs/eap-tls-revocation.json) - documented example
- [docs/docs/development/CRL-IMPLEMENTATION-PLAN.md](../development/CRL-IMPLEMENTATION-PLAN.md) - Design notes

---

### ✅ Implemented (packet integrity)

#### Authenticator Validation ✅

**Status**: ✅ Complete
**Current**: Accounting-Request Request Authenticators (RFC 2866 §3) and,
on the proxy, home-server Response Authenticators are verified;
Message-Authenticator is verified, must occur at most once, and is required
with EAP-Message (see Message-Authenticator under RFC 2869). Comparisons are
constant-time (the `black_box` barrier and the CHAP comparison are
*(v0.14.0)*). An Access-Request's Request Authenticator is a random nonce
chosen by the NAS; the server has nothing to verify it against
**Priority**: -

---

#### Maximum Packet Size Enforcement ✅

**Status**: ✅ Enforced on encode and decode: `Packet::decode` rejects a
Length outside 20..=4096 or longer than the buffer (RFC 2865 §3), and RadSec
framing enforces the same bounds
**RFC 2865**: 4096 bytes maximum
**Priority**: -

---

#### Packet Source Port

**RFC 2865**: §3 fixes only the server's port and sends the reply to the
request's source port; it does not ask the server to validate a client's
source port, which is usually ephemeral
**Current**: Requests are accepted from any source port and replies go to
that port
**Priority**: - (not a gap)

---

## Configuration & Management

### ✅ Implemented

**Configuration**:

- ✅ JSON configuration file
- ✅ `${VAR}` environment-variable expansion in every secret-bearing key: `secret`, `clients[].secret`, `users[].password`, `proxy.pools[].servers[].secret`, `ldap.bind_password`, `postgres.connection.password` and `accounting_database.connection.password` *(all but the first two v0.14.0; before this change `users[].password` and the proxy home-server secrets were taken literally, which affected the example configurations `small-business.json`, `eap-teap.json` and `docker.json`)*. An unset variable, or one that expands to empty, is a load error and never yields an empty secret; the error never contains a value. For `users[].password`, `proxy.pools[].servers[].secret` and the backend passwords it names the key; for `secret` and `clients[].secret` it names only the variable (tests `expand_env_vars_is_single_pass`, `sec008_user_password_and_home_secret_are_expanded`, `ldap_bind_password_expands_env`, `from_file_expands_postgres_passwords`). Expansion is a single pass *(v0.14.0)*: a substituted value is never scanned again, only `${NAME}` with `NAME` matching `[A-Za-z_][A-Za-z0-9_]*` is a reference, and any other `${…}` is kept literally. In these fields `${NAME}` is always an environment reference (there is no escape), so a secret that contains such text must itself be supplied through an environment variable.
- ✅ Configuration validation on startup
- ✅ Unknown keys refused *(v0.14.0, breaking)* in every block of the configuration, in `POLICY_FILE` and in `mgmt.access_policy_file` (NIST SP 800-53 CM-6, SI-10, SI-17; CWE-1188): the server exits 1 at startup, and a SIGHUP reload keeps the access policy in force. The error names each key by path (at most 20) and never a value. A key that starts with `_` is a comment, `$schema` is allowed at the root, and the free-key maps `users[].attributes` and `ldap.group_attribute_mapping` hold entries, not settings. `--validate` applies the same checks; a policy file it cannot read is a warning. Code: [strict_json.rs](../../../crates/radius-server/src/strict_json.rs). Tests: `an_unknown_key_is_refused_in_every_block`, `every_misspelled_key_is_refused_by_path` ([config_schema.rs](../../../crates/radius-server/tests/config_schema.rs)), [policy_keys.rs](../../../crates/radius-server/tests/policy_keys.rs), `policy_files_are_refused_alike_at_start_and_by_validate`, `sighup_with_an_unknown_key_keeps_the_policy_in_force` ([startup_config_tests.rs](../../../crates/radius-server/tests/startup_config_tests.rs))
- ✅ Management access policy: a statement that can never do what it says is refused at startup, on SIGHUP (the policy in force stays) and by `--validate` *(v0.14.0, breaking)* (NIST SP 800-53 SI-10, CM-6; CWE-636): unknown condition key, action or resource; an operator or value that cannot match its key; a `Deny` for named callers, or an `Allow` for everyone else, on a `tls:*` or `identity:*` key that no request can have on this listener. Code: [access_rules.rs](../../../crates/radius-server/src/access_rules.rs). Tests: `load_refuses_*` and `load_accepts_every_key_with_a_real_value` (same file), `load_rules_agree_with_evaluation` ([mgmt.rs](../../../crates/radius-server/src/mgmt.rs)), `start_validate_and_reload_agree` ([startup_config_tests.rs](../../../crates/radius-server/tests/startup_config_tests.rs)). ⚠️ Not detected: contradictory conditions on one key, and misspelled names of real users, groups or certificates
- ✅ Management access policy: a condition on a key that the request lacks counts against the caller, as met in a `Deny` and as not met in an `Allow` *(v0.14.0, breaking)* (NIST SP 800-53 AC-3, SI-17; CWE-636; SP 800-207). An unreadable CN, OU, SAN or groups header, and repeated user or email headers, make the whole key absent. The denial names the missing keys, never a value. Code: `Statement::applies` in [access.rs](../../../crates/radius-server/src/access.rs). Tests: `absent_key_counts_against_the_caller`, `deny_reason_names_the_absent_key`, `every_cn_and_ou_is_a_value`, `invalid_san_makes_the_key_absent`, `every_groups_header_counts`, `certificate_without_forwarded_group_is_denied_by_a_group_deny`. ⚠️ A UPN (`otherName`) in the SAN is not visible to the policy
- ✅ RADIUS authorization policy: a condition on an attribute that the server does not read from a request (also under `present`), an invalid `in_cidr` range and a pattern that does not compile are refused at startup, by `--validate`, by `PUT /api/v1/policy` and by the dry-run *(v0.14.0, breaking)*. The pattern is compiled at load exactly as it is run (`Condition::validate` in [policy.rs](../../../crates/radius-server/src/policy.rs); tests `validate_refuses_unknown_request_attributes`, `validate_refuses_a_bad_cidr`, `validate_builds_the_pattern_that_is_run`, `request_context_sets_exactly_the_known_attributes`, `put_and_dry_run_refuse_a_policy_alike`, `policy_files_are_refused_alike_at_start_and_by_validate`)
- ✅ RADIUS authorization policy: a user is accepted only if the reply is the same whatever a missing, contradictory or malformed attribute was *(v0.14.0, breaking; decided by the project owner on 2026-12-23)* (RFC 2865 §2, §4.2, §4.3; NIST SP 800-53 AC-3, SI-17; CWE-636). An undecided reject rule counts as met. An undecided accept rule is skipped, and the user is rejected if the later result has another reply. `not_equals` is undecided on a missing attribute, like every other operator. Every instance of an attribute is read; the EAP type is read from the joined EAP-Messages (RFC 3579 §3.1). A wrong length, an empty value, text that is not UTF-8 and text with a control character count as malformed. A login without EAP has a known EAP type: none. The log and the audit record name the rule, the attribute and the cause, never a value. Code: `PolicyConfig::evaluate` in [policy.rs](../../../crates/radius-server/src/policy.rs), `request_context` and `enforce` in [policy_enforce.rs](../../../crates/radius-server/src/policy_enforce.rs). Tests: `walk_is_sound` (all small policies against an independent reference), `complete_requests_are_unchanged`, `walk_is_exact_when_no_attribute_is_tested_twice`, `nested_conditions_are_sound`, `context_keeps_every_instance_and_marks_malformed_ones`, `policy_reject_for_an_omitted_attribute`, `policy_reject_records_no_attribute_values`; over UDP in [policy_fail_safe.rs](../../../crates/radius-server/tests/policy_fail_safe.rs): `reject_rule_on_a_missing_attribute_rejects`, `not_equals_on_a_missing_attribute_does_not_accept`, `reject_rule_sees_every_instance_of_an_attribute`, `profile_that_depends_on_a_missing_attribute_rejects`, `attribute_of_the_wrong_length_counts_against_the_user`. Interop scenarios 36a–36f. Wrong-length attributes and split EAP-Messages are tested only in this codebase
- ✅ RADIUS authorization policy: `default_profile` applies also when `policy_sets` is empty *(v0.14.0, breaking)*. Without both the policy is not applied and every authenticated user is accepted; if it has profiles, a warning says so at startup, by `--validate` and after a `PUT` (tests `default_profile_applies_without_policy_sets`, `policy_without_sets_and_default_is_not_applied`, `start_warns_about_a_policy_that_is_not_applied`, `validate_warns_about_a_policy_that_is_not_applied`, `put_warns_about_a_policy_that_is_not_applied`; interop scenario 36g)
- ✅ RADIUS authorization policy: a reply value that cannot be encoded (for example `Session-Timeout` = `1h`) is refused at load, and an Access-Accept is never sent without an attribute of its profile: the login is rejected instead *(v0.14.0, breaking)* (`PolicyConfig::validate` in [policy.rs](../../../crates/radius-server/src/policy.rs), `enforce` in [policy_enforce.rs](../../../crates/radius-server/src/policy_enforce.rs); tests `validate_refuses_reply_values_that_cannot_be_encoded`, `reply_value_that_cannot_be_encoded_is_refused_at_load`, `accept_is_not_sent_without_a_reply_attribute`, `enforce_encodes_the_reply_or_rejects`)
- ✅ RADIUS authorization policy: the condition `present` tests whether a request carries an attribute, whatever its value *(v0.14.0)*. It is always decidable and lets a policy allow for a NAS that does not send the attribute (tests `present_is_always_known`, `condition_refuses_a_field_of_another_type`; interop scenario 36e)
- ✅ `POST /api/v1/policy/dry-run` gives the decision that the server takes, from the same code, and lists what could not be decided *(v0.14.0)* (tests `dry_run_answers_what_the_server_enforces`, `decision_names_what_was_undecided`). An attribute is a string or a list of strings. If the JSON object has exactly the same key twice, the last one counts
- ⚠️ RADIUS authorization policy: some conditions that can never match a well-formed value still load, and a reject rule with one has no effect: a number that has a name (`NAS-Port-Type equals 19`; it is compared as `Wireless-802.11`), an IPv6 address that is not in its short form under `equals`, `in_cidr` on an attribute that is no address. The NAS-Port-Type table lacks names for some types, wireless types 22 to 24 included, so `contains wireless` does not match them (`Condition::validate`, `nas_port_type_name`)
- ⚠️ RADIUS authorization policy: `User-Name` is compared as typed, without case. A directory may also ignore extra spaces, so a rule for one User-Name may not apply to every spelling that authenticates. The directory side was not tested
- ⚠️ RADIUS authorization policy: a condition on `Filter-Id` can normally not be decided, because RFC 2865 §5.44 does not allow the attribute in an Access-Request. Two conditions on one missing attribute are not related to each other (`any` of `equals a` and `not_equals a` is undecided). Replies are compared as written (`Default` and `0` differ). Each of these can only reject more
- ⚠️ RADIUS authorization policy: a profile that lists a single-valued attribute twice sends the last one. If the reply would be above 4096 octets, the user gets an Access-Reject *(unreleased; before, no reply)*
- ✅ [config.schema.json](../../../config.schema.json) covers every configuration block and is compared with the server's structs by the test `schema_matches_the_structs` *(v0.14.0)*
- ✅ Published placeholders refused *(v0.14.0)*: a value starting with `CHANGE_ME` in `secret`, `clients[].secret`, `users[].password`, `proxy.pools[].servers[].secret` (disabled pools included), `ldap.bind_password`, `postgres.connection.password` or `accounting_database.connection.password` fails the load (after `${VAR}` expansion), naming the key and never the value (CWE-798, CWE-1188). The configuration has no separate CoA secret: CoA over RadSec uses the fixed `"radsec"` hop secret and CoA forwarded to a home server uses its proxy secret. Tests `placeholder_credentials_are_refused`, `placeholder_refused_in_every_secret_bearing_key`, `qa_placeholder_refused_after_env_expansion_and_from_file`, `deploy_base_secret_config_validates`
- ✅ `auth_backend` selection rules checked at load *(v0.14.0)*; see Authentication Backends
- ✅ A configuration that fails to load or validate is reported (stderr and log) and the server exits 1, leaving the file untouched. Only a missing file gets a generated example, written with `create_new` (never overwriting), whose secrets and passwords are all `CHANGE_ME` placeholders, so it is refused until edited; the server exits 1 after writing it *(v0.14.0; SEC-009)* (`ConfigError::is_not_found`, `Config::to_new_file` in [config.rs](../../../crates/radius-server/src/config.rs); tests in [startup_config_tests.rs](../../../crates/radius-server/tests/startup_config_tests.rs) and `example_is_refused_until_placeholders_are_replaced`)
- ✅ Per-client configuration
- ✅ Client CIDR network validation
- ✅ Cargo features `tls`, `observability` (default) and `revocation`
- ✅ `accounting_backend` selection rules checked at load *(v0.14.0)*: `file` needs `accounting_log_path`, `postgres` needs `accounting_database`, a key of a store that is not selected is refused, and `accounting_retention_days` is refused with every backend, with a migration message; see RFC 2866 (tests `accounting_*` in [config.rs](../../../crates/radius-server/src/config.rs), including `accounting_errors_never_echo_secrets`)
- ⚠️ Keys parsed but not used by the binary: the deprecated `max_bandwidth_bps` (a warning is logged at load) *(v0.14.0: `max_concurrent_connections` is now enforced)*; a `proxy` block is ignored under `transport = "radsec"`; `users[].attributes` is listed by `GET /api/v1/users` but never sent in an Access-Accept
- ⚠️ `PUT /api/v1/policy` and `POST /api/v1/policy/dry-run` ignore unknown keys in the request body: a policy set with a misspelled `condition` is stored without it and matches every request. A condition field that belongs to another condition type is refused with 422 *(v0.14.0)* (test `policy_put_refuses_a_misplaced_condition_field`). All other checks are those of the file *(v0.14.0)*: both answer 400 to a policy that they refuse
- ⚠️ A JSON array where a block is expected is read by position (for example `["::", 1812]`); extra elements are refused

**Management**:

- ✅ Structured logging with tracing
- ✅ Audit logging
- ✅ Management API with mTLS and ABAC (`/api/v1/status`, `clients`, `users`, `sessions`, `policy`, `policy/dry-run`, `dictionary`, `coa`)
- ✅ Health endpoints (`/health`, `/health/ready`, `/health/live`) and Prometheus `/metrics`
- ✅ Cache statistics
- ✅ Rate-limit drop, refusal and close counters by reason, and the tracked-source gauge, in `/metrics` *(v0.14.0)*
- ⚠️ Per-source rate-limit statistics (`RateLimiter::get_stats`, `get_client_stats`): library API only, not exposed by `/metrics` (no IP labels, by design) or the management API
- ✅ `radius_accounting_records_not_stored_total` (accounting records that got no Accounting-Response because they were not stored) and `radius_radsec_connections_closed_total{reason="accounting_not_stored"}` in `/metrics`; `radius_retransmissions_replayed_total` also counts Accounting-Response replays *(v0.14.0)*
- ⚠️ Accounting CSV/JSON reports: PostgreSQL accounting library API only, not reachable from the binary or the management API

---

### ❌ Not Implemented

#### Hot Reload Configuration (SIGHUP)

**Status**: Deferred to future release
**Priority**: MEDIUM
**Impact**: Requires server restart for configuration changes
**Note**: Since v0.9.0 `SIGHUP` reloads only the management API access policy (`mgmt.access_policy_file`); clients, secrets, and transport settings still require a restart. The RADIUS authorization policy can be replaced at runtime through `PUT /api/v1/policy` (validated, optionally persisted to `POLICY_FILE`) and takes effect without a restart.

---

#### Secret Rotation

**Status**: Not implemented
**Priority**: MEDIUM
**Workaround**: Update config and restart server

---

## Attribute Handling

### ✅ Implemented

- ✅ Named types (`AttributeType`) for 1–16, 18–20, 22–53, 60–63, 69, 79, 80, 87, 95, 101 and 102; other types (e.g. 55 Event-Timestamp, 64–68, 70–78, 81–86, 88, 89) are carried as raw type/value pairs
- ✅ EAP-Message (Type 79)
- ✅ Message-Authenticator (Type 80)
- ✅ Accounting attributes (Types 40-53)
- ✅ Attribute encoding/decoding
- ✅ Length validation

---

### ⚠️ Partial

#### 1. Vendor-Specific Attributes (Type 26)

**Status**: Sub-attribute codec implemented (`radius_proto::attributes::VendorSpecific`:
Vendor-Id + vendor-type/vendor-length TLVs, RFC 2865 §5.26), used for the RFC 2548
MS-MPPE keys
**Priority**: MEDIUM
**Missing**: Vendor dictionaries / named vendor attributes in policy reply attributes

---

#### 2. Strict Attribute Validation ⚠️ MOSTLY IMPLEMENTED

**Priority**: LOW
**Implemented** (`crates/radius-proto/src/validation.rs`):

- ✅ Enumerated value validation (Service-Type, Framed-Protocol, Framed-Routing, Framed-Compression, Login-Service, Termination-Action) in strict mode; Acct-Status-Type presence required on Accounting-Request
- ✅ Length checks, 4 octets each, in both modes: integers NAS-Port (5), Service-Type (6), Framed-Protocol (7), Framed-Routing (10), Framed-MTU (12), Framed-Compression (13), Login-Service (15), Login-TCP-Port (16), Session-Timeout (27), Idle-Timeout (28) and Termination-Action (29); addresses NAS-IP-Address (4), Framed-IP-Address (8), Framed-IP-Netmask (9) and Login-IP-Host (14). So a Framed-MTU that is not 4 octets long is refused, not ignored (test `a_malformed_framed_mtu_is_refused_before_the_conversation`)
- ✅ String attribute validation
- ⚠️ User-Name, Filter-Id, Reply-Message, Callback-Number, Callback-Id, Called-Station-Id, Calling-Station-Id and NAS-Identifier must be valid UTF-8, in both modes. RFC 2865 §5.32 says that a robust implementation SHOULD support NAS-Identifier as undistinguished octets, so a name in Latin-1, for example, is refused although it is legal. Known limitation

**Missing**:

- ❌ Range checks on non-enumerated integers (e.g. Session-Timeout bounds)
- ❌ Cross-attribute consistency beyond the password/EAP mutual-exclusion rules

---

#### 3. Required Attributes Enforcement ✅ IMPLEMENTED

**Priority**: -
**Enforced** for Access-Request in both validation modes:

- ✅ User-Name required
- ✅ Exactly one of User-Password or CHAP-Password, or EAP-Message with neither (RFC 3579 §3.1)
- ✅ NAS-IP-Address or NAS-Identifier required (⚠️ NAS-IPv6-Address alone is not accepted, although RFC 3162 §2.1 allows it)
- ✅ Message-Authenticator required when EAP-Message is present (RFC 3579 §3.1, §3.2), or when the UDP client sets `require_message_authenticator` *(v0.15.0)*

- ✅ At most one User-Name, User-Password, CHAP-Password, CHAP-Challenge and State *(unreleased)* (RFC 2865 §5.44; test `an_access_request_has_one_of_each_credential_attribute`; interop 44, 44h). ⚠️ Repeats of the other attributes that §5.44 allows once are not refused

**What the NAS gets** *(unreleased)*: an authentic Access-Request that cannot be accepted gets a signed Access-Reject without a reason (RFC 2865 §4.1, §4.3), with an EAP-Failure if it was an EAP login. Before, it got no answer. The reason is in the log and in the `auth_failure` audit record (`access-request refused: …`). The checks run in this order ([access_request.rs](../../../crates/radius-server/src/access_request.rs), [server.rs](../../../crates/radius-server/src/server.rs)):

1. The packet is decoded, and its code must be served on this port. If not: no reply.
2. A wrong Message-Authenticator: no reply. A missing one: no reply if the request has EAP-Message, if the client must send the attribute, or if the request has no credentials at all (RFC 3579 §3.3 Note 1, SHOULD).
3. Duplicate cache.
4. Attribute validation, required and repeated attributes, NAS-Identifier of the client: Access-Reject.
5. Proxy routing. A User-Password that the proxy cannot decrypt: Access-Reject.
6. A CHAP-Password that is not 17 octets: Access-Reject. Then the login itself.

A request without User-Password, CHAP-Password and EAP-Message (for example MS-CHAP) gets an Access-Reject also if its realm belongs to a home server. Status-Server skips step 4, because RFC 5997 §3 has other attributes ignored; invalid Accounting-Requests stay without an answer, because accounting has no reject (RFC 2866 §5).

Evidence: known-answer vectors from [access_reject_vector.py](../../../tests/vectors/access_reject_vector.py) in `refusals_match_the_known_answer_vectors`; tests `a_refused_request_gets_a_signed_reject_without_a_reason`, `an_unauthentic_request_is_discarded_silently`, `no_credentials_and_no_message_authenticator_is_silent`, `the_proxy_refuses_what_it_must_not_forward`, `status_server_is_answered_whatever_else_it_carries`, `an_invalid_accounting_request_stays_silent`; interop scenario 44.

**Known limitations**:

- ⚠️ A packet whose attribute list cannot be decoded gets no reply (RFC 2865 §5: SHOULD be an Access-Reject for an Access-Request with an invalid attribute Length). Its authenticity cannot be checked
- ⚠️ No reply when the proxy has no usable home server, no free Identifier or a full cache. The NAS's retransmission is tried again
- ⚠️ No reply to a request with five or more Proxy-States, or one that the proxy's own Proxy-State takes over 4096 octets, although RFC 2865 §4.1 says that an appropriate reply MUST be transmitted. Retransmissions are dropped until `request_cache_ttl` has passed
- ⚠️ Three kinds of legal request now get a final Access-Reject, where a NAS used to time out and could try its next server: only NAS-IPv6-Address, Service-Type above 13 in strict mode, and text attributes that are not UTF-8 (NAS-Identifier included)
- ⚠️ No State in an Access-Accept for an EAP login (RFC 5080 §2.1.1 SHOULD); no function of this server would use it

---

## Testing

### ✅ Implemented

**Test Coverage**:

- ✅ Unit and integration tests across the workspace (counts below)
- ✅ Integration tests for accounting (library handlers), and for the binary's accounting pipeline over real UDP in `tests/accounting_persistence_tests.rs` *(v0.14.0)*: a Stop for an unknown session answered (memory), Start / Interim-Update / Stop written to the file store with a retransmission written once, no response and a reprocessed retransmission after a store failure, a malformed counter neither answered nor written, and a bad Request Authenticator writing nothing
- ✅ EAP-TLS unit tests (`eap_tls_tests` in `eap.rs`, `eap_auth.rs`), including peer identity binding and anonymous NAI tests (`peer_identity.rs`, `eap_tls_mppe_tests` in `eap_auth.rs`) *(v0.14.0)*
- ✅ EAP-TEAP identity binding tests: Phase 1 certificate bound to the inner identity, inner-identity authorization and the anonymous outer identity (`eap_teap.rs`, `eap_tls_mppe_tests` in `eap_auth.rs`, `config.rs`), plus an end-to-end policy and audit test through `RadiusServer::process_request` *(v0.14.0)*
- ✅ Rate limiting tests (41 tests in `ratelimit.rs`: cap under many sources and concurrent inserts, sweep, fail-closed `tracker_full`, slot release on error, panic and cancellation; plus admission tests in `server.rs` and `radsec.rs` over real sockets: unauthorized sources create no state, silent discard on UDP, RadSec backpressure and close, connection caps, handshake, idle and write timeouts) *(v0.14.0)*
- ✅ Cache tests
- ✅ Configuration validation tests
- ✅ Known-answer vectors for wire and key-derivation code (CHAP, EAP-TEAP key schedule, OCSP request bytes, CRL/OCSP fixtures, the TLS 1.2 `access_denied` and `unknown_ca` and the plaintext `handshake_failure` alert records *(v0.14.0)*); the TLS 1.3 alert ciphertext has no vector and is checked by OpenSSL decrypting it in interop

**Test Results** (2026-12-23, with Extended Master Secret required for EAP, the Reply-Message and EAP Identifier change and Message-Authenticator of home server replies, `cargo test --workspace --all-targets --all-features`; 1822 passed, 0 failed, 63 ignored without `--all-features`):

```text
passed: 2021   failed: 0   ignored: 65
```

The 65 ignored tests are 62 that need a live PostgreSQL (54 for the accounting schema, role and upgrade in `accounting/pg_schema/`, six in `accounting/postgres.rs`, two in `tests/postgres_tests.rs`; the CI job `PostgreSQL Live Tests` runs all 62), a helper spawned as a child process by a PostgreSQL bridge test, and two placeholder revocation integration tests with no body. Two Linux-only tests (`write_failure_on_dev_full_is_err`, `dev_full_pipeline_sends_no_response_and_reprocesses`) are not in this count (the run was on macOS; CI runs them). Doc-tests are not included (`--all-targets`).

Measured again on 2026-12-26 with the proxy timeout change and the per-client Message-Authenticator setting *(v0.15.0)*: 2048 passed, 0 failed, 65 ignored; 1849 passed, 0 failed, 63 ignored without `--all-features`. With the proxy answer and replay change, the same day: 2073 passed, 0 failed, 65 ignored; 1874 passed, 0 failed, 63 ignored without `--all-features`. With the shorter proxy timers, on 2026-12-27: 2084 passed, 0 failed, 65 ignored; 1885 passed, 0 failed, 63 ignored without `--all-features`. With the proxy failover, the same day: 2134 passed, 0 failed, 65 ignored; 1935 passed, 0 failed, 63 ignored without `--all-features`.

---

### ⚠️ Partial Testing

**Areas with Limited Coverage**:

- Malformed packet handling (basic tests present)
- **Windows and Apple supplicants**: none was tested. The stricter EAP-TLS and EAP-TEAP rules for alerts, acknowledgements and data behind the Finished message *(unreleased)* are shown only with eapol_test (wpa_supplicant 2.12) and unit tests
- The inbound RadSec listener: no interop scenario has a RadSec client; its evidence is unit and integration tests
- CoA/Disconnect: known-answer vectors, unit tests and tests over a live TLS connection, but no NAS of another vendor
- TEAP over TLS 1.3: the one supplicant tested has the same departure from RFC 9930 §1 as this server
- Unit tests only, no interop evidence: refused session resumption on RadSec and the management API, closed RadSec connections after protocol faults, home servers that are slow or do not answer Status-Server, MS-CHAP-MPPE-Keys and single MS-MPPE keys through the proxy, EAP-TLS with `strip_realm`
- Load testing (manual; a Criterion benchmark suite exists in `benches/`)
- LDAP backend: no test against Active Directory; OpenLDAP 2.6 is exercised end to end by interop scenarios 25, 27a and 28a *(v0.14.0)*. PostgreSQL: the 62 `PGTEST_*` live-database tests are ignored in a plain `cargo test`; the CI job `PostgreSQL Live Tests` (`tests/postgres-live.sh`) runs them against PostgreSQL 18 and fails unless all 62 pass *(v0.14.0)*. The TLS transport, SCRAM-SHA-256 login and the accounting schema and role check are exercised against PostgreSQL 18 by interop scenario 18, and the binary's PostgreSQL authentication backend by scenarios 26, 27b and 28b *(v0.14.0)*. Accounting through PostgreSQL is exercised end to end by interop scenarios 28c and 29 *(v0.14.0)*. Not tested: PostgreSQL versions other than 18, `pg_cron`, the live-database tests over TLS

**Unreleased changes**: at 4bc3a5c, `cargo test --workspace --all-targets` had 2091 passed, 0 failed, 63 ignored (2026-12-29; v0.15.0: 1935 without `--all-features`). With all features, `radius-server` had 1595 passed and `radius-proto` 646. ⚠️ In the first of two runs of `radius-server` one test failed, `qa_unknown_user_and_refused_cost_one_aws_lc_derivation`: it compares times and can fail on a loaded machine. Its code is the same as in v0.15.0. Interop scenarios 44 (requests that are refused, and PAP with an `eap` block, 44g), 45 (Framed-MTU for EAP-TLS and EAP-TEAP) and 46 (`strip_realm` and the User-Name of the Access-Accept), the third and fourth part of scenario 15 (Responses of the wrong Type, Error-Cause 202) and User-Name checks in scenarios 4, 6, 10 and 11 were added. The last run, on the same commit, had 857 checks and no failure. The other numbers in this section are those of v0.15.0.

**Interoperability**: ✅ automated harness (`tests/interop/run.sh`) against FreeRADIUS 3.2.7 and eapol_test / radclient from wpa_supplicant 2.12, covering UDP, RadSec, the proxy, EAP-TLS (including SubjectAltName identity binding and anonymous NAI, scenarios 19–23, the `access_denied` TLS alert on identity rejects, scenarios 20 and 23a–23c, and the alerts of other failed handshakes, scenarios 5, 7, 16 and 31a–31c, *v0.14.0*), EAP-TEAP (including the Phase 1 certificate bound to the inner identity and the anonymous outer identity, scenarios 24a–24e, no TLS alert on its Phase 2 rejects, scenarios 13 and 24b, and the alert of a failed Phase 1 handshake, scenarios 31d and 31e, *v0.14.0*), CRL revocation, Status-Server, the accounting port and proxy realm matching (mixed-case realm routed with the User-Name unchanged, label boundary, scenarios 3a–3b, *v0.14.0*), EAP-TLS session resumption over TLS 1.3 and 1.2, a full handshake with it turned off and EAP-TEAP reauthentication (scenarios 35a–35e, *v0.14.0*), the authorization policy with a sent, missing and repeated attribute, `present`, and a default profile without policy sets (scenarios 36a–36g, *v0.14.0*), a TLS 1.2 client without Extended Master Secret (scenarios 37a–37d, *v0.14.0*), no Reply-Message in a reply to an EAP login (scenarios 23, 24, 31, 36, 37a and 38, *v0.14.0*), an EAP-Message split after its first octet (scenario 38, *v0.14.0*), PAP without Message-Authenticator through the proxy (scenario 39, *v0.14.0*), a home server that never answers (scenario 40, *v0.15.0*), a client that must send a Message-Authenticator (scenario 41, *v0.15.0*), a NAS that lost the proxy's answer (scenario 42, *v0.15.0*), and a pool whose first home server never answers and EAP-TLS in a `round_robin` pool (scenario 43, *v0.15.0*): 450 in-container assertions in scenarios 1–17, 19–24 and 31–43 plus 78 host-side checks (including that the `usg-home-teapcert` server runs as UID/GID 65534); against PostgreSQL 18, the PostgreSQL TLS bridge (scenario 18: 30 in-container assertions plus 10 host-side checks, *v0.14.0*); and the binary's authentication backends against OpenLDAP 2.6 and PostgreSQL 18 (scenarios 25–28: 27 radclient assertions, 13 checks of the directory's, database's and servers' logs, 9 startup refusals against classical-only peers and 4 outage checks, *v0.14.0*); and the binary's accounting stores (scenarios 28c, 29 and 30: 33 assertions from the `nas` container, including a raw NAS that verifies each Response Authenticator and the byte-identical replay, and 49 host-side checks of the PostgreSQL rows and privileges, the startup of over-privileged roles, the JSON Lines file, the logs and the not-stored metric, *v0.14.0*): 703 checks in all, with the 14 of scenarios 32–34 (run passed 703/0 on 2026-12-27 with scenario 43; 667/0 on 2026-12-26 with the default timers in scenario 40; 666/0 the same day with scenario 42; 652/0 the same day with scenarios 40 and 41; 637/0 on 2026-12-23 with scenario 39; 630/0 the same day with scenario 38; 605/0 the same day with scenario 37; 578/0 the same day with scenario 36; 527/0 the same day with the slow revocation checks and on 2026-12-22; 481/0 on 2026-12-22 before scenario 35; earlier runs passed 467/0 the same day with the NAS identity and Acct-Delay-Time checks, 451/0 the same day with the reauthentication scenarios; 451/0 the same day with the alerts of failed handshakes, 393/0 the same day with the append-only checks, merged with the log-escaping and secret-wiping changes, 373/0 the same day before the append-only checks, 295/0 on 2026-12-21 with the backend scenarios, 304/0 the same day with scenarios 3a–3b, 317/0 the same day with the TLS-alert assertions, and 342/0 the same day with the accounting scenarios); runs in CI (`.github/workflows/interop.yml`). See [INTEROP_TESTING.md](../development/INTEROP_TESTING.md)

---

## Documentation

### ✅ Implemented

**Comprehensive Documentation**:

- ✅ Protocol guides (EAP-TLS, Accounting, etc.)
- ✅ Usage examples
- ✅ API reference documentation
- ✅ Configuration examples
- ✅ Certificate generation guides
- ✅ Troubleshooting guides
- ✅ Development roadmap
- ✅ RFC compliance analysis (this document)

**Files**:

- [docs/docs/protocol/](../protocol/) - Protocol documentation
- [docs/docs/examples/](../examples/) - Usage examples
- [docs/docs/api/](../api/) - API reference
- [docs/docs/development/](../development/) - Development guides
- [docs/docs/configuration/](../configuration/), [docs/docs/proxy/](../proxy/), [docs/docs/security/](../security/), [docs/docs/backends/](../backends/), [docs/docs/deployment/](../deployment/) - Configuration, proxy, security, backend and deployment guides

---

## Implementation Status Summary

### Priority 1 (CRITICAL) - ✅ COMPLETE (bandwidth throttling deprecated)

1. ✅ **Client Validation** (v0.3.0) - Per-client secrets and IP validation
2. ✅ **Rate Limiting** (v0.3.0; both transports *(v0.14.0)*) - Per-source and global request rate limiting on UDP and RadSec with bounded, fail-closed source tracking; residual risks under Rate Limiting (RFC 2865)
3. ✅ **Duplicate Detection** (v0.3.0) - Replay attack prevention
4. ✅ **Structured Logging** (v0.3.0) - tracing framework with audit logging
5. ✅ **Concurrent Connection Limits** *(v0.14.0)* - `max_concurrent_connections` enforced per source IP (UDP in-flight requests, RadSec connections); RadSec global cap `radsec_max_connections` and handshake, idle and write timeouts
6. ⚠️ **Bandwidth Throttling** - Deprecated *(v0.14.0)*: `max_bandwidth_bps` is accepted, ignored and warned about at load; the per-client request rate bounds traffic instead

### Priority 2 (HIGH) - ⚠️ MOSTLY COMPLETE

1. ✅ **EAP Support** (v0.5.0) - EAP-TLS over TLS 1.2 and 1.3; ❌ open RFC 9190 requirements, see EAP-TLS
2. ✅ **Accounting** (v0.4.0; persistence v0.14.0) - `accounting_backend` selects memory, a per-pod JSON Lines file or PostgreSQL; the Accounting-Response is sent only after the durable write (RFC 2866 §2) and replayed for retransmissions; PostgreSQL records append-only for the server's role, with in-database retention; exports remain library API; limitations under RFC 2866
3. ✅ **Access-Challenge** (v0.5.0) - Multi-round authentication for EAP
4. ⚠️ **Authentication Backends** - One backend per server, chosen by `auth_backend`: in-memory `users`, LDAP or PostgreSQL *(LDAP and PostgreSQL v0.14.0)*, both remote backends over TLS 1.3 / ML-KEM-1024; LDAP and PostgreSQL authenticate PAP only (CHAP rejected, any `eap` block refused with either)
5. ✅ **CHAP Support** (v0.2.0) - Challenge/response with CHAP-Challenge fallback to the Request Authenticator
6. ✅ **Message-Authenticator** (v0.3.0, required on EAP since v0.10.0) - HMAC-MD5 verification and generation
7. ✅ **RadSec** (v0.10.0; outbound v0.14.0) - TLS 1.3 / ML-KEM-1024 mutual-TLS transport, default for config files; the proxy (which runs only behind a UDP NAS hop) reaches `transport = "radsec"` home servers over one persistent connection each, watched by Status-Server per RFC 6613
8. ⚠️ **CoA/Disconnect** (v0.10.0) - Server-originated over RadSec via the management API; replies fully checked *(unreleased)*; no Event-Timestamp is sent, and no NAS of another vendor was tested

### Priority 3 (MEDIUM) - ⚠️ PARTIAL

1. ⚠️ **EAP-TLS** (v0.5.0) - Implemented; no OCSP stapling, and a login can be denied after its success indication over TLS 1.3 (accepted gaps)
2. ⚠️ **EAP-TEAP** (RFC 9930; v0.7.x Phase 1+2, completion and interop
   v0.13.0) - Phase 1 tunnel and Phase 2 TLV protocol through the RADIUS
   handler: §3.10 fragmentation in both phases and directions, §3.1 version
   negotiation, §4.2.13 Crypto-Binding TLV with §6.3 Compound-MACs over the
   BUFFER, §6.2 / §6.4 key schedule with the negotiated cipher suite's hash,
   §3.6.6 protected termination with Intermediate-Result + Result +
   Crypto-Binding, RFC 3748 §5.3.1 EAP-Nak method switching. Interoperable
   with wpa_supplicant 2.12 (`eapol_test`, TLS 1.3 and TLS 1.2, direct and
   through the proxy, MS-MPPE keys matching). ❌ Over TLS 1.3 the key schedule
   is not the one that RFC 9930 §1 requires (accepted gap). Inner methods producing real
   keying material (e.g. EAP-MSCHAPv2) are still pending; the only inner
   method the server runs, Basic-Password-Auth, uses the zero IMSK of §6.2.1
   (the library's inner EAP-MD5 handler verifies the response since an
   v0.14.0 fix, unit KATs only, and is not used by the server).
   Basic-Password-Auth fails closed
   (no stored password, empty password → Result=Failure; constant-time
   comparison of SHA-384 digests, independent of the password length,
   v0.14.0), Phase 2 rounds are bounded, and TEAP is off by default
   (`eap.enable_teap`). The inner identity is the authorized identity, a
   Phase 1 client certificate must name it, and anonymous outer identities
   are opt-in (`eap.teap_tls.allow_anonymous_identity`; v0.14.0).
3. ✅ **Proxy-State** - Echoed unmodified and in order in every reply;
   ordering tests on Access-Accept/Reject/Challenge, Accounting-Response and
   Status-Server
4. ❌ **Hot Configuration Reload** - Deferred (only the mgmt access policy reloads on SIGHUP; the authorization policy is replaceable through `PUT /api/v1/policy`)
5. ✅ **Health Monitoring** - Status-Server per RFC 5997 (Message-Authenticator required and verified, reply code by port, Proxy-State echoed, proxy answers locally) and conformant home-server probes (v0.13.0); replies are not tied to backend health
6. ✅ **Certificate Revocation (CRL/OCSP)** - CRL (static files + Distribution Points) and OCSP checking of EAP-TLS supplicant and RadSec NAS certificates via the `revocation` block, fail-closed by default (v0.12.0); CRL signatures (RFC 5280 §6.3.3), crlNumber monotonicity, OCSP response signatures and responder authorization (RFC 6960 §3.2, §4.2.2.2) verified, intermediates checked (v0.14.0)
7. ✅ **MS-MPPE Keys** - MS-MPPE-Send/Recv-Key (RFC 2548 §2.4) attached to EAP Access-Accepts (v0.11.0)

### Priority 4 (LOW) - ❌ NOT PLANNED

1. ⚠️ **Vendor Attributes** - Type 26 codec and RFC 2548 MS-MPPE keys implemented; vendor dictionaries not prioritized
2. ⚠️ **Tunnel Attributes** - Tunnel-Password (69) codec + proxy re-encryption; tagged Tunnel-Type / Tunnel-Medium-Type / Tunnel-Private-Group-ID from policy for VLAN assignment; the rest is a future enhancement
3. ❌ **CoA/Disconnect over UDP** - Only the RadSec path shipped (v0.10.0)
4. ❌ **DTLS (RFC 7360)** - Not planned; RadSec is TLS-only
5. ✅ **Accounting on a dedicated 1813 socket** - `accounting_port` (integer, default 1813 | `"shared"` | `"disabled"`); Accounting-Response from source port 1813 (v0.13.0)

---

## Compliance Summary Matrix

| Feature | RFC | Status | Version | Priority | Notes |
|---------|-----|--------|---------|----------|-------|
| Basic Auth (PAP) | 2865 | ✅ Complete | v0.1.0 | - | Core functionality; refused with an Access-Reject when an `eap` block is configured *(unreleased)* |
| Client Validation | 2865 | ✅ Complete | v0.3.0 | CRITICAL | Production-ready; optional per-client `nas_identifier` binding; a NAS-Identifier that is missing or different gets an Access-Reject *(unreleased)* |
| Per-Client Secrets | 2865 | ✅ Complete | v0.3.0 | CRITICAL | Security requirement |
| Request Deduplication | 2865 | ✅ Complete | v0.3.0 | HIGH | Replay protection |
| Access-Challenge | 2865 | ✅ Complete | v0.5.0 | HIGH | For EAP |
| Rate Limiting | - | ✅ Complete | v0.3.0 / v0.14.0 (both transports) | CRITICAL | Per-source and global token buckets on UDP and RadSec; bounded source map (`rate_limit_max_tracked_sources`, fail closed); UDP authorizes before any limiter state; RadSec backpressure then discard-and-close (RFC 6613 §2.6.4); spoofed UDP sources inside an authorized CIDR can exhaust a NAS's budget (fails closed) |
| Concurrent Limits | - | ✅ Complete | v0.14.0 | CRITICAL | `max_concurrent_connections` per source IP (UDP in-flight requests, RadSec connections), RadSec global cap and handshake/idle/write timeouts; no TCP keepalive, no new-connection rate limit, no connection-lifetime limit |
| Bandwidth Throttling | - | ⚠️ Deprecated | v0.14.0 | LOW | `max_bandwidth_bps` accepted, ignored and warned about at load; the per-client request rate bounds traffic |
| Accounting | 2866 | ✅ Persisted (file / PostgreSQL) | v0.4.0 / v0.14.0 (persistence) | HIGH | `accounting_backend` `memory` (default, not durable) / `file` (per pod, 0600, `O_NOFOLLOW`, escaped JSON Lines, `sync_data`) / `postgres` (one transaction per event, `synchronous_commit = on`, TLS 1.3 / ML-KEM-1024); Accounting-Response only after the durable write, none on a store failure (counter, release, RadSec close); byte-identical retransmissions answered from the cache; PostgreSQL records append-only for the server's role (AU-9), with in-database retention by a separate role; at-least-once; sessions keyed by source address, NAS and Acct-Session-Id, closed by Accounting-On and Accounting-Off, with event times from Acct-Delay-Time; ⚠️ role check at startup only, session table is a summary (events are authoritative), NAS identity within one source address is the sender's claim, malformed integer / missing Acct-Session-Id or User-Name never answered, replay after the cache TTL recorded again; exports library API only; not every attribute is stored, see RFC 2866 |
| EAP-TLS | 5216 | ✅ Implemented | v0.5.0 / v0.14.0 (SAN binding) | HIGH | Modern auth; §5.2 Peer-Id bound to the User-Name by rfc822Name / UPN / dNSName SAN, Subject CN only without such a SAN (v0.14.0; interop scenarios 19–21); binding only with `require_client_cert = true` or a presented certificate; requires identical identities (deviation from the §5.2 SHOULD NOT); §2.1.3 `access_denied` TLS alert before the EAP-Failure on identity rejects, TLS 1.3 and 1.2 (v0.14.0; interop 20, 23a–23c); other failed handshakes send rustls's own alert (v0.14.0; interop 5, 7, 16, 31a–31c); session resumption by session ID after a re-check (§2.1.2, v0.14.0; interop 35c); TLS 1.2 without Extended Master Secret refused (RFC 7627 §5.4, v0.14.0; interop 37a); ASCII/A-label comparison only; alerts, `close_notify` and other data no longer count as the acknowledgement, and Framed-MTU is respected (unreleased; interop 4 and 45 for sizes, unit tests for the refusals) |
| EAP-TLS over TLS 1.3 | 9190 | ⚠️ Partial; §2.1.8 opt-in | v0.11.0 / v0.14.0 (§2.1.8, §2.1.4 alert, re-checked resumption) | HIGH | ❌ No OCSP stapling (§5.4 MUST) and ❌ an EAP-Failure can follow the commitment message when policy denies a login (§2.5), both accepted gaps; ⚠️ revocation checking is off unless configured (§5.4 MUST), and without `require_client_cert` an unauthenticated name is authorized (§2.2 MUST NOT). Exporter labels, §2.5 commitment message, EAP-Key-Name; verified against eapol_test. §2.1.4 / Figure 6: identity rejects send an encrypted fatal `access_denied` alert, then EAP-Failure, no commitment (v0.14.0; interop 20, 23a, 23b). Other failed handshakes send rustls's own alert the same way (v0.14.0; interop 5, 7, 16, 31a). Resumption (§2.1.3, RFC 9427 §4) after certificate, revocation, identity and age are checked again (§5.7), at most 8 hours, off with `eap.tls_session_resumption = false` (v0.14.0; interop 35b, 35e). §2.1.8 anonymous NAI supported — opt-in (`eap.tls.allow_anonymous_identity`, default `false`; requires `require_client_cert = true` and `ca_path`); TLS 1.3 only; recognised forms `@realm` and `anonymous@realm` (case-insensitive `anonymous`); authorized as the certificate Peer-Id (§2.1.7, §2.2), returned as User-Name (interop scenarios 22–23). ⚠️ With the option off (the default), an anonymous outer identity is rejected (`anonymous_identity_disabled`); a deployment serving RFC 9190 peers that hide their identity must enable it. ⚠️ Other privacy-NAI forms are treated as named identities; no CUI |
| MS-MPPE-Send/Recv-Key | 2548 | ✅ Complete | v0.11.0 | HIGH | Required for the 802.11i 4-way handshake; proxied replies: each key re-keyed on its own, in place, and MS-CHAP-MPPE-Keys (§2.4.1) too *(unreleased; known-answer vectors, no interop)* |
| Vendor-Specific codec | 2865 §5.26 | ✅ Complete | v0.11.0 | MEDIUM | Sub-attribute encode/decode; no dictionaries |
| Tunnel attributes | 2868 | ⚠️ Partial | v0.11.0 | LOW | Tunnel-Password codec + proxy re-key; tagged Tunnel-Type / Tunnel-Medium-Type / Tunnel-Private-Group-ID (tag 1) from policy for VLAN assignment; no other tunnel attribute codecs |
| EAP Framework | 3748 | ⚠️ Partial | v0.5.0 | HIGH | Lock step, Identifier and Type matching, Nak, bounded sessions; a Response of the wrong Type is ignored up to five times (Error-Cause 202, RFC 3579 §2.2) *(unreleased; interop 15)*; Type 4 (MD5-Challenge) is deliberately not offered (§5 MUST), no Notification is sent |
| Audit Logging | - | ✅ Complete | v0.3.0 | HIGH | Authentication, rate-limit, unauthorized-client, connection-limit, missing-Message-Authenticator *(v0.15.0)* and duplicate events (drop and refusal events sampled per event type, v0.14.0); accounting, configuration changes and start/stop not audited |
| LDAP Backend | 4511 §4.14 / 4513 / 4515 | ⚠️ PAP only | v0.6.0 / v0.14.0 | MEDIUM | Wired into the binary through `auth_backend = "ldap"` (v0.14.0), PAP only: CHAP gets Access-Reject, any `eap` block refused, group mappings typed, allow-listed and fail closed; `ldaps://` and StartTLS on TLS 1.3 / AES-256-GCM-SHA384 / ML-KEM-1024 only (usg-fips-tls), `ca_path` required, `verify_tls = false` and mixed TLS/cleartext lists rejected, cleartext Bind only with `allow_cleartext_bind`; User-Name escaped in the search filter (RFC 4515 §3), empty credentials and ambiguous searches rejected; Active Directory (SChannel) unsupported over TLS; no revocation check of the directory certificate; interop against OpenLDAP 2.6 / OpenSSL 3.5 (scenarios 25, 27a, 28a), no Active Directory test |
| PostgreSQL Backend | 8446 / PostgreSQL protocol v3 / 5802 + 7677 | ⚠️ PAP only | v0.6.0 / v0.14.0 | MEDIUM | Wired into the binary through `auth_backend = "postgres"` (v0.14.0), PAP only (CHAP rejected, any `eap` block refused); stored passwords PBKDF2-HMAC-SHA-512 PHC only, 210000 ≤ i ≤ 10000000, salt ≥ 16 and key ≥ 32 octets; attributes typed, allow-listed and fail closed; TLS 1.3 / AES-256-GCM-SHA384 / ML-KEM-1024 only (usg-fips-tls) through an in-process bridge, parameters re-checked after the handshake, `ca_path` required as the only trust anchors with host-name verification, URL keys removed, cleartext only with `allow_cleartext`; MD5 and cleartext password authentication refused, SCRAM-SHA-256 without channel binding; no revocation check of the database certificate; PostgreSQL ≥ 18 with OpenSSL ≥ 3.5 required; interop against PostgreSQL 18 (scenarios 18, 26, 27b, 28b); parameterized queries |
| Status-Server | 5997 | ✅ Implemented | v0.13.0 | LOW | Message-Authenticator required and verified, Access-Accept / Accounting-Response by port, proxy answers locally, probes conformant; ⚠️ Proxy-State is echoed, which RFC 5997 does not provide for (§3: attributes the RFC does not name MUST be ignored in the request and SHOULD NOT be in the reply), a known limitation; reply not tied to backend health, no enable/disable switch (§4.2 SHOULD); home servers without Status-Server support stay in use over UDP, and probes can be turned off for each *(unreleased)* |
| CHAP | 2865 | ✅ Complete | v0.2.0 | LOW | CHAP-Challenge or Request Authenticator |
| Message-Authenticator | 2869 / 3579 | ✅ Complete | v0.3.0 / v0.10.0 | HIGH | Required on EAP requests since v0.10.0, and on every Access-Request of UDP clients that set `require_message_authenticator` (v0.15.0, default off); no "limit Proxy-State" setting; verified on home server replies, required from UDP home servers and sent on every Access reply (v0.14.0); checked in CoA/Disconnect replies (RFC 5176 §3.4) *(unreleased)*; not checked in an Accounting-Request, where RFC 3579 §3.3 does not allow it |
| RadSec | 6614 | ✅ Implemented | v0.10.0 (inbound) / v0.14.0 (outbound) | HIGH | TLS 1.3 + ML-KEM-1024 mTLS, inbound listener and proxy → home-server link (per home server `transport = "radsec"`, fixed `"radsec"` secret, home-server certificate revocation); no DTLS, no certificate pinning/PSK; inbound connection caps, handshake/idle/write timeouts and request rate limiting (v0.14.0); proxy inactive (and a `proxy` block silently ignored) under an inbound RadSec listener, so RadSec-in and RadSec-out cannot be combined; no TLS session resumption, so a NAS certificate is checked on every connection *(unreleased)*; NAS identified by its CN alone |
| RADIUS over TCP rules | 6613 | ⚠️ On RadSec links | v0.14.0 | LOW | No retransmission on a connection, close on protocol violation, Status-Server watchdog on the reserved Identifier 0, the proxy's own Identifiers (at most 255 in flight); inbound: close on protocol faults *(unreleased)*, configurable connection limits and idle timeout (§2.6.7), over-limit requests delayed then discard-and-close; requests of one inbound connection run one after another, so a slow one delays the rest, CoA and the watchdog; no TCP keepalive, new-connection rate limit or connection-lifetime limit inbound; watchdog departures from RFC 3539 §3.4.1 |
| RADIUS Proxy | 2865 §2.3 | ⚠️ Partial | v0.7.x / v0.14.0 | MEDIUM | Only behind a UDP (`udp-insecure`) NAS hop; UDP or (v0.14.0) RadSec upstream; secret re-keying on both legs; Accounting-Request not proxied; Identifiers allocated per upstream path, User-Password re-keyed as octets (v0.14.0; interop 32 to 34); one answer when a reply and the timeout coincide, EAP-Failure in the proxy's own Access-Reject (v0.15.0; interop 40); a request that gets no reply ends in that reject, and a retransmitting NAS gets a proxied reply again (v0.15.0; interop 40, 42); a login without an answer moves once to another server of the pool, and a conversation stays on its server (v0.15.0; interop 43); ⚠️ two servers can process one login, a mixed RadSec and UDP pool can send a login to UDP, resends have no jitter or backoff, a request with five or more Proxy-States or one that becomes too large gets no answer (RFC 2865 §4.1 MUST); `strip_realm` never forwards an empty User-Name (v0.14.0). v0.14.0: realms compared ASCII case-insensitively (RFC 7542 §3 MAY, all-ASCII realms only; folding per RFC 4343 §3), `suffix` rules match on label boundaries, User-Name forwarded unchanged, ambiguous realm rules refused at load (interop 3a, 3b). Single-label `suffix` rules refused. ⚠️ U-label realms match no rule (IDN as A-labels only); `strip_realm` departs from RFC 7542 §3 |
| CoA/Disconnect | 5176 | ⚠️ RadSec only | v0.10.0 | MEDIUM | Server-originated via mgmt API; no UDP path; CoA/Disconnect-Requests arriving at inbound listeners discarded without NAK; every reply check of the RFC is done *(unreleased)*; no Event-Timestamp sent (§6.3 SHOULD); no NAS of another vendor tested |
| NAS Identification | 2865 / 3162 | ⚠️ Partial | v0.2.0 | MEDIUM | NAS-IP-Address or NAS-Identifier enforced, else Access-Reject *(unreleased; before, no reply)*; NAS-IPv6-Address alone rejected although RFC 3162 §2.1 allows it |
| Enumerated Values | 2865 | ✅ Strict mode | v0.2.0 | LOW | Lenient mode accepts unknown values; strict mode refuses Service-Type > 13 (e.g. 17 Authorize-Only) with an Access-Reject |
| Certificate Revocation | 5280 / 6960 / 9654 | ✅ Integrated | v0.7.x / v0.12.0 / v0.14.0 | HIGH | `revocation` block for EAP-TLS, the RadSec listener and (v0.14.0) RadSec home servers, fail-closed default; CRL and OCSP signatures verified against the issuing CA (delegated responders need id-kp-OCSPSigning), crlNumber tracked, whole chain checked; a slow CRL server or OCSP responder delays only the handshakes that need its answer; checks that need the same answer share one request; per verifier at most 32 requests and 64 waiting checks, 8 per certificate, more are rejected also with `fail_open` (v0.14.0; unit tests, not interop); no delta / IDP CRLs; stapled OCSP ignored |
| Accounting Port 1813 | 2866 | ✅ Bound | v0.13.0 | - | `accounting_port`: 1813 (default) / `"shared"` / `"disabled"`; replies from 1813; wrong-port codes discarded |
| Proxy-State | 2865 | ✅ Complete | v0.x | MEDIUM | Echoed unmodified and in order in every reply; ordering tests on all reply codes; proxy strips only its own |
| Hot Reload | - | ❌ Deferred | - | MEDIUM | Only mgmt access policy reloads on SIGHUP; authorization policy replaceable via `PUT /api/v1/policy` |
| EAP-TEAP | 9930 (obsoletes 7170) | ✅ Basic-Password-Auth, off by default; §2 opt-in; ⚠️ resumption partial (§3.5); ❌ TLS 1.3 key schedule (§1) | v0.7.x / v0.13.0 / v0.14.0 (identity binding) | MEDIUM | ❌ Over TLS 1.3 the key schedule of §6 is used instead of RFC 9427 (§1 MUST), and policy can deny a login after Result=Success (§3.1 MUST), both accepted gaps. Failures in Phase 2 are protected, with Error TLVs 2001 and 2002 *(unreleased)*; Request-Action not carried out. §4.2.13 Crypto-Binding TLV, §6.2–§6.4 key schedule (KATs + eapol_test interop over TLS 1.3 and 1.2, direct and via proxy), §3.10 fragmentation both ways (L only on fragmented messages), §3.6.6 protected termination, EAP-Nak switching; Basic-Password-Auth fails closed, Phase 2 rounds bounded; inner methods with real IMSK pending; library `EapPayloadHandler` (inner EAP-MD5) verifies the response per RFC 3748 §5.4 (KATs, not interop-tested, v0.14.0; unused by the server). v0.14.0: inner identity authorized (§8.4.1), Phase 1 certificate bound to it (§3.7) before the Crypto-Binding Request, anonymous outer identity opt-in (§2, `eap.teap_tls.allow_anonymous_identity`) with the inner identity in the outer realm (interop 24a–24e). ⚠️ No Error TLV with the Failure (deliberate, no oracle); no TLS alert on identity rejects (deliberate: Phase 2 decisions end with Result=Failure, §3.6.6; interop 13, 24b); a failed Phase 1 handshake sends its TLS alert (§3.9.2, v0.14.0; interop 31d, 31e, 37b); TLS 1.2 without Extended Master Secret refused (RFC 7627 §5.4, v0.14.0; interop 37b), a TLS error in Phase 2 does not (SHOULD); Phase 1 resumes over TLS 1.3 only and Phase 2 is never bypassed (§3.5 in part; v0.14.0; no interop evidence); no certificate-only TEAP; machine certificate + user password rejected; named path requires inner = outer (deviation from §8.4.1); no privacy for anonymous + client certificate over TLS 1.2 |

---

## Production Readiness

Production use is supported for **EAP-TLS and EAP-TEAP (Basic-Password-Auth) with config-file `users`, over RadSec or UDP, with in-memory, file or PostgreSQL accounting** *(file and PostgreSQL accounting v0.14.0)*. The use cases below assume that scope; the limits listed under Partially Supported apply.

### ✅ Fully Supported Use Cases

1. **Enterprise WiFi (802.1X with EAP-TLS)**
   - Certificate-based authentication
   - WPA2/WPA3 Enterprise
   - Mutual TLS authentication
   - ✅ MS-MPPE-Send/Recv-Key delivered on the Access-Accept for the 4-way handshake (v0.11.0)

2. **VPN Authentication with EAP-TLS**
   - Certificate-based VPN access
   - Mutual authentication
   - Strong cryptographic binding

3. **Modern Wireless Networks**
   - 802.1X port-based authentication
   - RadSec (RFC 6614) transport from NAS to server; or, with a UDP (`udp-insecure`) NAS hop, RadSec from the proxy to home servers *(v0.14.0)* — not both in one deployment
   - Server-originated CoA/Disconnect (RFC 5176) over RadSec
   - RADIUS accounting persisted to PostgreSQL (shared across replicas) or a per-pod file, answered only after the durable write *(v0.14.0)*; prefer RadSec, which closes an unrecorded request's connection so the NAS resends it

4. **High-Security Environments**
   - Request rate limiting on UDP and RadSec, with connection caps and timeouts on RadSec *(v0.14.0)*
   - Audit logging of authentication events
   - Replay attack prevention
   - Per-client secrets and client isolation

---

### ⚠️ Partially Supported Use Cases

1. **RADIUS Proxy**
   - Basic forwarding works
   - Request leg re-encrypts User-Password (RFC 2865 §5.2) from the client
     secret to the home server secret and recomputes Message-Authenticator
     (RFC 3579 §3.2) under the home server secret over the packet including the
     appended Proxy-State; the Request Authenticator is forwarded unchanged
     (RFC 2865 §2.3) and CHAP-Password, bound to the challenge rather than the
     secret, is relayed as is. When a login moves to another home server, the
     User-Password is re-encrypted from the first server's secret to the
     second's, and the Message-Authenticator is computed again *(v0.15.0)*
   - Response leg verifies the home server's Response Authenticator and
     Message-Authenticator *(the latter v0.14.0)*, re-encrypts
     RFC 2548 MS-MPPE-Send/Recv-Key and RFC 2868 §3.5 Tunnel-Password (Tag
     preserved, fresh per-packet-unique salts) from the home server secret to
     the client secret, dropping any that fail to decrypt, and recomputes
     Message-Authenticator / Response Authenticator for the NAS
     ([crates/radius-server/src/proxy/handler.rs](../../../crates/radius-server/src/proxy/handler.rs))
   - ✅ Each key is re-encrypted on its own and in place *(unreleased; before, a
     reply with only one of the two MS-MPPE keys lost it, and the pair moved)*;
     any Tag of a Tunnel-Password is accepted, and MS-CHAP-MPPE-Keys (RFC 2548
     §2.4.1, vendor 311 type 12) is re-encrypted too, or removed if the request
     had a User-Password. A vendor 311 attribute that cannot be decoded is removed
     with a warning. ⚠️ Type 12 has no check value, so a wrong secret is not
     noticed there. Known-answer vectors
     [proxy_rekey_vectors.py](../../../tests/vectors/proxy_rekey_vectors.py); tests
     `rewrite_rekeys_a_lone_mppe_key`, `rewrite_drops_only_the_key_it_cannot_rekey`,
     `both_legs_match_the_known_answer_vector_with_ms_chap_mppe_keys`,
     `kat_rekey_keeps_a_tag_above_0x1f`; no interop evidence
   - ⚠️ **Attributes of other vendors that are encrypted with the shared secret are
     relayed unchanged.** The NAS cannot decrypt them. From a RadSec home server to a
     UDP NAS this also discloses them: they are encrypted under the public secret
     `"radsec"`, and the UDP hop has no TLS. Filter such attributes at the home
     server. Known limitation
   - Relayed responses and timeout Access-Rejects are sent from the server's
     listening socket (the port the NAS sent to), so `connect()`ed NAS sockets
     accept them; interop-tested against FreeRADIUS + eapol_test with a
     different secret on each hop (`tests/interop/run.sh`)
   - Proxy-State echoed unmodified and in order (regression-tested); the proxy strips only its own
   - Hot reload not available
   - Upstream leg is UDP or RadSec per home server (`transport = "radsec"`
     with a `tls` block, fixed `"radsec"` hop secret, one persistent
     TLS 1.3 / ML-KEM-1024 connection, Status-Server watchdog per RFC 6613,
     no UDP fallback of the link; interop scenario 17 against FreeRADIUS over
     RadSec)
   - The proxy runs only when the NAS hop is `transport = "udp-insecure"`;
     under an inbound RadSec listener the proxy components are not started
     and a `proxy` block is silently ignored (requests are handled locally)
   - ✅ Each forwarded request has an Identifier of the proxy's own on its
     upstream path (UDP socket and home server address, or RadSec connection),
     and the NAS's is restored in the reply (RFC 2865 §2.3, §3) *(v0.14.0)*.
     With none free, or no server of the pool up and below its limit, the
     request is dropped (no local authentication) and the NAS's
     retransmission is tried again (RFC 5080 §2.2.2); see RFC 6613. Tests
     `a_request_refused_by_a_full_proxy_is_forwarded_when_retransmitted`,
     `a_request_refused_by_a_full_home_server_is_forwarded_when_retransmitted`
   - ✅ A request gets at most one answer when the home server's reply and the
     proxy's timeout coincide *(v0.15.0)*: the reply path and the retry
     manager each take the pending request out of the proxy cache atomically,
     and only the one that has it answers the NAS or counts the timeout. An answered request is not put back or resent; a reply that
     arrives just before a resend is relayed, and the home server gets one
     duplicate (RFC 5080 §2.2.2). After a move to another home server only the
     second server's reply is relayed: a reply takes the pending request only
     if the request is still at the server that sent the reply
     (`claim_same_attempt`). A genuine reply that arrives while the
     Access-Reject is being sent is dropped
     ([cache.rs](../../../crates/radius-server/src/proxy/cache.rs),
     [retry.rs](../../../crates/radius-server/src/proxy/retry.rs)). Tests
     `a_reply_before_the_reject_is_the_only_answer`,
     `a_reply_before_the_resend_ends_the_request`,
     `a_reply_after_the_reject_is_dropped`,
     `concurrent_replies_and_timeouts_leave_one_answer_per_request`,
     `after_the_move_only_the_second_server_answers`,
     `a_move_during_the_verification_makes_the_reply_late`,
     `concurrent_replies_and_moves_leave_one_answer`
   - ✅ A request that the proxy has accepted ends in the relayed reply or in the
     proxy's own Access-Reject, also with the default timers *(v0.15.0)*.
     Only the reply path and the retry manager take a request out of the proxy
     cache; nothing expires silently any more. `cache_ttl` is now the upper
     limit of `proxy_timeout` and `retry.retry_interval`, and a request that
     reaches it is resent or rejected. A panic while one request is handled does
     not stop the retry task, and counts as an attempt, so the request still
     ends. Tests `the_default_timers_end_in_a_reject`,
     `a_late_scan_resends_or_rejects`, `cache_ttl_caps_the_timers`,
     `a_request_that_reaches_cache_ttl_is_rejected_not_dropped`,
     `the_running_server_retries_then_rejects_and_keeps_the_reject`,
     `the_task_survives_an_extreme_retry_interval`,
     `a_request_that_panics_does_not_stop_the_others`,
     `a_request_that_always_panics_is_given_up`,
     `a_failover_that_always_panics_ends_in_the_reject`; interop scenario 40, where
     `cache_ttl` is equal to `proxy_timeout`
   - ✅ With the default timers the Access-Reject comes after 15 to 18 s
     *(v0.15.0)*, within the 5 to 30 s of RFC 5080 §2.2.1 (SHOULD). Tests
     `the_default_timers_reject_in_less_than_30_seconds`,
     `the_default_timers_reject_within_the_computed_time`,
     `schema_matches_the_structs`; interop scenario 40 (UDP, 15.5 s in one run)
   - ✅ A NAS that lost the answer gets it again when it retransmits
     (RFC 5080 §2.2.2) *(v0.15.0)*; see Request Deduplication. Interop
     scenario 42
   - ✅ A login that a home server does not answer moves to another usable home
     server of the pool *(v0.15.0)*. RFC 2865 §2 allows an alternate server
     after a number of tries, RFC 6613 §2.6.1 another server of the same pool.
     It moves once: at the second timeout (10 to 12 s with the default timers,
     calculated; 11.0 s in two interop runs), or at the first one with
     `max_retries` 1 or when the RadSec link is down. It never moves with
     `max_retries` 0 or `failover_on_timeout` false. The time to the
     Access-Reject does not change. Known-answer vector
     [proxy-failover.txt](../../../crates/radius-server/testdata/proxy-failover.txt)
     (computed with Python; UDP to UDP and UDP to RadSec). Tests
     `a_move_to_another_home_server_matches_the_known_answer_vector`,
     `the_second_timeout_moves_a_login_to_another_server_that_answers_it`,
     `a_login_moves_once_and_at_the_right_timeout`,
     `a_login_leaves_a_server_whose_link_is_down_at_the_first_timeout`,
     `the_second_servers_reply_attributes_are_rekeyed_for_the_nas`,
     `the_running_server_rejects_once_when_all_home_servers_are_silent`; interop
     scenarios 43a to 43c. A move away from a RadSec server is covered by unit
     tests only, one of them with a live TLS link
   - ✅ A conversation stays on the home server that sent the Access-Challenge
     *(v0.15.0)*: the State goes back to the server that sent it (RFC 2865
     §5.24, RFC 5080 §2.1.1), and RFC 6613 §2.6.6 asks for one connection for
     all packets of an EAP session (SHOULD). The proxy does not change the State
     (RFC 2865 §2.3); it remembers the server by NAS address and State
     ([conversations.rs](../../../crates/radius-server/src/proxy/conversations.rs)).
     Before, the strategy chose a server for each request, so EAP often failed
     with `round_robin`, `random` and a busy `least_outstanding` pool. Tests
     `a_conversation_stays_on_its_server_with_every_strategy`,
     `only_a_relayed_challenge_is_remembered`,
     `the_running_server_fails_over_and_stays_with_the_conversation`,
     `the_running_server_keeps_a_conversation_in_a_round_robin_pool`; interop
     scenarios 43b and 43d
   - ⚠️ The Request Authenticator stays the same when a login moves, although the
     Identifier and the User-Password change *(v0.15.0)*. RFC 2865 §2.5 and
     §4.1 ask for a new one in that case. They are written for the client that
     creates the request. §2.3 is the text for a forwarding server: it only
     re-encrypts the User-Password and sets the Identifier, and for CHAP
     without a CHAP-Challenge it must leave the value or copy it to a
     CHAP-Challenge. The first hop already works like this, and the reply leg
     uses one value for both hops. With different secrets the two MD5 streams
     differ; with equal secrets the ciphertext is the same, so nothing more is
     shown
   - ⚠️ Failover limits *(v0.15.0)*:
     - A login moves once. With three servers of which two are dead it can still
       end in the Access-Reject
     - A request with a State never moves. If its server dies, the login ends in
       the Access-Reject, and the NAS starts again
     - Two servers can process one login, because the proxy cannot tell a dead
       server from a slow one or from one that discards the request on purpose.
       Duplicate detection (RFC 5080 §2.2.2) works only within one server, so
       two MFA prompts or two lockout counts are possible. A late answer of the
       first server is dropped. Lockout, throttle and discard rules must be the
       same on all servers of a pool, or shared by them
     - The memory of conversations holds 32,768 entries for 300 s each, in one
       process. It is lost at a restart and not shared by replicas. A State from
       an Access-Accept (Termination-Action, RFC 2865 §5.24), a CoA-Request or a
       Disconnect-Request is not remembered: that request goes to a server that
       the strategy chooses, and does not move
     - In a pool with RadSec and UDP servers a login can go to UDP; see RFC 6614
       §6 under RFC 6614
     - A RadSec server whose link is down is still selected until the health check
       marks it down; a new login then waits 5 to 6 s before it moves (calculated)
   - ⚠️ Exceptions, in which the NAS gets no answer:
     - The Access-Reject cannot be sent: the proxy tries five times, once per
       scan, and then gives up. A later retransmission still gets the reject
       from the request cache (test
       `a_reject_that_cannot_be_sent_is_tried_again_and_then_given_up`)
     - A request that is refused before it reaches the proxy cache: five or more
       Proxy-States, or a packet that the proxy's Proxy-State takes over 4096
       octets. Its retransmissions are dropped until `request_cache_ttl` has
       passed (existed before; RFC 2865 §4.1 MUST). A User-Password that cannot
       be decrypted gets an Access-Reject *(unreleased)*
     - No free Identifier, no usable home server or a full proxy cache: that copy
       is dropped, and a retransmission is tried again (see above)
     - The server stops while requests are waiting
     - Handling the request panics every time: it is given up after the retries
       and five attempts at the reject *(v0.15.0)*. No input that causes this
       is known
   - ⚠️ Timeout limits:
     - With `proxy_timeout` and `cache_ttl` both very large, or `cache_ttl` 0,
       a request waits as long as configured
     - A waiting request holds one of the home server's `max_outstanding` places
       (100 by default) and its Identifier through all resends. On RadSec the
       Identifier stays out of use for 60 s more and runs out first. Requests
       that a home server discards silently can so fill the limit; see [Retry and Timeout Handling](../proxy/README.md#retry-and-timeout-handling)
     - Resends have no jitter and no backoff (RFC 5080 §2.2.1 SHOULD)
     - A file with longer timers, or with only some of the timer keys, can still
       exceed the 30 s of §2.2.1; see
       [Time to the Access-Reject](../proxy/README.md#time-to-the-access-reject)
     - A timeout does not mark a home server as down. Until the health check
       notices a dead server, each new login sent to it waits 10 to 12 s before
       it moves (calculated), and without another usable server in the pool it
       ends in the Access-Reject; see
       [Dead Home Servers and Lost Connections](../proxy/README.md#dead-home-servers-and-lost-connections)
   - Accounting-Request is not proxied
   - `strip_realm` never produces an empty User-Name *(v0.14.0)*: `@realm` / `REALM\` is forwarded unchanged (RFC 2865 §5.1); `anonymous@realm` is still stripped to `anonymous`, which a usg-radius home server rejects (`anonymous_realm_missing` with anonymous identities allowed, `anonymous_identity_disabled` otherwise), so do not set `strip_realm` on privacy-NAI realms (`stripped_user_name` in [router.rs](../../../crates/radius-server/src/proxy/router.rs); tests `test_stripped_user_name`, `test_router_strip_realm_keeps_empty_user_part_unstripped`)
   - ⚠️ `strip_realm` modifies the forwarded NAI, which RFC 7542 §3 says intermediate nodes MUST NOT do ("the data as entered by the user is inviolate"). It is an opt-in local policy that RFC 2865 §2.3 permits; enable it only toward home servers the operator controls, never toward a roaming partner that routes on the realm (pre-existing; local-part case kept byte for byte, tests `strip_realm_keeps_local_part_bytes`, `mixed_case_realm_strip_keeps_local_part_case`)
   - Realm matching *(v0.14.0)* ([realm.rs](../../../crates/radius-server/src/proxy/realm.rs), [router.rs](../../../crates/radius-server/src/proxy/router.rs), [mod.rs](../../../crates/radius-server/src/proxy/mod.rs)):
     - ✅ `exact`, `suffix` and `regex` rules compare the realm ASCII case-insensitively: RFC 7542 §3 permits (MAY) case-insensitive matching where the realm is entirely ASCII, and the octets fold per RFC 4343 §3 (ASCII letters only). A realm is compared only if it is 1–253 octets of printable ASCII (`is_matchable_realm`); `@FreeRADIUS.Test` is now routed by a rule for `freeradius.test`. Tests `exact_matches_ascii_case_insensitively`, `suffix_matches_ascii_case_insensitively`, `regex_is_case_insensitive_without_folding_escapes`, `folding_is_ascii_letters_only`, `exact_and_regex_rules_route_mixed_case_realms`; interop scenario 3a
     - ✅ `suffix` rules match only on a label boundary, so the routing portion is label-aligned (RFC 7542 §3): `example.com` matches `example.com` and `a.Example.COM`, not `evilexample.com`; `.example.com` matches subdomains only. Tests `suffix_respects_label_boundary`, `suffix_route_respects_label_boundary`; interop scenario 3b shows `notfreeradius.test` gets the proxy's own local reject and never reaches FreeRADIUS
     - ✅ The User-Name is forwarded octet for octet when `strip_realm` is off, and the realm is never case-normalized (RFC 7542 §3, RFC 2865 §5.1); with `strip_realm` the local part keeps its case. Tests `mixed_case_realm_routes_and_is_forwarded_unchanged`, `extract_and_strip_realm_preserve_case`; interop scenario 3a (FreeRADIUS echoes the User-Name it received with its case intact, and a control shows its users file compares case-sensitively)
     - ✅ Configuration load refuses ambiguous or dead realm rules (`ProxyConfig::validate`, also `--validate`): empty patterns, non-ASCII or control bytes in any pattern (spaces too in `exact` / `suffix`), `@` in `exact` / `suffix` patterns (the realm, taken after the last `@`, never contains one), two rules of the same type whose patterns are equal under ASCII case folding (`exact`, `suffix`) or byte-identical (`regex`), and realm names that differ only in case. Errors name the realm entry, never the pattern. Tests `pattern_validation_refuses_*`, `realm_config_validate_refuses_bad_patterns`, `duplicate_literal_patterns_differing_in_case_are_refused`, `duplicate_realm_names_differing_in_case_are_refused`, `non_adjacent_case_duplicates_are_refused`, `distinct_realms_are_accepted`, `invalid_pattern_in_a_later_entry_is_refused_without_echo`; startup test `proxy_realms_differing_only_in_case_are_refused` (exit 1, file unchanged, no pattern or secret in the output)
     - ⚠️ U-label (non-ASCII) realms match no rule and take the `default_realm` path. RFC 7542 §2.6.1 and §3 say to normalize a UTF-8 realm and then look it up, and §3.2 / §3.4 prefer UTF-8 to Punycode on the wire, so a NAS that sends a conforming U-label realm is never routed by realm. IDN realms work only as A-labels (`xn--...`), in the configuration and in the User-Name; there is no U-label to A-label conversion. Local restriction, the same as the EAP-TLS anonymous-realm rule above. Tests `u_label_realm_matches_no_a_label_pattern`, `non_ascii_realm_never_matches_*`, `unicode_fold_look_alikes_match_no_regex`
     - ⚠️ A realm with a non-ASCII byte or a space that a catch-all `regex` rule (`.*`) used to forward now matches no rule and falls to `default_realm`, which is local authentication when unset or `"local"`. A proxy-only node should set `default_realm` to the pool such realms are meant for (`non_ascii_realm_takes_the_default_realm`, `non_matchable_realm_follows_a_proxied_default_realm`)
     - ✅ `default_realm` names a pool, in validation and in routing; a value that is also the name of a realm entry with another pool is refused as ambiguous. Test `default_realm_names_a_pool`
     - ✅ `extract_realm` and `strip_realm` use one split, so `DOM\user@` is routed on `DOM` and stripped to `user@`. Test `extract_and_strip_realm_agree`
     - ⚠️ `regex` rules are compiled case-insensitive by default; a pattern opts out with `(?-i)`. Duplicates are detected only for byte-identical regex patterns, so two that differ only in literal case both load (first wins). The realm side folds ASCII only (non-ASCII realms never reach a regex), and a pattern that names a code point above U+007F through an escape (`\x{212A}`, KELVIN SIGN, would fold onto `k`) is refused at load (test `regex_naming_a_non_ascii_code_point_by_escape_is_refused`)
     - ⚠️ Regex rules are not anchored for the operator: `example\.com$` also matches `evilexample.com`. The server warns at startup about a pattern not anchored at both ends, naming the realm entry (tests `anchoring_is_judged_over_every_alternative`, `an_unanchored_regex_is_accepted_with_a_warning`). Write `^...$`, and `^(.*\.)?example\.com$` for a domain with its subdomains
     - ✅ `suffix` patterns need two non-empty labels: `edu` and `.edu` are refused at load (RFC 7542 §3 forbids routing on a single label). Test `single_label_suffix_patterns_are_refused`
     - ⚠️ `exact` rules may have a single label, for the `DOMAIN\user` form. Such a rule also routes `user@DOMAIN`, a form RFC 7542 §3 forbids
     - ⚠️ A TLD-wide regex such as `^.*\.edu$` is still accepted, because the realms a regex covers cannot be judged at load
     - ⚠️ Decorated NAIs (`home!user@other`, RFC 7542 §3.3.1) are routed on the realm after the last `@` and are not converted by the proxy
   - ✅ `strip_realm` and the Access-Accept *(unreleased)*: if the home server returns the
     User-Name that the proxy stripped, the NAS gets the one it sent (RFC 3579 §3). Another
     User-Name is relayed as it is. If the original does not fit in the reply, the stripped
     one is relayed with a warning. Tests
     `an_accept_after_strip_realm_has_the_user_name_of_the_nas`,
     `rewrite_restores_the_user_name_that_was_stripped`; interop scenario 46 (EAP-TEAP
     with a usg-radius home server only)
   - ✅ IPv4 home servers work when `listen_address` is an IPv6 address such as `::`
     *(unreleased; before, every reply was dropped)*. Test
     `an_ipv4_home_server_answers_a_dual_stack_proxy`
   - An anonymous NAI (`anonymous@usg.test`) routed on its realm to a usg-radius home server is bound and returned with the Peer-Id as User-Name, relayed unchanged by the proxy with the MS-MPPE keys re-keyed (interop scenario 22b) *(v0.14.0)*

2. **Legacy Authentication**
   - PAP and CHAP supported; PAP is refused when an `eap` block is configured *(unreleased)*
   - EAP-MD5 not offered: the top-level handler is a stub that rejects, and the server's TEAP Phase 2 runs Basic-Password-Auth only (the library's inner EAP-MD5 handler verifies the response since a v0.14.0 fix but is not used by the server)

3. **Directory and Database Backends**
   - LDAP and PostgreSQL authentication are wired into the binary through `auth_backend` *(v0.14.0)*, PAP only: CHAP gets Access-Reject, and any `eap` block is refused with either backend
   - One backend per server: no chaining (for example break-glass local users in front of a directory)
   - PostgreSQL stored passwords must be PBKDF2-HMAC-SHA-512 PHC verifiers; timing equalization holds only for verifiers provisioned at 210000 iterations; PBKDF2 runs in aws-lc-rs, which is FIPS 140-3 validated only in a `fips` build (not produced by this repository)
   - PostgreSQL (authentication and accounting) requires a PostgreSQL ≥ 18 server built with OpenSSL ≥ 3.5 (TLS 1.3 with ML-KEM-1024) *(v0.14.0)*; SCRAM-SHA-256 without channel binding, no revocation check of the database certificate

4. **Persistent Accounting** *(v0.14.0)*
   - File and PostgreSQL accounting, with append-only PostgreSQL records and in-database retention; CSV/JSON exports remain library API
   - The file store is per pod (lost with the pod, rotated externally); use PostgreSQL with more than one replica
   - NASes behind a proxy or aggregator are told apart only by the NAS attributes they send, which are not authenticated; a session whose source address changes stays active; delivery is at-least-once

5. **Multi-Tenant Deployments**
   - Per-client secrets and client isolation work
   - Request rate limits and in-flight / connection caps per source IP on both transports *(v0.14.0)*, so NASes behind one NAT address share one budget; no bandwidth throttling (`max_bandwidth_bps` deprecated)

6. **Dynamic Authorization (CoA/Disconnect)**
   - Server-originated over RadSec only; no UDP (port 3799) path

7. **Certificate Revocation**
   - No delta or Issuing Distribution Point CRLs; a handshake waits for each CRL or OCSP request it needs, up to the configured timeout per request (5 s more for a shared one); at most 32 requests and 64 waiting checks per verifier, 8 per certificate, and further checks are rejected

---

### ❌ Not Supported Use Cases

1. **Legacy EAP Methods**
   - EAP-TTLS, PEAP, EAP-MSCHAPv2 not implemented
   - Use EAP-TLS or EAP-TEAP

2. **RADIUS over DTLS (RFC 7360)**
   - Not implemented; RadSec is TLS 1.3 only

---

## Security Posture

### ✅ Strong Security Features

1. **Authentication Security**
   - ✅ Certificate-based authentication (EAP-TLS)
   - ✅ Mutual TLS with client verification
   - ✅ Strong key derivation (RFC 5705)
   - ✅ Cryptographic session binding
   - ✅ Message-Authenticator required on EAP requests, and per UDP client on every Access-Request *(v0.15.0, default off)* (Blast-RADIUS mitigation)
   - ✅ RadSec transport: TLS 1.3, ML-KEM-1024, mutually authenticated — NAS → server, or proxy → home server behind a UDP NAS hop *(v0.14.0)*; the outbound link never falls back to UDP (a pool that also has UDP home servers can send a login there, see RFC 6614)
   - ✅ EAP-TLS peer identity bound to the User-Name by SubjectAltName (Subject CN only without a matchable SAN), fail closed, before key export *(v0.14.0)*; anonymous NAIs (opt-in) authorized as the certificate Peer-Id; on a full handshake the binding is enforced inside the handshake by a per-session rustls verifier, which ends it with a fatal `access_denied` alert *(v0.14.0)*; other failed handshakes send rustls's own alert the same way *(v0.14.0)*

2. **DoS Protection**
   - ✅ Per-client and global rate limiting on UDP and RadSec *(v0.14.0)*
   - ✅ Bounded rate-limiter source map, created only for authorized UDP sources; fail closed when full *(v0.14.0)*
   - ✅ Concurrent limits: UDP in-flight requests and RadSec connections per source IP, RadSec global connection cap, handshake, idle and write timeouts *(v0.14.0)*
   - ⚠️ Bandwidth throttling deprecated (`max_bandwidth_bps` ignored, warned about at load)
   - ⚠️ Residual: spoofed UDP sources can exhaust an authorized NAS's budget; unauthenticated peers can hold global RadSec slots until the handshake timeout (see Rate Limiting)
   - ✅ Request deduplication

3. **Access Control**
   - ✅ Client IP/CIDR validation
   - ✅ Per-client shared secrets
   - ✅ Client enable/disable flags

4. **Audit & Compliance**
   - ✅ Audit logging of authentication, rate-limit, unauthorized-client, connection-limit and duplicate events, with drop events sampled per event type (not accounting, configuration changes or start/stop)
   - ✅ Failed authentication tracking, with an `auth_failure` record for refused requests too *(unreleased)*. ⚠️ One text covers a wrong password, a refused method, a revoked certificate and a failed backend; the cause is only in the log
   - ✅ One `auth_failure` record for an EAP-TEAP login that fails in Phase 2, also if the peer goes silent *(unreleased)*
   - ✅ Each CoA/Disconnect request and its outcome is logged with the caller *(unreleased)*
   - ✅ Structured logging
   - ✅ Accounting records persisted before the Accounting-Response, with in-database retention and an append-only role for PostgreSQL, verified at startup (AU-9) *(v0.14.0)*; ⚠️ the file store is not tamper-evident

---

### ⚠️ Security Considerations

1. **Configuration Management**
   - ⚠️ No hot reload (requires restart for config changes)
   - ⚠️ No automated secret rotation
   - ✅ Environment variable support in every secret-bearing key (shared secrets, user passwords, proxy home-server secrets, `ldap.bind_password`, the two PostgreSQL `password` fields) *(v0.14.0 for all but the shared secrets)*; a secret containing literal `${NAME}` text must itself be supplied through an environment variable
   - ✅ A configuration whose shared secrets, user passwords or backend passwords still start with the published `CHANGE_ME` placeholder is refused at load *(v0.14.0)*; `deploy/base` ships such placeholders and no users, so it does not start until they are replaced
   - ✅ PostgreSQL connections use TLS 1.3 / ML-KEM-1024 with `ca_path` as the only trust anchors *(v0.14.0)*; ⚠️ the `allow_cleartext` lab opt-in sends credentials and data in cleartext with no server authentication and no MD5/cleartext refusal

2. **Protocol Validation**
   - ⚠️ Non-enumerated integer ranges not validated
   - ✅ Status-Server Message-Authenticator required and verified; unsigned probes get no reply (RFC 5997 §4.2)
   - ✅ Required attributes and enumerations validated (strict mode); an authentic request that fails gets an Access-Reject without a reason, one that is not authentic gets nothing *(unreleased)*; ⚠️ NAS-IPv6-Address alone does not satisfy the NAS identification check, and strict mode refuses Service-Type values above 13

3. **Certificate Lifecycle**
   - ✅ No TLS session resumption on the RadSec listener and the management API, so a client certificate and its revocation status are checked on every connection *(unreleased)*. ⚠️ Open connections are not cut
   - ❌ No OCSP stapling for the EAP server certificate, and no revocation check unless configured (RFC 9190 §5.4)
   - ✅ CRL/OCSP revocation checking of supplicant, NAS and RadSec home-server certificates at handshake time (`revocation` block, fail-closed default)
   - ✅ CRL and OCSP response signatures verified against the issuing CA (RFC 5280 §6.3.3, RFC 6960 §3.2), delegated OCSP responders must carry id-kp-OCSPSigning, crlNumber rollback refused, intermediates checked as well as the end entity — for the inbound listeners and the outbound RadSec link alike (same module)
   - ⚠️ Static CRL files read once at startup; crlNumber state not persisted across restarts; stapled OCSP on a home-server certificate ignored
   - ✅ A slow CRL server or OCSP responder delays only the conversations, handshakes or links that need its answer. Checks that need the same answer share one request. Per verifier at most 32 requests are open and 64 checks wait, and one certificate has at most 8 of these places; a check beyond a limit is rejected, also with `fail_open` *(v0.14.0)*
   - ⚠️ Anyone with a copy of a valid client certificate can use up its owner's 8 places while an answer is slow and not cached, and with several copied certificates the places of all. More than 65 logins at once for one uncached CRL, or OCSP requests for more than 32 different certificates at once, are refused in part. All are denial of service only (see Certificate Revocation). Static CRLs avoid them
   - ⚠️ With `fail_open`, a CRL that takes longer than `fetch_timeout_secs` to download is skipped, and a revoked certificate can be accepted
   - ⚠️ On one inbound RadSec connection a waiting request delays the others, CoA and Status-Server included
   - ⚠️ No certificate hot-rotation for RadSec (listener or outbound client certificate) or EAP-TLS

4. **Proxy Upstream Hop**
   - ✅ RadSec home servers: mutual X.509 authentication, chain + `server_name` validation, parameters re-checked after the handshake, resumption disabled, fail closed with no UDP fallback; responses attributed by the authenticated connection, never by source address; connection closed on a failed Response Authenticator or Message-Authenticator (RFC 6613 §2.6.4)
   - ⚠️ The fixed `"radsec"` secret authenticates nothing on that hop: anyone on the TLS connection is the home server, which is why the link must never fall back and why `secret` is rejected on a RadSec home server
   - ✅ A reply is relayed only if it names our Proxy-State, comes from the right home server, has the forwarded request's Identifier and has a valid Response Authenticator; NASes cannot collide on the upstream Identifier *(v0.14.0)*
   - ⚠️ A client that sends many requests can hold all Identifiers of a home server (256 on UDP, 255 on RadSec) until they are answered or given up; other requests for it are then dropped. Per-client rate limits bound this
   - ✅ The home server's Message-Authenticator is verified before a reply is used or relayed, and required from UDP home servers by default, so a Blast-RADIUS forgery (CVE-2024-3596) is dropped and the request stays pending *(v0.14.0)*
   - ⚠️ Attributes of other vendors that are encrypted with the shared secret are relayed unchanged, and from RadSec to UDP they are disclosed; see RADIUS Proxy
   - ⚠️ `require_message_authenticator: false` reopens that attack for logins without EAP through that home server
   - ✅ Realm routing chooses which home server receives a user's re-encrypted credentials; it is deterministic and one rule owns a realm *(v0.14.0)*: `suffix` rules match on label boundaries (`evilexample.com` no longer reaches the `example.com` pool), realms are compared only when printable ASCII so Unicode look-alikes (U+212A, U+017F) cannot fold onto an ASCII realm, and rules or names that differ only in case are refused at load. Peer-supplied realm and username log fields are escaped (CWE-117); a non-ASCII realm is logged by length only
   - ⚠️ Realms with non-ASCII bytes or spaces match no rule, including a catch-all `regex`, and take `default_realm` (local authentication when unset); set `default_realm` to the intended pool on proxy-only nodes. Regex rules are not anchored for the operator (`example\.com$` matches `evilexample.com`); a startup warning names such rules

5. **EAP Resource Exhaustion**
   - ✅ Inbound EAP-TLS / EAP-TEAP fragment reassembly bounded at 64 KiB per conversation, L required on the first fragment, overrun and empty non-final fragments rejected, fail closed
   - ✅ EAP session store bounded: idle timeout (default 120 s) and LRU cap (default 4096) on conversations and their TLS state, released on Accept/Reject; evicted conversations fail closed; `radius_eap_sessions_evicted_total` counter
   - ✅ EAP-TEAP Phase 2 bounded per conversation (32 rounds, repeated Identity-Type TLV rejected), fail closed; a rejected packet never refreshes a session's LRU position
   - ⚠️ Capacity eviction is LRU, so a peer within the rate limits can still displace in-progress conversations once the cap is reached; size `eap.max_sessions` and the rate limits together
   - ✅ EAP-TEAP Crypto-Binding (RFC 9930 §4.2.13 / §6.3) verified before any Result is examined, fail closed on an invalid binding, nonce, version or Flags, and the MSK released only after a verified binding and both Results Success; version negotiation and EAP-Nak switching bounded to one renegotiation per conversation
   - ⚠️ EAP-TEAP with Basic-Password-Auth binds the inner method with the zero IMSK of RFC 9930 §6.2.1: the password is protected by the server-authenticated tunnel only, which the RFC marks NOT RECOMMENDED without a key-deriving inner method; supplicants must validate the server certificate (`ca_cert` / `domain_match`). The same applies to the library's inner EAP-MD5 handler (`EapPayloadHandler`, not used by the server): EAP-MD5 derives no keying material, so its IMSK is all zero (RFC 9930 §6.2.1) and the binding does not tie the inner exchange to the tunnel; it cannot detect a man-in-the-middle that terminates the peer's tunnel and relays the inner exchange, so the peer must validate the server certificate. The TEAP tunnel uses the aws-lc-rs default TLS offer (TLS 1.2 and 1.3, default suites and groups), not the RadSec CNSA baseline, and EAP-MD5's offline dictionary exposure on a captured challenge/response rests on that tunnel
   - ✅ An Access-Request without EAP-Message no longer starts an EAP conversation *(unreleased)*, so a spoofer of a client address cannot use such requests to push live ones out
   - ✅ Up to five EAP-Responses of the wrong Type are ignored in each conversation *(unreleased)*, so one forged Nak does not end a login. ⚠️ Whoever can send as the NAS and knows State and Identifier can still end it with a sixth, or with invalid TLS data
   - ✅ The proxy verifies the NAS's Message-Authenticator before routing (v0.14.0): an EAP Access-Request with a missing or invalid one is no longer forwarded re-signed under the home secret (RFC 3579 §3.2), nor is any Access-Request without one from a client that must send it *(v0.15.0)*
   - ✅ EAP conversations are named by a 16-octet CSPRNG State bound to the NAS (client address, NAS-IP-Address / NAS-IPv6-Address / NAS-Identifier) and the User-Name; a State from anyone else is rejected without touching the conversation, an Identity Response never resumes or restarts one, and EAP-Responses must answer the outstanding Request's Identifier (others silently discarded, RFC 3748 §4.1); NAS retransmissions get the cached reply (RFC 5080 §2.2.2)

6. **EAP-TEAP Inner Authentication**
   - ✅ Basic-Password-Auth fails closed: no stored password, empty stored password or empty supplied password → Result=Failure inside the tunnel and Access-Reject; constant-time password comparison over SHA-384 digests, independent of the stored password's length and run once on every path (v0.14.0; lengths still show at SHA-384's 128-octet block granularity, and the username's length is not hidden). An unreleased build (after v0.12.0, before v0.13.0) accepted an empty password for any user without a stored password
   - ⚠️ Basic-Password-Auth needs the inner handler to supply the user's cleartext password (`get_user_password`): only the in-memory `users` list does; `eap.enable_teap` with `auth_backend` `ldap` or `postgres` is refused at load *(v0.14.0)*. `eap.enable_teap` defaults to `false`
   - ⚠️ Inner methods with real keying material (EAP-MSCHAPv2, inner EAP-TLS) pending; Basic-Password-Auth uses the zero IMSK of RFC 9930 §6.2.1
   - ✅ `radius_proto`'s `EapPayloadHandler` (inner EAP-MD5, library only) verifies the response (v0.14.0; fixes a fail-open, CWE-287, that accepted any EAP-MD5 response when the inner identity matched): MD5 over the Identifier and challenge it sent (RFC 3748 §5.4), constant-time comparison, challenge verified at most once, empty stored password never authenticates, mismatched-Identifier Responses silently discarded and the Request re-sent with Failure after 3 discards (RFC 3748 §4.1), Identity-Type restart only from the initial state. Known-answer and negative unit tests only, not interop-tested; not constructed by the `radius-server` binary. The password and the MD5 input are held in `Zeroizing` *(v0.14.0)*; the computed digest and the state inside `md5::compute` are not wiped, and the separate `eap_md5::verify_response` helper (not used on this path) compares with `==`, not in constant time

7. **LDAP Backend**
   - ✅ User-Name escaped per RFC 4515 §3 before substitution into `search_filter`; empty User-Name or password rejected before any bind (RFC 4513 §5.1.2); a search matching more than one entry rejected; user DN taken from the search result (v0.14.0; the escaping is shown against OpenLDAP by interop 25d)
   - ✅ `ldaps://` and StartTLS (RFC 4511 §4.14, RFC 4513 §3) on TLS 1.3 / AES-256-GCM-SHA384 / ML-KEM-1024 only, directory certificate verified against `ca_path` with host-name check; cleartext Bind refused unless `allow_cleartext_bind`, mixed TLS/cleartext server lists and `verify_tls = false` rejected; `bind_password` zeroized and redacted from `Debug`; attribute cache bounded and filled only after a successful Bind; log fields escaped (v0.14.0; fake-directory tests, plus interop against OpenLDAP 2.6 over `ldaps://`)
   - ⚠️ Active Directory (SChannel) cannot negotiate the profile and is unsupported over TLS; no revocation check of the directory certificate; no post-handshake parameter check (ldap3 owns the stream)
   - ⚠️ `allow_cleartext_bind` not limited to loopback; user Binds outside `max_connections`; attribute cache keyed by the raw User-Name and readable on Accepts the LDAP handler did not produce; authenticated identity not canonicalized to the directory entry

8. **EAP-TLS Peer Identity** *(v0.14.0)*
   - ✅ The client certificate must identify the User-Name (SubjectAltName, or Subject CN without one); every mismatch or malformed certificate rejects before the commitment message and key export; reject lines carry a static reason code and the escaped User-Name, never certificate values
   - ✅ On a full handshake an identity reject ends the TLS handshake with a fatal `access_denied` alert sent in an EAP-TLS Request, then Access-Reject + EAP-Failure whatever the peer answers; one alert description for every reason, no keys, no commitment, no restart, no method switch after the alert (`handle_nak` treats an aborted conversation as started). The per-session `ServerConfig` reuses the template's provider, versions, certificate resolver, with secret extraction off (pinned by `session_config_copies_template_fields`) *(v0.14.0)*
   - ✅ A TLS session resumes (EAP-TLS, EAP-TEAP Phase 1 over TLS 1.3) only after its certificate chain, expiry, revocation status when `revocation` is configured (as current as the cached CRL or OCSP data) and, for EAP-TLS, identity are checked again, and for at most 8 hours; it is stored only when the Access-Accept is sent, in process memory only *(v0.14.0)*
   - ⚠️ The in-handshake reject comes before CertificateVerify: a logged identity reject does not prove the certificate holder took part, and a peer or NAS holding only someone's public certificate can tell whether it is trusted and unrevoked (Access-Challenge with the alert) or not (Access-Reject) (CWE-203; low impact, nothing is accepted)
   - ⚠️ The binding applies only when `eap.tls.require_client_cert = true` (or the peer presents a certificate). With the default `false`, EAP-TLS is server-authenticated only and any User-Name is accepted (pre-existing)
   - ⚠️ Every CA in `eap.tls.ca_path` is trusted to assert any user identity, on the named and the anonymous path. Name constraints do not bound the Subject CN fallback, and DNS-only name constraints do not restrict rfc822Name or UPN entries; keep only CAs trusted for every identity (and, with anonymous NAIs, every realm) in the bundle
   - ⚠️ Domain parts and dNSNames compare ASCII case-insensitively, and on the named path the User-Name is passed on as sent: backends keyed by User-Name should compare case-insensitively. The anonymous path canonicalizes the Peer-Id domain to lowercase
   - ⚠️ Anonymous NAI privacy covers the access link only; the Peer-Id crosses RADIUS hops in the Access-Accept User-Name (in clear on UDP) and is logged on success and audited

9. **EAP-TEAP Identity** *(v0.14.0)*
   - ✅ The inner (Phase 2) identity is authorized; the outer User-Name is never authorized unless it equals the authenticated inner identity, and an anonymous-form outer name never authenticates. A Phase 1 client certificate must name the inner identity, checked before the Crypto-Binding Request and whatever the password result; every reject ends with Result=Failure, no MSK and Access-Reject + EAP-Failure
   - ✅ A refused inner identity is indistinguishable on the wire from a wrong password (one SHA-384 comparison, same Result TLV); reject lines carry a static reason and the escaped outer User-Name, never the inner identity or certificate values
   - ⚠️ No Error TLV with a credential failure, by design (no realm or certificate oracle); protocol errors have one *(unreleased)*; peers cannot tell the user why an attempt failed
   - ✅ No TLS alert on a TEAP identity reject, by design *(v0.14.0)*: it would distinguish an identity reject from a wrong password; the protected Result=Failure is the failure indication (RFC 9930 §3.6.6)
   - ⚠️ A machine certificate in Phase 1 with a user password in Phase 2 is rejected (breaking for such deployments); certificate-only TEAP is not supported
   - ⚠️ `eap.teap_tls.allow_anonymous_identity` with `require_client_cert` gives no identity privacy to TLS 1.2 peers: the certificate, sent in clear, names the hidden identity. Such conversations are accepted, not rejected
   - ⚠️ The inner identity crosses RADIUS hops in the Access-Accept User-Name (in clear on UDP) and is logged and audited on success

10. **Accounting** *(v0.14.0)*
    - ✅ Fail closed: with `file` or `postgres` no Accounting-Response is sent for an event that was not durably written (RFC 2866 §2); every refusal is logged with escaped values and counted (`radius_accounting_records_not_stored_total`)
    - ✅ The Request Authenticator is verified before the cache and the store; a forged copy of an answered request is discarded and does not disturb the replay
    - ✅ File store: 0600, `O_NOFOLLOW`, regular file with one link, safe parent directory, never the audit log under another name; every string field escaped so a User-Name cannot forge or split a record (CWE-93, CWE-117); SQL only through bound parameters
    - ✅ The accounting database password is held in `Zeroizing` memory and never logged (interop 29i)
    - ⚠️ RFC 2866 has no replay protection: over UDP a captured request is recorded again after the cache TTL; a NAS can overwrite or close another NAS's session row only if both reach the server from the same source address and it names the other NAS, and only while that session is active; prefer RadSec and one client entry per NAS
    - ✅ PostgreSQL records are append-only for the server's role (AU-9), checked at startup; retention runs under a separate role (interop 29r–29ae)
    - ⚠️ The role check does not run again after startup, and does not find SECURITY DEFINER functions of privileged roles other than the owner. A compromised server can still add false records, change or close active sessions, and stop ingest. With `allow_privileged_role` there is no AU-9 protection. The upgrade from a single role keeps anything the old role forged earlier
    - ⚠️ The file store is not tamper-evident against the server's UID; no owner check on the file's parent directory
    - ⚠️ A hung `sync_data` or a black-holed database connection is not bounded by a client-side timeout and holds per-NAS in-flight slots that Access-Requests share

11. **Log Output (CWE-117)** *(v0.14.0)*
    - ✅ In [server.rs](../../../crates/radius-server/src/server.rs), [eap_auth.rs](../../../crates/radius-server/src/eap_auth.rs), [radsec.rs](../../../crates/radius-server/src/radsec.rs) and [proxy/](../../../crates/radius-server/src/proxy/), peer-supplied text (User-Name and EAP identities, NAS-Identifier, Acct-Session-Id, proxy realm, the RadSec NAS certificate CN, and RadSec link, connection and request error text) is written through `LogEscaped` ([log_escape.rs](../../../crates/radius-server/src/log_escape.rs)): control characters, line breaks (including U+0085, U+2028 and U+2029), ESC, bidirectional and format characters, `\` and quotes become escape sequences, and one value takes at most 512 bytes (a cut value ends in `...[truncated]`). A User-Name or certificate name cannot split a log line there (tests `auth_request_logs_escape_username`, `eap_identity_dispatch_log_escapes_username`, `radsec_established_log_escapes_nas_certificate_cn`, `connect_failed_log_escapes_certificate_names`, `long_input_is_bounded`)
    - ✅ Structured fields in those files are also quoted (`username="..."`), so a space or `=` in a value cannot forge a second field (tests `eap_username_with_field_syntax_stays_one_quoted_value`, `route_request_field_syntax_stays_one_quoted_value`). Four messages carry the value as prose, escaped and bounded but not as a quoted field: `Error handling request from`, and in `radsec.rs` the connection-established, connection-ended and request-rejected lines
    - ✅ `error` fields in `eap_auth.rs` (EAP and TLS errors) are quoted and bounded like every other value, and an EAP-Nak line lists at most 16 of the desired types with their number (`desired_len`) (tests `eap_tls_error_log_is_quoted_and_bounded`, `eap_nak_log_is_bounded`)
    - ✅ The management API ([mgmt.rs](../../../crates/radius-server/src/mgmt.rs)) writes the principal, any forwarded or unverified user and the reason on `mgmt access DENIED` as quoted, escaped fields, and TLS handshake, connection and accept error text escaped and bounded, as prose. `action` and `resource` are fixed strings (tests `denied_request_log_escapes_certificate_cn`, `denied_request_log_quotes_forwarded_user`, `denied_request_log_quotes_reason`, `connection_error_logs_are_escaped_and_bounded`). The 403 body of a `Deny` names the condition keys that the request lacked, never a value *(v0.14.0)*
    - ✅ A denied management request is attributed by the trust rule the access policy uses. The log line and the audit record carry `identity_source` (`client_certificate_cn`, `client_certificate_fingerprint`, `forwarded_header` or `none`), which a caller cannot set; a user forwarded over a client certificate is `forwarded_user`, and a header name the policy ignored, untrusted or one of several, is only `unverified_user`. Several certificate CNs are joined with commas (tests `attribution_and_policy_trust_the_same_headers`, `several_user_headers_are_no_user_but_are_recorded`, `denied_certificate_is_named_by_every_cn`, `denied_untrusted_header_is_only_an_unverified_user`, `denied_header_cannot_forge_a_certificate_identity`)
    - ✅ The LDAP, PostgreSQL and accounting modules ([ldap_auth.rs](../../../crates/radius-server/src/ldap_auth.rs), [postgres_auth.rs](../../../crates/radius-server/src/postgres_auth.rs), [pg_transport/](../../../crates/radius-server/src/pg_transport/), [accounting/](../../../crates/radius-server/src/accounting/), [backends.rs](../../../crates/radius-server/src/backends.rs)) quote and bound User-Name, DN, filter, URL, host, database and error fields (tests `log_fields_with_peer_or_directory_text_are_quoted`, `log_error_field_with_directory_diagnostic_is_quoted`, `log_fields_with_peer_text_are_quoted`, `handshake_failure_log_quotes_certificate_names`, `live_view_log_quotes_reason_and_error`). Error types that already escape their text are escaped a second time at the call site, so a line break shows as `\\n` there. Names from an authorization policy written through the management API are quoted too (`policy_logs_quote_policy_names`). The source check `backend_and_mgmt_fields_are_never_bare` fails if any field in these files or in `mgmt.rs` is written as `name = %value` (it does not see the `%name` shorthand, which none of them uses); in the other modules `structured_fields_use_quoted_form` finds only a bare `LogEscaped` field
    - ⚠️ Not escaped, because an operator and not a peer supplies it: configured names, addresses and file paths (`home_server`, `server`, `pool`, `expected`), and startup and reload errors about configuration files. Errors that hold only fixed text and numbers (packet, CHAP, MPPE and proxy errors) are written bare
    - ⚠️ Log events of dependencies do not pass through `LogEscaped`. `sqlx` logs a PostgreSQL server's NOTICE and WARNING messages as received (target `sqlx::postgres::notice`), so a database trigger that raises a notice quoting a User-Name could put a line break in the log; `RUST_LOG` can turn that target off
    - ⚠️ The JSON audit record is escaped by `serde_json`, which covers C0 control characters, `"` and `\` but not DEL, C1 controls (U+0085), U+2028, U+2029 or bidirectional characters. Its values have no length limit, except the names in a management API denial (512 bytes each), also when `audit_log_path` is `stdout` and the record goes to the log stream. Backend errors that stop the startup are escaped but not cut, so that the remedy at their end stays visible; only the text of a failed accounting role-check query is cut at 512 bytes

12. **Secrets in Memory** *(v0.14.0)*
    - ✅ Held in types that wipe on drop (`zeroize`): configured shared secrets, user, LDAP and PostgreSQL passwords with their `${VAR}` intermediates; decrypted User-Password, MS-MPPE and Tunnel-Password values and the MD5 keystreams; the EAP-TLS and EAP-TEAP key schedule (MSK, EMSK, IMSK, IMCK, S-IMCK, CMK); and the private-key file text and decoded DER that this code owns. No algorithm or wire format changed
    - ✅ `Debug` output of `Config`, `Client`, `User` and `HomeServerConfig` redacts secrets
    - ✅ Errors from loading TLS certificate, key and CA files carry no file content ([pem.rs](../../../crates/radius-proto/src/pem.rs), CWE-532). Before, a key file that had lost its line breaks put the key in the error text
    - ⚠️ **Private keys are not completely wiped**: the PEM decoder in `rustls-pki-types` frees its base64 copy of the key unwiped on every load
    - ⚠️ Not wiped either: state inside the `md5` crate, stack copies, the process environment, sqlx, ldap3 and serde_json internals, the peer's TEAP password in the parsed TLV, stored password verifiers, and packet buffers, which on RadSec hops carry passwords and MS-MPPE keys encrypted only under the public `"radsec"` secret. Core dumps and swap are not prevented. Full list: [Secrets and Key Material in Memory](../security/overview.md#secrets-and-key-material-in-memory)
    - ⚠️ Shown by compile-time type assertions (such as `configured_secrets_zeroize_on_drop`, `teap_keys_zeroize_on_drop`, `keys_and_keystream_zeroize_on_drop`) and by review; no test in the suite observes memory being wiped at run time

---

## Conclusion

### Current Status: ✅ Production use within a defined scope

Production use is supported for **EAP-TLS and EAP-TEAP (Basic-Password-Auth) with config-file `users`, over RadSec or UDP, with in-memory, file or PostgreSQL accounting** *(file and PostgreSQL accounting v0.14.0)*.

**Strengths**:

1. ✅ **EAP-TLS implementation** - Certificate authentication with MS-MPPE key delivery (identity bound by SubjectAltName, Subject CN fallback; opt-in RFC 9190 anonymous NAI *(v0.14.0)*)
2. ✅ **RadSec transport and CoA/Disconnect** - TLS 1.3 / ML-KEM-1024 mutual TLS with server-originated session control
3. ✅ **Request rate limiting on UDP and RadSec** - Per-source and global token buckets with bounded source tracking, plus in-flight and connection caps *(v0.14.0)*
4. ✅ **Strong security posture** - Client validation, replay protection, Message-Authenticator, certificate revocation checking, audit logging
5. ✅ **Test coverage** - 2134 passing unit and integration tests with all features (see Testing), known-answer vectors, and an interop harness with 703 checks in CI (scenarios 1–43) *(v0.15.0; v0.14.0: 2021 and 637)*; 2091 tests without all features, and 857 interop checks in scenarios 1–46 *(unreleased, at 4bc3a5c)*
6. ✅ **Documentation** - Protocol, configuration, proxy, security and deployment guides

**Suitable For**:

- ✅ Enterprise WiFi (802.1X) with EAP-TLS
- ✅ VPN authentication with EAP-TLS
- ✅ High-security environments within the scope above

**Not Recommended For** (without additional work):

- ❌ Deployments requiring legacy EAP methods (TTLS, PEAP, MSCHAPv2)
- ❌ Environments requiring hot configuration reload
- ❌ Deployments that need CHAP, EAP-TEAP or EAP authorization against LDAP / Active Directory or PostgreSQL user stores (the binary serves PAP only against them), or Active Directory over TLS
- ❌ Deployments that need accounting exports or reports from the binary (library API only), or an authenticated NAS identity behind an aggregating proxy
- ❌ Deployments that need PAP and EAP on one server (PAP is refused with an `eap` block)
- ❌ Networks that require OCSP stapling, or a TEAP peer that follows RFC 9427 over TLS 1.3
- ❌ Deployments relying on bandwidth throttling (`max_bandwidth_bps` is deprecated and ignored)
- ❌ RadSec from the NAS combined with proxying (the proxy runs only behind a UDP NAS hop)

**Next Development Priorities**:

1. The accepted gaps: OCSP stapling, authorization before the success indication, the RFC 9427 key schedule of TEAP over TLS 1.3
2. EAP-TEAP inner methods with real keying material (EAP-MSCHAPv2, inner EAP-TLS) and the EMSK-based S-IMCK chain (RFC 9930 §6.2.2)
3. Hot configuration reload (including static CRL files)
4. Administrative enable/disable switch for Status-Server acceptance (RFC 5997 §4.2 SHOULD)

---

## Version History

Versions before v0.8.0 are not tagged in git. Labels follow CHANGELOG.md where it has an entry; v0.5.0 is the CHANGELOG's own label for EAP-TLS inside its 0.6.0 entry, and the v0.7.x items have no CHANGELOG entry (the label is kept from earlier editions of this document).

- **v0.1.0**: Core RADIUS authentication (PAP)
- **v0.2.0**: CHAP, strict/lenient attribute validation, dual-stack networking
- **v0.3.0**: Client validation, request deduplication, per-client secrets, request rate limiting, audit logging, Message-Authenticator (the concurrent-connection and bandwidth limits that earlier editions of this document listed under v0.2.0 were never enforced by the server)
- **v0.4.0**: RADIUS accounting with file and PostgreSQL handlers, exports (CSV, JSON), usage reporting, retention (library API; the binary kept accounting in memory until the v0.14.0 `accounting_backend` change)
- **v0.5.0**: **EAP-TLS** - Certificate-based authentication, production key extraction, mutual TLS
- **v0.6.0**: PostgreSQL and LDAP authentication backends (library API; not built by the binary), HTTP health checks, Prometheus metrics
- **v0.7.x**: RADIUS proxy, EAP-TEAP Phase 1+2, CRL/OCSP module (`revocation` feature, not integrated)
- **v0.9.0**: Kubernetes-only deployment (systemd/Compose removed), management API mTLS + ABAC, live session index, dual-stack IPv4 fix
- **v0.10.0**: **RadSec (RFC 6614)** transport, **CoA/Disconnect (RFC 5176)** over RadSec, Message-Authenticator required on EAP requests, NAS-IPv6-Address, Termination-Action
- **v0.10.1**: Container image built with the `tls` feature
- **v0.11.0**: **MS-MPPE-Send/Recv-Key (RFC 2548)** on EAP Access-Accepts, RFC 9190 TLS 1.3 exporter labels + EAP-Key-Name, EAP-TEAP IMCK/CMK (RFC 7170 §5.2) and MSK (§5.4), Vendor-Specific and Tunnel-Password codecs, proxy re-keying of User-Password / Message-Authenticator (request leg) and MS-MPPE / Tunnel-Password / Message-Authenticator (response leg), signed proxy timeout rejects
- **v0.12.0**: **Certificate revocation checking (RFC 5280 / RFC 6960)** wired into EAP-TLS and RadSec via the `revocation` block, fail-closed by default; EAP-Failure on EAP Access-Rejects (RFC 3579 §2.6.3; exceptions: see RFC 3748); interop harness (revoked supplicant, 24 assertions) running in CI
- **v0.13.0**: **EAP-TEAP interoperable with wpa_supplicant (RFC 9930)**: §4.2.13 Crypto-Binding TLV with §6.3 Compound-MACs, §6.2 / §6.4 key schedule with the negotiated cipher suite's hash (pinned by independent known-answer vectors), §3.1 version bits, §3.6.6 Intermediate-Result + Result + Crypto-Binding termination, §4.2.15 one-octet Basic-Password-Auth-Resp lengths, RFC 3748 §5.3.1 EAP-Nak method switching, `eap.teap_tls`; interop harness on wpa_supplicant 2.12 with four TEAP scenarios (57 assertions). EAP-TEAP fragmentation in both phases and directions (§3.3) through the bounded reassembler, L flag only on fragmented TEAP messages, Phase 2 opened with the handshake flight, EAP-Success Identifier echoing the peer's last Response (RFC 3748 §4.2), first EAP-Request Identifier following the NAS's Identity Request (RFC 3748 §4.1); bounded EAP session store (idle timeout enforced on every packet + LRU cap, released on Accept/Reject, fail closed, `radius_eap_sessions_evicted_total`); `eap` block documented; EAP-TEAP Basic-Password-Auth fails closed (fixes an unreleased empty-password bypass), Phase 2 rounds bounded, `eap.enable_teap` default `false`. **Status-Server per RFC 5997**: Message-Authenticator required and verified with silent discard (§4.1), Access-Accept on the authentication port / Accounting-Response on the accounting port (§4.2), Message-Authenticator on every reply, Proxy-State echoed, proxy answers locally and never forwards (§4.3); **dedicated accounting socket** (`accounting_port`: 1813 default / `"shared"` / `"disabled"`, RFC 2866 §2) with per-socket code admission and Accounting-Response from 1813; home-server health probes made RFC 5997 clients (random Request Authenticator, signed, reply source / Identifier / Response Authenticator / Message-Authenticator verified, per-probe socket — fixes probes that conformant home servers discarded and concurrent probes sharing one socket); constant-time authenticator comparison; interop scenario 14 (Status-Server and the accounting port against radclient, proxy probes against FreeRADIUS and usg-home)
- **Document 3.46** (2026-12-28): statements corrected after an audit against the RFCs, and unreleased changes recorded. **EAP-TLS over TLS 1.3 (RFC 9190) is no longer "Complete" but "Partial"**: no OCSP stapling, denial after the success indication, revocation off by default. EAP Framework (RFC 3748) and CoA/Disconnect (RFC 5176) are now ⚠️; EAP-TLS (5216), Status-Server and RadSec say "Implemented" instead of "Complete". EAP-TEAP: departure from RFC 9930 §1 over TLS 1.3 recorded. Three accepted gaps named. New known limitations for request validation, accounting, the proxy, the watchdog, CoA and TEAP. Wrong citations corrected (RFC 2865 §3, RFC 5176 §2.3, RFC 5997 §2, §4.1, §4.2 and §4.4, RFC 9190 §2.3)
- **Document 3.45** (2026-12-28): v0.15.0 release. The "unreleased" labels now name the version. No statement and no status changed
- **v0.15.0**: **A login that a home server does not answer moves to another server of the pool, and a conversation stays on its server** (RFC 2865 §2, §5.24; RFC 6613 §2.6.1, §2.6.6): `proxy.retry.failover_on_timeout`, true by default, had no effect before. The proxy remembers which home server sent an Access-Challenge. Interop scenario 43 (703 checks in all)
- **Document 3.44** (2026-12-27): the change above recorded. RADIUS Proxy use case: new ✅ items on failover and conversations, new ⚠️ items on the Request Authenticator that is kept and on the failover limits, the ⚠️ item on retries to the same server narrowed to the missing mark-down, a request that always panics added to the exceptions. RFC 6614: new ⚠️ item on pools with RadSec and UDP servers (§6). RFC 6613: move to another server (§2.6.1, reading of §2.6.6), late replies after a move, Identifier management. Matrix row, test and interop totals. No status transition in the Compliance Summary Matrix
- **v0.15.0**: **Shorter default timers for the proxy** (RFC 5080 §2.2.1): `proxy_timeout` 5, `max_retries` 2 and `retry_interval` 1 instead of 30, 3 and 5; `cache_ttl` stays 30. The Access-Reject comes after 15 to 18 s instead of 120 to 140 s. Interop scenario 40 runs on the defaults (667 checks in all)
- **Document 3.43** (2026-12-27): the change above recorded. RADIUS Proxy use case: time to the Access-Reject within the range of §2.2.1 (new ✅ item); jitter and backoff stay ⚠️; new ⚠️ items on files with longer or only some timers and on dead home servers. Request Deduplication, RFC 6614, RFC 6613, matrix row, test and interop totals. No status transition in the Compliance Summary Matrix
- **v0.15.0**: **A proxied request that gets no reply ends in the proxy's Access-Reject, and a proxied reply is sent again to a retransmitting NAS** (RFC 5080 §2.2.2): requests no longer expire silently in the proxy, `cache_ttl` is the upper limit of the proxy's timers, and the request cache remembers a proxied request until its answer plus `request_cache_ttl`. Exceptions under RADIUS Proxy in Production Readiness. Interop scenario 42 (666 checks in all)
- **Document 3.42** (2026-12-26): the change above recorded. Request Deduplication: the gap on proxied replies closed (new ✅ item), new ⚠️ items on the lifetime of a proxied entry and its limits, the missing purge on Identifier reuse stated as a MUST, RFC 2865 citation corrected from Section 2 to Section 3. RADIUS Proxy use case: two gaps closed, exceptions listed, time to the Access-Reject corrected to 120 to 140 s. RFC 6614, RFC 6613, matrix row, test and interop totals. No status transition in the Compliance Summary Matrix
- **v0.15.0**: **A client can be required to send a Message-Authenticator in every Access-Request** (`require_message_authenticator` per UDP client, default not required; RFC 5080 §2.2.2, CVE-2024-3596). EAP requests without the attribute are now counted and audited too. Interop scenario 41 (652 checks in all)
- **Document 3.41** (2026-12-26): the change above recorded. Message-Authenticator Validation (one new ✅ item, the ⚠️ items on requests without EAP and "limit Proxy-State" rewritten, one new ⚠️ item on shared secrets), citations of the draft moved from -05 to -10, Request Deduplication, audit events, Security Posture, interop totals. No status transition in the Compliance Summary Matrix
- **v0.15.0**: **One answer per proxied request, and an EAP-Failure in the proxy's own Access-Reject** (RFC 3579 §2.6.3): when a home server's reply and the timeout coincide, only the party that takes the request out of the proxy cache answers the NAS; the Access-Reject for an unanswered EAP request carries EAP-Failure, or the Nak of §2.6.2. Interop scenario 40 (647 checks in all)
- **Document 3.40** (2026-12-26): the change above recorded. RFC 3748 section: the §2.6.3 ⚠️ item no longer covers the proxy, except for an EAP-Message under 2 octets; new ✅ item. RADIUS Proxy use case: new ✅ item and three known limits (requests that expire unanswered with the default timers, no replay of proxied replies, no jitter or backoff). Request Deduplication, RFC 6614, RFC 6613, matrix row, test and interop totals. No status transition in the Compliance Summary Matrix
- **Document 3.39** (2026-12-24): v0.14.0 release. The "unreleased" labels now name the version. No statement and no status changed
- **v0.14.0**: **EAP conversation hardening**: 16-octet CSPRNG State bound to the NAS (client address, NAS-IP-Address / NAS-IPv6-Address / NAS-Identifier) and User-Name (RFC 2865 §5.24, RFC 5080 §2.1.1), EAP-Responses matched to the outstanding Request's Identifier (RFC 3748 §4.1), RFC 3579 §2.6.2 role-reversal rejects and §2.1 EAP-Start, retransmitted Access-Requests answered from the cached reply (RFC 5080 §2.2.2, `radius_retransmissions_replayed_total`), Message-Authenticator verified before the duplicate cache and before proxy routing (RFC 3579 §3.2), `AuthResult::Discard`; interop scenario 15 (retransmitting bash NAS). **CHAP response compared in constant time** (RFC 2865 §5.3), with a known-answer vector for the CHAP response computation. **EAP-TEAP Basic-Password-Auth password compared independent of its length** (RFC 9930 §4.2.15, CWE-208): SHA-384 digests compared in constant time, once on every path, username compared with `constant_time_eq`, checks combined without short-circuit (CWE-204). **CRL and OCSP signatures verified** (RFC 5280 §6.3.3, RFC 6960 §3.2 / §4.2.2.2): CRLs and OCSP responses trusted only when signed by the issuing CA (or, for OCSP, a delegated responder with id-kp-OCSPSigning) using the rustls provider's algorithms, crlNumber tracked per issuer (rollback refused), every certificate of the chain except the trust anchor checked with a bounded path builder, delta / IDP / unknown-critical CRLs rejected, CRLs without nextUpdate refused; OpenSSL-generated known-answer fixtures (ECDSA and RSA PKCS#1 v1.5 / PSS); interop scenario 16 (CRL signed by the wrong key, fail-closed). **Outbound RadSec (RFC 6614) for the proxy**: per home server `transport = "radsec"` with a `tls` block (`ca_path`, `cert_path`, `key_path`, `server_name`, optional `revocation`), no `secret` (fixed `"radsec"`, §2.3 item 4); one persistent mutually authenticated TLS 1.3 / ML-KEM-1024 / AES-256-GCM-SHA384 connection per home server with `enforce_fips_parameters` after every handshake, resumption disabled, fail closed with no UDP fallback, reconnect with capped jittered exponential backoff (§2.3 item 1); home-server certificate revocation through the same `revocation` block and module (static CRL, CRL-DP, OCSP, with the signature verification and whole-chain check above) via a `ServerCertVerifier` adapter; RFC 6613 rules on the link — no retransmission over the same connection (§2.6.1), connection closed on a bad `Length`, an undecodable packet or a failed Response-/Message-Authenticator (§2.6.4), Status-Server as the mandatory RFC 3539 §3.4 watchdog (`health_check.enabled` required, two unanswered probes reset the connection), Identifier 0 reserved for the probes and `max_outstanding ≤ 255` (§2.6, §2.6.5); CoA-/Disconnect-Request from a home server answered with NAK + `Error-Cause` 406 (RFC 6614 §2.5); forwarded requests carry the proxy's own Identifiers, on UDP too (RFC 2865 §3), and User-Password is re-keyed as octets (§5.2). Proxy fixes found on the way: a failed resend no longer loses the retry-count increment (infinite retries), `outstanding` no longer underflows, a stray datagram with a guessed Proxy-State can no longer evict a live cache entry (Response Authenticator verified before the entry is consumed), the proxy block is validated at config load. Interop harness: FreeRADIUS image on Debian trixie (3.2.7 / OpenSSL 3.5) running `-fxx -l stdout`, RadSec listener pinned to TLS 1.3 + `ecdh_curve = "MLKEM1024"` + client certificate; scenario 17 (EAP-TLS and PAP through the proxy to FreeRADIUS over RadSec, wrong password rejected) — 89 in-container assertions across 17 scenarios plus 13 host-side checks. **LDAP backend bind path hardened** (CWE-90): User-Name escaped per RFC 4515 §3 before substitution into `search_filter`, empty User-Name or password rejected before any bind (RFC 4513 §5.1.2), searches matching more than one entry rejected; unit tests only (RFC 4515 known-answer vector, injection negatives parsed back with ldap3's filter parser), no live-directory test. **LDAP backend transport hardening** (2026-12-19): `ldaps://` and StartTLS (RFC 4511 §4.14, RFC 4513 §3) through rustls with the `usg-fips-tls` aws-lc-rs provider, TLS 1.3 / `TLS13_AES_256_GCM_SHA384` / ML-KEM-1024 only, resumption disabled, ldap3 switched to `tls-rustls-aws-lc-rs` (native-tls / OpenSSL removed); directory certificate verified against `ca_path` only with a subjectAltName host check (RFC 4513 §3.1.3), `verify_tls = false` rejected; cleartext simple Bind refused unless `allow_cleartext_bind` (RFC 4513 §2, §5.1.3, §6.3.3), warned on every cleartext Bind, and never mixed with TLS endpoints in one failover list; `bind_password` zeroized and redacted from `Debug`; per-user attribute cache bounded (size and TTL) and filled only after a successful Bind; usernames, DNs and directory errors escaped in logs; Active Directory (SChannel) unsupported over TLS, no revocation check of the directory certificate, no post-handshake parameter check (accepted gaps); unit tests against an in-process fake directory, no live-directory test. **TEAP inner EAP-MD5 response verified** (2026-12-19, library only, CWE-287): `radius_proto`'s `EapPayloadHandler` no longer accepts any EAP-MD5 response for a matching inner identity; it checks MD5(Identifier ‖ password ‖ challenge) over the Identifier and challenge it sent (RFC 3748 §5.4, RFC 1994 §4.1) in constant time, verifies a challenge at most once, silently discards mismatched-Identifier Responses and re-sends the Request (RFC 3748 §4.1 / §4.3, Failure after 3 discards), and accepts an Identity-Type start only from its initial state; known-answer and negative unit tests, no interop test; the `radius-server` binary still runs Basic-Password-Auth only and outer EAP-MD5 still rejects
- **v0.14.0**: **Rate limits enforced on both transports**: UDP authorizes the client before any rate-limiter state (RFC 2865 §3), then applies the per-source and global request rate and an in-flight cap per source IP (`max_concurrent_connections`), silently discarding on a hit; the per-source map is bounded (`rate_limit_max_tracked_sources`, sweep of refilled buckets, fail closed when full). RadSec gains a global and a per-peer-IP connection cap taken at accept before TLS, configurable handshake and idle timeouts (RFC 6613 §2.6.7), a 30 s write bound, an idle-close hold while a CoA/Disconnect is pending, and a per-peer-IP request rate limit with TCP backpressure then discard-and-close (RFC 6613 §2.6.1, §2.6.4); CoA/Disconnect ACK/NAK exempt. Drop logging and audit sampled per event type (new event `connection_limit_exceeded`), exact Prometheus counters. `max_bandwidth_bps` deprecated (accepted, ignored, warned about at load)
- **v0.14.0**: **TLS for every PostgreSQL connection** (authentication backend and accounting store, library API): an in-process bridge sends the `SSLRequest` and runs a TLS 1.3 / `TLS13_AES_256_GCM_SHA384` / ML-KEM-1024 handshake through rustls with the `usg-fips-tls` provider (the LDAP `ClientConfig`, now shared as `tls_certs::cnsa_client_config`), re-checks the negotiated parameters with `enforce_fips_parameters`, verifies the server against `ca_path` only with host-name matching (RFC 9525), and relays for sqlx over a private Unix socket (0700 directory, 0600 socket, peer uid and PID checked, `socket_dir` canonicalized and vetted); single unbuffered `SSLRequest` answer byte, no cleartext fallback; MD5 and cleartext password requests refused before sqlx answers, SCRAM-SHA-256 forwarded, ErrorResponse ends the relay; close_notify on every exit after the handshake, 2 s drain on pool close. Breaking: `postgres.url` and `accounting_database_url` removed in favour of `postgres.connection` and `accounting_database.connection` (refused with a migration message), cleartext only with `allow_cleartext`, PostgreSQL ≥ 18 with OpenSSL ≥ 3.5 required; `PostgresAccountingHandler::from_url` replaced by `connect`. `${VAR}` expansion made single-pass and extended to both PostgreSQL `password` fields. Accounting `migrate()` fixed for multi-statement DDL. Interop scenario 18 against PostgreSQL 18.7 / OpenSSL 3.5.10 (40 checks)
- **v0.14.0**: **EAP-TLS peer identity bound to the SubjectAltName** (RFC 5216 §5.2, RFC 9190 §2.2): rfc822Name and UPN (local part exact, domain ASCII case-insensitive) and dNSName (ASCII case-insensitive, A-labels, no wildcards), Subject CN only for certificates without such a SAN and only with exactly one CN, fail closed on duplicate or unrecognised critical extensions and malformed SANs (RFC 5280 §4.2, §4.2.1.6), checked before the RFC 9190 §2.5 commitment and key export; a required client certificate enforced on the binding (`no_peer_certificate`); TLS 1.3 resumption re-binding tested. **Anonymous NAI (RFC 9190 §2.1.8), opt-in** (`eap.tls.allow_anonymous_identity`, TLS 1.3 only, `@realm` / `anonymous@realm`): the certificate's single in-realm rfc822Name/UPN is the Peer-Id that is authorized and returned as the Access-Accept User-Name (RFC 2865 §5.1). `strip_realm` no longer forwards an empty User-Name. Interop scenarios 19–23 (195 checks in all)
- **v0.14.0**: **EAP-TEAP authorizes the inner identity** (RFC 9930 §8.4.1, §3.7): attribute lookup, policy, audit and the Access-Accept User-Name use the identity that authenticated in Phase 2, never an unauthenticated outer name; on a named outer identity the inner identity must equal it. **Phase 1 client certificate bound to the inner identity** with the EAP-TLS SubjectAltName/CN matcher, on the `eap.teap_tls` and the `eap.tls` fallback paths, before the Crypto-Binding Request and regardless of the password result. **Anonymous outer identity (RFC 9930 §2), opt-in** (`eap.teap_tls.allow_anonymous_identity`, requires `eap.enable_teap`, never inherited from `eap.tls`), the inner identity required in the outer realm and returned as the Access-Accept User-Name. **Breaking**: a Phase 1 certificate that does not name the inner identity (for example a machine certificate with a user password) is rejected; anonymous-form outer names never authenticate. EAP-TLS and EAP-TEAP configuration selection made deterministic and fail closed (default, else sole registration of the method). Interop scenarios 24a–24e (242 checks in all)
- **v0.14.0**: **LDAP and PostgreSQL authentication backends wired into the binary**: `auth_backend` (`users` | `ldap` | `postgres`, default `users`) selects exactly one backend, with no chaining; an `ldap` or `postgres` block requires an explicit selection, an unselected block or a `users` list beside a directory backend is refused, any `eap` block is refused with either backend (EAP-TLS access is decided by the client certificate, which neither store would check), and an unreachable backend stops the start (connect or fail; the LDAP service Bind is checked at startup). PAP is served against both; CHAP gets Access-Reject. **PostgreSQL stored passwords** restricted to PBKDF2-HMAC-SHA-512 PHC verifiers (210000 ≤ i ≤ 10000000, salt ≥ 16, key ≥ 32 octets; `password_hash` must be `pbkdf2`), with bounded concurrent derivations and unknown-user timing equalization at 210000 iterations. **Backend authorization attributes** (PostgreSQL rows and LDAP group mappings) encoded by data type from one allow-list with per-attribute ranges; a lookup failure sends Access-Reject. `ldap.bind_password` takes `${VAR}`; a `CHANGE_ME` placeholder in any shared secret, user password or backend password is refused. Fixed: a PostgreSQL `attribute_type` above 255 no longer wraps to another attribute, and integer, address and tagged attributes from the database are no longer sent as text. Interop scenarios 25–28 against OpenLDAP 2.6 and PostgreSQL 18 (295 checks in all)
- **v0.14.0**: **Proxy realm matching ASCII case-insensitive** (RFC 7542 §3 MAY for all-ASCII realms, folding per RFC 4343 §3) for `exact`, `suffix` and `regex` rules; realms that are not 1–253 octets of printable ASCII (U-labels, controls, spaces) match no rule. `suffix` rules match on label boundaries only (`example.com` no longer matches `evilexample.com`). The User-Name is forwarded unchanged. Configuration load refuses empty, non-ASCII / control and `@`-bearing patterns, case-duplicate rules and names, naming the entry but not the pattern. Interop scenarios 3a–3b (304 checks in all)
- **v0.14.0**: **PostgreSQL PBKDF2-HMAC-SHA-512 verification on aws-lc-rs**: stored verifiers and the timing decoy are derived and compared by `aws_lc_rs::pbkdf2::verify` instead of the RustCrypto `pbkdf2` crate (removed), the same library as the TLS stack; aws-lc-rs is built without `fips`, so this is not the FIPS 140-3 validated module. Format, limits and timing equalization unchanged; a repeated `i` or `l`, and a missing `l` with a key other than 32 octets, are now refused. Published PBKDF2-HMAC-SHA-512 vectors added
- **v0.14.0**: **TLS alert on EAP-TLS identity rejects** (RFC 5216 §2.1.3, RFC 9190 §2.1.4 / Figure 6): the identity binding of a full handshake is checked inside the handshake by a per-session rustls verifier (`TlsIdentityBindingVerifier`, wrapping the unchanged chain/revocation verifier), which ends it with a fatal `access_denied` alert; the server sends the alert in an EAP-TLS Request and answers any reply with Access-Reject + EAP-Failure, with no keys, commitment, restart or method switch. TLS 1.3 (encrypted alert) and TLS 1.2 (plaintext alert, known-answer test from RFC 5246 constants), named and anonymous identities; one extra round trip per reject. EAP-TEAP sends no alert, by design (Result=Failure, RFC 9930 §3.6.6). Not covered: handshake failures rustls detects itself, and library registrations through a raw `ServerConfig`. Library: `build_eap_server_config` returns `EapTlsConfigTemplate`. Interop assertions in scenarios 4, 13, 20, 23a–23c and 24b, plus two host-side checks (317 checks in all before the merge with scenarios 3a–3b; 326 after it)
- **v0.14.0**: **Accounting persistence in the binary**: `accounting_backend` (`memory` | `file` | `postgres`, default `memory`) selects one store, connect or fail; a key of an unselected store is refused and `accounting_retention_days` is refused (see the append-only entry below). The Accounting-Response is sent only after the durable write (RFC 2866 §2): `sync_data` for the JSON Lines file, one transaction per event with `synchronous_commit = on` and a 5 s `statement_timeout` for PostgreSQL; on a failure no response, a log line, `radius_accounting_records_not_stored_total`, the request-cache entry released, and over RadSec the connection closed (RFC 6613 §2.6.1, §2.6.4). Byte-identical retransmissions get the cached Accounting-Response; the retransmission digest moves from SHA-256 to SHA-384; a RadSec connection's cached replies are purged when it closes. The live session view no longer suppresses responses (a Stop for an unknown session is answered). File store opened safely (0600, `O_NOFOLLOW`, regular file, safe parent, not the audit log) with every string field escaped; counters and Framed-IP-Address must be exactly 4 octets, gigawords combined. Fixed: PostgreSQL `INET` binds and reads, non-atomic event writes, integer wraps, and a NUL in User-Name or Acct-Session-Id making a record unstorable. Interop scenarios 28c, 29 and 30 against PostgreSQL 18 (373 checks in all, with scenarios 3a–3b and the TLS-alert assertions)
- **v0.14.0**: **Log escaping of peer-supplied text (CWE-117)** in `server.rs`, `eap_auth.rs`, `radsec.rs` and `proxy/`: escaped, at most 512 bytes per value, structured fields quoted. Visible format change: peer fields that `server.rs` and `proxy/radsec_client.rs` wrote unquoted are now quoted (`username=alice` becomes `username="alice"`), and the proxy's `Routing request` line shows `realm=""` instead of `None` for a User-Name without a realm. No wire change. The management API, LDAP, PostgreSQL, accounting and EAP `error` fields follow in the next entry
- **v0.14.0**: **Log escaping completed (CWE-117)**: the management API's certificate CN, deny reason and TLS error text, the LDAP, PostgreSQL and accounting log fields, policy names, and the EAP `error` fields are escaped, quoted when structured, and at most 512 bytes. Visible format change: these fields gain quotes, and EAP `error` fields show the error's message instead of its Rust form. No wire or authorization change. Limits in Security Considerations item 11
- **v0.14.0**: **Secrets wiped on drop**: configured secrets, decrypted passwords and keys, the EAP-TLS and EAP-TEAP key schedule and the private-key buffers this code owns are held in `zeroize` types; TLS PEM files load through `radius_proto::pem`, whose errors carry no file content. No wire or config change. Residuals, including the PEM decoder's unwiped base64 copy of private keys, are in Security Considerations item 12
- **v0.14.0**: **Append-only PostgreSQL accounting for the server's role** (NIST SP 800-53 AU-9). Separate owner, writer and retention roles; the schema comes from SQL files and the server runs no DDL; a trigger protects closed sessions; the server refuses to start with a role that could change or erase records unless `accounting_database.allow_privileged_role` is set. Breaking: `accounting_retention_days` is refused, and retention is a function in the database that a separate role runs. Active sessions are keyed by source address and Acct-Session-Id, and a Start that reuses a closed id adds a row. Tables that an unreleased server created itself need `upgrade_single_role.sql`, with downtime. No wire change. Interop 29o, 29r–29ae (393 checks in all)
- **v0.14.0**: **TLS alert on every failed EAP-TLS and EAP-TEAP Phase 1 handshake** (RFC 5216 §2.1.3, RFC 9190 §2.1.4, RFC 9930 §3.9.2): the fatal alert rustls queued (`unknown_ca`, `certificate_revoked`, `certificate_required`, `decrypt_error`, `handshake_failure` and so on) goes out in an EAP-Request and any reply gets Access-Reject + EAP-Failure, as `access_denied` already did. One extra round trip per failed handshake. TEAP identity rejects still send none, by design. Not covered: TLS errors in TEAP Phase 2. Fixed with it: client messages over 4096 octets reach TLS whole. Library: `EapTlsServer::take_fatal_alert` replaces the unreleased `take_identity_reject_alert`. Interop scenarios 31a–31e and alert checks in 5, 7 and 16 (451 checks in all)
- **v0.14.0**: **Re-checked TLS session resumption for EAP-TLS and EAP-TEAP** (RFC 9190 §2.1.3 and §5.7, RFC 9427 §3 and §4, RFC 9930 §3.5): before a session is resumed its chain, expiry, revocation, identity (EAP-TLS) and age (8 hours from the full handshake) are checked; otherwise the handshake is a full one. Stored only when the Access-Accept is sent, never shared between the two methods. Closes the RFC 9190 §2.1.4 MUST gap for resumed sessions recorded with the two alert changes above. EAP-TEAP: TLS 1.3 only, Phase 2 always runs (partial §3.5). New setting `eap.tls_session_resumption`, default `true`. Library: a raw `ServerConfig` never resumes. Interop scenarios 35a–35e (527 checks in all)
- **v0.14.0**: **RFC 2866 accounting gaps closed**: Accounting-On closes the NAS's earlier sessions (§5.1); sessions are keyed by source address, NAS (NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier) and Acct-Session-Id in PostgreSQL and the live view (§5.13); Acct-Delay-Time is stored and gives the event time, and a delayed Start of a closed session adds no row (§5.2). SQL migration `0003_nas_identity.sql` (schema version 3), which the server requires; JSON Lines records and `/api/v1/sessions` gain keys. No wire change. Interop 29af–29aj, 30g (467 checks in all)
- **v0.14.0**: **Unknown configuration keys refused** (breaking) in the configuration file, `POLICY_FILE` and the management access policy, named by path and never with a value; `_` keys are comments. `--validate` checks the contents of both policy files
- **v0.14.0**: **A slow CRL server or OCSP responder delays only the handshake that waits for it**: EAP state is not locked and no async worker is occupied during a check; checks that need the same CRL or OCSP response share one request; per verifier at most 32 requests are open and 64 checks wait, 8 per certificate, and further checks are rejected in every mode, also with `fail_open`; `fetch_timeout_secs` covers the whole request; cRLSign is tested on each check's own issuer certificate; a conversation evicted during its check is rejected. Limits recorded: requests of one RadSec connection run one after another, copied and shared certificates, large bursts
- **v0.14.0**: **The proxy verifies the Message-Authenticator of home server replies** (breaking, RFC 3579 §3.2, CVE-2024-3596) and requires it from UDP home servers unless `require_message_authenticator` is `false`; every Access-Accept, Access-Reject and Access-Challenge carries one. Interop scenario 39
- **Document 3.38** (2026-12-23): the change above recorded, and the Proxy-State attributes now returned in the Access-Reject of a proxy timeout (RFC 2865 §5.33). Message-Authenticator Validation (new ✅ items, three ⚠️ items), RFC 6614 and RFC 6613 connection close, RADIUS Proxy use case, matrix row, Security Considerations item 4 (the ⚠️ item of 3.28 is now ✅). No status transition in the Compliance Summary Matrix
- **v0.14.0**: **No Reply-Message in a reply to an EAP login** (RFC 3579 §2.6.5), removed in the one place that signs the server's replies to Access-Requests, and in the proxy's; the EAP-Failure of every Access-Reject that the server builds takes its Identifier from the joined EAP-Messages (§3.1)
- **v0.14.0**: **EAP-TLS and EAP-TEAP refuse TLS 1.2 without Extended Master Secret** (breaking for old supplicants, RFC 7627 §5.4 MUST NOT): a fatal `handshake_failure` alert, then EAP-Failure if the peer answers the alert, and no key is exported. No setting turns this off. TLS 1.3 is not affected. Interop scenarios 37a–37d (605 checks in all)
- **Document 3.37** (2026-12-23): Reply-Message and EAP Identifier change recorded. RFC 3748 section: two ⚠️ items (RFC 3579 §2.6.5; §3.1, §2.6.3) are now ✅; two ⚠️ items for limits (an Access-Reject without EAP-Failure; the proxy's Access-Reject for an unanswered request does not echo Proxy-State, RFC 2865 §5.33), and the two Proxy-State statements qualified. Test and interop totals. No status transition in the Compliance Summary Matrix
- **Document 3.36** (2026-12-23): Extended Master Secret recorded. RFC 7627 §5.4 ⚠️ → ✅ and §5.3 reworded under EAP-TLS Peer Identity Binding; RFC 9930 §6.1, the alert evidence, the EAP-TLS matrix row (its RFC 7627 ⚠️ removed, status unchanged), test and interop totals
- **Document 3.35** (2026-12-23): shared revocation requests recorded. Certificate Revocation: new ✅ items (shared requests, their tests), bound rewritten to three limits, cRLSign per check, OCSP nonce cited from RFC 9654, limitations on copied certificates, bursts and `max_concurrent_connections` rewritten, three added (shared certificates, CA certificate without cRLSign under `fail_open`, validity of a delegated responder certificate). RFC 9190 §5.7, RFC 6614, matrix row, Production Readiness, Security Considerations and test counts. No status transition in the Compliance Summary Matrix
- **v0.14.0**: **The RADIUS authorization policy fails safe** (breaking, CWE-636): a user is accepted only if the reply is the same whatever a missing, contradictory or malformed attribute was; new condition `present`; `default_profile` applies without policy sets; reply values that cannot be encoded are refused at load; the dry-run gives the server's decision
- **Document 3.34** (2026-12-23): authorization policy change recorded. Configuration & Management: three ⚠️ items (reject rules and missing or repeated attributes, empty `policy_sets`, reply values that cannot be encoded) are now ✅; new ✅ items for `present` and the dry-run; four new ⚠️ items for limits of the policy. RFC 3748 section: two ⚠️ items for gaps that existed before (Reply-Message beside EAP-Message, RFC 3579 §2.6.5; EAP identifier from the first fragment), and the three statements on EAP-Failure qualified. Tunnel Attributes and RFC 5176: value limits. Test and interop totals. No status transition in the Compliance Summary Matrix
- **Document 3.33** (2026-12-23): slow revocation checks recorded. Certificate Revocation: new ✅ items (who waits, bound, tests), request timeout, `on_error` exception, limitations rewritten and four added. EAP-TLS: resumption at the bound, eviction during a check, no alert after such an eviction. OCSP cache order recorded. RFC 6614 (outbound fetch no longer pins a worker), RFC 6613 (new ⚠️: requests of one connection are serialized, watchdog included). RFC 6613 and Certificate Revocation matrix rows, Production Readiness and Security Considerations. RFC 9930 fragmentation citation corrected from §3.3 to §3.10. No status transition in the Compliance Summary Matrix
- **v0.14.0**: **Management access policy fails safe** (breaking, CWE-636): a condition on a key that the request lacks counts against the caller; a statement that can never do what it says is refused at startup, on SIGHUP and by `--validate`; every CN and OU of a client certificate and every groups header counts. The RADIUS authorization policy refuses unknown attributes and invalid `in_cidr` ranges
- **Document 3.32** (2026-12-23): access policy change recorded. Configuration & Management: three new ✅ items (refused statements, absent keys, authorization policy conditions) and three new ⚠️ items for gaps that existed before (reject rules and missing or repeated attributes, empty `policy_sets`, reply values that cannot be encoded). Security Considerations item 11: text of the two management API items. Test totals 1895 / 0 / 65 with all features. No RFC requirement changed status
- **Document 3.31** (2026-12-22): strict configuration loading recorded. Configuration & Management: new ✅ items (unknown keys, schema), new ⚠️ items (management API request bodies, positional arrays), `users[].attributes` added to the unused keys. PostgreSQL limitations: the ⚠️ item on unknown keys in the outer `postgres` block removed. Test totals 1858 / 0 / 65 with all features. No RFC requirement changed status
- **Document 3.30** (2026-12-22): resumption re-enabled with a re-check; replaces the departures recorded in 3.29. EAP-TLS Peer Identity Binding (new items for RFC 9427 §3 and §4, RFC 9190 §5.7, RFC 8446 §4.6.1, the setting and raw `ServerConfig` callers), RFC 9190 §2.5, RFC 5216 §2.1.2, RFC 9930 §3.5 (partial over TLS 1.3, none over TLS 1.2, early ticket), RFC 7627 (new: §5.3 met, §5.4 ⚠️, a gap that existed before), Testing, Security Considerations. Compliance Summary Matrix: RFC 5216, 9190 and 9930 rows; test totals 1810 / 0 / 65 with all features; interop totals 527
- **Document 3.29** (2026-12-22): session resumption disabled for EAP-TLS and EAP-TEAP. EAP-TLS Peer Identity Binding (the resumed-session ⚠️ items replaced by a ✅ item with evidence and a ⚠️ item for the RFC 9190 §2.1.3 recommendation), RFC 9190 §2.1.4, RFC 5216 §2.1.2 and §2.1.3, RFC 9930 §3.5 (new ⚠️: a MUST this document had not recorded), Testing, Security Considerations. Compliance Summary Matrix: RFC 9190 row (the §2.1.4 partial mark removed, the §2.1.3 departure added) and text of the RFC 5216 and 9930 rows; test totals 1756 / 0 / 65 with all features; interop totals 516
- **Document 3.28** (2026-12-22): proxy gaps closed. RFC 6613: Identifier management ✅, NAS-Identifier and Identifier-zero ⚠️ items removed, exhaustion and the 60 s limit recorded. RFC 2865: User-Password as octets ✅ with the local-authentication limit. Realm matching: `default_realm`, `DOM\user@`, single-label `suffix`, escaped code points and the anchoring warning updated. Proxy Upstream Hop: Identifier check, exhaustion, and the unverified Message-Authenticator on proxied responses (pre-existing) recorded. Interop scenarios 32 to 34
- **Document 3.27** (2026-12-22): RFC 2866 Accounting-On, NAS identity and Acct-Delay-Time moved from limitations to implemented, with the remaining limits of each; the matrix row; live-test and interop totals. The row stays ✅
- **Document 3.26** (2026-12-22): alerts of failed handshakes recorded. EAP-TLS Peer Identity Binding (the "not forwarded" ⚠️ item replaced by ✅ with evidence; the trusted/untrusted distinction now by alert description; the resumption item corrected: no server-side age limit, expiry not re-checked either), RFC 9190 §2.1.4, RFC 5216 §2.1.3 and §2.1.5, RFC 9930 §3.9.2 (⚠️ → ✅ for Phase 1, new ⚠️ for Phase 2), summary lines, Testing, Security Posture and Security Considerations. Text of the RFC 5216, 9190 and 9930 rows of the Compliance Summary Matrix; status unchanged (§2.1.4 stays partial because of resumed sessions)
- **Document 3.25** (2026-12-22): log escaping completed. Security Considerations item 11: the three ⚠️ items (management API, LDAP / PostgreSQL / accounting, EAP `error` length) replaced by ✅ items, and three ⚠️ limits recorded (operator-supplied text, dependency log events, characters `serde_json` leaves in the audit record); the LDAP log-escaping item; test totals. No RFC requirement and no Compliance Summary Matrix row changed
- **Document 3.24** (2026-12-22, no code change): the live PostgreSQL tests run in CI. RFC 2866 export item and the Testing section. No status transition in the Compliance Summary Matrix
- **Document 3.23** (2026-12-22): PostgreSQL reporting queries corrected (library API). RFC 2866 export item: the NUMERIC read and the JSON escaping gap removed, the CSV formula gap named; the live-test results under Testing. No status transition in the Compliance Summary Matrix
- **Document 3.22** (2026-12-22): append-only PostgreSQL accounting recorded. RFC 2866: the writer-owns-its-schema ⚠️ item replaced by ✅ append-only role; retention, late Start, NAS identity, replay and Accounting-Off items corrected; new ⚠️ items for the session table as a summary, the limits of the role and of the schema check, and the upgrade; removed the claim that RFC 2866 §5.5 makes the id unique per NAS. Also the summary lines, Request Deduplication, PostgreSQL transport, Configuration & Management, Testing, Production Readiness, Security Considerations 10 and the text of the Accounting row in the Compliance Summary Matrix (status unchanged)
- **Document 3.21** (2026-12-22): secrets in memory recorded. New Security Considerations item 12 (what is wiped on drop, PEM errors without file content, residuals, kind of evidence); the "not zeroized" statements on the TEAP password digests and `expected_password`, the inner EAP-MD5 password and the LDAP and PostgreSQL `${VAR}` intermediates corrected in the RFC 9930, LDAP and PostgreSQL sections and Security Considerations 6 and 7; two pre-existing User-Password limitations recorded under RFC 2865 (values that are not UTF-8 are not proxied, no 128-octet maximum). No status transition in the Compliance Summary Matrix
- **Document 3.20** (2026-12-22): log escaping recorded. Security Considerations: new item 11 "Log Output (CWE-117)" with its open items, replacing the ⚠️ item on unescaped `username` fields under EAP-TLS Peer Identity; the TEAP identity logging item (`Authentication request received` / `Authentication successful` now escape the User-Name); the LDAP log-escaping item (length bound, fields not quoted); test totals. No RFC requirement and no Compliance Summary Matrix row changed. The full interop run passed 373/0 on 2026-12-22 with the quoted fields
- **Document 3.19** (2026-12-21): accounting persistence recorded. Overall status (in-memory accounting blocker removed), the Implemented and Partial lines, the v0.4.0 and unreleased milestones, Request Deduplication (SHA-384 digest, Accounting-Response replay ✅ replacing "Accounting-Request retransmissions are still dropped", replay limits), RFC 2866 (status ✅, durable write before the response, backends, retention, configuration table and code references; new ⚠️ entries: memory mode, per-pod file, at-least-once, Acct-Delay-Time ignored, NAS identity by source address and Acct-Session-Id-only session key, Accounting-On closes no sessions, malformed integers and missing attributes never answered with the RadSec split, replay after the TTL, unbounded store latency paths, lossy NUL encoding in PostgreSQL, writer role owns the schema, exports, Calling-Station-Id), RFC 5997 (Status-Server still answered while the store fails, deliberate), RFC 6613 (close on an unrecorded Accounting-Request ✅, cached replies purged with the connection ✅, validation refusals kept open ⚠️), PostgreSQL transport (accounting pool in the binary), Configuration & Management (keys no longer unused, selection rules, metrics), Testing (QA totals, interop 373), Priority 2, the Accounting row of the Compliance Summary Matrix, Production Readiness, Security Considerations (new item 10) and the Conclusion
- **Document 3.18** (2026-12-21): EAP-TLS identity-reject alert recorded. Summary Implemented, Partial and unreleased-milestone lines; EAP-TLS Peer Identity Binding (one rule in two places, new ✅ alert item with evidence, the "No TLS alert" ⚠️ item replaced by ⚠️ items for resumed sessions as an RFC 9190 §2.1.4 **MUST** deviation, rustls handshake-failure alerts not forwarded, raw-`ServerConfig` library registrations, reject before CertificateVerify, the trusted/untrusted certificate distinction a NAS can observe, and the pipelined TLS 1.2 flight; the revocation-on-resumption item expanded; logging and anonymous TLS-version items); RFC 9190 §2.1.4 / §2.5 item under Cryptography; RFC 5216 §2.1.3 ⚠️ → ✅ with the remaining ⚠️; RFC 9930 section (no TLS alert by design, §3.9.2 Phase 1 alerts not forwarded); Testing (known-answer vector list; test totals 1446 / 0 / 11 with all features after the merge of origin/main); interop totals 326 after the merge with scenarios 3a–3b (194 + 39 + 40 + 53; run passed 326/0 on the merged tree); the RFC 5216, RFC 9190 and RFC 9930 rows of the Compliance Summary Matrix; Security Posture and Security Considerations 8 and 9; Conclusion
- **Document 3.17** (2026-12-21): PBKDF2 on aws-lc-rs recorded. "PostgreSQL stored passwords" (new PHC parameters item with the `i`/`l` defaults and the two stricter refusals; comparison item; Tests; the RustCrypto ⚠️ item replaced by the non-`fips` build item; the library `PostgresConfig` item corrected: its `pbkdf2` value never took other PBKDF2 variants) and the Directory and Database Backends limitation updated. No status transition: the Compliance Summary Matrix row is unchanged
- **Document 3.16** (2026-12-21): proxy realm matching recorded. The "realm matching case-sensitive" claims removed from the RADIUS Proxy matrix row and the RADIUS Proxy use case; a "Realm matching" list added there with ✅ items (ASCII case-insensitive `exact` / `suffix` / `regex` per the RFC 7542 §3 MAY with RFC 4343 §3 folding, `suffix` on label boundaries, User-Name forwarded unchanged, configuration refusals of empty, non-ASCII / control and `@`-bearing patterns and of case duplicates of patterns and names) and ⚠️ items (U-label realms not routed and IDN as A-labels only; non-ASCII realms that a catch-all regex used to forward now take `default_realm`; regex case-insensitive by default with `(?-i)` and escaped non-ASCII code points folding onto ASCII; regex not anchored for the operator; single-label rules accepted, naming the `^.*\.edu$` example; decorated NAIs not converted); `strip_realm` recorded as a departure from RFC 7542 §3 permitted by RFC 2865 §2.3 local policy. Scope, Implemented and Partial lines, the unreleased milestone, Security Considerations (Proxy Upstream Hop), Testing (QA's 1414 all-features run) and the Conclusion updated; interop totals 304 (174 + 37 + 40 + 53) with scenarios 3a–3b, run passed 304/0 on 2026-12-21
- **Document 3.15** (2026-12-21): authentication backend wiring recorded. Overall status, the Implemented and Partial lines, the v0.6.0 and unreleased milestones, Accounting (part 2 pointer), Authentication Backends (status, new "Backend selection", "Authorization attributes" and "PostgreSQL stored passwords" lists; LDAP interop, `${VAR}` expansion and the attribute-cache item scoped to library embedders), Configuration & Management (`${VAR}` scope, `CHANGE_ME` refusal, keys parsed but not used), Testing (totals from QA's run, interop 295), Priority 2, the LDAP and PostgreSQL rows of the Compliance Summary Matrix (now "⚠️ PAP only"), Known Gaps, Security Considerations and Production Readiness updated. Accounting persistence stays library API (part 2 on the ROADMAP)
- **Document 3.14** (2026-12-21): EAP-TEAP identity recorded. The two TEAP ⚠️ items (Phase 1 certificate bound to no identity; outer User-Name authorized) replaced by an "Identity binding" list in the RFC 9930 section with ✅ items and its limitations (no Error TLV, by design; no certificate-only TEAP; machine certificate + user password rejected; named-path equality and realm case; Identity-Type Outer TLV not required; anonymous-path inner-identity rules; no privacy over TLS 1.2 with a client certificate; no realm-based configuration selection; resumption re-binding untested). Summary Implemented/Partial lines, RFC 2865 §5.1, the EAP-TLS anonymous item (key no longer refused under `eap.teap_tls`; never inherited) and configuration-selection item, Basic-Password-Auth zeroization note, Testing, Priority 3, the Compliance Summary Matrix and Security Considerations updated; interop totals 242 (165 + 37 + 40), run passed 242/0 on 2026-12-21
- **Document 3.13** (2026-12-21): EAP-TLS peer identity recorded. "Subject CN only" removed from the summary, the EAP-TLS and RFC 5216 sections, the Compliance Summary Matrix, Security Posture and the Conclusion; "Peer Identity Binding" and "Anonymous outer identity" lists added to the EAP-TLS section with their limitations (no Unicode comparison, case-sensitive UPN local part, binding only with `require_client_cert = true`, CA bundle trusted for every identity, User-Name passed on uncanonicalized, no TLS alert on an identity reject, opt-in default off, other privacy-NAI forms named, U-label realms rejected, no CUI, privacy on the access link only); RFC 5216 §5.2 deviation and §2.1.3 no-alert recorded; RFC 5216 §2.1.2 corrected (resumption is not disabled; TLS 1.3 re-binding tested); RFC 9190 matrix row qualified with the §2.1.8 opt-in; RFC 2865 §5.1 Access-Accept User-Name; TEAP Phase 1 certificate not bound and TEAP authorized by the outer User-Name; proxy realm matching case-sensitive and `strip_realm` behaviour; interop totals 195. Test totals in Testing not re-measured
- **Document 3.12** (2026-12-20): PostgreSQL TLS recorded. "PostgreSQL connections have no TLS" removed from the summary, the accounting and authentication-backend sections, the Implementation Status Summary, the Compliance Summary Matrix, Production Readiness and Security Considerations; new "PostgreSQL transport and credential handling" and "PostgreSQL limitations" lists (no SCRAM channel binding, no revocation check of the database certificate, sqlx-held password not zeroized, PostgreSQL ≥ 18 required, `allow_cleartext` without the authentication gate, in-process plaintext hop, `PGOPTIONS`, classical server certificates); `${VAR}` scope and single-pass rule; `accounting_database` replaces `accounting_database_url` in the keys parsed but not read; interop totals 142. Test totals in Testing not re-measured. The full interop run (142/0) predates the last bridge fix round; the PostgreSQL suite (40/0) was re-run after it
- **Document 3.11** (2026-12-19): rate-limit enforcement recorded. Overall-status blocker removed; Rate Limiting, RFC 5997, RFC 6614, RFC 6613, Security Features, Implementation Status Summary and Compliance Summary Matrix updated; residual risks recorded (UDP spoofing of an authorized NAS address, per-event-type audit sampling, pre-handshake connections sharing the global RadSec cap and the IPv6 /64 bypass of the per-IP cap, one per-IP budget across transports, Status-Server sharing the request budget, no State preference under overload, retransmissions dropped before the duplicate-cache replay, per-frame backpressure bound, queued CoA sent after its caller's timeout, no TCP keepalive / new-connection rate limit / connection-lifetime limit). RFC 5997 rate-limiting citation corrected from §6 to §4.2. Test totals in Testing not re-measured
- **Document 3.10** (2026-12-19): TEAP inner EAP-MD5 entries updated for the library fix above (RFC 9930 section, Priority 3 summary, Compliance Summary Matrix, Production Readiness, Security Considerations); zero-IMSK warning extended to inner EAP-MD5
- **Document 3.9** (2026-12-19, no code change): audit of this document against the code at 276b8cc. Statements corrected to match the shipped binary: concurrent-connection limits and bandwidth throttling are not enforced and request rate limiting applies to UDP only; LDAP and PostgreSQL authentication and file/PostgreSQL accounting, exports and retention are library API not wired into the binary, and PostgreSQL connections have no TLS; the proxy runs only behind a UDP NAS hop; EAP-TLS binds the identity by Subject CN only; the TEAP inner EAP-MD5 handler in `radius-proto` does not verify the response; EAP-MD5 is not implemented. Recorded as closed: Proxy-State ordering tests, `Packet::decode` length bounds, authenticator verification, runtime policy replacement, the outbound RadSec write deadline, per-connection watchdog misses. Version labels aligned with CHANGELOG.md; code links corrected

---

*Last Updated: 2026-12-29*
*Document Version: 3.47 (one `auth_failure` record for an EAP-TEAP login that fails in Phase 2, also if the peer goes silent). 3.46 (audit against the RFCs: RFC 9190 is Partial, accepted gaps and known limitations recorded, unreleased changes added). 3.45 (v0.15.0 release: "unreleased" labels replaced by the version; no statement changed). 3.44 (a login without an answer moves once to another home server of the pool; a conversation stays on its server; failover limits and mixed RadSec and UDP pools recorded). 3.43 (default proxy timers end in the Access-Reject after 15 to 18 s; jitter and backoff still missing). 3.42 (a proxied request that gets no reply ends in the proxy's Access-Reject; proxied replies replayed to a retransmitting NAS; exceptions recorded). 3.41 (per-client `require_message_authenticator` for UDP clients; departures from the draft recorded). 3.40 (one answer when a home server's reply and the proxy's timeout coincide; EAP-Failure in the proxy's own Access-Reject; three proxy timeout limits recorded). 3.39 (v0.14.0 release: "unreleased" labels replaced by the version; no statement changed). 3.38 (home server replies: Message-Authenticator verified, and required over UDP; sent on every Access reply). 3.37 (no Reply-Message in replies to EAP logins; EAP Identifier of an Access-Reject from the joined EAP-Messages). 3.36 (EAP-TLS and EAP-TEAP refuse TLS 1.2 without Extended Master Secret). 3.35 (checks that need the same CRL or OCSP response share one request; 32 requests, 64 waiting checks, 8 places per certificate; limits recorded). 3.34 (RADIUS authorization policy fails safe; three gaps closed, limits and two RFC 3579 gaps recorded). 3.33 (slow CRL servers and OCSP responders delay only the handshake that waits; bound of 32 waiting requests; limits recorded). 3.32 (management access policy fails safe; three gaps of the RADIUS authorization policy recorded). 3.31 (unknown configuration keys refused; management API request bodies recorded as a limit). 3.30 (re-checked TLS session resumption for EAP-TLS and EAP-TEAP; RFC 9930 §3.5 partial, RFC 7627 recorded). 3.29 (no TLS session resumption for EAP-TLS and EAP-TEAP; RFC 9190 §2.1.4 gap closed, RFC 9930 §3.5 deviation recorded). 3.28 (proxy Identifier management, User-Password as octets, realm rules; limits recorded). 3.27 (RFC 2866 Accounting-On, NAS identity and Acct-Delay-Time). 3.26 (TLS alert on every failed EAP-TLS and EAP-TEAP Phase 1 handshake; resumed-session and TEAP Phase 2 gaps recorded). 3.25 (log escaping completed in the management API, backends and EAP errors; limits recorded). 3.24 (live PostgreSQL tests run in CI). 3.23 (PostgreSQL usage reports read their totals and write valid JSON; CSV formula gap recorded). 3.22 (PostgreSQL accounting append-only for the server's role with a startup check, in-database retention by a separate role, sessions keyed by source address and Acct-Session-Id; limits recorded). 3.21 (secrets, passwords and derived keys wiped on drop, PEM load errors without file content; residuals recorded, including the unwiped base64 copy of private keys). 3.20 (peer-supplied text in the server, EAP, RadSec and proxy logs escaped, bounded and, in structured fields, quoted; management API and backend log gaps recorded). 3.19 (accounting persisted to a file or PostgreSQL through `accounting_backend`, Accounting-Response only after the durable write, Accounting-Response replay with a SHA-384 digest, RadSec close and cache purge on an unrecorded request, PostgreSQL retention; limitations recorded). 3.18 (EAP-TLS identity rejects of full handshakes end with a fatal TLS `access_denied` alert before the EAP-Failure, TLS 1.3 and 1.2; EAP-TEAP sends none by design; resumed-session, rustls-detected and raw-`ServerConfig` gaps recorded). 3.17 (PostgreSQL PBKDF2-HMAC-SHA-512 verification on aws-lc-rs, not a `fips` build; repeated `i`/`l` and a missing `l` with a non-32-octet key refused). 3.16 (proxy realms compared ASCII case-insensitively with label-boundary `suffix` rules, ambiguous realm rules refused at load; U-label, regex, single-label and `strip_realm` limitations recorded). 3.15 (LDAP and PostgreSQL authentication backends wired into the binary through `auth_backend`, PBKDF2-HMAC-SHA-512 stored passwords, typed and allow-listed backend attributes, `CHANGE_ME` placeholders refused; limitations recorded). 3.14 (EAP-TEAP inner identity authorized, Phase 1 certificate bound to it, opt-in RFC 9930 §2 anonymous outer identity; limitations recorded). 3.13 (EAP-TLS peer identity bound to the SubjectAltName with a strict Subject CN fallback, opt-in RFC 9190 §2.1.8 anonymous NAI, Access-Accept User-Name, proxy `strip_realm` and realm-case notes, resumption claim corrected; limitations recorded). 3.12 (PostgreSQL connections over TLS 1.3 / ML-KEM-1024 through the in-process bridge, URL keys replaced by structured `connection` blocks, `${VAR}` single-pass and extended to the PostgreSQL passwords; residual gaps recorded). 3.11 (rate-limit enforcement on UDP and RadSec, bounded source tracking, RadSec connection caps and timeouts, bandwidth throttling deprecated; residual risks recorded). 3.10 (TEAP inner EAP-MD5 library handler verifies the response; zero-IMSK warning extended to inner EAP-MD5); 3.9 (audit against the code at 276b8cc: scoped the overall status; connection and bandwidth limits marked unenforced and rate limiting UDP-only; LDAP/PostgreSQL authentication and file/PostgreSQL accounting marked library-only, PostgreSQL without TLS; proxy only behind a UDP NAS hop; EAP-TLS identity by CN only; TEAP inner EAP-MD5 library defect recorded; Proxy-State, packet-size, authenticator and policy-reload gaps closed; tunnel VLAN attributes, NAS-IPv6-Address gap, accounting no-reply cases recorded; version labels aligned with CHANGELOG; code links fixed; test counts from a test run)*
