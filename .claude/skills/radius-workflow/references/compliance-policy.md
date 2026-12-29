# Compliance Policy — CNSA 2.0, PQC and NIST

The architect classifies against this file in `plan.md`. The crypto reviewer
enforces it. The docs scribe reports against it in `compliance-manifest.md`.

Every rule here is judged against **what the diff introduces or changes**.
Pre-existing code the diff does not touch is never a BLOCKER or MAJOR; see
[Known non-conforming (pre-existing)](#known-non-conforming-pre-existing).

## CNSA 2.0 algorithm policy

Applies to every cryptographic **choice** the project makes: TLS versions,
groups and suites, certificate and signature policy, key storage, KDFs, MACs,
random-number sources and any new primitive.

| Purpose | Required | Notes |
|---------|----------|-------|
| Key establishment | ML-KEM-1024 (FIPS 203) | The RadSec baseline already negotiates only `MLKEM1024` (tests in `crates/radius-server/src/radsec.rs` and `crates/radius-server/src/proxy/radsec_client.rs`). A hybrid group is acceptable only if its ML-KEM component is ML-KEM-1024 (for example SecP384r1MLKEM1024) and the plan names the peer that needs it. ML-KEM-512/768 hybrids such as X25519MLKEM768 are **not** CNSA 2.0. |
| Digital signatures | ML-DSA-87 (FIPS 204); LMS or XMSS (SP 800-208) for software and firmware signing only | SLH-DSA, ML-DSA-44 and ML-DSA-65 are not CNSA 2.0. Where the TLS/PKI stack cannot yet verify PQC certificates, classical certificates (RSA ≥ 3072, ECDSA P-384) are allowed with a **transition note in `plan.md` §5**, which the manifest copies. |
| Symmetric encryption | AES-256 (GCM in TLS) | TLS 1.3: `TLS13_AES_256_GCM_SHA384`. |
| MAC | HMAC-SHA-384/512, AES-256-CMAC | |
| Hash | SHA-384, SHA-512 | SHA-256 is allowed only where a protocol, TLS suite or the protocol-mandated table fixes it. |
| TLS | TLS 1.3 only, aws-lc-rs as the single rustls CryptoProvider | Exceptions: the protocol-mandated table and the pre-existing table below. |
| Randomness | The FIPS TLS provider's DRBG for new key material (the rustls `CryptoProvider::secure_random` from `usg-fips-tls`, or `aws_lc_rs::rand::SystemRandom` if aws-lc-rs becomes a direct dependency) | Protocol nonces (Request Authenticators, salts, State) may use `rand::rng()`, as existing code does. |

**Blocked for new choices:** MD5, SHA-1, standalone RSA or ECC (ECDH/ECDSA)
with no transition note, AES-128, TLS ≤ 1.2, `ring` or any second
CryptoProvider, and custom primitives.

## Protocol-mandated legacy crypto

RADIUS, EAP and PKIX fix these constructs on the wire. They are not choices.
Removing them breaks NAS, supplicant or responder interoperability, so they
are allowed **only on the path listed**.

| Construct | Required by | Path |
|-----------|-------------|------|
| MD5 Request/Response Authenticator, Accounting-Request Authenticator | RFC 2865 §3, RFC 2866 §3 | RADIUS packet authentication |
| MD5 CoA/Disconnect Request and Response Authenticators | RFC 5176 §2.3, §3.5 | CoA and Disconnect (`coa.rs`, `dynauth.rs`) |
| MD5 User-Password hiding | RFC 2865 §5.2 | User-Password attribute |
| MD5 User-Password hiding, 32 octets, no salt | RFC 2548 §2.4.1, §4 (method of RFC 2865 §5.2) | MS-CHAP-MPPE-Keys (vendor 311, type 12) in a proxied reply: re-encryption from the home server's secret to the client's only. Removed if the request had a User-Password (CRYPTO-101). The server never creates the attribute |
| MD5 CHAP | RFC 2865 §5.3 | CHAP-Password verification |
| HMAC-MD5 Message-Authenticator | RFC 2869 §5.14, RFC 3579 §3.2, RFC 5176 §3.4 | Message-Authenticator attribute, also in a CoA/Disconnect reply (checked if present) |
| MD5 salt chain | RFC 2548 §2.4.2–2.4.3 | MS-MPPE-Send-Key / MS-MPPE-Recv-Key |
| MD5 salt chain | RFC 2868 §3.5 | Tunnel-Password |
| MD5-Challenge | RFC 3748 §5.4 | EAP-MD5 as a TEAP inner method only (`EapPayloadHandler` in `radius-proto`, not used by the server). Not as an outer method: that handler is a stub that always rejects |
| TLS 1.2 PRF and Compound MAC with the negotiated suite hash (HMAC-SHA-256 / HMAC-SHA-384) | RFC 7170, RFC 9930 | EAP-TEAP key schedule and Crypto-Binding |
| EAP-TLS / EAP-TEAP server TLS offer (aws-lc-rs default provider: TLS 1.2 + 1.3, default suites and groups) | RFC 5216, RFC 9190, RFC 9930 | Supplicant-facing EAP TLS, for supplicant interoperability |
| SHA-1 KeyHash in a byKey ResponderID | RFC 6960 §4.2.1 | OCSP responder matching only |

Rules:

- A construct from this table used outside its path is a **BLOCKER**.
- Every construct a change touches is listed in the manifest as a residual
  risk, with its compensating control and migration path. RadSec (RFC 6614)
  with the CNSA 2.0 baseline protects the MD5-based fields **only on hops
  that use RadSec**; on UDP hops the only protection is shared-secret
  strength. The migration path is the RADIUS/EAP successor work (for example
  RADIUS/1.1, RFC 9765) when the project adopts it.

## Known non-conforming (pre-existing)

These settings predate this policy and fall below the CNSA 2.0 baseline. A
diff gets a finding for one of them **only if it introduces it, widens it or
weakens it further**. A diff that merely touches the surrounding code may get
a MINOR advisory pointing at this table, never a BLOCKER or MAJOR.

| Where | What | Target |
|-------|------|--------|
| Management API, `crates/radius-server/src/mgmt.rs` (`rustls::ServerConfig::builder()`) | aws-lc-rs default provider: TLS 1.2 + 1.3, AES-128, ChaCha20, X25519, P-256 | RadSec baseline |
| CRL/OCSP HTTPS client, `crates/radius-proto/src/revocation/mod.rs` | aws-lc-rs default provider | RadSec baseline where the responder supports it |
| OCSP CertID, `crates/radius-proto/src/revocation/ocsp.rs` | SHA-256 | SHA-384 where responders accept it |
| Certificate verification (webpki) | Accepts RSA-2048 and P-256 certificates | Configurable floor at RSA-3072 / P-384, then ML-DSA-87 |
| Key material left after the move to `Zeroizing`: the peer's password in `TeapTlv.value`; packet and cached-reply buffers on RadSec hops; `md5` 0.8 state; the base64 copy of a private key inside the pki-types PEM decoder; sqlx, ldap3 and serde_json internals | Not zeroized | `Zeroizing` / `ZeroizeOnDrop`, `md-5` 0.11 with `zeroize`, or upstream support |

When a change brings a row up to its target, the scribe removes or narrows
the row in the same change.

## Key material handling

- A key-holding variable, field or type that the diff **introduces, or whose
  storage the diff changes**, keeps the key in `zeroize::Zeroizing` or a
  `ZeroizeOnDrop` type. Missing that is MAJOR.
- Secret and MAC comparisons the diff introduces or changes are constant time.
- An untouched pre-existing key type is at most a MINOR advisory with a
  pointer to the pre-existing table; it never forces a refactor of an
  unrelated change.

## NIST control map

The plan names the controls a change implements or affects. The manifest
reports them. Use only the ones that apply; this list is a starting point,
not a checklist to fill.

| Framework | Controls commonly touched in this repo |
|-----------|----------------------------------------|
| SP 800-53 Rev. 5 | AC-3 / AC-4 / AC-6 (ABAC, mgmt API, policy), AC-17 (remote access via RADIUS), AU-2 / AU-3 / AU-9 (audit), CM-6 / CM-7 (secure defaults, least functionality), IA-2 / IA-3 / IA-5 (user and device auth, credential handling), IA-7 (cryptographic module authentication), SC-8 / SC-12 / SC-13 / SC-23 (transmission protection, key management, crypto use, session authenticity), SC-5 (DoS protection), SI-2 / SI-10 / SI-11 (flaw remediation, input validation, error handling), SR-3 / SR-11 (supply chain) |
| SP 800-218 SSDF | PW.1 (secure design / threat modeling), PW.4 (reuse vetted components), PW.5 / PW.6 (secure coding, compiler and lint settings), PW.7 / PW.8 (review and testing), PS.2 / PS.3 (release integrity, provenance), RV.1 / RV.2 (vulnerability identification and remediation) |
| SP 800-207 Zero Trust | Per-request authentication of every peer (NAS, home server, mgmt client), no trust from network location, least-privilege policy decisions, continuous verification (revocation, session limits) |

## STRIDE threat model

`plan.md` §6 uses this table. One row per element the change touches (a
process, data flow, data store or trust boundary). A cell is either a threat
with its mitigation and the code or test that shows it, or `N/A — <reason>`.
An empty cell is not allowed.

| Element | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
|---------|----------|-----------|-------------|------------------------|-------------------|------------------------|
| e.g. NAS → server UDP | … | … | … | … | … | … |
