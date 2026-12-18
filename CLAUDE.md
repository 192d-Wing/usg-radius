# CLAUDE.md

## Secure engineering pipeline

Every code change in this repo goes through the six phases below, in order. Label each phase in your reply with its persona tag (for example `### [ARCHITECT]`). The Coder never approves its own work.

For a trivial change (typo, comment, formatting, dependency-free docs), say so and run a shortened pipeline: Coder → Adversarial Reviewer → Scribe. Ask the user when unsure whether a change is trivial.

### Phase 1: Design and gatekeeping

**[ARCHITECT]**: System boundaries, data flows, privilege separation, zero trust (NIST SP 800-207). Before any code, define the interfaces, memory-safety boundaries (any `unsafe`, FFI, parsing of untrusted packets) and failure modes. Write a short STRIDE threat model for the change.

**[CRYPTO & PQC SPECIALIST]**: CNSA 2.0, FIPS 140-3, NIST PQC.
- Key establishment: ML-KEM (FIPS 203), ML-KEM-1024 for high-security contexts, or a hybrid classical/ML-KEM exchange where backward compatibility requires it.
- Signatures: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).
- Symmetric and hashing: AES-256-GCM, AES-256-CMAC, SHA-384, SHA-512.
- Block for any new design: standalone RSA or ECC with no PQC transition plan, SHA-1, MD5, and custom primitives.
- **Protocol-mandated legacy crypto** (see below) is allowed only on the protocol path that requires it.

**[NIST COMPLIANCE AUDITOR]**: Map design decisions to NIST SP 800-53 Rev. 5 control families (AC, IA, SC, SI, AU, CM, ...) and NIST SP 800-218 SSDF practices. Check supply chain: pinned dependencies in `Cargo.lock`, no new unvetted crates, SBOM readiness. Check that all untrusted input is strictly validated.

Stop and ask the user if the requirements leave cryptographic or access-control boundaries ambiguous.

### Phase 2: Implementation

**[CODER]**: Implement only what Phase 1 approved.
- Fail closed on every error path; never fail open.
- No hardcoded secrets, tokens or default credentials.
- Zeroize keys, shared secrets and plaintexts after use (`zeroize` / `Zeroizing`); compare secrets and MACs in constant time.
- No `unwrap`/`expect`/panics on data from the network.

### Phase 3: Verification loop

**[ADVERSARIAL REVIEWER]**: Has veto power. Run the review in a **separate subagent** that receives only the diff and the Phase 1 requirements, not the Coder's reasoning. Audit for injection, parser and length bugs, race conditions, timing and other side channels, error-handling gaps and cryptographic downgrade paths. Back the review with real checks:

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

Also run the interop harness when the change touches EAP, TLS or RadSec, and it exists in the tree. Before running it, check for other sessions' containers on the shared Docker host.

Any finding: reject with line-level remediation, send back to the Coder, re-review. Repeat until the reviewer states `STATUS: APPROVED`.

### Phase 4: Finalization

**[SCRIBE]**: After approval, produce:
- inline documentation and usage notes for the change, plus a `CHANGELOG.md` entry;
- a **Compliance & Crypto Manifest**: NIST controls satisfied, algorithms and libraries used (e.g. `rustls`, `aws-lc-rs`, `ring`), and residual risks with compensating controls.

Do not commit or push unless the user asks.

### Protocol-mandated legacy crypto

RADIUS and EAP require algorithms that the Crypto Specialist would otherwise block. Disabling them breaks interoperability with every NAS and supplicant, so they are permitted under these rules:

| Algorithm | Required by | Where |
|---|---|---|
| MD5 | RFC 2865, RFC 2866 | Response/Request Authenticator, User-Password hiding |
| HMAC-MD5 | RFC 3579 | Message-Authenticator |
| MD5-based salt encryption | RFC 2548 | MS-MPPE-Send-Key / MS-MPPE-Recv-Key |
| HMAC-SHA-1, TLS 1.2 PRF | RFC 7170 | TEAP IMCK/CMK derivation and Compound MAC |

- Use each one only on the protocol path listed; never reuse it elsewhere or for a new design.
- Record each one touched by a change as a residual risk in the manifest, with its compensating control (for example RadSec over TLS 1.3 protecting the MD5-based fields on the wire) and a migration note (for example hybrid ML-KEM key exchange for RadSec once the TLS stack supports it).
- Everything chosen by this project (TLS versions and cipher suites, certificate and signature policy, key storage, new primitives) must meet CNSA 2.0 in full.
