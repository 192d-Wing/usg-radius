# Report Formats

## Findings file (`findings-<role>.md`)

```markdown
# Findings — <role>

Scope: <base>...<head or "working tree"> (<n> files), plan: <run>/plan.md
Verdict: APPROVE | APPROVE WITH COMMENTS | CHANGES REQUESTED
(CHANGES REQUESTED, with `STATUS: REJECTED`, only when a BLOCKER or MAJOR
is open. MINOR- or NIT-only is APPROVE WITH COMMENTS, with
`STATUS: APPROVED`. The two never disagree.)

## <ROLE-PREFIX>-001 [BLOCKER] <one-line title>

- **Location**: `crates/radius-server/src/proxy/handler.rs:123`
- **Reference**: RFC 2865 §3 | RFC 3579 §3.2 | RFC 2548 §2.4.2 | RFC 9190 §2.5 | FIPS 140-3 | CWE-...
- **Problem**: what is wrong, in one or two sentences.
- **Failure scenario**: concrete packet/state → concrete bad outcome.
- **Fix**: the smallest change that resolves it.
- **Confidence**: high | medium | low
```

Role prefixes: `SEC` (security), `CRYPTO` (crypto/FIPS), `RFC` (protocol),
`R10` (Rule of 10), `QA` (testing), `DOCS` (documentation), `REL` (release).

The last line of every findings file, rewritten in each re-verify round, is
exactly one of:

```text
STATUS: APPROVED
STATUS: REJECTED — open: <IDs>
```

`STATUS: APPROVED` means no BLOCKER or MAJOR from this reviewer is open. Only
the reviewer writes this line; the orchestrator and the coder never edit it.
A reviewer's `STATUS: REJECTED` is a veto: the gate cannot pass while it
stands, except for IDs the user explicitly accepted as gaps.

### Severity

| Severity | Meaning | Gate effect |
|----------|---------|-------------|
| BLOCKER | Shared secret or key material exposed; authenticator or Message-Authenticator not verified where the RFC requires it; Access-Accept reachable without a passing credential or certificate check; keys delivered to the NAS that it cannot decrypt or that are wrong; TLS verification disabled or weakened; broken RFC MUST on the wire | Must fix |
| MAJOR | Missing required test or known-answer vector; RFC SHOULD violated without reason; fail-open path on error; packet field trusted without length/range validation even if no sink is reached yet; proxy hop that trusts the wrong secret or authenticator | Must fix |
| BLOCKER (compliance) | Blocked algorithm in a new choice; protocol-mandated construct used outside its path (see [compliance-policy.md](compliance-policy.md)) | Must fix |
| MAJOR (compliance) | Diff adds or widens anything below the RadSec baseline on a RadSec, proxy or mgmt-API link; classical-only key exchange or signature with no transition note in `plan.md` §5; key material the diff introduces or re-stores without zeroization | Must fix |
| BLOCKER / MAJOR (Rule of 10) | See the severity table in [rule-of-10.md](rule-of-10.md#severity) | Must fix |
| MINOR | Hardening, missing RFC citation in code, weak test, unclear error type, log noise, pointer to a pre-existing non-conforming setting near the diff | Advisory |
| NIT | Style, naming, comments | Advisory |

A finding without a location and a failure scenario is MINOR at most. A
compliance finding needs a location and the policy row it breaks instead of
a failure scenario. The same holds for a Rule of 10 finding on function length,
`unsafe` or a missing `reason`: it names the rule instead.

### Rule of 10 result

`findings-rule10.md` has this table before its `STATUS:` line, with all ten rows:

```markdown
## Rule of 10 result

Check: `rule-of-10.py <base>`, exit status <0|1>, <n> hits, all answered below.

| Rule | Result | Evidence |
|------|--------|----------|
| 1 Control flow | MET | no recursion: `decode_tlv` calls only `read_header` |
| 2 Loop bounds | MET | resend loop: at most `max_retries` (`retry.rs:228`) |
| 4 Function length | DEVIATION | `encode_all` 71 lines, `RULE10-DEVIATION(4)` at `x.rs:40`, accepted: ... |
| 7 Checked results | OPEN | R10-002 |
| 9 Pointers | N/A | the diff has no `unsafe` and no new trait object |
```

Result is one of:

- `MET`: the changed code, or code whose behaviour the change affects, has
  something that the rule applies to, and it meets the rule. Evidence names it.
- `N/A`: there is nothing that the rule applies to. Evidence says what is absent
  ("no loop, wait or retry is added or affected").
- `DEVIATION`: accepted by the reviewer.
- `OPEN`: with the finding IDs.

Every hit of the check appears here or in a finding.

## Fix response (`fixes-round-<n>.md`)

```markdown
| Finding | Action | Change |
|---------|--------|--------|
| SEC-001 | Fixed | `handler.rs:120-131` verify Response Authenticator before touching attributes |
| RFC-002 | Rebutted | RFC 2865 §5.33 only requires Proxy-State order to be preserved; the response leg strips ours and keeps the rest in order (test `proxy_state_order_preserved`) |
```

## Gate summary

`gate.md`, written by the orchestrator:

```markdown
# Gate — <task>

Verdict: PASS | PASS WITH GAPS | FAIL

| Gate | Result | Evidence |
|------|--------|----------|
| fmt | PASS | `cargo fmt --all -- --check` |
| clippy | PASS | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| unit tests | PASS (482) | `cargo test --workspace --all-targets` |
| integration | PASS (ignored: 9 need LDAP/PostgreSQL) | `cargo test --test '*'` |
| interop | PASS (24/24) | `tests/interop/run.sh` |
| security review | STATUS: APPROVED | findings-security.md (0 open) |
| crypto review | STATUS: APPROVED | findings-crypto.md (1 MINOR open, advisory) |
| RFC review | STATUS: APPROVED | findings-rfc.md |
| Rule of 10 | STATUS: APPROVED | `rule-of-10.py <base>`: 3 hits, all answered; findings-rule10.md: 10 rules, 1 deviation accepted |
| docs | UPDATED | docs-update.md |
| compliance manifest | WRITTEN | compliance-manifest.md (2 residual risks) |
| release | CHANGELOG + patch bump suggested | release-notes.md |

## Open items
- CRYPTO-003 [MINOR] ...

## Accepted gaps
- (none) | `// TODO(gap):` at file:line, recorded in RFC-COMPLIANCE.md, accepted by user on <date>

## Withdrawn findings (by reviewer)
- SEC-004: withdrawn by security reviewer; length already validated at `packet.rs:110`.
```

## Compliance & Crypto Manifest

`compliance-manifest.md`, written by the docs scribe after every reviewer
reports `STATUS: APPROVED`. Classifications come from
[compliance-policy.md](compliance-policy.md). Report only what the code,
tests and findings show.

```markdown
# Compliance & Crypto Manifest — <task>

Scope: <base>...<head>, gate: <run>/gate.md

## Cryptography

| Algorithm / construct | Where | Class | Library | Evidence |
|-----------------------|-------|-------|---------|----------|
| ML-KEM-1024 | RadSec server and proxy client | CNSA 2.0 | rustls + aws-lc-rs | tests `mlkem_handshake_round_trip` (`radsec.rs`), `client_config_offers_only_tls13_aes256_mlkem1024` (`radsec_client.rs`) |
| MD5 salt chain | MS-MPPE keys | Protocol-mandated (RFC 2548) | `md5` | KAT in `mppe.rs` |

Key material: <types holding keys, how each is zeroized and compared>.

## NIST controls

| Framework | Control / practice | How this change satisfies or affects it | Evidence |
|-----------|--------------------|-----------------------------------------|----------|
| SP 800-53 | SC-13 | ... | ... |
| SP 800-218 | PW.7 | Independent reviewers approved; findings-*.md | ... |

## NASA Rule of 10

The result table from `findings-rule10.md`, with every accepted deviation and its
reason; "not applicable" if the change has no production Rust code.

## Supply chain

New or changed dependencies, `cargo audit` result for each lockfile, or "none".

## Residual risks

| Risk | Compensating control | Migration path | Owner / status |
|------|----------------------|----------------|----------------|
| MD5 Response Authenticator (RFC 2865 §3) | RadSec with CNSA 2.0 baseline where the NAS uses it; none on UDP hops (shared-secret strength only) | RADIUS/1.1 (RFC 9765) | protocol constraint |

## Accepted gaps

User-accepted gaps from gate.md, or "none".
```
