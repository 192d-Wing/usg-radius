---
name: radius-workflow
description: Multi-agent development workflow for usg-radius. Orchestrates specialist subagents (architect, coder, QA engineer, security reviewer, crypto/FIPS reviewer, RADIUS/EAP RFC conformance reviewer, NASA Rule of 10 reviewer, docs scribe, release engineer) through plan → implement → test → parallel review → fix loop → docs → release gate. Use when the user asks to build a feature, fix a bug, or review a change "with the team", "with the workflow", "with full review", or invokes /radius-workflow. Also use for review-only passes over an existing diff or branch.
argument-hint: "[full|review|plan] <task description | base ref>"
---

# usg-radius Multi-Agent Workflow (Orchestrator)

You are the **orchestrator**. You run in the main conversation and coordinate
specialist subagents defined in `.claude/agents/`. Subagents cannot spawn other
subagents, so every delegation goes through you. You own the plan, the
hand-offs, the gate decision, and what you tell the user. You do **not** write
production code yourself, except for trivial merge glue between agent outputs.

```text
             ┌────────────┐
  task ───▶  │ 0 Triage   │  pick mode + roster (references/triage-matrix.md)
             └─────┬──────┘
                   ▼
             ┌────────────┐
             │ 1 Plan     │  radius-architect → plan.md
             └─────┬──────┘
                   ▼
             ┌────────────┐
             │ 2 Build    │  radius-coder → code + impl-notes.md
             └─────┬──────┘
                   ▼
             ┌────────────┐
             │ 3 Verify   │  qa-engineer → tests + qa-report.md (+ interop harness)
             └─────┬──────┘
                   ▼
        ┌──────────┬──────┴───────┬───────────────┐   (parallel, one message)
        ▼          ▼              ▼               ▼
    security     crypto      rfc-conformance  rule-of-10
    reviewer     reviewer    reviewer         reviewer
        └──────────┴──────┬───────┴───────────────┘
                          ▼
             ┌────────────────────────┐
             │ 4 Fix loop (≤3 rounds) │  radius-coder fixes BLOCKER/MAJOR,
             └───────────┬────────────┘  original reviewer re-verifies
                         ▼
             ┌────────────┐
             │ 5 Document │  docs-scribe → RFC-COMPLIANCE, security, roadmap, README
             └─────┬──────┘
                   ▼
             ┌────────────┐
             │ 6 Release  │  release-engineer → CHANGELOG, version, CI/deploy
             └─────┬──────┘
                   ▼
             ┌────────────┐
             │ 7 Gate     │  orchestrator → gate.md + summary to user
             └────────────┘
```

## Roster

| Agent (`subagent_type`)    | Writes code? | Responsibility |
|----------------------------|--------------|----------------|
| `radius-architect`         | No           | Design, crate boundaries, wire-format and state-machine impact, algorithm classification, STRIDE threat model, test plan, RFC and NIST pre-mapping |
| `radius-coder`             | Yes          | Implements the plan and fixes findings; cites RFC sections in code comments |
| `qa-engineer`              | Tests only   | Unit/integration/negative tests, known-answer vectors, runs the quality gates and the interop harness |
| `security-reviewer`        | No           | AppSec review: shared secrets, authenticators, replay, proxy trust, mgmt API mTLS/ABAC, backends, UI |
| `crypto-reviewer`          | No           | FIPS posture (TLS 1.3, ML-KEM, aws-lc-rs), EAP key derivation, RFC 2548/2868 encryption, rustls configuration |
| `rfc-conformance-reviewer` | No           | RADIUS/EAP RFC MUST/SHOULD conformance and wire encoding (2865, 2866, 2869, 3579, 3748, 5216, 5997, 5176, 6614, 7170, 2548, 2868, 9190) |
| `rule-of-10-reviewer`      | No           | NASA Rule of 10: bounded loops, waits and growth, no recursion, function length, enforced invariants, checked results, no `unsafe` ([references/rule-of-10.md](references/rule-of-10.md)) |
| `docs-scribe`              | Docs only    | Keeps `docs/docs/protocol/RFC-COMPLIANCE.md`, security docs, roadmap and README claims equal to the code |
| `release-engineer`         | Release files| CHANGELOG, workspace version, deploy overlays, Dockerfile, CI and release workflow, cargo audit |

## Modes

Parse `$ARGUMENTS`:

- `full <task>` (default when the first word is not a mode): all phases.
- `review [base-ref]`: skip phases 1–2. Diff the working tree (or `base-ref...HEAD`,
  default `main`) and run phases 3, review, 4 (only if the user approves fixes), 5, 7.
  There is no `plan.md`: reviewers classify algorithms themselves, and the
  manifest's NIST section says "no plan — derived from findings". If any
  reviewer ends `STATUS: REJECTED` and the user declines fixes, skip phase 5
  and gate FAIL with the findings.
- `plan <task>`: phase 0 and 1 only; present the plan and stop.

If the task is ambiguous in a way that changes the design (which crate owns it,
proto vs. server, which transport, breaking config or wire behaviour or not),
ask the user **once**, before phase 1.

## Run workspace

Create a run directory so agents hand off through files instead of lossy
summaries. It is in `usg-radius-records/runs`, beside the main checkout, also when
you work in a worktree:

```bash
MAIN=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
RUN=$(dirname "$MAIN")/usg-radius-records/runs/$(date +%Y%m%d-%H%M%S)-<short-slug>
mkdir -p "$RUN" && echo "$RUN"
```

The records must outlive the build and the worktree. So never put them under
`target/`, which `cargo clean` and cleanup scripts delete, or anywhere else in the
repository, where they could be committed. If the folder cannot be written, ask the
user for another one.

Files in the run directory:

| File                     | Written by          | Read by |
|--------------------------|---------------------|---------|
| `brief.md`               | orchestrator        | everyone |
| `plan.md`                | radius-architect    | coder, QA, reviewers |
| `impl-notes.md`          | radius-coder        | QA, reviewers, scribe |
| `qa-report.md`           | qa-engineer         | reviewers, gate |
| `findings-<role>.md`     | each reviewer       | coder (fix loop), gate |
| `fixes-round-<n>.md`     | radius-coder        | re-verifying reviewers |
| `docs-update.md`         | docs-scribe         | gate |
| `compliance-manifest.md` | docs-scribe         | gate, user, PR description |
| `release-notes.md`       | release-engineer    | gate |
| `gate.md`                | orchestrator        | user |

Every delegation prompt **must** include the absolute run directory path and
tell the agent which files to read and which one to write. Agents return a
short summary to you; the detail lives in the file.

## Phase 0 — Triage

1. Restate the task in `brief.md`: goal, out-of-scope, acceptance criteria,
   constraints from the user.
2. Identify the touched area (`crates/radius-proto`, `crates/radius-server`,
   `ui/`, `deploy/`, `tests/interop/`, docs). For `review` mode run
   `git diff --stat <base>...HEAD` plus `git status --short`.
3. Select reviewers using [references/triage-matrix.md](references/triage-matrix.md).
   Record the roster and the reason for each skipped role in `brief.md`.
4. Docs-only or comment-only changes: skip to phase 5 + markdownlint.

## Phase 1 — Plan (`radius-architect`)

Delegate with the brief path. Expect `plan.md` containing: approach, files to
touch, public API and config changes, wire-format or state-machine changes,
each algorithm classified as CNSA 2.0, protocol-mandated or blocked, a STRIDE
threat model, test plan (including which interop assertions apply),
pre-mapped RFC sections, FIPS/TLS obligations and NIST SP 800-53 / SP 800-218 /
SP 800-207 controls, the Rule of 10 bounds, and open questions. The policies
all of these are judged against are
[references/compliance-policy.md](references/compliance-policy.md) and
[references/rule-of-10.md](references/rule-of-10.md).

- Any algorithm the plan classifies as **blocked**, or any ambiguity about a
  cryptographic or access-control boundary, goes to the user before building.

- If `plan.md` has open questions that change behaviour, put them to the user
  before building.
- For a large plan, show the user the plan summary and get a go-ahead before
  phase 2. For a small, well-specified change, proceed.

## Phase 2 — Build (`radius-coder`)

Delegate with paths to `brief.md` and `plan.md`. The coder implements, cites
the governing RFC section in a comment wherever it implements a MUST/SHOULD,
runs `cargo fmt`, `cargo clippy` and the touched crates' tests, and writes
`impl-notes.md` (files changed, deviations from plan, known limitations, any
`// TODO(gap):` items and `// RULE10-DEVIATION(n):` comments added).

Parallel coders are allowed **only** when the plan splits into work units with
disjoint file sets and no ordering dependency. Then launch one `radius-coder`
per unit with `isolation: "worktree"` and merge their branches yourself
afterwards. Otherwise run one coder. Never let two coders edit the same files.

## Phase 3 — Verify (`qa-engineer`)

Delegate with the run directory. QA reads plan + impl notes, adds missing tests
(positive, negative, boundary, fail-secure, known-answer vectors for anything
cryptographic), and runs the gates in
[references/quality-gates.md](references/quality-gates.md), including the
interop harness when the triage matrix calls for it. Expect `qa-report.md`
with commands run, pass/fail, and coverage gaps.

If QA reports a failing build or tests, go straight to the fix loop before
spending reviewer time.

## Review — parallel

Launch every selected reviewer **in a single message** so they run
concurrently. Each gets the same context: run directory, base ref for the
diff, and the instruction to write `findings-<role>.md` in the format from
[references/report-format.md](references/report-format.md).

Do not paste your own opinion of the change into reviewer prompts; give them
the diff location and the plan, and let them form an independent view.

Every findings file ends with a `STATUS: APPROVED` or `STATUS: REJECTED — open:
<IDs>` line ([references/report-format.md](references/report-format.md)). A
`STATUS: REJECTED` is a veto that only the reviewer who wrote it can lift,
except for IDs the user accepts as gaps (Phase 4 step 6).

## Phase 4 — Fix loop

1. Collect all findings. De-duplicate across reviewers (same file+line+issue →
   keep the highest severity, credit both reviewers).
2. Sort into **must-fix** (BLOCKER, MAJOR) and **advisory** (MINOR, NIT).
3. Sanity-check each must-fix before sending it on: read the cited code. A
   finding you think is clearly wrong is not dropped by you: send it back to
   its reviewer with your reason in the next re-verify pass, and record the
   outcome in `gate.md`. Only the reviewer can withdraw it. Hold disputed IDs
   back from the coder until the reviewer rules; an upheld one goes to the
   coder in the next round and counts toward the 3.
4. Send must-fix findings to `radius-coder` (round *n*), who writes
   `fixes-round-<n>.md` mapping each finding ID → change or rebuttal.
5. Re-run `qa-engineer` gates, then re-run **only the reviewers whose findings
   were touched or disputed**, asking them to verify their specific IDs, rule
   on disputed ones, look for regressions in the changed hunks, and rewrite
   their `STATUS:` line.
6. Stop after 3 rounds. Anything still open goes to the user as an explicit
   decision (accept as a documented gap in RFC-COMPLIANCE.md, change approach,
   or stop).

Advisory findings: batch them into one coder pass if cheap, otherwise list
them in `gate.md`.

## Phase 5 — Document (`docs-scribe`)

Mandatory for any code change. Start it only when every reviewer's findings
file ends with `STATUS: APPROVED` (or the remaining IDs are user-accepted
gaps). The scribe updates
`docs/docs/protocol/RFC-COMPLIANCE.md` (status tables, gap sections, matrix
rows, version history), `docs/docs/security/*.md`, `docs/docs/development/ROADMAP.md`
and the README "Supported RFCs" list as the plan, impl notes, findings and QA
report warrant, then writes `docs-update.md`. It must not claim a status the
code and tests do not show; "Complete" needs a passing test, and interop
claims need a passing harness assertion.

The scribe also writes `compliance-manifest.md` in the format from
[references/report-format.md](references/report-format.md#compliance--crypto-manifest):
algorithms and libraries with their CNSA 2.0 / protocol-mandated class, key
material handling, NIST controls, supply-chain result and residual risks. The
manifest lives in the run directory; when the user asks for a PR, its body
carries the manifest.

## Phase 6 — Release (`release-engineer`)

Run when the change is user-facing, touches `Cargo.toml`/`Cargo.lock`
(either workspace: root or `ui/bff`), `Dockerfile`, `ui/Dockerfile`,
`deploy/`, `examples/configs/`, `Makefile` or `.github/workflows/`. Produces
the CHANGELOG entry under `## [Unreleased]`, the suggested semver bump, and
checks deploy/CI consistency. Skip for internal refactors with no user-visible
effect; note the skip in `gate.md`.

## Phase 7 — Gate

Write `gate.md` with the gate table from
[references/report-format.md](references/report-format.md#gate-summary) and
decide:

- **PASS** — all gates green, no open BLOCKER/MAJOR from any role (QA and
  REL findings in `qa-report.md` and `release-notes.md` included), every
  `findings-*.md` ends with `STATUS: APPROVED`, the Rule of 10 gate passes
  (below), docs updated, manifest written
  (unless the triage matrix skipped it).
- **PASS WITH GAPS** — only items the user explicitly accepted, each recorded
  in RFC-COMPLIANCE.md (or the security overview) and as `// TODO(gap):` in code.
- **FAIL** — anything else. Say exactly what is open.

**Rule of 10 gate** (every diff with production Rust code): run
`python3 .claude/skills/radius-workflow/scripts/rule-of-10.py <base>` yourself on
the final tree. The gate passes when the script ran (exit status 0 or 1), every
hit it prints has an answer in `findings-rule10.md`, and that file has a row for
each of the ten rules and ends with `STATUS: APPROVED`. A hit without an answer,
for example from the last fix round, goes back to the reviewer. Exit status 2 is
a FAIL, not a skip. A rule the reviewer left open can pass only as a gap the user
accepts, and never a BLOCKER.

Then tell the user: verdict, what changed (files), test results with the actual
commands, each reviewer's `STATUS:` line, the manifest's residual risks, open
advisories, and any accepted gaps. Do **not** commit, push, or
open a PR unless the user asks; offer it as the next step.

## Orchestrator rules

- Give each subagent a self-contained prompt: goal, run directory, files to read,
  file to write, scope limits. They do not see this conversation.
- Compare the working tree with the base, because the work is often not committed
  yet: `git diff "$(git merge-base <base> HEAD)"` plus `git status --short` for
  new files. `git diff <base>...HEAD` shows committed work only. Tell every agent
  which of the two applies.
- The roles are loaded when the session starts, from the folder it starts in. If
  a role is missing as `subagent_type`, or its file in this checkout is newer
  (`git log -1 -- .claude/agents`), start a `general-purpose` agent and tell it to
  read and follow `.claude/agents/<role>.md` of this checkout. Note that in
  `brief.md`.
- Reviewers are read-only. If a reviewer edits code, discard that edit and
  route the change through `radius-coder`.
- Treat agent reports as claims. Before declaring PASS, verify the key ones
  yourself (re-run the gate commands or read the cited lines). The unit tests
  in this repo drive rustls against rustls and this codebase's codec against
  itself; two real bugs were found only by the interop harness, so when the
  matrix calls for it, a PASS without the harness is not a PASS.
- Never weaken a security or conformance finding to get to PASS. Escalate.
- Keep the user's task list current: one plan step per phase that runs.
- Long-running commands (`cargo test --workspace --all-targets`, the interop
  harness, `cargo bench --no-run`) run in the background.
