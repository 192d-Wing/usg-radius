# NASA Rule of 10 for this codebase

Source: G. J. Holzmann, "The Power of 10: Rules for Developing Safety-Critical
Code", IEEE Computer 39(6), June 2006. The rules were written for C. This file
says what each one means for our Rust code. The `rule-of-10-reviewer` judges
against it, and the architect, the coder and QA use it before that.

Every rule is judged against **what the diff adds or changes**, in production
code (`crates/*/src` and `ui/bff/src`, without `#[cfg(test)]` code). The
existing code does not meet all of them: many functions are longer than 60
lines, for example. Untouched code gets no finding.

## The rules

| # | Original rule | What it means here |
|---|---------------|--------------------|
| 1 | Simple control flow, no recursion | No direct or indirect recursion. If the format itself is nested (TLV, ASN.1, policy trees), an explicit depth limit that a test reaches. No panic as control flow; `catch_unwind` only at the edge of a background task |
| 2 | Every loop has a fixed upper bound | A reviewer can name the bound: a constant, a validated length, or a collection that is itself bounded. Retries have a maximum. A wait for a peer, a backend or a lock held across I/O has a timeout. A loop that must not end (listener, periodic task) waits on something in every pass, backs off after an error, and never spins |
| 3 | No dynamic allocation after initialization | *Adapted:* allocation is allowed, growth without a limit is not. Every map, queue, cache, channel, set of spawned tasks and buffer that a peer can grow has a maximum and a defined behaviour when it is full. A length from the wire is checked before it sizes an allocation |
| 4 | A function fits on one page, about 60 lines | At most 60 lines of code, without comments and blank lines |
| 5 | Two assertions per function on average | *Adapted:* no count. What a function relies on is enforced by a type, a validated constructor or a check that returns an error. `debug_assert!` for internal invariants, without side effects. An `assert!` that a peer can trigger is a denial of service |
| 6 | Data in the smallest possible scope | No `static mut` and no new global state without need; the smallest visibility; a lock guard lives as short as possible and never across an `.await` |
| 7 | Check every return value and every parameter | No `Result` is dropped without a comment that says why that is safe. No `unwrap`, `expect` or unchecked index on data from a packet, peer, file or backend. Arithmetic on such data is checked or saturating. A public function validates its parameters, 0 and the maximum included |
| 8 | Preprocessor only for includes and simple macros | No new macro where a function or a generic does the job. A `cfg` branch covers the smallest possible piece, and every feature combination that CI builds still compiles |
| 9 | Restricted pointer use, no function pointers | *Adapted:* no raw pointers and no `unsafe` in production code. Trait objects and closures are allowed where the code already uses them (backends, handlers); not to hide which code runs on an authentication path |
| 10 | All warnings on, zero warnings, static analysis | clippy with `-D warnings` is clean. No new `#[allow]` without a `reason`. The check below has run and every hit has an answer |

## The check

```bash
python3 .claude/skills/radius-workflow/scripts/rule-of-10.py [base-ref]
```

It runs clippy with extra lints for rules 2, 4, 7, 9 and 10, with the feature
sets that CI uses, and prints only hits in changed lines (for rule 4: in
functions with a changed line). It exits with 1 if there are hits and 2 if it
could not run.

- An `#[allow]` or `#[expect]` hides violations from clippy. The check therefore
  prints every one in a changed line, and older ones that cover a changed line
  and name one of its lints. Read the covered code by hand.
- It compares the working tree with the merge base, so it also sees work that is
  not committed. `git diff <base>...HEAD` does not.
- It does not see rules 1, 3, 5, 6 and 8, nor timeouts, back-off or arithmetic:
  those need a reader. No hits is not an approval.

It does not replace the normal lint. For rule 10, `qa-engineer` runs clippy with
`-D warnings` in all three forms of [quality-gates.md](quality-gates.md), and the
reviewer cites that result.

## A diff that changes only a value

A new default, limit or timer has its risk in the **unchanged** code that uses
it. Judge that code with the old and the new value: which loop, wait, queue or
retry does it bound, does it still end in time, what happens more often now, and
which other limit is reached first? Findings are about the effect of the new
value, not about old defects of that code.

## Severity

| Severity | When |
|----------|------|
| BLOCKER | A peer can cause it before it is authenticated: unbounded recursion, loop or growth, or a panic that ends the process, a listener or a background task |
| MAJOR | The same after authentication, or caused by a backend, a file or a configuration value. A wait for a peer or backend without a timeout. A dropped error that hides a failure. `unsafe` in production code. A **new** function over 60 lines, or one that **this diff** takes over 60 |
| MINOR | A function already over 60 lines that the diff makes longer. Wider scope or visibility than needed. An invariant that is only assumed, without a way to break it. A missing `reason` or comment |
| NIT | Style |

## Deviations

A rule can be the wrong choice in one place. The coder then writes the reason
at the code:

```rust
// RULE10-DEVIATION(4): one match arm per attribute type; splitting it would
// hide a missing arm.
```

- The reviewer accepts or refuses it. "It was easier" is not a reason. An
  accepted deviation is listed in the findings file and in the manifest, and
  is not an open finding.
- Nothing that would be a BLOCKER can be a deviation.
- The adaptations of rules 3, 5 and 9 above are standing deviations of the
  project. They need no comment.
