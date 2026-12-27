#!/usr/bin/env python3
"""List what clippy can see of the NASA Rule of 10 in the lines a diff changes.

Usage: rule-of-10.py [base-ref]     (default: origin/main; run in the repository)

Compares the working tree, untracked files included, with the merge base of
<base-ref> and HEAD. Test code and comments are not checked. Exit status: 0 no
hits, 1 hits, 2 the check could not run. A hit is a question for the rule-of-10-reviewer, not
yet a finding; the rules that clippy cannot see are listed in
references/rule-of-10.md.
"""

import collections
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Cargo workspaces, relative to the repository, with the feature sets to check: as
# in ci.yml, so that `cfg(not(feature = "tls"))` code is checked too.
WORKSPACES = {
    ".": [
        ["--workspace", "--all-features"],
        ["--package", "radius-server", "--no-default-features"],
        ["--package", "radius-server", "--no-default-features", "--features", "observability"],
    ],
    "ui/bff": [["--all-features"], []],
}
# Lint -> rule. All are allowed by default, so the normal lint does not show them.
LINTS = {
    "clippy::infinite_loop": 2,
    "clippy::maybe_infinite_iter": 2,
    "clippy::too_many_lines": 4,
    "clippy::expect_used": 7,
    "clippy::indexing_slicing": 7,
    "clippy::let_underscore_must_use": 7,
    "clippy::panic": 7,
    "clippy::string_slice": 7,
    "clippy::todo": 7,
    "clippy::unimplemented": 7,
    "clippy::unreachable": 7,
    "clippy::unused_result_ok": 7,
    "clippy::unwrap_used": 7,
    "clippy::undocumented_unsafe_blocks": 9,
    "unsafe_code": 9,
    "clippy::allow_attributes_without_reason": 10,
}
# An allow or expect attribute, also in cfg_attr. `#!` stands for a whole file.
SUPPRESSION = re.compile(r"#(!?)\[(?:cfg_attr\([^\]]*?)?\b(allow|expect)\(([^\]]*)\]")
TEST_ITEM = re.compile(r"#\[cfg\((?:test|all\(test\b[^\]]*)\)\]")
# Lint groups that contain some of LINTS.
GROUPS = {"warnings", "clippy::all", "clippy::pedantic", "clippy::restriction"}


def run(*args, cwd=None, env=None):
    done = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])} failed:\n{done.stderr[-3000:]}")
    return done.stdout


def changed_lines(root, base):
    """{path: set of new or changed line numbers} for the Rust files with changes
    outside comments and `#[cfg(test)]` items. A test module in its own file is
    not recognized, but clippy does not compile it either."""
    changed = collections.defaultdict(set)
    deleted = collections.defaultdict(set)
    path = None
    diff = run("git", "diff", "--unified=0", "--no-color", "--no-ext-diff",
               "--src-prefix=a/", "--dst-prefix=b/", base, "--", "*.rs", cwd=root)
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif path and (hunk := re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)):
            start, count = int(hunk[1]), int(hunk[2] or 1)
            # A pure deletion has count 0; it still touches the line before it.
            (changed if count else deleted)[path].update(range(start, start + max(count, 1)))
    untracked = run("git", "ls-files", "--others", "--exclude-standard", "--", "*.rs", cwd=root)
    for path in untracked.splitlines():
        count = len((root / path).read_text(encoding="utf-8").splitlines())
        changed[path].update(range(1, count + 1))

    production = {}
    for path in changed.keys() | deleted.keys():
        lines = (root / path).read_text(encoding="utf-8").splitlines()
        code = {n for n in changed[path] if not re.match(r"\s*(//|$)", lines[n - 1])}
        kept = code | deleted[path]
        for match in TEST_ITEM.finditer("\n".join(lines)):
            kept -= set(attribute_range(lines, match))
        if kept:
            production[path] = kept
    return production


def clippy_hits(root, workspace, features):
    """Every (path, first line, last line, lint, message) in one workspace."""
    cwd = root / workspace
    env = dict(os.environ, CLIPPY_CONF_DIR=str(HERE / "rule-of-10-clippy"))
    flags = [flag for lint in LINTS for flag in ("-W", lint)]
    out = run("cargo", "clippy", "--quiet", "--message-format=json", *features, "--", *flags,
              cwd=cwd, env=env)
    for line in out.splitlines():
        event = json.loads(line)
        if event.get("reason") != "compiler-message":
            continue
        message = event["message"]
        lint = (message.get("code") or {}).get("code")
        if lint not in LINTS:
            continue
        for span in message["spans"]:
            if span["is_primary"]:
                # Relative to the workspace, or absolute for a path dependency.
                file = (cwd / span["file_name"]).resolve()
                if file.is_relative_to(root):
                    yield (str(file.relative_to(root)), span["line_start"], span["line_end"],
                           lint, message["message"])


def item_end(lines, start):
    """Last line of the item that starts at line `start`. The code is formatted by
    rustfmt, so the closing brace has the indent of the first line."""
    indent = re.match(r"\s*", lines[start - 1])[0]
    for number in range(start, len(lines) + 1):
        line = lines[number - 1].rstrip()
        if re.fullmatch(indent + r"\}[;,)]*", line):
            return number
        # An item without a body, such as `use a::b;`.
        if line.startswith(indent) and line.endswith((";", ",")) and line[len(indent)] != " ":
            return number
    return start


def attribute_range(lines, match):
    """The lines of an attribute, found by `match` in the joined lines, and of the
    item under it."""
    first = match.string.count("\n", 0, match.start()) + 1
    start = match.string.count("\n", 0, match.end()) + 1
    while start < len(lines) and re.match(r"\s*(#\[|//|$)", lines[start - 1]):
        start += 1
    return range(first, item_end(lines, start) + 1)


def suppressions(root, changed):
    """An attribute that hides hits: every one in a changed line, and any other one
    that names a lint of this check and covers a changed line."""
    files = {path: lines for path, lines in changed.items()}
    for path in changed:
        # An inner attribute there covers the whole crate.
        crate = path.split("/src/")[0]
        for name in ("lib.rs", "main.rs"):
            if (root / crate / "src" / name).is_file():
                files.setdefault(f"{crate}/src/{name}", set())
    for path, touched in files.items():
        lines = (root / path).read_text(encoding="utf-8").splitlines()
        text = "\n".join(lines)
        tests = {n for m in TEST_ITEM.finditer(text) for n in attribute_range(lines, m)}
        for match in SUPPRESSION.finditer(text):
            first = text.count("\n", 0, match.start()) + 1
            before = text[text.rfind("\n", 0, match.start()) + 1:match.start()]
            if first in tests or "//" in before:
                continue
            attribute = range(first, text.count("\n", 0, match.end()) + 2)
            covered = range(1, len(lines) + 1) if match[1] else attribute_range(lines, match)
            names = set(re.findall(r"[\w:]+", match[3].split("reason")[0]))
            hides = names & (GROUPS | LINTS.keys())
            covers = not touched.isdisjoint(covered) or (match[1] and not touched)
            if not touched.isdisjoint(attribute) or (hides and covers):
                yield (10, path, first, match[2],
                       f"hides {', '.join(sorted(names))}: check the covered code by hand")


def function_age(root, base, path, signature):
    """Whether the base already has a function of this name in this file."""
    name = re.search(r"\bfn\s+(\w+)", signature)
    old = subprocess.run(["git", "show", f"{base}:{path}"], cwd=root, capture_output=True, text=True)
    known = name and re.search(rf"\bfn\s+{name[1]}\b", old.stdout)
    return "in the base too: compare the lengths" if known else "new function"


def main():
    if len(sys.argv) > 2 or sys.argv[1:2] in (["-h"], ["--help"]):
        print(__doc__)
        return 2
    root = Path(run("git", "rev-parse", "--show-toplevel").strip()).resolve()
    ref = sys.argv[1] if len(sys.argv) == 2 else "origin/main"
    base = run("git", "merge-base", ref, "HEAD", cwd=root).strip()
    changed = changed_lines(root, base)

    hits = set()
    for workspace, feature_sets in WORKSPACES.items():
        inside = [p for p in changed if p.startswith("ui/bff/") == (workspace == "ui/bff")]
        if not inside:
            continue
        found = {hit for features in feature_sets for hit in clippy_hits(root, workspace, features)}
        for path, first, last, lint, message in found:
            if path not in changed:
                continue
            if lint == "clippy::too_many_lines":
                lines = (root / path).read_text(encoding="utf-8").splitlines()
                last = item_end(lines, first)
                message += f" ({function_age(root, base, path, lines[first - 1])})"
            if not changed[path].isdisjoint(range(first, last + 1)):
                hits.add((LINTS[lint], path, first, lint, message))

    hits.update(suppressions(root, changed))

    print(f"Rule of 10: {len(changed)} Rust file(s) with changed production code "
          f"against {base[:12]}, {len(hits)} hit(s)")
    for rule, path, line, lint, message in sorted(hits):
        print(f"rule {rule}  {path}:{line}  {lint.removeprefix('clippy::')}: {message}")
    return 1 if hits else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError) as error:
        print(f"rule-of-10.py: {error}", file=sys.stderr)
        sys.exit(2)
