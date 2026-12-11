#!/usr/bin/env python3
"""Keep every Cargo dependency table sorted, so two PRs that each add a dependency touch
different lines instead of both appending at the tail (#1086).

    python3 scripts/check-dep-order.py           # check every tracked manifest, exit 1 on drift
    python3 scripts/check-dep-order.py --fix     # rewrite them in the expected order
    python3 scripts/check-dep-order.py FILE...   # only these manifests

The rule, for each `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
`[workspace.dependencies]` and `[target.'...'.*dependencies]` table:

- one entry per line (an inline table or array may not span lines);
- internal crates first (`spectra-*`, `kae-spectra*`), then third-party, alphabetical within
  each group, with one blank line between the groups and none inside a group;
- a comment directly above an entry moves with it. A comment block separated from the first
  entry by a blank line stays at the top of the table, and comments and blank lines after the
  last entry stay at the bottom (they usually introduce the next table). A comment block that
  sits between two entries but touches neither is an error: attach it to an entry or move it.

Standard library only, so CI runs it without installing anything.
"""

import difflib
import re
import subprocess
import sys
from pathlib import Path

HEADER = re.compile(r"^\s*\[")
DEP_TABLE = re.compile(
    r"^\s*\[\s*(?:workspace\.|target\.(?:'[^']*'|\"[^\"]*\"|[^\].]+)\.)?(?:dev-|build-)?dependencies\s*\]\s*(?:#.*)?$"
)
ENTRY = re.compile(r"^\s*([A-Za-z0-9_-]+|\"[^\"]+\")\s*=")
INTERNAL = re.compile(r"^(spectra-|kae-spectra)")


class ManifestError(Exception):
    pass


def bracket_depth(line):
    """Net count of open brackets and braces on a line, ignoring strings and comments."""
    depth = 0
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#":
            break
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth


def is_comment(line):
    return line.lstrip().startswith("#")


def is_blank(line):
    return not line.strip()


def entry_key(line):
    m = ENTRY.match(line)
    return m.group(1).strip('"') if m else None


def sort_table(path, lineno, body):
    """Return the table body in the expected order. `lineno` is the 1-based line of body[0]."""
    entries = [i for i, line in enumerate(body) if entry_key(line) is not None]
    for i in entries:
        if bracket_depth(body[i]) != 0:
            raise ManifestError(f"{path}:{lineno + i}: `{entry_key(body[i])}` spans lines: keep each entry on one line")
    for i, line in enumerate(body):
        if not (is_blank(line) or is_comment(line) or i in entries):
            raise ManifestError(f"{path}:{lineno + i}: not a `name = ...` entry: {line.strip()}")
    if not entries:
        return body

    # The preamble: lines before the first entry's attached comment block.
    start = entries[0]
    while start > 0 and is_comment(body[start - 1]):
        start -= 1
    head = body[:start]
    tail = body[entries[-1] + 1 :]

    blocks = []
    pending = []
    for i in range(start, entries[-1] + 1):
        line = body[i]
        if i in entries:
            blocks.append((entry_key(line), pending + [line]))
            pending = []
        elif is_comment(line):
            pending.append(line)
        elif pending:
            raise ManifestError(
                f"{path}:{lineno + i - len(pending)}: comment between entries is attached to none: "
                "put it directly above the entry it describes"
            )

    def ordered(internal):
        return sorted((b for b in blocks if bool(INTERNAL.match(b[0])) == internal), key=lambda b: b[0])

    out = list(head)
    groups = [g for g in (ordered(True), ordered(False)) if g]
    for n, group in enumerate(groups):
        if n:
            out.append("\n")
        for _, lines in group:
            out.extend(lines)
    out.extend(tail)
    return out


def normalize(path, text):
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        if not DEP_TABLE.match(line):
            continue
        j = i
        while j < len(lines) and not HEADER.match(lines[j]):
            j += 1
        # Comments right above the next header belong to it, not to this table.
        k = j
        if j < len(lines):
            while k > i and is_comment(lines[k - 1]):
                k -= 1
        out.extend(sort_table(path, i + 1, lines[i:k]))
        out.extend(lines[k:j])
        i = j
    return "".join(out)


def tracked_manifests():
    out = subprocess.run(["git", "ls-files", "*Cargo.toml"], check=True, capture_output=True, text=True).stdout
    return [p for p in out.splitlines() if p]


def main(argv):
    fix = "--fix" in argv
    paths = [a for a in argv if a != "--fix"] or tracked_manifests()
    drift = []
    errors = []
    for p in paths:
        text = Path(p).read_text(encoding="utf-8")
        try:
            want = normalize(p, text)
        except ManifestError as e:
            errors.append(str(e))
            continue
        if want == text:
            continue
        if fix:
            Path(p).write_text(want, encoding="utf-8")
            print(f"sorted {p}")
        else:
            drift.append(p)
            sys.stdout.writelines(difflib.unified_diff(text.splitlines(True), want.splitlines(True), p, p + " (sorted)"))
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if drift:
        print(
            f"\n{len(drift)} manifest(s) have unsorted dependency tables: run `python3 scripts/check-dep-order.py --fix`",
            file=sys.stderr,
        )
    return 1 if drift or errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
