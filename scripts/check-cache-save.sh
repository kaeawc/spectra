#!/usr/bin/env bash
# Fails when a workflow or composite action can save an Actions cache from a ref other than main
# or a tag, the way a Cacheract-style poisoned entry gets in (#1076).
#
#   check-cache-save.sh [dir]     (default: the repository's .github)
#
# Checks every step in <dir>/workflows/*.y*ml and <dir>/actions/*/action.y*ml:
#   Swatinem/rust-cache   needs a `save-if` limited to main or tags (or `false`).
#   actions/cache/save    needs a step or job `if:` limited to main or tags.
#   actions/cache         (restore and save in one step) is refused: split it into
#                         actions/cache/restore plus a gated actions/cache/save.
# "Limited" means every `||` branch of the expression requires github.ref == 'refs/heads/main',
# startsWith(github.ref, 'refs/tags/') or github.ref_type == 'tag'; extra `&&` terms are fine.
# Needs python3 with PyYAML (the ubuntu runner image has it).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="${1:-$REPO_ROOT/.github}"

python3 - "$DIR" <<'PY'
import glob
import os
import re
import sys

import yaml

root = sys.argv[1]
files = sorted(
    glob.glob(os.path.join(root, "workflows", "*.yml"))
    + glob.glob(os.path.join(root, "workflows", "*.yaml"))
    + glob.glob(os.path.join(root, "actions", "*", "action.yml"))
    + glob.glob(os.path.join(root, "actions", "*", "action.yaml"))
)

ATOMS = [
    re.compile(r"github\.ref\s*==\s*'refs/heads/main'"),
    re.compile(r"startsWith\(\s*github\.ref\s*,\s*'refs/tags/"),
    re.compile(r"github\.ref_type\s*==\s*'tag'"),
]


def limited(value):
    if value is False:
        return True
    if not isinstance(value, str):
        return False
    expr = value.strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", expr, re.S)
    if m:
        expr = m.group(1).strip()
    if expr == "false":
        return True
    # A negated term could invert the ref test, so any `!(` or `!github` reads as unlimited.
    if re.search(r"!\s*(\(|github)", expr):
        return False
    return all(any(a.search(branch) for a in ATOMS) for branch in expr.split("||"))


def steps_of(doc):
    jobs = doc.get("jobs")
    if isinstance(jobs, dict):
        for name, job in jobs.items():
            if isinstance(job, dict):
                for step in job.get("steps") or []:
                    yield name, job, step
    runs = doc.get("runs")
    if isinstance(runs, dict):
        for step in runs.get("steps") or []:
            yield "(composite)", {}, step


failures = []
checked = 0
for path in files:
    with open(path) as fh:
        doc = yaml.safe_load(fh) or {}
    rel = os.path.relpath(path, os.path.dirname(root))
    for job_name, job, step in steps_of(doc):
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses", ""))
        # GitHub resolves owner/repo case-insensitively.
        action = uses.split("@", 1)[0].lower()
        with_ = step.get("with") or {}
        where = f"{rel}: job {job_name}, step {step.get('name') or uses}"
        if action == "swatinem/rust-cache":
            checked += 1
            if "save-if" not in with_:
                failures.append(f"{where}: rust-cache without save-if")
            elif not limited(with_["save-if"]):
                failures.append(f"{where}: save-if {with_['save-if']!r} is not limited to main or tags")
        elif action == "actions/cache/save":
            checked += 1
            if not (limited(step.get("if")) or limited(job.get("if"))):
                failures.append(f"{where}: actions/cache/save without an if: limited to main or tags")
        elif action == "actions/cache":
            checked += 1
            failures.append(f"{where}: actions/cache saves from any ref; use actions/cache/restore plus a gated actions/cache/save")

for f in failures:
    print(f"FAIL: {f}")
if failures:
    sys.exit(1)
print(f"OK: {checked} cache step(s) in {len(files)} file(s) save only from main or tags")
PY
