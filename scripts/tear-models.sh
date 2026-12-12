#!/usr/bin/env bash
# Runs the tear model tests (crates/*/tear, #1289), for .github/workflows/rust.yml's `tear-models`
# job, the nightly job in pbt-nightly.yml and `make tear`.
#
#   scripts/tear-models.sh [TEAR TEST OPTIONS...]   # e.g. --runs 1000 --schedule pct
#
# First every model against the real code (TEAR_RUNS trials each, default 200), which must pass;
# then each model's planted bug (`--plant-bug`, 100 trials), which must fail, so a model that has
# stopped catching anything fails the run too. TEAR_SKIP_PLANTED=1 skips the planted pass. Needs
# `tear` on PATH (scripts/tear-install.sh). A failure prints its shrunk steps and a
# `tear test ... --replay tpbt1_...` command.
set -euo pipefail

# One host crate per line; each serves the tests after it.
MODELS=(
  "crates/daemon/tear/Cargo.toml daemon-rpc hostwatch-alerts"
  "crates/mcp/tear/Cargo.toml mcp-jobs"
)

runs=${TEAR_RUNS:-200}
manifests=()
for m in "${MODELS[@]}"; do
  manifests+=("${m%% *}")
done

echo "== models: ${manifests[*]} (--runs $runs $*)"
tear test "${manifests[@]}" --runs "$runs" "$@"

if [ "${TEAR_SKIP_PLANTED:-}" = 1 ]; then
  exit 0
fi

failed=()
for m in "${MODELS[@]}"; do
  read -r manifest tests <<<"$m"
  for t in $tests; do
    echo "== planted bug: $t (must fail)"
    status=0
    tear test "$manifest" --test "$t" --plant-bug --runs 100 --no-build || status=$?
    if [ "$status" -ne 1 ]; then
      echo "tear-models.sh: $t's planted bug was not caught (exit $status)" >&2
      failed+=("$t")
    fi
  done
done
if [ "${#failed[@]}" -gt 0 ]; then
  echo "tear-models.sh: planted bugs not caught: ${failed[*]}" >&2
  exit 1
fi
