#!/usr/bin/env bash
# Run a cached cargo step, and retry it once from a cold target dir when it fails the way a
# corrupt restored cache fails.
#
#   cargo-cold-retry.sh <command> [args...]
#
# Runs the command. If it fails and its output carries one of the corrupt-cache signatures
# that `cargo-heal.sh classify` knows (E0460/E0463/E0786, invalid or truncated .rmeta, unstable
# fingerprints, a dep-graph that won't load, no space left on device), it prints a ::notice::,
# runs `cargo clean` in the current directory (CARGO_TARGET_DIR is honoured), appends
# CARGO_COLD_RETRY=true to $GITHUB_ENV, and runs the command once more; that run's exit status
# is the step's. Any other failure exits with the command's status, untouched.
#
# Swatinem/rust-cache evaluates `save-if` again in its post step, so a job whose save-if reads
# `env.CARGO_COLD_RETRY != 'true'` does not save a cache from a run that needed the retry.
# COLD_RETRY_CARGO overrides the cargo used for the clean (tests). Compatible with bash 3.2.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"

[ $# -ge 1 ] || {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 64
}

log=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/cargo-cold-retry.XXXXXX")
trap 'rm -f "$log"' EXIT

status=0
"$@" 2>&1 | tee "$log" || status=${PIPESTATUS[0]}
[ "$status" -ne 0 ] || exit 0

class=$("$HERE/cargo-heal.sh" classify "$log")
if [ "$class" = none ]; then
  exit "$status"
fi

echo "::notice title=Cold retry::$1 failed with a corrupt-cache signature ($class): running cargo clean and retrying once; this job will not save its cache"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "CARGO_COLD_RETRY=true" >> "$GITHUB_ENV"
fi
"${COLD_RETRY_CARGO:-cargo}" clean
"$@"
