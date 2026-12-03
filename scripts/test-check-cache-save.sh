#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/check-cache-save.sh against fixtures, then against this repository's .github.
HERE="$(cd "$(dirname "$0")" && pwd)"
FIX="$HERE/testdata/check-cache-save"
fail=0

expect_pass() {
  if out=$(bash "$HERE/check-cache-save.sh" "$1" 2>&1); then
    echo "PASS: ${1#"$HERE"/}"
  else
    echo "FAIL: ${1#"$HERE"/} should pass"
    echo "$out"
    fail=1
  fi
}

expect_fail() {
  local dir="$FIX/$1" want=$2
  if out=$(bash "$HERE/check-cache-save.sh" "$dir" 2>&1); then
    echo "FAIL: $1 should fail"
    fail=1
  elif grep -q -- "$want" <<<"$out"; then
    echo "PASS: $1"
  else
    echo "FAIL: $1 lacked: $want"
    echo "$out"
    fail=1
  fi
}

expect_pass "$FIX/good"
expect_fail rust-cache-no-save-if 'rust-cache without save-if'
expect_fail rust-cache-lowercase 'rust-cache without save-if'
expect_fail rust-cache-any-ref 'is not limited to main or tags'
expect_fail rust-cache-or-true 'is not limited to main or tags'
expect_fail rust-cache-negated 'is not limited to main or tags'
expect_fail cache-save-ungated 'actions/cache/save without an if'
expect_fail cache-combined 'use actions/cache/restore plus a gated actions/cache/save'
expect_pass "$HERE/../.github"
exit $fail
