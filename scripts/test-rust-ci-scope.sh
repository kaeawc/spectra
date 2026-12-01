#!/usr/bin/env bash
# Tests scripts/rust-ci-scope.sh: which changes run the Rust CI jobs.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCOPE="$HERE/rust-ci-scope.sh"
fail=0

# expect RUST DESKTOP SHAPE PATH...: the scope for a change touching exactly those paths.
expect() {
  local want="rust=$1 desktop=$2 shape=$3" got
  shift 3
  got=$(printf '%s\n' "$@" | bash "$SCOPE" | tr '\n' ' ')
  got=${got% }
  if [[ $got == "$want" ]]; then
    echo "PASS: $* -> $want"
  else
    echo "FAIL: $* -> $got, want $want"
    fail=1
  fi
}

expect true true true crates/base/src/lib.rs
expect true true true Cargo.lock
expect true true true rust-toolchain.toml
expect true false true .github/workflows/rust.yml
expect true false true .github/actions/rust-toolchain/action.yml
expect true false true contract/cases/unsupported/vmmap/expected.stdout
expect true true true docs/index.md crates/sys/src/darwin.rs
expect true false true scripts/rust-ci-scope.sh
expect true false true scripts/check_no_remote_rust.sh
expect false false true internal/memstate/memstate_darwin.go
expect false false true internal/x.go
expect false false true cmd/spectra/main.go
expect false false true go.sum
expect false false false docs/design/rust-port.md README.md
expect false false true .github/workflows/ci.yml go.mod
expect false false false .github/workflows/ci.yml
expect false false false
expect false false false scripts/dist.sh
expect false false false cmdline.txt internal.md
expect false true false desktop/src/app.rs
expect false true false desktop/Cargo.lock docs/index.md
expect true true true desktop/src/app.rs crates/base/src/lib.rs

if [[ $(bash "$SCOPE" --all | tr '\n' ' ') != "rust=true desktop=true shape=true " ]]; then
  echo "FAIL: --all"
  fail=1
fi
if bash "$SCOPE" --bogus >/dev/null 2>&1; then
  echo "FAIL: an unknown argument should fail"
  fail=1
fi
exit "$fail"
