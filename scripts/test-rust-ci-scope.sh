#!/usr/bin/env bash
# Tests scripts/rust-ci-scope.sh: which changes run the Rust CI jobs.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCOPE="$HERE/rust-ci-scope.sh"
fail=0

# expect RUST DESKTOP FLOW MOBILE CONCURRENCY PATH...: the scope for a change touching exactly
# those paths.
expect() {
  local want="rust=$1 desktop=$2 flow=$3 mobile=$4 concurrency=$5" got
  shift 5
  got=$(printf '%s\n' "$@" | bash "$SCOPE" | tr '\n' ' ')
  got=${got% }
  if [[ $got == "$want" ]]; then
    echo "PASS: $* -> $want"
  else
    echo "FAIL: $* -> $got, want $want"
    fail=1
  fi
}

expect true true false true true crates/base/src/lib.rs
expect true true true true true Cargo.lock
expect true true false true true rust-toolchain.toml
expect true false true true true .github/workflows/rust.yml
expect true false false true true .github/actions/rust-toolchain/action.yml
expect true false false false false contract/cases/unsupported/vmmap/expected.stdout
expect true true false true true docs/index.md crates/sys/src/darwin.rs
expect true false true true true scripts/rust-ci-scope.sh
expect true false false false false scripts/check_no_remote_rust.sh
expect true false false false false scripts/check-dep-order.py
expect false false false false false docs/design/rust-port.md README.md
expect false true false true false .github/workflows/ci.yml
expect false false false false false
expect false false false false false scripts/dist.sh
expect false false false false false cmdline.txt internal.md
expect false true false false false desktop/src/app.rs
expect false true false false false desktop/Cargo.lock docs/index.md
expect true true false true true desktop/src/app.rs crates/base/src/lib.rs

expect true true true true true crates/flow/src/lib.rs
expect true true true false false crates/flow/tests/fuzz.rs
expect false false true false false scripts/fuzz.sh
expect true false true true true Cargo.toml
expect true true false true true crates/store/src/lib.rs
expect true true false true true crates/netcore/src/x509.rs
expect true true false true true crates/netcore/Cargo.toml
expect true true false true true crates/intel/src/lib.rs
expect true true false true true crates/intel/data/exodus-trackers.json
expect true true false true true crates/macos/src/detect.rs
expect true true false true true crates/mobile-core/src/engine.rs
expect true true false true true crates/mobile-core/Cargo.toml
expect true true false true false crates/mobile-bindgen/src/main.rs
expect true true false true true crates/mobile-core/uniffi.toml
expect false false false true false scripts/mobile-bindings.sh
expect false false false true false scripts/mobile/uniffi-flow.toml
expect false false false false true scripts/concurrency.sh
expect true true false false false crates/cli/src/lib.rs
expect true true false false false crates/protocol/src/lib.rs
expect true true false false true crates/daemon/src/stop.rs
expect true true false false true crates/rules/src/lib.rs

if [[ $(bash "$SCOPE" --all | tr '\n' ' ') != "rust=true desktop=true flow=true mobile=true concurrency=true " ]]; then
  echo "FAIL: --all"
  fail=1
fi
if bash "$SCOPE" --bogus >/dev/null 2>&1; then
  echo "FAIL: an unknown argument should fail"
  fail=1
fi
exit "$fail"
