#!/usr/bin/env bash
# Tests scripts/rust-ci-scope.sh: which changes run the Rust CI jobs.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCOPE="$HERE/rust-ci-scope.sh"
fail=0

# expect RUST DESKTOP FLOW MOBILE PATH...: the scope for a change touching exactly those paths.
expect() {
  local want="rust=$1 desktop=$2 flow=$3 mobile=$4" got
  shift 4
  got=$(printf '%s\n' "$@" | bash "$SCOPE" | tr '\n' ' ')
  got=${got% }
  if [[ $got == "$want" ]]; then
    echo "PASS: $* -> $want"
  else
    echo "FAIL: $* -> $got, want $want"
    fail=1
  fi
}

expect true true false true crates/base/src/lib.rs
expect true true true true Cargo.lock
expect true true false true rust-toolchain.toml
expect true false true true .github/workflows/rust.yml
expect true false false true .github/actions/rust-toolchain/action.yml
expect true false false false contract/cases/unsupported/vmmap/expected.stdout
expect true true false true docs/index.md crates/sys/src/darwin.rs
expect true false true true scripts/rust-ci-scope.sh
expect true false false false scripts/check_no_remote_rust.sh
expect false false false false docs/design/rust-port.md README.md
expect false false false false .github/workflows/ci.yml
expect false false false false
expect false false false false scripts/dist.sh
expect false false false false cmdline.txt internal.md
expect false true false false desktop/src/app.rs
expect false true false false desktop/Cargo.lock docs/index.md
expect true true false true desktop/src/app.rs crates/base/src/lib.rs

expect true true true true crates/flow/src/lib.rs
expect true true true false crates/flow/tests/fuzz.rs
expect false false true false scripts/fuzz.sh
expect true false true true Cargo.toml
expect true true false true crates/store/src/lib.rs
expect true true false true crates/netcore/src/x509.rs
expect true true false true crates/netcore/Cargo.toml
expect true true false true crates/intel/src/lib.rs
expect true true false true crates/intel/data/exodus-trackers.json
expect true true false true crates/macos/src/detect.rs
expect true true false true crates/mobile-core/src/engine.rs
expect true true false true crates/mobile-core/Cargo.toml
expect true true false true crates/mobile-bindgen/src/main.rs
expect true true false true crates/mobile-core/uniffi.toml
expect false false false true scripts/mobile-bindings.sh
expect false false false true scripts/mobile/uniffi-flow.toml
expect false false false true scripts/concurrency.sh
expect true true false false crates/cli/src/lib.rs
expect true true false false crates/protocol/src/lib.rs

if [[ $(bash "$SCOPE" --all | tr '\n' ' ') != "rust=true desktop=true flow=true mobile=true " ]]; then
  echo "FAIL: --all"
  fail=1
fi
if bash "$SCOPE" --bogus >/dev/null 2>&1; then
  echo "FAIL: an unknown argument should fail"
  fail=1
fi
exit "$fail"
