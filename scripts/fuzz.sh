#!/usr/bin/env bash
# Runs the bolero fuzz targets (each package's tests/fuzz.rs) under libFuzzer, for the fuzz-flow
# job in .github/workflows/rust.yml and the nightly .github/workflows/fuzz.yml.
#
#   scripts/fuzz.sh SECONDS PACKAGE...
#   FUZZ_TOOLCHAIN=nightly-2026-12-01 scripts/fuzz.sh 30 kae-spectra-flow kae-spectra-protocol
#
# Needs a nightly toolchain (FUZZ_TOOLCHAIN, default `nightly`) and cargo-bolero on PATH. For each
# package it first writes the seed corpus from the committed fixtures (the ignored
# write_seed_corpus test), then runs every target `cargo bolero list` finds for SECONDS on inputs
# of up to 64 KiB (the harnesses' own bound). A crash does not stop the other targets; the script
# then exits 1 and the crashing inputs are under crates/<crate>/tests/__fuzz__/<target>/crashes/.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 SECONDS PACKAGE..." >&2
  exit 2
fi
seconds=$1
shift
toolchain=${FUZZ_TOOLCHAIN:-nightly}

# cargo-bolero builds with `--profile fuzz`: an optimized build that keeps debug assertions and
# overflow checks, defined here so the workspace manifest needs no profile of its own.
export CARGO_PROFILE_FUZZ_INHERITS=release
export CARGO_PROFILE_FUZZ_DEBUG_ASSERTIONS=true
export CARGO_PROFILE_FUZZ_OVERFLOW_CHECKS=true

failed=()
for package in "$@"; do
  cargo test --locked -p "$package" --test fuzz -- --ignored write_seed_corpus
  targets=$(cargo bolero list -p "$package" --toolchain "$toolchain" | sed -n 's/.*"test":"\([^"]*\)".*/\1/p' | sort)
  if [ -z "$targets" ]; then
    echo "no fuzz targets in $package" >&2
    exit 1
  fi
  for target in $targets; do
    echo "::group::$package $target"
    if ! cargo bolero test -p "$package" --toolchain "$toolchain" "$target" -T "${seconds}s" -l 65536; then
      failed+=("$package $target")
    fi
    echo "::endgroup::"
  done
done

if [ ${#failed[@]} -gt 0 ]; then
  printf 'fuzz target failed: %s\n' "${failed[@]}" >&2
  exit 1
fi
