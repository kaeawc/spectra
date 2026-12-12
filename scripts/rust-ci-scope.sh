#!/usr/bin/env bash
# Which Rust CI jobs a change needs (the `changes` job of .github/workflows/rust.yml).
#
#   git diff --no-renames --name-only BASE HEAD | scripts/rust-ci-scope.sh
#   scripts/rust-ci-scope.sh --all
#
# Prints `rust=true|false`: whether any changed path can affect the Rust workspace's formatting
# or packaging; and `desktop=true|false`: whether one can reach the desktop app (desktop/, its
# own workspace, which path-depends on crates/); and `flow=true|false`: whether one can reach
# crates/flow and its fuzz targets (the fuzz-flow job); and `mobile=true|false`: whether one can
# reach kae-spectra-store's dependency closure without default features, kae-spectra-netcore,
# kae-spectra-intel, kae-spectra-flow or kae-spectra-mobile-core (the store-mobile job's Android
# and iOS checks), or the bindings build (crates/mobile-bindgen, scripts/mobile-bindings.sh,
# scripts/mobile/: the mobile-bindings job); and `concurrency=true|false`: whether one can reach
# the interleaving models (scripts/concurrency.sh and the packages it lists, kae-spectra-mobile-core
# and kae-spectra-daemon, with their workspace dependencies: the concurrency job). A docs-only or
# other-workflow change skips those jobs. ci.yml's `test` job reads the desktop and mobile scopes
# to decide its macOS extras (the desktop on macOS, the iOS checks and bindings), so a change
# that can't reach them doesn't spend scarce macOS time on them. Pushes to main and manual runs
# pass --all. The workflow fails safe: if this script fails, every job runs.
set -euo pipefail

# Paths the Rust workspace reads: its sources and manifests, the toolchain and lint configs, this
# workflow and its action, and the parity cases and test data crates read at test time.
affects_rust() {
  case $1 in
    crates/* | contract/* | agent/* | .cargo/* | .config/*) return 0 ;;
    Cargo.toml | Cargo.lock | rust-toolchain.toml | rustfmt.toml | clippy.toml | deny.toml) return 0 ;;
    .github/workflows/rust.yml | .github/actions/rust-toolchain/*) return 0 ;;
    scripts/rust-ci-scope.sh | scripts/check_no_remote_rust.sh | scripts/check-dep-order.py) return 0 ;;
    scripts/tear-install.sh | scripts/tear-models.sh) return 0 ;;
    *) return 1 ;;
  esac
}

# Paths the desktop app reads: its own tree, the workspace crates it depends on, and the
# lockfile and toolchain pin it shares; and ci.yml, which runs it on macOS.
affects_desktop() {
  case $1 in
    desktop/* | crates/* | Cargo.lock | rust-toolchain.toml) return 0 ;;
    .github/workflows/ci.yml) return 0 ;;
    *) return 1 ;;
  esac
}

# Paths the flow crate's fuzz targets read: the crate (its targets are in tests/fuzz.rs), the
# workspace manifest and lock it builds from, the script that runs them, and this workflow.
affects_flow() {
  case $1 in
    crates/flow/*) return 0 ;;
    Cargo.toml | Cargo.lock | .github/workflows/rust.yml | scripts/rust-ci-scope.sh | scripts/fuzz.sh) return 0 ;;
    *) return 1 ;;
  esac
}

# Paths kae-spectra-store builds from with --no-default-features (the store and the workspace
# crates it still depends on), kae-spectra-netcore, kae-spectra-intel, kae-spectra-flow and
# kae-spectra-mobile-core, the bindings build, the workspace manifest, lock, toolchain pin and
# cargo config, this workflow, and ci.yml (its iOS steps).
affects_mobile() {
  case $1 in
    crates/store/* | crates/base/* | crates/host/* | crates/jvm/* | crates/macos/* | crates/sys/*) return 0 ;;
    crates/netcore/* | crates/intel/* | crates/flow/src/* | crates/flow/Cargo.toml) return 0 ;;
    crates/mobile-core/* | crates/mobile-bindgen/* | scripts/mobile-bindings.sh | scripts/mobile/*) return 0 ;;
    Cargo.toml | Cargo.lock | rust-toolchain.toml | .cargo/*) return 0 ;;
    .github/workflows/rust.yml | .github/actions/rust-toolchain/* | scripts/rust-ci-scope.sh) return 0 ;;
    .github/workflows/ci.yml) return 0 ;;
    *) return 1 ;;
  esac
}

# Paths the interleaving models build from: the packages in scripts/concurrency.sh's
# LOOM_PACKAGES (kae-spectra-mobile-core, kae-spectra-daemon) and the workspace crates they and
# their tests depend on, the script, the workspace manifest, lock, toolchain pin and cargo config,
# and this workflow.
affects_concurrency() {
  case $1 in
    crates/mobile-core/* | crates/daemon/*) return 0 ;;
    crates/base/* | crates/host/* | crates/intel/* | crates/jvm/* | crates/macos/* | crates/netcore/*) return 0 ;;
    crates/rules/* | crates/store/* | crates/sys/* | crates/contract/* | crates/flow/src/* | crates/flow/Cargo.toml) return 0 ;;
    scripts/concurrency.sh) return 0 ;;
    Cargo.toml | Cargo.lock | rust-toolchain.toml | .cargo/*) return 0 ;;
    .github/workflows/rust.yml | .github/actions/rust-toolchain/* | scripts/rust-ci-scope.sh) return 0 ;;
    *) return 1 ;;
  esac
}

if [[ ${1:-} == --all ]]; then
  echo rust=true
  echo desktop=true
  echo flow=true
  echo mobile=true
  echo concurrency=true
  exit 0
fi
if [[ $# -gt 0 ]]; then
  echo "usage: scripts/rust-ci-scope.sh [--all] < changed-paths" >&2
  exit 2
fi

rust=false
desktop=false
flow=false
mobile=false
concurrency=false
while IFS= read -r path; do
  [[ -n $path ]] || continue
  if affects_rust "$path"; then
    rust=true
  fi
  if affects_desktop "$path"; then
    desktop=true
  fi
  if affects_flow "$path"; then
    flow=true
  fi
  if affects_mobile "$path"; then
    mobile=true
  fi
  if affects_concurrency "$path"; then
    concurrency=true
  fi
done
echo "rust=$rust"
echo "desktop=$desktop"
echo "flow=$flow"
echo "mobile=$mobile"
echo "concurrency=$concurrency"
