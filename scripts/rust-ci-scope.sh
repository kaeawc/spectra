#!/usr/bin/env bash
# Which Rust CI jobs a change needs (the `changes` job of .github/workflows/rust.yml).
#
#   git diff --no-renames --name-only BASE HEAD | scripts/rust-ci-scope.sh
#   scripts/rust-ci-scope.sh --all
#
# Prints `rust=true|false`: whether any changed path can affect the Rust workspace's build,
# lints, tests or packaging; `desktop=true|false`: whether one can reach the desktop app
# (desktop/, its own workspace, which path-depends on crates/); and `shape=true|false`: whether
# one can change what either build prints, so the shape-diff job (which builds Go from cmd/ and
# internal/ and compares it with Rust) must run. A docs-only or other-workflow change skips the
# Rust jobs, and a Go-only change runs only shape-diff, so neither takes a macOS runner it
# doesn't need. Pushes to main and manual runs pass --all. The workflow fails safe: if this
# script fails, every job runs.
set -euo pipefail

# Paths the Rust workspace reads: its sources and manifests, the toolchain and lint configs, this
# workflow and its action, and the parity cases and test data crates read at test time.
affects_rust() {
  case $1 in
    crates/* | contract/* | agent/* | .cargo/* | .config/*) return 0 ;;
    Cargo.toml | Cargo.lock | rust-toolchain.toml | rustfmt.toml | clippy.toml | deny.toml) return 0 ;;
    .github/workflows/rust.yml | .github/actions/rust-toolchain/*) return 0 ;;
    scripts/rust-ci-scope.sh | scripts/check_no_remote_rust.sh) return 0 ;;
    *) return 1 ;;
  esac
}

# Go sources and modules: they change what the Go build prints, which shape-diff compares.
affects_go() {
  case $1 in
    cmd/* | internal/* | go.mod | go.sum) return 0 ;;
    *) return 1 ;;
  esac
}

# Paths the desktop app reads: its own tree, the workspace crates it depends on, and the
# lockfile and toolchain pin it shares.
affects_desktop() {
  case $1 in
    desktop/* | crates/* | Cargo.lock | rust-toolchain.toml) return 0 ;;
    *) return 1 ;;
  esac
}

if [[ ${1:-} == --all ]]; then
  echo rust=true
  echo desktop=true
  echo shape=true
  exit 0
fi
if [[ $# -gt 0 ]]; then
  echo "usage: scripts/rust-ci-scope.sh [--all] < changed-paths" >&2
  exit 2
fi

rust=false
desktop=false
shape=false
while IFS= read -r path; do
  [[ -n $path ]] || continue
  if affects_rust "$path"; then
    rust=true
    shape=true
  fi
  if affects_go "$path"; then
    shape=true
  fi
  if affects_desktop "$path"; then
    desktop=true
  fi
done
echo "rust=$rust"
echo "desktop=$desktop"
echo "shape=$shape"
