#!/usr/bin/env bash
# Runs the interleaving models (loom) behind `--cfg spectra_loom`, for .github/workflows/rust.yml's
# `concurrency` job and for developers.
#
#   scripts/concurrency.sh
#
# Under the cfg a crate's `sync` module re-exports loom's locks instead of std's, and each
# `loom_*` test runs its real code under every schedule loom reaches. Loom is exhaustive and
# deterministic, so a failure reproduces on every run; LOOM_LOG=1 prints the failing schedule's
# steps. The cfg changes every crate's build flags, so the models build in their own target
# directory (CONCURRENCY_TARGET_DIR, default target/concurrency) and never invalidate the
# ordinary build's cache.
set -euo pipefail

# The packages that hold `loom_*` models. Add a package here when it gains its first one.
LOOM_PACKAGES=(kae-spectra-mobile-core kae-spectra-daemon)

target_dir=${CONCURRENCY_TARGET_DIR:-target/concurrency}

failed=()
for package in "${LOOM_PACKAGES[@]}"; do
  echo "::group::loom $package"
  if ! RUSTFLAGS="--cfg spectra_loom ${RUSTFLAGS:-}" CARGO_TARGET_DIR="$target_dir" \
    cargo test --locked -p "$package" --lib -- loom_ --nocapture; then
    failed+=("$package")
  fi
  echo "::endgroup::"
done

if [ ${#failed[@]} -gt 0 ]; then
  printf 'interleaving model failed: %s (rerun with LOOM_LOG=1 for the schedule)\n' "${failed[@]}" >&2
  exit 1
fi
