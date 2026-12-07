#!/usr/bin/env bash
# Runs the Kani model-checking proofs (`#[kani::proof]` harnesses behind `#[cfg(kani)]`), for
# .github/workflows/kani.yml and for developers.
#
#   scripts/kani.sh                         # every package in KANI_PACKAGES
#   scripts/kani.sh kae-spectra-protocol    # the named packages only
#
# Needs cargo-kani at the version the workflow pins (KANI_VERSION there):
#   cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
#
# Each harness bounds its own loops with #[kani::unwind]; KANI_HARNESS_TIMEOUT (default 300s)
# caps each harness's solver time. With KANI_SARIF_DIR set, each package writes
# KANI_SARIF_DIR/<package>.sarif, which kani.yml uploads under its own category. A failing
# package does not stop the others; the script then exits 1.
set -euo pipefail

# The packages that hold harnesses. Add a package here (and to the workflow's path filter) when
# it gains its first proof.
KANI_PACKAGES=(kae-spectra-protocol kae-spectra-flow)

if [ $# -gt 0 ]; then
  packages=("$@")
else
  packages=("${KANI_PACKAGES[@]}")
fi
timeout=${KANI_HARNESS_TIMEOUT:-300s}
sarif_dir=${KANI_SARIF_DIR:-}

if ! cargo kani --version >/dev/null 2>&1; then
  echo "cargo-kani not found: cargo install --locked kani-verifier --version <pin> && cargo kani setup" >&2
  exit 2
fi
if [ -n "$sarif_dir" ]; then
  mkdir -p "$sarif_dir"
fi

failed=()
for package in "${packages[@]}"; do
  args=(kani -p "$package" -Z unstable-options -Z stubbing --harness-timeout "$timeout")
  if [ -n "$sarif_dir" ]; then
    args+=(--sarif "$sarif_dir/$package.sarif")
  fi
  echo "::group::kani $package"
  if ! cargo "${args[@]}"; then
    failed+=("$package")
  fi
  echo "::endgroup::"
done

if [ ${#failed[@]} -gt 0 ]; then
  printf 'kani proof failed: %s\n' "${failed[@]}" >&2
  exit 1
fi
