#!/usr/bin/env bash
# Runs the release manifest tool, spectra-release (crates/release), built from this checkout:
# `cargo run --locked --release`, so it needs only the pinned Rust toolchain. Set
# SPECTRA_RELEASE_BIN to run an already built binary instead.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -n "${SPECTRA_RELEASE_BIN:-}" ]]; then
    exec "$SPECTRA_RELEASE_BIN" "$@"
fi
exec cargo run --quiet --locked --release --manifest-path "$ROOT/Cargo.toml" \
    -p kae-spectra-release --bin spectra-release -- "$@"
