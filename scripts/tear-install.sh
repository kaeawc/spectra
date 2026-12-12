#!/usr/bin/env bash
# Installs the `tear` CLI that runs the model tests (crates/*/tear, #1289), for CI and developers.
#
#   scripts/tear-install.sh [DIR]     # default ~/.local/bin; DIR must end in /bin
#
# Uses the tear checkout Cargo already pins (the `tear-host` rev in the root Cargo.toml), so the
# CLI and the host protocol the test hosts link always come from the same commit. That checkout's
# install.sh downloads a prebuilt tear and checks it against the SHA-256 pinned there; where no
# hash is pinned for this machine it builds tear-cli from the same checkout with `--locked`.
# The build goes to TEAR_TARGET_DIR (default target/tear-cli), so a cached target/ makes it quick.
set -euo pipefail

dir=${1:-$HOME/.local/bin}
manifest=$(cargo metadata --locked --format-version 1 |
  jq -r '.packages[] | select(.name == "tear-host") | .manifest_path')
if [ -z "$manifest" ] || [ ! -f "$manifest" ]; then
  echo "tear-install.sh: tear-host is not in the workspace's dependency graph" >&2
  exit 1
fi
checkout=${manifest%/crates/tear-host/Cargo.toml}
target_dir=${TEAR_TARGET_DIR:-$PWD/target/tear-cli}
CARGO_TARGET_DIR=$target_dir sh "$checkout/install.sh" --dir "$dir"
