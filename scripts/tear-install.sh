#!/usr/bin/env bash
# Installs the `tear` CLI that runs the model tests (`crates/*/tear`, make tear) from the tear
# checkout Cargo already pinned: the `rev` of tear-host in the root Cargo.toml, as Cargo.lock
# records it. It runs that checkout's own install.sh, which downloads a release binary when that
# rev pins its SHA-256 and otherwise builds tear-cli from the checkout with `cargo install --locked`.
#
#   scripts/tear-install.sh [DIR]     DIR must end in /bin (default ~/.cargo/bin)
set -euo pipefail

dir="${1:-${CARGO_HOME:-$HOME/.cargo}/bin}"
cd "$(dirname "$0")/.."

cargo fetch --locked >/dev/null
manifest="$(cargo metadata --locked --format-version 1 |
  python3 -I -c 'import json, sys; print(next(p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"] == "tear-host"))')"
checkout="$(cd "$(dirname "$manifest")/../.." && pwd)"
if [ ! -f "$checkout/install.sh" ]; then
  echo "tear-install.sh: no install.sh in the pinned tear checkout $checkout" >&2
  exit 1
fi
mkdir -p "$dir"
sh "$checkout/install.sh" --dir "$dir"
