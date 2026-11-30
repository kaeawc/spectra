#!/usr/bin/env bash
set -euo pipefail

# Fail unless the desktop app's version equals the workspace version.
#
# Usage: scripts/release-desktop-version.sh [<repo_root>]
#
# The desktop (desktop/) is its own cargo workspace, so it cannot inherit the
# root [workspace.package] version and states its own; its release archives and
# the app bundle's Info.plist carry it. This compares the root Cargo.toml's
# [workspace.package] version with desktop/Cargo.toml's [package] version and
# with the spectra-desktop entry in desktop/Cargo.lock, which a version bump
# has to move too (`cargo build --locked` rejects a stale lockfile).

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# toml_version <file> <section> prints the version = "x" line of a [section].
toml_version() {
    awk -v want="[$2]" '
        /^\[/ { in_section = ($0 == want) }
        in_section && /^version *= *"/ {
            v = $0
            sub(/^version *= *"/, "", v)
            sub(/".*$/, "", v)
            print v
            exit
        }
    ' "$1"
}

# lock_version <file> <package> prints the version of a [[package]] entry.
lock_version() {
    awk -v want="name = \"$2\"" '
        /^\[\[package\]\]/ { found = 0; next }
        $0 == want { found = 1; next }
        found && /^version = "/ {
            v = $0
            sub(/^version = "/, "", v)
            sub(/".*$/, "", v)
            print v
            exit
        }
    ' "$1"
}

workspace="$(toml_version "$ROOT/Cargo.toml" workspace.package)"
desktop="$(toml_version "$ROOT/desktop/Cargo.toml" package)"
locked="$(lock_version "$ROOT/desktop/Cargo.lock" spectra-desktop)"

if [[ -z "$workspace" ]]; then
    echo "error: no [workspace.package] version in $ROOT/Cargo.toml" >&2
    exit 1
fi
status=0
if [[ "$desktop" != "$workspace" ]]; then
    echo "error: desktop/Cargo.toml version is '${desktop:-unset}', the workspace version is '$workspace'; set desktop's [package] version to $workspace" >&2
    status=1
fi
if [[ "$locked" != "$workspace" ]]; then
    echo "error: desktop/Cargo.lock has spectra-desktop at '${locked:-unset}', the workspace version is '$workspace'; run 'cargo update --workspace' in desktop/ after bumping it" >&2
    status=1
fi
if [[ "$status" -eq 0 ]]; then
    echo "ok   desktop version $desktop equals the workspace version"
fi
exit "$status"
