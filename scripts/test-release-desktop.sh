#!/usr/bin/env bash
set -euo pipefail

# Tests the desktop release scripts without building the app:
# scripts/release-desktop-version.sh (the desktop version equals the workspace
# version) against fixture manifests, and scripts/release-desktop-launch.sh
# (launch to Rune's ready receipt) against stand-in app executables. No network;
# runs on Linux and macOS. The real build, signing and launch are exercised by
# the release workflow.
#
# Usage: scripts/test-release-desktop.sh
#        scripts/test-release-desktop.sh --repo   also check this checkout

export LC_ALL=C
HERE="$(cd "$(dirname "$0")" && pwd)"
BASH_BIN="${BASH_BIN:-bash}"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then
        echo "PASS: $name"
    else
        echo "FAIL: $name: want '$want', got '$got'"
        fail=1
    fi
}

# passes runs a command and prints pass or fail; its output stays in $WORK/last.
passes() {
    if "$@" >"$WORK/out" 2>&1; then echo pass; else echo fail; fi
    cp "$WORK/out" "$WORK/last"
}

# said <text> succeeds when the last command's output has the text.
said() {
    grep -q -- "$1" "$WORK/last" && echo pass || echo fail
}

# --- release-desktop-version.sh ------------------------------------------

# fixture <dir> <workspace> <desktop> <lock> writes the three files it reads.
fixture() {
    local dir="$1"
    mkdir -p "$dir/desktop"
    cat > "$dir/Cargo.toml" <<TOML
[workspace]
members = ["crates/*"]

[workspace.package]
version = "$2"
edition = "2024"

[workspace.dependencies]
spectra-base = { package = "kae-spectra-base", path = "crates/base", version = "$2" }
TOML
    cat > "$dir/desktop/Cargo.toml" <<TOML
[workspace]

[package]
name = "spectra-desktop"
version = "$3"
edition = "2024"

[dependencies]
serde = { version = "9.9.9" }
TOML
    cat > "$dir/desktop/Cargo.lock" <<LOCK
[[package]]
name = "serde"
version = "9.9.9"

[[package]]
name = "spectra-desktop"
version = "$4"
dependencies = [
 "serde",
]
LOCK
}

fixture "$WORK/same" 1.2.3 1.2.3 1.2.3
check "equal versions pass" pass "$(passes "$BASH_BIN" "$HERE/release-desktop-version.sh" "$WORK/same")"

fixture "$WORK/old" 1.2.3 0.1.0 0.1.0
check "a stale desktop version fails" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-version.sh" "$WORK/old")"
check "the failure names both versions" pass \
    "$(said "desktop/Cargo.toml version is '0.1.0', the workspace version is '1.2.3'")"

fixture "$WORK/lock" 1.2.3 1.2.3 1.2.2
check "a stale lockfile fails" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-version.sh" "$WORK/lock")"
check "the failure names the lockfile" pass "$(said "desktop/Cargo.lock has spectra-desktop at '1.2.2'")"

# A prerelease version is compared whole.
fixture "$WORK/pre" 1.3.0-rc.1 1.3.0 1.3.0-rc.1
check "a prerelease against a release fails" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-version.sh" "$WORK/pre")"

# Another package's version line below [package] is not the desktop's.
fixture "$WORK/dep" 1.2.3 1.2.3 1.2.3
printf '\n[dependencies.other]\nversion = "7.7.7"\n' >> "$WORK/dep/desktop/Cargo.toml"
check "dependency versions are not read" pass "$(passes "$BASH_BIN" "$HERE/release-desktop-version.sh" "$WORK/dep")"

if [[ "${1:-}" == "--repo" ]]; then
    check "this checkout's desktop version equals the workspace version" pass \
        "$(passes "$BASH_BIN" "$HERE/release-desktop-version.sh")"
fi

# --- release-desktop-launch.sh -------------------------------------------

# make_app <dir> <body> writes <dir>/Spectra.app with an executable running <body>.
make_app() {
    local dir="$1"
    mkdir -p "$dir/Spectra.app/Contents/MacOS"
    printf '#!/bin/sh\n%s\n' "$2" > "$dir/Spectra.app/Contents/MacOS/spectra-desktop"
    chmod +x "$dir/Spectra.app/Contents/MacOS/spectra-desktop"
}

ID=io.github.kaeawc.SpectraDesktop
# The receipt Rune writes: $RUNE_READY_DIR/<bundle id>.<pid>, one line of JSON.
receipt() {
    # shellcheck disable=SC2016 # $$ and $RUNE_READY_DIR expand in the stand-in app, not here
    printf 'echo "{\\"pid\\":$$,\\"bundle_id\\":\\"%s\\",\\"ready_ms\\":412,\\"rune\\":\\"0.1.0\\"}" > "$RUNE_READY_DIR/%s.$$"; exec sleep 30' "$1" "$2"
}

# A stand-in that makes its own HOME visible, to check the launch isolates it.
make_app "$WORK/ready" "$(receipt "$ID" "$ID")"
check "a ready app passes" pass "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/ready/Spectra.app" 10)"
check "the readiness is reported" pass "$(said 'ready after 412 ms')"

make_app "$WORK/quiet" 'exec sleep 30'
check "an app that never writes a receipt fails" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/quiet/Spectra.app" 2)"
check "the timeout is named" pass "$(said 'no ready receipt')"

make_app "$WORK/crash" 'echo "boom" >&2; exit 3'
check "an app that exits first fails" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/crash/Spectra.app" 20)"
check "the early exit is named, with its log" pass "$(said 'exited before it was ready')"
check "the app's own output is shown" pass "$(said boom)"

make_app "$WORK/bare" "$(receipt spectra-desktop spectra-desktop)"
check "a receipt under another bundle id is not found" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/bare/Spectra.app" 2)"

make_app "$WORK/other" "$(receipt other.app "$ID")"
check "a receipt naming another bundle fails" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/other/Spectra.app" 5)"

check "a custom bundle id" pass \
    "$(passes env EXPECT_BUNDLE_ID=com.example.app "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$(make_app "$WORK/custom" "$(receipt com.example.app com.example.app)"; echo "$WORK/custom/Spectra.app")" 10)"

# shellcheck disable=SC2016 # $HOME expands in the stand-in app
make_app "$WORK/home" 'echo "$HOME" > "'"$WORK"'/home-seen"; '"$(receipt "$ID" "$ID")"
passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/home/Spectra.app" 10 >/dev/null
seen="$(cat "$WORK/home-seen" 2>/dev/null || echo unset)"
if [[ "$seen" != unset && "$seen" != "${HOME:-}" ]]; then
    check "the app runs in its own empty HOME" pass pass
else
    check "the app runs in its own empty HOME" pass "$seen"
fi

check "a missing app is a usage error" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh" "$WORK/nothing/Spectra.app")"
check "no arguments is a usage error" fail "$(passes "$BASH_BIN" "$HERE/release-desktop-launch.sh")"

exit "$fail"
