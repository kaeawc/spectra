#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/release-secrets-check.sh, the release preflight. No network
# or credentials.

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/release-secrets-check.sh"
BASH_BIN="${BASH_BIN:-bash}"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# run <tag> [VAR=value...] runs the script with only the given HAS_*/REQUIRE
# variables set and prints "<exit> <outputs>", outputs space-joined.
run() {
    local tag="$1" rc=0
    shift
    : > "$WORK/out"
    env -u HAS_P12 -u HAS_P12_PASSWORD -u HAS_API_KEY -u HAS_API_KEY_ID \
        -u HAS_TAP_KEY -u REQUIRE_SIGNING GITHUB_OUTPUT="$WORK/out" "$@" \
        "$BASH_BIN" "$SCRIPT" "$tag" > "$WORK/log" 2>&1 || rc=$?
    echo "$rc $(tr '\n' ' ' < "$WORK/out" | sed 's/ $//')"
}

check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then
        echo "PASS: $name"
    else
        echo "FAIL: $name: want '$want', got '$got'"
        fail=1
    fi
}

logged() {
    grep -qF -- "$1" "$WORK/log"
}

ALL_SIGNING=(HAS_P12=true HAS_P12_PASSWORD=true HAS_API_KEY=true HAS_API_KEY_ID=true)

check "everything set" "0 signed=true tap=true" \
    "$(run v1.2.3 "${ALL_SIGNING[@]}" HAS_TAP_KEY=true)"

check "no tap key: skip the tap, still pass" "0 signed=true tap=false" \
    "$(run v1.2.3 "${ALL_SIGNING[@]}" HAS_TAP_KEY=false REQUIRE_SIGNING=true)"
logged "::warning title=Homebrew tap not updated::" && r=yes || r=no
check "no tap key warns" yes "$r"

check "unset tap key counts as missing" "0 signed=true tap=false" \
    "$(run v1.2.3 "${ALL_SIGNING[@]}")"

check "prerelease needs no tap key" "0 signed=true tap=false" \
    "$(run v1.2.3-rc.1 "${ALL_SIGNING[@]}")"
logged "Homebrew tap" && r=yes || r=no
check "prerelease does not warn about the tap" no "$r"

check "no signing secrets, not required: unsigned" "0 signed=false tap=true" \
    "$(run v1.2.3 HAS_P12=false HAS_P12_PASSWORD=false HAS_API_KEY=false HAS_API_KEY_ID=false HAS_TAP_KEY=true)"
logged "::warning title=Unsigned macOS binaries::" && r=yes || r=no
check "unsigned warns" yes "$r"

check "no signing secrets, required: fail" "1 " \
    "$(run v1.2.3 REQUIRE_SIGNING=true HAS_TAP_KEY=true)"
logged "Missing release environment secrets: MACOS_SIGNING_P12_BASE64 MACOS_SIGNING_P12_PASSWORD APPSTORE_CONNECT_API_KEY_P8 APPSTORE_CONNECT_API_KEY_ID." && r=yes || r=no
check "required signing names every missing secret" yes "$r"

check "required signing fails even without the tap key" "1 " \
    "$(run v1.2.3 REQUIRE_SIGNING=true)"

check "partial signing secrets: fail" "1 " \
    "$(run v1.2.3 HAS_P12=true HAS_P12_PASSWORD=true HAS_API_KEY=false HAS_API_KEY_ID=true HAS_TAP_KEY=true)"
logged "Missing release environment secrets: APPSTORE_CONNECT_API_KEY_P8." && r=yes || r=no
check "partial signing names the missing secret" yes "$r"

check "bad tag" "1 " "$(run 1.2.3 "${ALL_SIGNING[@]}" HAS_TAP_KEY=true)"

rc=0
"$BASH_BIN" "$SCRIPT" > /dev/null 2>&1 || rc=$?
check "no arguments" 2 "$rc"

exit "$fail"
