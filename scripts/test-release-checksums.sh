#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/release-checksums.sh and that scripts/release-formula.sh and
# the install script's lookup still read what it writes. No network; runs on
# Linux and macOS.

export LC_ALL=C
HERE="$(cd "$(dirname "$0")" && pwd)"
BASH_BIN="${BASH_BIN:-bash}"
TAG=v1.2.3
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

passes() {
    if "$@" >"$WORK/out" 2>&1; then echo pass; else echo fail; fi
}

D="$WORK/dist"
mkdir -p "$D"
for platform in linux_arm64 darwin_amd64 linux_amd64 darwin_arm64; do
    echo "archive $platform" > "$D/spectra_${TAG}_${platform}.tar.gz"
    echo '{}' > "$D/spectra_${TAG}_${platform}.cdx.json"
done

check "checksums are written" pass "$(passes "$BASH_BIN" "$HERE/release-checksums.sh" "$D" "$TAG")"
check "SHA256SUMS equals checksums.txt" pass "$(passes cmp "$D/SHA256SUMS" "$D/checksums.txt")"
check "archives only, sorted" \
    "spectra_${TAG}_darwin_amd64.tar.gz spectra_${TAG}_darwin_arm64.tar.gz spectra_${TAG}_linux_amd64.tar.gz spectra_${TAG}_linux_arm64.tar.gz" \
    "$(awk '{ printf "%s%s", sep, $2; sep = " " }' "$D/SHA256SUMS")"
check "checksums verify" pass "$(passes sh -c "cd '$D' && shasum -a 256 -c SHA256SUMS")"

# The desktop app's archives are listed beside the CLI ones, sorted with them.
for arch in arm64 amd64; do
    echo "desktop $arch" > "$D/spectra-desktop_${TAG}_darwin_${arch}.tar.gz"
    echo '{}' > "$D/spectra-desktop_${TAG}_darwin_${arch}.cdx.json"
done
"$BASH_BIN" "$HERE/release-checksums.sh" "$D" "$TAG"
check "desktop archives are listed with the CLI ones" \
    "spectra-desktop_${TAG}_darwin_amd64.tar.gz spectra-desktop_${TAG}_darwin_arm64.tar.gz spectra_${TAG}_darwin_amd64.tar.gz spectra_${TAG}_darwin_arm64.tar.gz spectra_${TAG}_linux_amd64.tar.gz spectra_${TAG}_linux_arm64.tar.gz" \
    "$(awk '{ printf "%s%s", sep, $2; sep = " " }' "$D/SHA256SUMS")"
check "checksums verify with the desktop archives" pass "$(passes sh -c "cd '$D' && shasum -a 256 -c SHA256SUMS")"
check "SBOMs are not checksummed" 0 "$(grep -c cdx.json "$D/SHA256SUMS" || true)"
check "formula still renders with the desktop archives" pass \
    "$(passes "$BASH_BIN" "$HERE/release-formula.sh" "$TAG" "$D" "$WORK/with-desktop.rb")"

want="$(shasum -a 256 "$D/spectra_${TAG}_linux_arm64.tar.gz" | awk '{ print $1 }')"
check "install lookup finds the entry" "$want" \
    "$(awk -v name="spectra_${TAG}_linux_arm64.tar.gz" '$2 == name || $2 == "*" name { print $1 }' "$D/checksums.txt")"
check "formula renders from the checksums" pass \
    "$(passes "$BASH_BIN" "$HERE/release-formula.sh" "$TAG" "$D" "$WORK/spectra.rb")"
check "formula carries the linux arm64 sum" 1 "$(grep -c "sha256 \"$want\"" "$WORK/spectra.rb")"

# Archives of another version in the same directory stay out of the files.
echo stale > "$D/spectra_v0.0.1_linux_amd64.tar.gz"
echo stale > "$D/spectra-desktop_v0.0.1_darwin_arm64.tar.gz"
"$BASH_BIN" "$HERE/release-checksums.sh" "$D" "$TAG"
check "other versions are not listed" 0 "$(grep -c v0.0.1 "$D/SHA256SUMS" || true)"
rm "$D/spectra_v0.0.1_linux_amd64.tar.gz" "$D/spectra-desktop_v0.0.1_darwin_arm64.tar.gz"

# A rerun after an archive changes (the codesign step) replaces both files.
echo "signed" >> "$D/spectra_${TAG}_darwin_arm64.tar.gz"
"$BASH_BIN" "$HERE/release-checksums.sh" "$D" "$TAG"
check "rerun covers the changed archive" pass "$(passes sh -c "cd '$D' && shasum -a 256 -c checksums.txt")"

E="$WORK/empty"
mkdir -p "$E"
check "empty dist fails" fail "$(passes "$BASH_BIN" "$HERE/release-checksums.sh" "$E" "$TAG")"
check "usage error" fail "$(passes "$BASH_BIN" "$HERE/release-checksums.sh")"

exit "$fail"
