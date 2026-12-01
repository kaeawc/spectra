#!/usr/bin/env bash
set -euo pipefail

# Developer ID sign the darwin binaries inside release archives, in place.
#
# Usage: CODESIGN_ID=<identity> scripts/sign-darwin-archives.sh <tag> <dist_dir>
#
# Unpacks dist/spectra_<tag>_darwin_{arm64,amd64}.tar.gz, signs spectra,
# spectra-mcp and spectra-helper with the hardened runtime and a secure
# timestamp, verifies them with scripts/verify-darwin-signature.sh, repacks
# each archive with the same layout, and rewrites SHA256SUMS and checksums.txt
# (scripts/release-checksums.sh). The same goes for the desktop app,
# dist/spectra-desktop_<tag>_darwin_{arm64,amd64}.tar.gz, whose Spectra.app
# bundle is signed with the same identity and options; the desktop archives
# are optional, but when one is present both must be. What gets signed in each
# archive is listed in scripts/release-darwin-targets.sh. The Linux archives
# are left alone.
#
# Environment:
#   CODESIGN_ID        Developer ID Application identity: its SHA-1 hash or
#                      common name, as `security find-identity` prints it.
#   CODESIGN_KEYCHAIN  Optional keychain that holds the identity.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -ne 2 ]]; then
    echo "Usage: CODESIGN_ID=<identity> $0 <tag> <dist_dir>" >&2
    exit 2
fi
TAG="$1"
DIST_DIR="$(cd "$2" && pwd)"
if [[ -z "${CODESIGN_ID:-}" ]]; then
    echo "error: CODESIGN_ID is not set" >&2
    exit 2
fi

keychain_args=()
if [[ -n "${CODESIGN_KEYCHAIN:-}" ]]; then
    keychain_args=(--keychain "$CODESIGN_KEYCHAIN")
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The CLI archives are always signed; the desktop ones when either is there.
products=(spectra)
if [[ -e "$DIST_DIR/spectra-desktop_${TAG}_darwin_arm64.tar.gz" || -e "$DIST_DIR/spectra-desktop_${TAG}_darwin_amd64.tar.gz" ]]; then
    products+=(spectra-desktop)
fi

for product in "${products[@]}"; do
    for arch in arm64 amd64; do
        name="${product}_${TAG}_darwin_${arch}"
        archive="$DIST_DIR/$name.tar.gz"
        if [[ ! -f "$archive" ]]; then
            echo "error: $archive not found" >&2
            exit 1
        fi
        mkdir -p "$WORK/$product-$arch"
        tar -xzf "$archive" -C "$WORK/$product-$arch"
        # A command substitution, not a process substitution: a failure stops the script.
        targets="$(bash "$ROOT/scripts/release-darwin-targets.sh" "$name" "$WORK/$product-$arch/$name")"
        paths=()
        while IFS= read -r path; do
            paths+=("$path")
        done <<<"$targets"
        codesign --force --timestamp --options runtime --sign "$CODESIGN_ID" \
            ${keychain_args[@]+"${keychain_args[@]}"} "${paths[@]}"
        bash "$ROOT/scripts/verify-darwin-signature.sh" "${paths[@]}"
        # COPYFILE_DISABLE keeps macOS tar from adding AppleDouble ._ entries.
        COPYFILE_DISABLE=1 tar -C "$WORK/$product-$arch" -czf "$archive.tmp" "$name"
        mv "$archive.tmp" "$archive"
        echo "Signed $name"
    done
done

bash "$ROOT/scripts/release-checksums.sh" "$DIST_DIR" "$TAG"
echo "Rewrote $DIST_DIR/SHA256SUMS and $DIST_DIR/checksums.txt"
