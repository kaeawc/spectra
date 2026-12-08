#!/usr/bin/env bash
set -euo pipefail

# Build the release archive for the Spectra desktop app (macOS only).
#
# Outputs, for the built target:
#   dist/spectra-desktop_${VERSION}_darwin_<arch>.tar.gz
#   dist/spectra-desktop_${VERSION}_darwin_<arch>.cdx.json   (CycloneDX SBOM)
# and, for the archives in dist/ (CLI ones included):
#   dist/SHA256SUMS and dist/checksums.txt
#
# The archive holds spectra-desktop_<tag>_darwin_<arch>/Spectra.app, the bundle
# desktop/scripts/desktop-app.sh makes, beside the app's README, CHANGELOG and
# the license. It builds natively, like scripts/dist.sh: the release workflow
# runs one target per runner. The desktop is its own cargo workspace
# (desktop/), so it has its own lockfile and `dist` profile; its version must
# equal the workspace version (scripts/release-desktop-version.sh).

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"
VERSION="${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/desktop/target}"

usage() {
    cat <<EOF2
Usage: VERSION=vX.Y.Z $0

Environment:
  VERSION       Release version, stamped into the bundle. Defaults to git
                describe.
  TARGETS       The one Rust target triple to build: aarch64-apple-darwin or
                x86_64-apple-darwin, and it must match this machine's
                architecture (no cross compiling). Defaults to this machine's.
  DIST_DIR      Output directory. Defaults to ./dist.
  SKIP_SBOM     Set to 1 to skip the CycloneDX SBOM (needs cargo-cyclonedx).
  CODESIGN_ID   Optional Developer ID Application identity in a local
                keychain. Without it the bundle gets an ad-hoc signature; the
                release workflow signs in its codesign job instead
                (scripts/sign-darwin-archives.sh).
EOF2
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: the desktop release archive is built on macOS only" >&2
    exit 1
fi
case "$(uname -m)" in
arm64 | aarch64) host_target=aarch64-apple-darwin ;;
x86_64 | amd64) host_target=x86_64-apple-darwin ;;
*)
    echo "error: unsupported machine $(uname -m)" >&2
    exit 1
    ;;
esac
TRIPLE="${TARGETS:-$host_target}"
case "$TRIPLE" in
aarch64-apple-darwin) ARCH=arm64 ;;
x86_64-apple-darwin) ARCH=amd64 ;;
*)
    echo "error: unsupported desktop target '$TRIPLE'" >&2
    exit 1
    ;;
esac
if [[ "$TRIPLE" != "$host_target" ]]; then
    echo "error: $TRIPLE does not run on this $(uname -m) machine; build it on a native runner" >&2
    exit 1
fi

bash "$ROOT/scripts/release-desktop-version.sh" "$ROOT"

NAME="spectra-desktop_${VERSION}_darwin_${ARCH}"
STAGE="$DIST_DIR/stage/$NAME"
ARCHIVE="$DIST_DIR/$NAME.tar.gz"

# SPECTRA_VERSION is what the command layer stamps as Spectra's version. The
# path remaps keep the checkout and the cargo registry paths out of panic
# messages, as in scripts/dist.sh (desktop/ and ../crates are both under ROOT).
(
    cd "$ROOT/desktop"
    SPECTRA_VERSION="$VERSION" \
        RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$ROOT=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
        cargo build --locked --profile dist --target "$TRIPLE" --bin spectra-desktop
)

rm -rf "$DIST_DIR/stage"
mkdir -p "$STAGE"
SPECTRA_DESKTOP_BIN="$TARGET_DIR/$TRIPLE/dist/spectra-desktop" \
    SPECTRA_DESKTOP_OUT="$STAGE" \
    SPECTRA_DESKTOP_VERSION="${VERSION#v}" \
    bash "$ROOT/desktop/scripts/desktop-app.sh" >/dev/null
APP="$STAGE/Spectra.app"

# --list-scenes names the headless scenes and opens no window. Read it whole:
# grep -q closing the pipe early makes the app panic on a broken pipe.
scenes="$("$APP/Contents/MacOS/spectra-desktop" --list-scenes)"
if ! grep -q '^sample$' <<<"$scenes"; then
    echo "error: the built spectra-desktop does not list its scenes" >&2
    exit 1
fi

# A bundle needs a sealed signature to launch the way a user's will; the
# release workflow replaces it with the Developer ID one.
if [[ -n "${CODESIGN_ID:-}" ]]; then
    codesign --force --timestamp --options runtime --sign "$CODESIGN_ID" "$APP"
    bash "$ROOT/scripts/verify-darwin-signature.sh" "$APP"
else
    codesign --force --sign - "$APP"
fi

cp "$ROOT/desktop/README.md" "$ROOT/desktop/CHANGELOG.md" "$STAGE/"
cp "$ROOT/LICENSE" "$STAGE/LICENSE"
cp "$ROOT/THIRD_PARTY_NOTICES" "$STAGE/THIRD_PARTY_NOTICES"

# COPYFILE_DISABLE keeps macOS tar from adding AppleDouble ._ entries.
COPYFILE_DISABLE=1 tar -C "$DIST_DIR/stage" -czf "$ARCHIVE" "$NAME"

if [[ "${SKIP_SBOM:-}" != "1" ]]; then
    bash "$ROOT/scripts/release-sbom.sh" --desktop "$VERSION" "$TRIPLE" "$DIST_DIR/$NAME.cdx.json"
fi

# The checksums need the CLI archives too, so a desktop-only local build has
# none to write: dist.sh and the workflow's package job write them.
if compgen -G "$DIST_DIR/spectra_${VERSION}_*.tar.gz" >/dev/null; then
    bash "$ROOT/scripts/release-checksums.sh" "$DIST_DIR" "$VERSION"
fi

rm -rf "$DIST_DIR/stage"
echo "Wrote $ARCHIVE"
