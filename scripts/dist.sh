#!/usr/bin/env bash
set -euo pipefail

# Build release archives for Spectra (macOS and Linux) from the Rust workspace.
#
# Outputs, for each built target:
#   dist/spectra_${VERSION}_<os>_<arch>.tar.gz
#   dist/spectra_${VERSION}_<os>_<arch>.cdx.json   (CycloneDX SBOM)
# and, for the archives in dist/:
#   dist/SHA256SUMS and dist/checksums.txt
#
# Targets build natively: the release workflow runs one per runner, so no
# cross toolchain is involved. The archive layout and names are the Go
# release's, which scripts/install.sh, packaging/homebrew/spectra.rb and the
# signing scripts depend on.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"
VERSION="${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
CRATES=(kae-spectra kae-spectra-mcp kae-spectra-helper)
BINARIES=(spectra spectra-mcp spectra-helper)

usage() {
    cat <<EOF
Usage: VERSION=vX.Y.Z $0

Environment:
  VERSION       Release version, stamped into the binaries. Defaults to git
                describe.
  TARGETS       Space-separated Rust target triples to build. Each must run on
                this machine's OS and architecture family (no cross compiling).
                Release triples: aarch64-apple-darwin, x86_64-apple-darwin,
                x86_64-unknown-linux-musl, aarch64-unknown-linux-musl.
                Defaults to this machine's own release triple.
  DIST_DIR      Output directory. Defaults to ./dist.
  SKIP_SBOM     Set to 1 to skip the CycloneDX SBOM (needs cargo-cyclonedx).
  CODESIGN_ID   Optional Developer ID Application identity in a local
                keychain (darwin only). The release workflow signs in its
                codesign job instead (scripts/sign-darwin-archives.sh).
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

# platform_of <triple> prints "<os> <arch>" in the archive naming.
platform_of() {
    case "$1" in
    aarch64-apple-darwin) echo "darwin arm64" ;;
    x86_64-apple-darwin) echo "darwin amd64" ;;
    x86_64-unknown-linux-musl) echo "linux amd64" ;;
    aarch64-unknown-linux-musl) echo "linux arm64" ;;
    *)
        echo "error: unsupported target '$1'" >&2
        return 1
        ;;
    esac
}

# host_target prints the release triple for this machine.
host_target() {
    local arch
    arch="$(uname -m)"
    case "$arch" in
    arm64 | aarch64) arch=aarch64 ;;
    x86_64 | amd64) arch=x86_64 ;;
    *)
        echo "error: unsupported machine $arch" >&2
        return 1
        ;;
    esac
    case "$(uname -s)" in
    Darwin) echo "${arch}-apple-darwin" ;;
    Linux) echo "${arch}-unknown-linux-musl" ;;
    *)
        echo "error: unsupported OS $(uname -s)" >&2
        return 1
        ;;
    esac
}

# runs_here <os> <arch> succeeds when a binary for it can execute on this host.
runs_here() {
    local os="$1" arch="$2" host_os host_arch
    host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    host_arch="$(uname -m)"
    case "$host_arch" in
    x86_64) host_arch=amd64 ;;
    aarch64) host_arch=arm64 ;;
    esac
    [[ "$os" == "$host_os" && "$arch" == "$host_arch" ]]
}

# check_stamp <label> <got> fails unless the binary's version output has the tag.
check_stamp() {
    if [[ "$2" != *"$VERSION"* ]]; then
        echo "error: $1 printed '$2', expected '$VERSION'" >&2
        exit 1
    fi
}

# build_one <triple>
build_one() {
    local triple="$1" os arch
    read -r os arch < <(platform_of "$triple")
    local name="spectra_${VERSION}_${os}_${arch}"
    local stage="$DIST_DIR/stage/$name"
    local archive="$DIST_DIR/$name.tar.gz"
    local bindir="$TARGET_DIR/$triple/dist"

    # SPECTRA_VERSION is the Rust analog of Go's `-ldflags -X main.version`.
    # The path remaps are the analog of `-trimpath`: neither the checkout nor
    # the cargo registry path ends up in panic messages.
    local pkgs=() crate
    for crate in "${CRATES[@]}"; do
        pkgs+=(-p "$crate")
    done
    (
        cd "$ROOT"
        SPECTRA_VERSION="$VERSION" \
            RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$ROOT=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
            cargo build --locked --profile dist --target "$triple" "${pkgs[@]}"
    )

    rm -rf "$stage"
    mkdir -p "$stage/bin" "$stage/docs"
    local bin
    for bin in "${BINARIES[@]}"; do
        cp "$bindir/$bin" "$stage/bin/$bin"
    done

    if [[ "$os" == "linux" ]] && command -v file >/dev/null 2>&1; then
        # musl links statically; a dynamic binary would not run on the distros
        # the archive targets.
        for bin in "${BINARIES[@]}"; do
            if ! file "$stage/bin/$bin" | grep -Eq 'statically linked|static-pie linked'; then
                echo "error: $triple $bin is not statically linked: $(file "$stage/bin/$bin")" >&2
                exit 1
            fi
        done
    fi
    if runs_here "$os" "$arch"; then
        check_stamp "$triple spectra version" "$("$stage/bin/spectra" version)"
        check_stamp "$triple spectra-mcp --version" "$("$stage/bin/spectra-mcp" --version)"
        check_stamp "$triple spectra-helper --version" "$("$stage/bin/spectra-helper" --version)"
    else
        echo "note: $triple binaries cannot run on this host; version stamp not checked" >&2
    fi

    cp "$ROOT/README.md" "$stage/"
    cp "$ROOT/LICENSE" "$stage/LICENSE"
    cp "$ROOT/THIRD_PARTY_NOTICES" "$stage/THIRD_PARTY_NOTICES"
    cp "$ROOT/docs/install.md" "$stage/docs/install.md"
    cp "$ROOT/docs/operations/install-services.md" "$stage/docs/install-services.md"
    cp "$ROOT/docs/design/distribution.md" "$stage/docs/distribution.md"
    if [[ -f "$ROOT/agent/spectra-agent.jar" ]]; then
        mkdir -p "$stage/agent"
        cp "$ROOT/agent/spectra-agent.jar" "$stage/agent/"
    fi
    # Linux archives ship the systemd unit templates.
    if [[ "$os" == "linux" && -d "$ROOT/packaging/systemd" ]]; then
        mkdir -p "$stage/systemd"
        cp "$ROOT"/packaging/systemd/*.service "$stage/systemd/"
    fi

    if [[ "$os" == "darwin" && -n "${CODESIGN_ID:-}" ]]; then
        codesign --force --timestamp --options runtime --sign "$CODESIGN_ID" \
            "$stage/bin/spectra" "$stage/bin/spectra-mcp" "$stage/bin/spectra-helper"
        bash "$ROOT/scripts/verify-darwin-signature.sh" \
            "$stage/bin/spectra" "$stage/bin/spectra-mcp" "$stage/bin/spectra-helper"
    fi

    # COPYFILE_DISABLE keeps macOS tar from adding AppleDouble ._ entries.
    COPYFILE_DISABLE=1 tar -C "$DIST_DIR/stage" -czf "$archive" "$name"

    if [[ "${SKIP_SBOM:-}" != "1" ]]; then
        bash "$ROOT/scripts/release-sbom.sh" "$VERSION" "$triple" "$DIST_DIR/$name.cdx.json"
    fi
}

rm -rf "$DIST_DIR/stage"
mkdir -p "$DIST_DIR"

read -r -a targets <<<"${TARGETS:-$(host_target)}"
for triple in "${targets[@]}"; do
    build_one "$triple"
done

bash "$ROOT/scripts/release-checksums.sh" "$DIST_DIR" "$VERSION"

rm -rf "$DIST_DIR/stage"
echo "Wrote release archives to $DIST_DIR"
