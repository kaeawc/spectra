#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/release-manifest.sh: writes a signed manifest over the archives
# in a dist directory and verifies it, with a throwaway Ed25519 key in place of
# the release key. Needs Go (scripts/spectra-release.sh runs the
# manifest tool from the protocol module) and network for the module download
# unless the module cache is warm.
#
# Usage: scripts/test-release-manifest.sh
#        scripts/test-release-manifest.sh <tag> <dist_dir>
#
# With no arguments it builds synthetic archives whose spectra is a stub. With a
# tag and a dist directory (the release workflow's dry run) it signs a copy of
# those real archives, so the native archive's own `capabilities --json` has to
# report the tag.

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

passes() {
    if "$@" >"$WORK/out" 2>&1; then echo pass; else echo fail; fi
}

host_platform() {
    local os arch
    case "$(uname -s)" in
    Darwin) os=darwin ;;
    *) os=linux ;;
    esac
    case "$(uname -m)" in
    arm64 | aarch64) arch=arm64 ;;
    *) arch=amd64 ;;
    esac
    echo "${os}_${arch}"
}

# synthetic_dist <dir> <tag> writes four CLI archives and one desktop archive;
# the host's CLI archive has a spectra stub that answers `capabilities --json`
# the way the real binary does.
synthetic_dist() {
    local dir="$1" tag="$2" platform name
    mkdir -p "$dir/stage"
    for platform in darwin_arm64 darwin_amd64 linux_amd64 linux_arm64; do
        name="spectra_${tag}_${platform}"
        mkdir -p "$dir/stage/$name/bin"
        if [[ "$platform" == "$(host_platform)" ]]; then
            cat > "$dir/stage/$name/bin/spectra" <<STUB
#!/bin/sh
echo '{"spectra_version":"$tag","schema":{"version":"1"}}'
STUB
        else
            echo "binary $platform" > "$dir/stage/$name/bin/spectra"
        fi
        chmod +x "$dir/stage/$name/bin/spectra"
        tar -C "$dir/stage" -czf "$dir/$name.tar.gz" "$name"
    done
    # The desktop app ships beside the CLI archives; the manifest must not list it.
    name="spectra-desktop_${tag}_darwin_arm64"
    mkdir -p "$dir/stage/$name/Spectra.app/Contents/MacOS"
    echo "desktop" > "$dir/stage/$name/Spectra.app/Contents/MacOS/spectra-desktop"
    tar -C "$dir/stage" -czf "$dir/$name.tar.gz" "$name"
    rm -rf "$dir/stage"
}

cd "$HERE/.."
bash scripts/spectra-release.sh keygen --private-out "$WORK/release.key" --public-out "$WORK/release.pub" >/dev/null
export SPECTRA_RELEASE_PUBLIC_KEY_FILE="$WORK/release.pub"
SPECTRA_RELEASE_ED25519_KEY="$(tr -d '\r\n' < "$WORK/release.key")"
export SPECTRA_RELEASE_ED25519_KEY

if [[ $# -eq 2 ]]; then
    TAG="$1"
    D="$WORK/dist"
    cp -R "$2" "$D"
elif [[ $# -eq 0 ]]; then
    TAG=v1.2.3
    D="$WORK/dist"
    synthetic_dist "$D" "$TAG"
else
    echo "Usage: $0 [<tag> <dist_dir>]" >&2
    exit 2
fi

check "manifest is signed and verified" pass "$(passes "$BASH_BIN" "$HERE/release-manifest.sh" "$TAG" "$D")"
cp "$WORK/out" "$WORK/manifest.out"
check "verify reports ok for the tag" pass "$(passes grep -q "^ok $TAG " "$WORK/manifest.out")"
check "manifest written" pass "$(passes test -s "$D/spectra-release.json")"
check "signature written" pass "$(passes test -s "$D/spectra-release.json.sig")"
check "manifest lists the host archive" pass \
    "$(passes grep -q "spectra_${TAG}_$(host_platform).tar.gz" "$D/spectra-release.json")"
check "manifest leaves the desktop archives out" 0 \
    "$(grep -c 'spectra-desktop' "$D/spectra-release.json" || true)"

if [[ $# -eq 0 ]]; then
    D2="$WORK/dist-stale"
    synthetic_dist "$D2" "$TAG"
    check "an archive reporting another version fails" fail \
        "$(passes "$BASH_BIN" "$HERE/release-manifest.sh" v9.9.9 "$D2")"
fi
check "missing signing key fails" fail \
    "$(passes env -u SPECTRA_RELEASE_ED25519_KEY "$BASH_BIN" "$HERE/release-manifest.sh" "$TAG" "$D")"

exit "$fail"
