#!/usr/bin/env bash
set -euo pipefail

# Write the release checksums for every archive in a dist directory.
#
# Usage: scripts/release-checksums.sh <dist_dir> <tag>
#
# Hashes dist/spectra_<tag>_*.tar.gz and dist/spectra-desktop_<tag>_*.tar.gz
# (the desktop app, when present) into dist/SHA256SUMS and an identical
# dist/checksums.txt. SHA256SUMS is the conventional name and the file the
# release attestation subjects come from; checksums.txt is the name that
# scripts/install.sh, scripts/release-formula.sh and the sign step already
# read, so both are published until those move.

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <dist_dir> <tag>" >&2
    exit 2
fi
DIST_DIR="$(cd "$1" && pwd)"
TAG="$2"

# Sorted names keep the file stable no matter which runner merged the archives.
export LC_ALL=C
cd "$DIST_DIR"
cli=(spectra_"${TAG}"_*.tar.gz)
if [[ ! -f "${cli[0]}" ]]; then
    echo "error: no spectra_${TAG}_*.tar.gz archives in $DIST_DIR" >&2
    exit 1
fi
# "-" sorts before "_" in the C locale, so the desktop archives come first.
archives=()
for f in spectra-desktop_"${TAG}"_*.tar.gz; do
    if [[ -f "$f" ]]; then
        archives+=("$f")
    fi
done
archives+=("${cli[@]}")

if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${archives[@]}" > SHA256SUMS.tmp
else
    shasum -a 256 "${archives[@]}" > SHA256SUMS.tmp
fi
mv SHA256SUMS.tmp SHA256SUMS
cp SHA256SUMS checksums.txt
