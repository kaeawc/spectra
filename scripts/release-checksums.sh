#!/usr/bin/env bash
set -euo pipefail

# Write the release checksums for every archive in a dist directory.
#
# Usage: scripts/release-checksums.sh <dist_dir>
#
# Hashes dist/spectra_*.tar.gz into dist/SHA256SUMS and an identical
# dist/checksums.txt. SHA256SUMS is the conventional name and the file the
# release attestation subjects come from; checksums.txt is the name that
# scripts/install.sh, scripts/release-formula.sh and the sign step already
# read, so both are published until those move.

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <dist_dir>" >&2
    exit 2
fi
DIST_DIR="$(cd "$1" && pwd)"

# Sorted names keep the file stable no matter which runner merged the archives.
export LC_ALL=C
cd "$DIST_DIR"
archives=(spectra_*.tar.gz)
if [[ ! -f "${archives[0]}" ]]; then
    echo "error: no spectra_*.tar.gz archives in $DIST_DIR" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${archives[@]}" > SHA256SUMS.tmp
else
    shasum -a 256 "${archives[@]}" > SHA256SUMS.tmp
fi
mv SHA256SUMS.tmp SHA256SUMS
cp SHA256SUMS checksums.txt
