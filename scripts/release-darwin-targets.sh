#!/usr/bin/env bash
set -euo pipefail

# Print the code inside a darwin release archive that gets signed and notarized.
#
# Usage: scripts/release-darwin-targets.sh <archive-name> <extracted-dir>
#
#   spectra_<tag>_darwin_<arch>          bin/spectra, bin/spectra-mcp, bin/spectra-helper
#   spectra-desktop_<tag>_darwin_<arch>  Spectra.app (the desktop app bundle)
#
# <archive-name> is the archive's file name without .tar.gz, and <extracted-dir>
# is the directory it unpacks to. One path per line. scripts/sign-darwin-archives.sh
# and scripts/notarize-archives.sh both ask here, so the sign step and the notary
# step cannot disagree about what an archive holds.

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <archive-name> <extracted-dir>" >&2
    exit 2
fi
name="$1"
stage="$2"
case "$name" in
spectra-desktop_*)
    echo "$stage/Spectra.app"
    ;;
spectra_*)
    for cmd in spectra spectra-mcp spectra-helper; do
        echo "$stage/bin/$cmd"
    done
    ;;
*)
    echo "error: not a spectra darwin archive name: $name" >&2
    exit 1
    ;;
esac
