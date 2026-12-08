#!/usr/bin/env bash
set -euo pipefail

# Submit the signed darwin binaries in release archives to Apple's notary
# service, and fail unless the submission is Accepted.
#
# notarytool takes only zip, dmg and flat pkg files, so the binaries from all
# given archives go into one zip. Apple records each binary's code directory
# hash, so the tarballs that ship the same binaries are covered. Bare binaries
# cannot be stapled; Gatekeeper checks the ticket online. The desktop archives'
# Spectra.app bundles go in the same zip and the same submission (what is
# signed in each archive is listed in scripts/release-darwin-targets.sh).
#
# Once Apple accepts, the ticket is stapled to each Spectra.app with
# `xcrun stapler staple` and checked with `xcrun stapler validate`, so the app
# passes Gatekeeper offline. The desktop archives are then repacked with the
# stapled bundle and SHA256SUMS and checksums.txt are rewritten
# (scripts/release-checksums.sh). A stapler failure fails the run before any
# archive is touched.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"

usage() {
    cat <<EOF
Usage: $0 [archive ...]

If no archives are passed, all \$DIST_DIR/spectra_*_darwin_*.tar.gz and
\$DIST_DIR/spectra-desktop_*_darwin_*.tar.gz files are used.

Credentials, one of:
  NOTARY_PROFILE   A keychain profile created once with
                   xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <team>
  NOTARY_KEY_PATH  App Store Connect API key (.p8) file, with
  NOTARY_KEY_ID    its key ID, and
  NOTARY_ISSUER    its issuer ID (team keys only; leave unset for an individual key).

NOTARY_TIMEOUT bounds the wait for Apple's verdict (default 45m).
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

auth=()
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
    auth=(--keychain-profile "$NOTARY_PROFILE")
elif [[ -n "${NOTARY_KEY_PATH:-}" && -n "${NOTARY_KEY_ID:-}" ]]; then
    auth=(--key "$NOTARY_KEY_PATH" --key-id "$NOTARY_KEY_ID")
    if [[ -n "${NOTARY_ISSUER:-}" ]]; then
        auth+=(--issuer "$NOTARY_ISSUER")
    fi
else
    echo "error: set NOTARY_PROFILE, or NOTARY_KEY_PATH and NOTARY_KEY_ID." >&2
    usage >&2
    exit 2
fi

if [[ "$#" -gt 0 ]]; then
    archives=("$@")
else
    archives=("$DIST_DIR"/spectra_*_darwin_*.tar.gz)
    for archive in "$DIST_DIR"/spectra-desktop_*_darwin_*.tar.gz; do
        # An unmatched glob stays literal: no desktop archives is fine.
        if [[ -f "$archive" ]]; then
            archives+=("$archive")
        fi
    done
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/spectra-notarize"

bins=()
desktops=()
for archive in "${archives[@]}"; do
    if [[ ! -f "$archive" ]]; then
        echo "archive not found: $archive" >&2
        exit 1
    fi
    name="$(basename "$archive" .tar.gz)"
    if [[ "$name" == spectra-desktop_* ]]; then
        desktops+=("$archive")
    fi
    tar -xzf "$archive" -C "$WORK/spectra-notarize"
    # A command substitution, not a process substitution: a failure stops the script.
    targets="$(bash "$ROOT/scripts/release-darwin-targets.sh" "$name" "$WORK/spectra-notarize/$name")"
    while IFS= read -r path; do
        bins+=("$path")
    done <<<"$targets"
done

# The notary service rejects anything without a Developer ID signature, the
# hardened runtime and a timestamp; say so before uploading.
bash "$ROOT/scripts/verify-darwin-signature.sh" "${bins[@]}"

zip="$WORK/spectra-notarize.zip"
ditto -c -k --keepParent "$WORK/spectra-notarize" "$zip"

# json_field <file> <key> prints a top-level string field of notarytool JSON.
json_field() {
    plutil -extract "$2" raw -o - "$1" 2>/dev/null || true
}

# `submit --wait` exits 0 for an Invalid verdict, so the status field, not the
# exit code, decides. An upload that never got an id is retried.
result="$WORK/submit.json"
id=""
for attempt in 1 2 3; do
    xcrun notarytool submit "$zip" "${auth[@]}" --wait \
        --timeout "${NOTARY_TIMEOUT:-45m}" --output-format json > "$result" || true
    id="$(json_field "$result" id)"
    if [[ -n "$id" ]]; then
        break
    fi
    echo "notarytool submit returned no submission id (attempt $attempt):" >&2
    cat "$result" >&2 || true
    sleep $((attempt * 15))
done
if [[ -z "$id" ]]; then
    echo "error: could not submit to the notary service" >&2
    exit 1
fi

status="$(json_field "$result" status)"
if [[ "$status" != "Accepted" ]]; then
    # A wait that timed out or lost its connection leaves the submission
    # running on Apple's side; ask once more before calling it a failure.
    if xcrun notarytool info "$id" "${auth[@]}" --output-format json > "$WORK/info.json"; then
        status="$(json_field "$WORK/info.json" status)"
    fi
fi
if [[ "$status" != "Accepted" ]]; then
    echo "error: notarization $id finished with status '${status:-unknown}'" >&2
    xcrun notarytool log "$id" "${auth[@]}" >&2 || true
    exit 1
fi
echo "Notarization $id Accepted for ${#bins[@]} binaries and bundles."

# staple_app <app> staples the ticket and validates it. Apple's ticket service
# can lag the verdict, so a failed staple is retried before it fails the run.
staple_app() {
    local app="$1" attempt
    for attempt in 1 2 3; do
        if xcrun stapler staple "$app"; then
            xcrun stapler validate "$app"
            return
        fi
        echo "stapler could not staple $app (attempt $attempt)" >&2
        sleep $((attempt * 15))
    done
    return 1
}

# Staple every app first and repack only when all of them succeeded, so a
# failure leaves every archive as it was.
for archive in ${desktops[@]+"${desktops[@]}"}; do
    name="$(basename "$archive" .tar.gz)"
    if ! staple_app "$WORK/spectra-notarize/$name/Spectra.app"; then
        echo "error: could not staple the notarization ticket to $name/Spectra.app" >&2
        exit 1
    fi
done
for archive in ${desktops[@]+"${desktops[@]}"}; do
    name="$(basename "$archive" .tar.gz)"
    # COPYFILE_DISABLE keeps macOS tar from adding AppleDouble ._ entries.
    COPYFILE_DISABLE=1 tar -C "$WORK/spectra-notarize" -czf "$archive.tmp" "$name"
    mv "$archive.tmp" "$archive"
    echo "Stapled $name/Spectra.app"
done
if [[ ${#desktops[@]} -gt 0 ]]; then
    # Archives are named spectra-desktop_<tag>_darwin_<arch>.tar.gz.
    tag="$(basename "${desktops[0]}" .tar.gz)"
    tag="${tag#spectra-desktop_}"
    tag="${tag%_darwin_*}"
    dist="$(cd "$(dirname "${desktops[0]}")" && pwd)"
    bash "$ROOT/scripts/release-checksums.sh" "$dist" "$tag"
    echo "Rewrote $dist/SHA256SUMS and $dist/checksums.txt"
fi
