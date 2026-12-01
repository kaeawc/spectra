#!/usr/bin/env bash
set -euo pipefail

# Release preflight: decides, before anything is published, what the release
# environment's secrets let the later jobs do. The codesign job runs it; it is
# the first job with the "release" environment and runs before sign, attest
# and publish, so a hard failure here publishes nothing.
#
# Usage: scripts/release-secrets-check.sh <tag>
#
# Environment (each "true" when the secret is set, anything else when not):
#   HAS_P12, HAS_P12_PASSWORD, HAS_API_KEY, HAS_API_KEY_ID
#                     The macOS signing and notarization secrets.
#   HAS_TAP_KEY       HOMEBREW_TAP_DEPLOY_KEY.
#   REQUIRE_SIGNING   The SPECTRA_REQUIRE_MACOS_SIGNING variable.
#   GITHUB_OUTPUT     Where signed=<bool> and tap=<bool> go. Defaults to stdout.
#
# Signing: none of the four secrets means unsigned with a warning, unless
# REQUIRE_SIGNING is "true"; some but not all is always an error. Tap: a
# stable tag without the deploy key gets tap=false and a warning, so the
# homebrew-tap job skips instead of failing after the release is published.
# Prerelease tags never reach the tap, so they need no key.

TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <tag>" >&2
    exit 2
fi
TAG="$1"
if [[ ! "$TAG" =~ $TAG_RE ]]; then
    echo "error: tag must be vX.Y.Z or vX.Y.Z-<pre>, got '$TAG'" >&2
    exit 1
fi
OUT="${GITHUB_OUTPUT:-/dev/stdout}"

present=0
missing=""
for pair in "MACOS_SIGNING_P12_BASE64=${HAS_P12:-}" \
    "MACOS_SIGNING_P12_PASSWORD=${HAS_P12_PASSWORD:-}" \
    "APPSTORE_CONNECT_API_KEY_P8=${HAS_API_KEY:-}" \
    "APPSTORE_CONNECT_API_KEY_ID=${HAS_API_KEY_ID:-}"; do
    if [[ "${pair#*=}" == "true" ]]; then
        present=$((present + 1))
    else
        missing="$missing ${pair%%=*}"
    fi
done
if [[ "$present" -eq 0 && "${REQUIRE_SIGNING:-}" != "true" ]]; then
    echo "::warning title=Unsigned macOS binaries::No macOS signing secrets in the release environment; the darwin binaries keep only the linker's ad-hoc signature. See packaging/release/README.md."
    signed=false
elif [[ -n "$missing" ]]; then
    echo "::error title=macOS signing secrets missing::Missing release environment secrets:$missing. See packaging/release/README.md."
    exit 1
else
    signed=true
fi

if [[ "$TAG" == *-* ]]; then
    tap=false
elif [[ "${HAS_TAP_KEY:-}" == "true" ]]; then
    tap=true
else
    echo "::warning title=Homebrew tap not updated::No HOMEBREW_TAP_DEPLOY_KEY in the release environment; the release publishes but the homebrew-tap job skips. See packaging/release/README.md."
    tap=false
fi

{
    echo "signed=$signed"
    echo "tap=$tap"
} >> "$OUT"
