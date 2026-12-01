#!/usr/bin/env bash
# Runs the release manifest tool (spectra-release, from github.com/kaeawc/spectra-protocol) at
# the pinned version. It is a Go program in the protocol module, so this needs a Go toolchain and
# network for the module download unless the module cache is warm; nothing in this repository is
# Go. Bump SPECTRA_RELEASE_VERSION with the protocol release the crates/protocol contract follows.
set -euo pipefail

SPECTRA_RELEASE_VERSION=v0.3.0
exec go run "github.com/kaeawc/spectra-protocol/cmd/spectra-release@$SPECTRA_RELEASE_VERSION" "$@"
