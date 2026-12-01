#!/usr/bin/env bash
set -euo pipefail

# Launch the desktop app from its bundle and wait for Rune's ready receipt.
#
# Usage: scripts/release-desktop-launch.sh <Spectra.app> [timeout_seconds]
#
# With RUNE_READY_DIR set, a Rune app writes $RUNE_READY_DIR/<bundle id>.<pid>
# (one line of JSON: pid, bundle_id, ready_ms) once its first window is ready.
# This starts the bundle's executable with a fresh directory and an empty HOME
# (so the app reads and writes nothing of the runner's), waits up to the
# timeout (default 60 s) for the receipt, checks that it names the process it
# started and the bundle's identifier, and stops that process. It fails if the
# app exits first, writes no receipt in time, or writes one for another process
# or bundle.
#
# The release workflow runs it on the unsigned bundle in the build job and on
# the Developer ID signed one in the codesign job, which is where a hardened
# runtime that the app cannot run under would show.
#
# Environment:
#   EXPECT_BUNDLE_ID  The bundle identifier the receipt must carry; the one
#                     desktop/scripts/desktop-app.sh writes into Info.plist.

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <Spectra.app> [timeout_seconds]" >&2
    exit 2
fi
APP="$1"
TIMEOUT="${2:-60}"
BUNDLE_ID="${EXPECT_BUNDLE_ID:-io.github.kaeawc.SpectraDesktop}"
EXE="$APP/Contents/MacOS/spectra-desktop"
if [[ ! -x "$EXE" ]]; then
    echo "error: $EXE is not an executable" >&2
    exit 2
fi

WORK="$(mktemp -d)"
mkdir -p "$WORK/home" "$WORK/ready"
pid=""
stop_app() {
    # Only the process this script started.
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
}
cleanup() {
    stop_app
    rm -rf "$WORK"
}
trap cleanup EXIT

HOME="$WORK/home" RUNE_READY_DIR="$WORK/ready" "$EXE" >"$WORK/app.log" 2>&1 &
pid=$!

receipt="$WORK/ready/$BUNDLE_ID.$pid"
for ((waited = 0; waited < TIMEOUT; waited++)); do
    if [[ -s "$receipt" ]]; then
        break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "error: the app exited before it was ready" >&2
        tail -n 20 "$WORK/app.log" >&2 || true
        exit 1
    fi
    sleep 1
done
if [[ ! -s "$receipt" ]]; then
    echo "error: no ready receipt for $BUNDLE_ID.$pid within ${TIMEOUT}s; receipts: $(cd "$WORK/ready" && echo *)" >&2
    tail -n 20 "$WORK/app.log" >&2 || true
    exit 1
fi

if ! python3 -I - "$receipt" "$pid" "$BUNDLE_ID" <<'PY'
import json
import sys

path, pid, bundle_id = sys.argv[1:]
with open(path, encoding="utf-8") as fh:
    got = json.load(fh)
if got.get("pid") != int(pid) or got.get("bundle_id") != bundle_id:
    sys.exit("receipt is for pid %r, bundle %r; expected pid %s, bundle %s" % (got.get("pid"), got.get("bundle_id"), pid, bundle_id))
print("ready after %s ms (rune %s)" % (got.get("ready_ms"), got.get("rune")))
PY
then
    echo "error: the ready receipt is not this app's: $(cat "$receipt")" >&2
    exit 1
fi
