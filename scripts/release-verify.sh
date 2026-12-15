#!/usr/bin/env bash
set -euo pipefail

# Verify a published Spectra release on this machine, the way a user gets it.
#
# Usage: scripts/release-verify.sh <tag>
#
# Read-only: it downloads and runs the release, and publishes nothing. Every
# check runs, each prints ok/FAIL/warn, and the exit status is 1 when any check
# failed:
#   - the published install.sh installs <tag> into a temp prefix and reports a
#     verified Ed25519 release signature (a signed release that installs
#     unverified fails);
#   - the archive matches SHA256SUMS, carries a GitHub build attestation, and is
#     what install.sh installed;
#   - spectra version (must equal <tag>), capabilities --json, memory --json,
#     process --json, system limits, and on macOS inspect --json of a system
#     app; spectra-mcp and spectra-helper --version;
#   - a spectra-mcp stdio handshake: initialize, then tools/list with tools;
#   - on macOS, the codesign/Gatekeeper result for the binaries and for
#     Spectra.app from the desktop archive. A missing Developer ID signature or
#     notarization fails only when REQUIRE_SIGNING is "true"; otherwise it warns.
#
# Runs with SPECTRA_NO_DAEMON=1 and HOME, the daemon directory and
# XDG_RUNTIME_DIR in a temp directory, so no local daemon or config answers.
#
# Environment:
#   REQUIRE_SIGNING            "true" makes the macOS signing checks fatal
#   SPECTRA_INSTALL_SH_URL     install.sh to run (default: the one on main that
#                              the README and docs/install.md point users at)
#   SPECTRA_BASE_URL           release download base, <url>/<tag>/<file>
#                              (default GitHub releases; file:// works); passed
#                              on to install.sh
#   SPECTRA_REPO               repository for `gh attestation verify`
#                              (default tinkworks/spectra, or kaeawc/spectra for
#                              tags up to v0.3.2; needs GH_TOKEN in CI)
#   SIGNATURE_CHECK            the signing checker (default
#                              scripts/verify-darwin-signature.sh)
#   INSPECT_APP                the system app to inspect on macOS (default
#                              /System/Applications/Calculator.app)
#   MCP_TIMEOUT                seconds to wait for each MCP reply (default 30)

HERE="$(cd "$(dirname "$0")" && pwd)"
TAG="${1:-}"
if [[ $# -ne 1 || ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$ ]]; then
    echo "usage: $0 <tag>   (tag is vX.Y.Z or vX.Y.Z-<pre>)" >&2
    exit 2
fi

REPO="${SPECTRA_REPO:-tinkworks/spectra}"
BASE_URL="${SPECTRA_BASE_URL:-https://github.com/${REPO}/releases/download}"
# Releases up to v0.3.2 were built, and attested, in kaeawc/spectra before the move to
# tinkworks/spectra. An explicit SPECTRA_REPO wins.
ATTEST_REPO="$REPO"
if [[ -z "${SPECTRA_REPO:-}" && "$TAG" != *-* && "$(printf '%s\n%s\n' "$TAG" v0.3.2 | sort -V | head -n1)" == "$TAG" ]]; then
    ATTEST_REPO="kaeawc/spectra"
fi
INSTALL_SH_URL="${SPECTRA_INSTALL_SH_URL:-https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh}"
REQUIRE_SIGNING="${REQUIRE_SIGNING:-false}"
SIGNATURE_CHECK="${SIGNATURE_CHECK:-$HERE/verify-darwin-signature.sh}"
INSPECT_APP="${INSPECT_APP:-/System/Applications/Calculator.app}"
MCP_TIMEOUT="${MCP_TIMEOUT:-30}"

case "$(uname -s)" in
    Darwin) OS=darwin ;;
    Linux) OS=linux ;;
    *) echo "unsupported OS: $(uname -s)" >&2; exit 2 ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) ARCH=amd64 ;;
    arm64 | aarch64) ARCH=arm64 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 2 ;;
esac
# install.sh prefers the native build under Rosetta; check the archive it picks.
if [[ "$OS" == darwin && "$ARCH" == amd64 && "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" == 1 ]]; then
    ARCH=arm64
fi
PLATFORM="${OS}_${ARCH}"
NAME="spectra_${TAG}_${PLATFORM}"

# gh reads its login from the real HOME; the release binaries get the temp one.
REAL_HOME="${HOME:-}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export HOME="$WORK/home"
export SPECTRA_NO_DAEMON=1
export SPECTRA_DAEMON_DIR="$WORK/home/daemon"
export XDG_RUNTIME_DIR="$WORK/run"
mkdir -p "$HOME" "$XDG_RUNTIME_DIR"
# install.sh would add the temp prefix to later steps' PATH.
unset GITHUB_PATH

failures=0
summary=()
ok() {
    echo "ok   $1"
    summary+=("| $1 | ok |")
}
bad() {
    echo "FAIL $1${2:+: $2}" >&2
    summary+=("| $1 | **FAIL**${2:+ ($2)} |")
    failures=$((failures + 1))
}
warn() {
    echo "warn $1${2:+: $2}" >&2
    summary+=("| $1 | warn${2:+ ($2)} |")
}

fetch() {
    curl -fsSL --retry 3 -o "$2" "$1"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    else
        shasum -a 256 "$1" | awk '{ print $1 }'
    fi
}

# check_archive <file>: SHA256SUMS entry, then the build attestation.
check_archive() {
    local file="$1" want got out
    want="$(awk -v n="$file" '$2 == n || $2 == "*" n { print $1 }' "$WORK/SHA256SUMS")"
    got="$(sha256_of "$WORK/dl/$file")"
    if [[ -z "$want" ]]; then
        bad "$file in SHA256SUMS" "no entry"
    elif [[ "$want" != "$got" ]]; then
        bad "$file in SHA256SUMS" "expected $want, got $got"
    else
        ok "$file matches SHA256SUMS"
    fi
    if out="$(HOME="$REAL_HOME" gh attestation verify "$WORK/dl/$file" --repo "$ATTEST_REPO" 2>&1)"; then
        ok "$file attestation"
    else
        printf '%s\n' "$out" >&2
        bad "$file attestation" "gh attestation verify failed"
    fi
}

echo "=== Verifying $TAG on $PLATFORM ==="

# 1. The published install.sh, into a temp prefix.
PREFIX="$WORK/prefix"
BIN="$PREFIX/bin"
if ! fetch "$INSTALL_SH_URL" "$WORK/install.sh"; then
    bad "download install.sh" "$INSTALL_SH_URL"
elif ! SPECTRA_BASE_URL="$BASE_URL" sh "$WORK/install.sh" --version "$TAG" --prefix "$PREFIX" >"$WORK/install.log" 2>&1; then
    cat "$WORK/install.log" >&2
    bad "install.sh --version $TAG" "exited non-zero"
else
    cat "$WORK/install.log"
    ok "install.sh --version $TAG"
    if grep -q '^Verified Ed25519 release signature and manifest digest$' "$WORK/install.log"; then
        ok "install.sh verified the Ed25519-signed manifest"
    else
        bad "install.sh verified the Ed25519-signed manifest" "it installed without verifying the signature"
    fi
fi

# 2. The archive itself: SHA256SUMS, attestation, and that install.sh put it in place.
mkdir -p "$WORK/dl" "$WORK/x"
if fetch "$BASE_URL/$TAG/SHA256SUMS" "$WORK/SHA256SUMS" && fetch "$BASE_URL/$TAG/$NAME.tar.gz" "$WORK/dl/$NAME.tar.gz"; then
    check_archive "$NAME.tar.gz"
    tar -xzf "$WORK/dl/$NAME.tar.gz" -C "$WORK/x"
    for b in spectra spectra-mcp spectra-helper; do
        if cmp -s "$WORK/x/$NAME/bin/$b" "$BIN/$b"; then
            ok "installed $b is the archive's"
        else
            bad "installed $b is the archive's" "differs or missing"
        fi
    done
else
    bad "download $NAME.tar.gz and SHA256SUMS"
fi

# 3. The CLI.
if [[ -x "$BIN/spectra" ]]; then
    # version_is <label> <want> <cmd...>: exit 0 and exactly <want> on stdout.
    version_is() {
        local label="$1" want="$2" got
        shift 2
        if ! got="$("$@" 2>"$WORK/err")"; then
            cat "$WORK/err" >&2
            bad "$label" "exited non-zero"
        elif [[ "$got" == "$want" ]]; then
            ok "$label is $want"
        else
            bad "$label" "printed '$got', expected '$want'"
        fi
    }
    version_is "spectra version" "$TAG" "$BIN/spectra" version
    version_is "spectra-mcp --version" "spectra-mcp $TAG" "$BIN/spectra-mcp" --version
    version_is "spectra-helper --version" "$TAG" "$BIN/spectra-helper" --version

    # run_json <label> <args...>: exit 0 and a JSON document on stdout.
    run_json() {
        local label="$1"
        shift
        if "$BIN/spectra" "$@" >"$WORK/out.json" 2>"$WORK/err" &&
            python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$WORK/out.json" 2>>"$WORK/err"; then
            ok "$label"
        else
            cat "$WORK/err" >&2
            bad "$label" "no JSON or non-zero exit"
        fi
    }
    run_json "spectra capabilities --json" capabilities --json
    got="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("spectra_version",""))' "$WORK/out.json" 2>/dev/null)" || got=""
    if [[ "$got" == "$TAG" ]]; then ok "capabilities spectra_version is $TAG"; else bad "capabilities spectra_version" "'$got'"; fi
    run_json "spectra memory --json" memory --json
    run_json "spectra process --json" process --json
    if "$BIN/spectra" system limits >"$WORK/out" 2>"$WORK/err" && [[ -s "$WORK/out" ]]; then
        ok "spectra system limits"
    else
        cat "$WORK/err" >&2
        bad "spectra system limits" "no output or non-zero exit"
    fi
    if [[ "$OS" == darwin ]]; then
        run_json "spectra inspect --json ${INSPECT_APP##*/}" inspect --json "$INSPECT_APP"
    fi
else
    bad "spectra is installed" "$BIN/spectra missing"
fi

# 4. spectra-mcp over stdio: initialize, notifications/initialized, tools/list.
out=""
cat >"$WORK/mcp.py" <<'PY'
import json, queue, subprocess, sys, threading, time

binary, timeout = sys.argv[1], float(sys.argv[2])
proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
lines = queue.Queue()
threading.Thread(target=lambda: [lines.put(l) for l in proc.stdout], daemon=True).start()

def send(msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()

def reply(want_id):
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            sys.exit(f"no reply to request {want_id} within {timeout:g}s")
        try:
            line = lines.get(timeout=left)
        except queue.Empty:
            continue
        msg = json.loads(line)
        if msg.get("id") == want_id:
            if "error" in msg:
                sys.exit(f"request {want_id} failed: {msg['error']}")
            return msg["result"]

try:
    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "spectra-release-verify", "version": "0"}}})
    init = reply(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = reply(2).get("tools", [])
    if not tools:
        sys.exit("tools/list returned no tools")
    info = init.get("serverInfo", {})
    print(f"{info.get('name', '?')} {info.get('version', '?')}, protocol {init.get('protocolVersion', '?')}, {len(tools)} tools")
finally:
    proc.stdin.close()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
PY
if [[ -x "$BIN/spectra-mcp" ]] && out="$(python3 -I "$WORK/mcp.py" "$BIN/spectra-mcp" "$MCP_TIMEOUT" 2>&1)"; then
    ok "spectra-mcp stdio handshake and tools/list ($out)"
else
    bad "spectra-mcp stdio handshake and tools/list" "${out:-spectra-mcp missing}"
fi

# 5. macOS: what Gatekeeper and codesign say about the binaries and Spectra.app.
if [[ "$OS" == darwin ]]; then
    DESKTOP="spectra-desktop_${TAG}_${PLATFORM}"
    targets=("$BIN/spectra" "$BIN/spectra-mcp" "$BIN/spectra-helper")
    if fetch "$BASE_URL/$TAG/$DESKTOP.tar.gz" "$WORK/dl/$DESKTOP.tar.gz"; then
        check_archive "$DESKTOP.tar.gz"
        tar -xzf "$WORK/dl/$DESKTOP.tar.gz" -C "$WORK/x"
        if [[ -d "$WORK/x/$DESKTOP/Spectra.app" ]]; then
            ok "Spectra.app extracted"
            targets+=("$WORK/x/$DESKTOP/Spectra.app")
        else
            bad "Spectra.app extracted" "not in $DESKTOP.tar.gz"
        fi
    else
        bad "download $DESKTOP.tar.gz"
    fi
    if out="$(bash "$SIGNATURE_CHECK" --notarized "${targets[@]}" 2>&1)"; then
        printf '%s\n' "$out"
        ok "Developer ID signature and notarization"
    else
        printf '%s\n' "$out" >&2
        if [[ "$REQUIRE_SIGNING" == true ]]; then
            bad "Developer ID signature and notarization" "required (REQUIRE_SIGNING=true)"
        else
            warn "Developer ID signature and notarization" "not required"
        fi
    fi
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        echo "### Release $TAG on $PLATFORM"
        echo
        echo "| Check | Result |"
        echo "| --- | --- |"
        printf '%s\n' "${summary[@]}"
    } >>"$GITHUB_STEP_SUMMARY"
fi

if [[ "$failures" -gt 0 ]]; then
    echo "$failures check(s) failed for $TAG on $PLATFORM" >&2
    exit 1
fi
echo "All checks passed for $TAG on $PLATFORM"
