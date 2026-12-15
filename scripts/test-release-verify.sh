#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/release-verify.sh against fake releases served over file://:
# fake binaries, a manifest signed with a throwaway Ed25519 key, and stubs for
# uname, gh and the signing checker. No network. Needs openssl with Ed25519
# (OpenSSL 1.1.1+ or 3.x) for the signed manifest; skips without it.

export LC_ALL=C
HERE="$(cd "$(dirname "$0")" && pwd)"
TAG=v1.2.3
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if ! openssl genpkey -algorithm ed25519 -out "$WORK/release.key" 2>/dev/null; then
    echo "SKIP: openssl cannot make an Ed25519 key"
    exit 0
fi

check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then
        echo "PASS: $name"
    else
        echo "FAIL: $name: want '$want', got '$got'"
        sed 's/^/    /' "$WORK/out"
        fail=1
    fi
}

STUBS="$WORK/stubs"
mkdir -p "$STUBS"
cat >"$STUBS/uname" <<'EOF'
#!/bin/sh
case "$1" in
    -s) echo "$FAKE_UNAME_S" ;;
    -m) echo "$FAKE_UNAME_M" ;;
    *) echo "$FAKE_UNAME_S" ;;
esac
EOF
cat >"$STUBS/gh" <<'EOF'
#!/bin/sh
[ "$1 $2" = "attestation verify" ] || exit 2
echo "$*" >>"${FAKE_GH_LOG:-/dev/null}"
[ -z "${FAKE_ATTEST_FAIL:-}" ] || { echo "no attestations found" >&2; exit 1; }
[ "$HOME" = "$FAKE_REAL_HOME" ] || { echo "gh ran with HOME=$HOME, not the real one" >&2; exit 1; }
echo "Verification succeeded"
EOF
cat >"$WORK/signature-check.sh" <<'EOF'
[ "$1" = --notarized ] || exit 2
[ -z "${FAKE_UNSIGNED:-}" ] || { echo "FAIL: no Developer ID Application authority" >&2; exit 1; }
echo "ok   signed"
EOF
chmod +x "$STUBS"/*

# make_release <dir> <os_arch>...: CLI archives (and darwin desktop ones), the
# checksums and a manifest signed with the throwaway key.
make_release() {
    local dir="$1" platform name
    shift
    mkdir -p "$dir/$TAG" "$WORK/build"
    for platform in "$@"; do
        name="spectra_${TAG}_${platform}"
        mkdir -p "$WORK/build/$name/bin"
        cat >"$WORK/build/$name/bin/spectra" <<EOF
#!/bin/sh
v="\${FAKE_VERSION:-$TAG}"
case "\$1" in
    version) echo "\$v"; [ -z "\${FAKE_VERSION_EXIT:-}" ] || exit 1 ;;
    capabilities) echo "{\"spectra_version\":\"\$v\"}" ;;
    memory|process|inspect) echo '{}' ;;
    system) echo "open files 1024" ;;
    *) exit 2 ;;
esac
EOF
        cat >"$WORK/build/$name/bin/spectra-mcp" <<EOF
#!/usr/bin/env bash
[ "\${1:-}" = --version ] && { echo "spectra-mcp $TAG"; exit 0; }
while IFS= read -r line; do
    id="\$(sed -n 's/.*"id": *\([0-9]*\).*/\1/p' <<<"\$line")"
    case "\$line" in
        *'"initialize"'*) echo "{\"jsonrpc\":\"2.0\",\"id\":\$id,\"result\":{\"protocolVersion\":\"2025-06-18\",\"serverInfo\":{\"name\":\"spectra-mcp\",\"version\":\"$TAG\"}}}" ;;
        *'"tools/list"'*)
            if [ -n "\${FAKE_NO_TOOLS:-}" ]; then tools='[]'; else tools='[{"name":"a"},{"name":"b"}]'; fi
            echo "{\"jsonrpc\":\"2.0\",\"id\":\$id,\"result\":{\"tools\":\$tools}}" ;;
    esac
done
EOF
        printf '#!/bin/sh\necho "%s"\n' "$TAG" >"$WORK/build/$name/bin/spectra-helper"
        chmod +x "$WORK/build/$name/bin/"*
        tar -czf "$dir/$TAG/$name.tar.gz" -C "$WORK/build" "$name"
        if [[ "$platform" == darwin_* ]]; then
            name="spectra-desktop_${TAG}_${platform}"
            mkdir -p "$WORK/build/$name/Spectra.app/Contents"
            tar -czf "$dir/$TAG/$name.tar.gz" -C "$WORK/build" "$name"
        fi
    done
    (cd "$dir/$TAG" && sha256sum ./*.tar.gz | sed 's| \./| |' >SHA256SUMS && cp SHA256SUMS checksums.txt)
    {
        printf '{"schema":"release/v1","version":"%s","artifacts":[' "$TAG"
        awk '{ printf "%s{\"path\":\"%s\",\"sha256\":\"%s\"}", (NR > 1 ? "," : ""), $2, $1 }' "$dir/$TAG/SHA256SUMS"
        printf ']}'
    } >"$dir/$TAG/spectra-release.json"
    { printf 'spectra-release-manifest-v1\n'; cat "$dir/$TAG/spectra-release.json"; } >"$WORK/msg"
    openssl pkeyutl -sign -rawin -inkey "$WORK/release.key" -in "$WORK/msg" -out "$WORK/sig"
    printf '{"signature":"%s"}' "$(base64 <"$WORK/sig" | tr -d '\n')" >"$dir/$TAG/spectra-release.json.sig"
}

openssl pkey -in "$WORK/release.key" -pubout -outform DER 2>/dev/null | tail -c 32 >"$WORK/pub.raw"
printf 'ed25519:%s\n' "$(base64 <"$WORK/pub.raw" | tr -d '\n')" >"$WORK/release.pub"

R="$WORK/release"
make_release "$R" linux_amd64 darwin_arm64

# verify [ENV=VALUE...]: runs release-verify.sh against $R with the stubs;
# prints pass or fail.
verify() {
    if env PATH="$STUBS:$PATH" FAKE_UNAME_S=Linux FAKE_UNAME_M=x86_64 \
        SPECTRA_BASE_URL="file://$R" SPECTRA_INSTALL_SH_URL="file://$HERE/install.sh" \
        SPECTRA_RELEASE_PUBKEY_URL="file://$WORK/release.pub" SIGNATURE_CHECK="$WORK/signature-check.sh" \
        GITHUB_STEP_SUMMARY="$WORK/summary.md" MCP_TIMEOUT=10 HOME="$WORK/realhome" FAKE_REAL_HOME="$WORK/realhome" \
        "$@" bash "$HERE/release-verify.sh" "$TAG" >"$WORK/out" 2>&1; then
        echo pass
    else
        echo fail
    fi
}

check "a good Linux release passes" pass "$(verify)"
check "the manifest signature was verified" 1 "$(grep -c '^ok   install.sh verified the Ed25519-signed manifest$' "$WORK/out")"
check "the MCP handshake counted the tools" 1 "$(grep -c '^ok   spectra-mcp stdio handshake and tools/list (spectra-mcp v1.2.3, protocol 2025-06-18, 2 tools)$' "$WORK/out")"
check "Linux runs no inspect and no signing check" 0 "$(grep -c 'inspect\|Developer ID' "$WORK/out" || true)"
check "the step summary has a table" 1 "$(grep -c "^### Release $TAG on linux_amd64$" "$WORK/summary.md")"

check "a wrong version fails" fail "$(verify FAKE_VERSION=v9.9.9)"
check "it names the version check" 1 "$(grep -c "^FAIL spectra version: printed 'v9.9.9', expected '$TAG'$" "$WORK/out")"
check "a right version with a non-zero exit fails" fail "$(verify FAKE_VERSION_EXIT=1)"
check "it names the exit" 1 "$(grep -c '^FAIL spectra version: exited non-zero$' "$WORK/out")"
check "spectra-mcp --version is checked whole" 1 "$(grep -c "^ok   spectra-mcp --version is spectra-mcp $TAG$" "$WORK/out")"
rm -f "$WORK/gh.log"
check "a tag after v0.3.2 attests against tinkworks/spectra" pass "$(verify FAKE_GH_LOG="$WORK/gh.log")"
check "it passes --repo tinkworks/spectra" 1 "$(grep -c -- '--repo tinkworks/spectra$' "$WORK/gh.log" | awk '$1 > 0 { print 1 }')"
check "a missing attestation fails" fail "$(verify FAKE_ATTEST_FAIL=1)"
check "an MCP server with no tools fails" fail "$(verify FAKE_NO_TOOLS=1)"
check "the darwin happy path passes unsigned when signing is not required" pass "$(verify FAKE_UNAME_S=Darwin FAKE_UNAME_M=arm64 FAKE_UNSIGNED=1)"
check "it warns about the signature" 1 "$(grep -c '^warn Developer ID signature and notarization: not required$' "$WORK/out")"
check "it inspects a system app on macOS" 1 "$(grep -c '^ok   spectra inspect --json Calculator.app$' "$WORK/out")"
check "it checks the desktop archive" 2 "$(grep -c '^ok   spectra-desktop_v1.2.3_darwin_arm64.tar.gz' "$WORK/out")"
check "darwin unsigned fails when signing is required" fail "$(verify FAKE_UNAME_S=Darwin FAKE_UNAME_M=arm64 FAKE_UNSIGNED=1 REQUIRE_SIGNING=true)"
check "darwin signed passes when signing is required" pass "$(verify FAKE_UNAME_S=Darwin FAKE_UNAME_M=arm64 REQUIRE_SIGNING=true)"

# A release whose SHA256SUMS does not match the archive fails, even though
# install.sh (which reads checksums.txt) succeeds.
cp "$R/$TAG/SHA256SUMS" "$WORK/sums.orig"
sed -i.bak 's/^[0-9a-f]\{8\}/00000000/' "$R/$TAG/SHA256SUMS"
check "an archive that does not match SHA256SUMS fails" fail "$(verify)"
check "it names SHA256SUMS" 1 "$(grep -c '^FAIL spectra_v1.2.3_linux_amd64.tar.gz in SHA256SUMS' "$WORK/out")"
cp "$WORK/sums.orig" "$R/$TAG/SHA256SUMS"

# A signed release that installs without the signature check fails.
mv "$R/$TAG/spectra-release.json.sig" "$WORK/sig.json"
check "a release installed without signature verification fails" fail "$(verify)"
mv "$WORK/sig.json" "$R/$TAG/spectra-release.json.sig"
check "the restored release passes again" pass "$(verify)"

check "a malformed tag is a usage error" 2 "$(bash "$HERE/release-verify.sh" 1.2.3 >/dev/null 2>&1; echo $?)"

if [[ "$fail" -ne 0 ]]; then
    echo "release-verify tests failed" >&2
    exit 1
fi
echo "release-verify tests passed"
