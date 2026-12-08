#!/usr/bin/env bash
set -euo pipefail

# Tests the control flow of scripts/sign-darwin-archives.sh,
# scripts/notarize-archives.sh and scripts/verify-darwin-signature.sh with
# fake codesign, xcrun (notarytool and stapler), plutil, ditto and spctl on PATH. Runs on Linux and
# macOS; no Apple credentials or network. Real signing is exercised only by
# the release workflow's codesign job.

# Glob and sort order must not depend on the runner's locale.
export LC_ALL=C
HERE="$(cd "$(dirname "$0")" && pwd)"
BASH_BIN="${BASH_BIN:-bash}"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SHIMS="$WORK/shims"
mkdir -p "$SHIMS"
export FAKE_LOG="$WORK/calls.log"

# codesign marks a "binary" by appending a line, so the mark survives tar. A
# .app bundle is marked in its executable and in its own seal file; checks read
# the seal, so a signed executable in an unsigned bundle reads as unsigned.
cat > "$SHIMS/codesign" <<'EOF'
#!/usr/bin/env bash
mark_file() {
    if [[ -d "$1" ]]; then echo "$1/Contents/_CodeSignature/seal"; else echo "$1"; fi
}
case "$1" in
--force)
    id=""
    while [[ "$1" == --* ]]; do
        case "$1" in
        --sign) id="$2"; shift ;;
        --keychain) echo "codesign keychain $2" >> "$FAKE_LOG"; shift ;;
        --options) shift ;;
        esac
        shift
    done
    for f in "$@"; do
        runtime="${FAKE_RUNTIME:-1}"
        # FAKE_BUNDLE_RUNTIME overrides FAKE_RUNTIME for .app bundles only.
        if [[ -d "$f" && -n "${FAKE_BUNDLE_RUNTIME:-}" ]]; then runtime="$FAKE_BUNDLE_RUNTIME"; fi
        if [[ -d "$f" ]]; then
            echo "FAKESIG id=$id runtime=$runtime" >> "$f/Contents/MacOS/spectra-desktop"
            mkdir -p "$f/Contents/_CodeSignature"
        fi
        echo "FAKESIG id=$id runtime=$runtime" >> "$(mark_file "$f")"
    done
    ;;
-dv)
    f="$(mark_file "${*: -1}")"
    sig="$(grep '^FAKESIG' "$f" | tail -n 1)"
    if [[ -z "$sig" ]]; then
        echo "$f: code object is not signed at all" >&2
        exit 1
    fi
    {
        echo "Executable=$f"
        if [[ "$sig" == *runtime=1* ]]; then
            echo "CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+7 location=embedded"
        else
            echo "CodeDirectory v=20400 size=1 flags=0x0(none) hashes=1+7 location=embedded"
        fi
        echo "Authority=Developer ID Application: Example (TEAM123456)"
        echo "Authority=Developer ID Certification Authority"
        echo "Timestamp=Nov 25, 2026 at 12:00:00"
    } >&2
    ;;
--verify)
    grep -q '^FAKESIG' "$(mark_file "${*: -1}")"
    ;;
esac
EOF

cat > "$SHIMS/xcrun" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == stapler ]]; then
    echo "stapler $2 $3" >> "$FAKE_LOG"
    case "$2" in
    staple)
        [[ "${FAKE_STAPLE_FAIL:-}" != 1 ]] || { echo "Error 65: no ticket for $3" >&2; exit 65; }
        echo ticket > "$3/Contents/CodeResources.ticket"
        ;;
    validate)
        [[ -f "$3/Contents/CodeResources.ticket" ]] || exit 1
        ;;
    esac
    exit 0
fi
[[ "$1" == notarytool ]] || exit 1
shift
echo "notarytool $*" >> "$FAKE_LOG"
case "$1" in
submit)
    if [[ "${FAKE_SUBMIT_STATUS:-Accepted}" == none ]]; then
        echo "Error: network down" >&2
        exit 1
    fi
    printf '{"id":"sub-1","message":"done","status":"%s"}\n' "${FAKE_SUBMIT_STATUS:-Accepted}"
    ;;
info)
    printf '{"id":"sub-1","status":"%s"}\n' "${FAKE_INFO_STATUS:-In Progress}"
    ;;
log)
    echo '{"issues":[{"message":"The binary is not signed."}]}'
    ;;
esac
EOF

cat > "$SHIMS/plutil" <<'EOF'
#!/usr/bin/env bash
# plutil -extract <key> raw -o - <file>, for flat JSON objects only.
sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" "${*: -1}" | grep .
EOF

cat > "$SHIMS/ditto" <<'EOF'
#!/usr/bin/env bash
# ditto -c -k --keepParent <src> <zip>
src="$4"
tar -C "$(dirname "$src")" -cf "$5" "$(basename "$src")"
tar -tf "$5" >> "$FAKE_LOG"
EOF

cat > "$SHIMS/spctl" <<'EOF'
#!/usr/bin/env bash
echo "spctl $*" >> "$FAKE_LOG"
echo "${*: -1}: accepted"
echo "source=${FAKE_SPCTL_SOURCE:-Notarized Developer ID}"
EOF

cat > "$SHIMS/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

if ! command -v shasum >/dev/null 2>&1; then
    cat > "$SHIMS/shasum" <<'EOF'
#!/usr/bin/env bash
shift 2
exec sha256sum "$@"
EOF
fi
chmod +x "$SHIMS"/*
export PATH="$SHIMS:$PATH"

TAG=v1.2.3

# make_dist <dir> writes four release archives with stand-in binaries, and the
# two darwin desktop archives with a stand-in Spectra.app unless NO_DESKTOP=1.
make_dist() {
    local dir="$1" goos arch name cmd
    rm -rf "$dir"
    mkdir -p "$dir/stage"
    for goos in darwin linux; do
        for arch in arm64 amd64; do
            name="spectra_${TAG}_${goos}_${arch}"
            mkdir -p "$dir/stage/$name/bin" "$dir/stage/$name/docs"
            for cmd in spectra spectra-mcp spectra-helper; do
                echo "binary $cmd $goos $arch" > "$dir/stage/$name/bin/$cmd"
            done
            echo readme > "$dir/stage/$name/README.md"
            tar -C "$dir/stage" -czf "$dir/$name.tar.gz" "$name"
        done
    done
    if [[ "${NO_DESKTOP:-}" != 1 ]]; then
        for arch in arm64 amd64; do
            name="spectra-desktop_${TAG}_darwin_${arch}"
            mkdir -p "$dir/stage/$name/Spectra.app/Contents/MacOS" "$dir/stage/$name/Spectra.app/Contents/Resources"
            echo "desktop $arch" > "$dir/stage/$name/Spectra.app/Contents/MacOS/spectra-desktop"
            echo plist > "$dir/stage/$name/Spectra.app/Contents/Info.plist"
            echo readme > "$dir/stage/$name/README.md"
            tar -C "$dir/stage" -czf "$dir/$name.tar.gz" "$name"
        done
    fi
    rm -rf "$dir/stage"
    "$BASH_BIN" "$HERE/release-checksums.sh" "$dir" "$TAG"
}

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

sum_of() {
    awk -v n="$2" '$2 == n { print $1 }' "$1/checksums.txt"
}

# --- sign-darwin-archives.sh ---------------------------------------------

D="$WORK/dist"
make_dist "$D"
linux_before="$(sum_of "$D" "spectra_${TAG}_linux_amd64.tar.gz")"
darwin_before="$(sum_of "$D" "spectra_${TAG}_darwin_arm64.tar.gz")"
: > "$FAKE_LOG"
check "sign succeeds" pass "$(passes env CODESIGN_ID=ABC123 CODESIGN_KEYCHAIN=/tmp/kc "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D")"
check "sign uses the keychain for each archive" 4 "$(grep -c 'codesign keychain /tmp/kc' "$FAKE_LOG")"

X="$WORK/x"
mkdir -p "$X"
tar -xzf "$D/spectra_${TAG}_darwin_amd64.tar.gz" -C "$X"
check "darwin binaries signed" 3 "$(grep -l 'FAKESIG id=ABC123' "$X/spectra_${TAG}_darwin_amd64/bin/"* | wc -l | tr -d ' ')"
check "layout kept" "README.md bin docs" "$(cd "$X/spectra_${TAG}_darwin_amd64" && echo *)"
mkdir -p "$X/desktop"
tar -xzf "$D/spectra-desktop_${TAG}_darwin_arm64.tar.gz" -C "$X/desktop"
check "desktop bundle signed" 1 "$(grep -c 'FAKESIG id=ABC123 runtime=1' "$X/desktop/spectra-desktop_${TAG}_darwin_arm64/Spectra.app/Contents/MacOS/spectra-desktop")"
check "desktop amd64 bundle signed" 1 "$(tar -xzOf "$D/spectra-desktop_${TAG}_darwin_amd64.tar.gz" "spectra-desktop_${TAG}_darwin_amd64/Spectra.app/Contents/MacOS/spectra-desktop" | grep -c 'FAKESIG id=ABC123')"
check "desktop layout kept" "README.md Spectra.app" "$(cd "$X/desktop/spectra-desktop_${TAG}_darwin_arm64" && echo *)"
check "no AppleDouble entries" 0 "$(tar -tzf "$D/spectra_${TAG}_darwin_amd64.tar.gz" | grep -c '/\._' || true)"
check "linux archive untouched" "$linux_before" "$(sum_of "$D" "spectra_${TAG}_linux_amd64.tar.gz")"
if [[ "$darwin_before" != "$(sum_of "$D" "spectra_${TAG}_darwin_arm64.tar.gz")" ]]; then
    check "darwin checksum rewritten" changed changed
else
    check "darwin checksum rewritten" changed same
fi
check "checksums match archives" pass "$(passes sh -c "cd '$D' && shasum -a 256 -c checksums.txt")"
check "SHA256SUMS matches archives" pass "$(passes sh -c "cd '$D' && shasum -a 256 -c SHA256SUMS")"
check "SHA256SUMS equals checksums.txt" pass "$(passes cmp "$D/SHA256SUMS" "$D/checksums.txt")"

make_dist "$D"
before="$(cat "$D/checksums.txt" "$D/SHA256SUMS")"
check "sign fails without hardened runtime" fail "$(passes env FAKE_RUNTIME=0 CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D")"
cp "$WORK/out" "$WORK/sign.out"
check "runtime failure is named" pass "$(passes grep -q 'hardened runtime not enabled' "$WORK/sign.out")"
check "failed sign leaves archives alone" "$before" "$(cat "$D/checksums.txt" "$D/SHA256SUMS")"
make_dist "$D"
# FAKE_BUNDLE_RUNTIME=0 turns the hardened runtime off for the bundle signing
# call alone, so the failure has to come from Spectra.app, not a CLI binary.
check "sign fails on a desktop bundle without hardened runtime" fail "$(passes env FAKE_BUNDLE_RUNTIME=0 CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D")"
cp "$WORK/out" "$WORK/sign.out"
check "bundle runtime failure names the bundle" pass "$(passes grep -q 'FAIL .*Spectra\.app: hardened runtime not enabled' "$WORK/sign.out")"
check "sign needs CODESIGN_ID" fail "$(passes env CODESIGN_ID= "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D")"

# A release without the desktop app signs the CLI archives alone; one desktop
# archive without its twin is an error, not a silent skip.
NO_DESKTOP=1 make_dist "$D"
check "sign without desktop archives succeeds" pass "$(passes env CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D")"
make_dist "$D"
rm "$D/spectra-desktop_${TAG}_darwin_amd64.tar.gz"
before="$(cat "$D/checksums.txt")"
check "sign fails with one desktop archive missing" fail "$(passes env CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D")"
cp "$WORK/out" "$WORK/sign.out"
check "missing desktop archive is named" pass "$(passes grep -q "spectra-desktop_${TAG}_darwin_amd64.tar.gz not found" "$WORK/sign.out")"
check "desktop sign failure leaves checksums alone" "$before" "$(cat "$D/checksums.txt")"

# --- notarize-archives.sh ------------------------------------------------

make_dist "$D"
env CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D" >/dev/null 2>&1
darwin=("$D"/spectra_"$TAG"_darwin_*.tar.gz "$D"/spectra-desktop_"$TAG"_darwin_*.tar.gz)
notarize() {
    passes env NOTARY_KEY_PATH=/tmp/key.p8 NOTARY_KEY_ID=KEYID "$@" "$BASH_BIN" "$HERE/notarize-archives.sh" "${darwin[@]}"
}

: > "$FAKE_LOG"
check "accepted notarization passes" pass "$(notarize NOTARY_ISSUER=ISSUER)"
check "one submission for all four archives" 1 "$(grep -c '^notarytool submit' "$FAKE_LOG")"
check "zip holds six binaries" 6 "$(grep -c '/bin/spectra' "$FAKE_LOG")"
check "zip holds both desktop bundles" 2 "$(grep -c 'Spectra.app/Contents/MacOS/spectra-desktop' "$FAKE_LOG")"
check "api key auth with issuer" 1 "$(grep -c -- '--key /tmp/key.p8 --key-id KEYID --issuer ISSUER --wait' "$FAKE_LOG")"

: > "$FAKE_LOG"
notarize >/dev/null
check "individual key omits issuer" 0 "$(grep -c -- '--issuer' "$FAKE_LOG" || true)"

: > "$FAKE_LOG"
check "invalid verdict fails" fail "$(notarize FAKE_SUBMIT_STATUS=Invalid FAKE_INFO_STATUS=Invalid)"
check "invalid verdict fetches the log" 1 "$(grep -c '^notarytool log sub-1' "$FAKE_LOG")"

check "timed-out wait then accepted passes" pass "$(notarize "FAKE_SUBMIT_STATUS=In Progress" FAKE_INFO_STATUS=Accepted)"
check "still in progress fails" fail "$(notarize "FAKE_SUBMIT_STATUS=In Progress")"

: > "$FAKE_LOG"
check "upload failure fails" fail "$(notarize FAKE_SUBMIT_STATUS=none)"
check "upload is retried" 3 "$(grep -c '^notarytool submit' "$FAKE_LOG")"

# With no archive arguments, every darwin archive in DIST_DIR is submitted.
: > "$FAKE_LOG"
check "default archives pass" pass "$(passes env DIST_DIR="$D" NOTARY_PROFILE=spectra-notary "$BASH_BIN" "$HERE/notarize-archives.sh")"
check "default zip holds the desktop bundles" 2 "$(grep -c 'Spectra.app/Contents/MacOS/spectra-desktop' "$FAKE_LOG")"
check "default zip holds the CLI binaries" 6 "$(grep -c '/bin/spectra' "$FAKE_LOG")"

check "keychain profile auth" pass "$(passes env NOTARY_PROFILE=spectra-notary "$BASH_BIN" "$HERE/notarize-archives.sh" "${darwin[@]}")"
check "no credentials is a usage error" fail "$(passes env -u NOTARY_PROFILE "$BASH_BIN" "$HERE/notarize-archives.sh" "${darwin[@]}")"

make_dist "$D"
: > "$FAKE_LOG"
check "unsigned binaries are not uploaded" fail "$(notarize)"
check "nothing submitted for unsigned" 0 "$(grep -c '^notarytool submit' "$FAKE_LOG" || true)"

# --- stapling ------------------------------------------------------------

make_dist "$D"
env CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D" >/dev/null 2>&1
: > "$FAKE_LOG"
check "stapled notarization passes" pass "$(notarize)"
log_line() { grep -n "$1" "$FAKE_LOG" | head -n 1 | cut -d: -f1; }
submit_at="$(log_line '^notarytool submit')"
staple_at="$(log_line '^stapler staple')"
validate_at="$(log_line '^stapler validate')"
if [[ -n "$submit_at" && -n "$staple_at" && -n "$validate_at" && "$submit_at" -lt "$staple_at" && "$staple_at" -lt "$validate_at" ]]; then
    check "staple runs after notarization, then validate" ok ok
else
    check "staple runs after notarization, then validate" ok "submit=$submit_at staple=$staple_at validate=$validate_at"
fi
check "both desktop apps stapled" 2 "$(grep -c '^stapler staple .*/Spectra.app$' "$FAKE_LOG")"
check "both desktop apps validated" 2 "$(grep -c '^stapler validate .*/Spectra.app$' "$FAKE_LOG")"
check "CLI binaries are never stapled" 0 "$(grep '^stapler' "$FAKE_LOG" | grep -c '/bin/' || true)"
check "only apps are stapled" 4 "$(grep -c '^stapler' "$FAKE_LOG")"
for arch in arm64 amd64; do
    # The ticket is in the packaged archive, so staple ran before packaging.
    check "$arch archive carries the stapled app" 1 "$(tar -tzf "$D/spectra-desktop_${TAG}_darwin_${arch}.tar.gz" | grep -c 'Spectra.app/Contents/CodeResources.ticket')"
    check "$arch CLI archive has no ticket" 0 "$(tar -tzf "$D/spectra_${TAG}_darwin_${arch}.tar.gz" | grep -c 'ticket' || true)"
done
check "stapled archives keep their layout" "README.md Spectra.app" "$(mkdir -p "$X/stapled" && tar -xzf "$D/spectra-desktop_${TAG}_darwin_arm64.tar.gz" -C "$X/stapled" && cd "$X/stapled/spectra-desktop_${TAG}_darwin_arm64" && echo *)"
check "no AppleDouble entries after stapling" 0 "$(tar -tzf "$D/spectra-desktop_${TAG}_darwin_arm64.tar.gz" | grep -c '/\._' || true)"
check "checksums rewritten after stapling" pass "$(passes sh -c "cd '$D' && shasum -a 256 -c checksums.txt")"
check "SHA256SUMS rewritten after stapling" pass "$(passes cmp "$D/SHA256SUMS" "$D/checksums.txt")"

make_dist "$D"
env CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D" >/dev/null 2>&1
before="$(cat "$D/checksums.txt"; cat "$D"/spectra-desktop_*.tar.gz | shasum)"
: > "$FAKE_LOG"
check "stapler failure fails the run" fail "$(notarize FAKE_STAPLE_FAIL=1)"
cp "$WORK/out" "$WORK/staple.out"
check "stapler failure is named" pass "$(passes grep -q 'could not staple the notarization ticket to spectra-desktop_.*/Spectra.app' "$WORK/staple.out")"
check "failed staple leaves archives alone" "$before" "$(cat "$D/checksums.txt"; cat "$D"/spectra-desktop_*.tar.gz | shasum)"
check "stapler failure is retried" 3 "$(grep -c '^stapler staple' "$FAKE_LOG")"

# CLI archives alone have nothing to staple.
make_dist "$D"
env CODESIGN_ID=ABC123 "$BASH_BIN" "$HERE/sign-darwin-archives.sh" "$TAG" "$D" >/dev/null 2>&1
: > "$FAKE_LOG"
check "CLI-only notarization passes" pass "$(passes env NOTARY_KEY_PATH=/tmp/key.p8 NOTARY_KEY_ID=KEYID "$BASH_BIN" "$HERE/notarize-archives.sh" "$D"/spectra_"$TAG"_darwin_*.tar.gz)"
check "CLI-only run staples nothing" 0 "$(grep -c '^stapler' "$FAKE_LOG" || true)"

# --- release-darwin-targets.sh ------------------------------------------

check "CLI archives list their three binaries" "/s/bin/spectra /s/bin/spectra-mcp /s/bin/spectra-helper" \
    "$("$BASH_BIN" "$HERE/release-darwin-targets.sh" "spectra_${TAG}_darwin_arm64" /s | tr '\n' ' ' | sed 's/ $//')"
check "desktop archives list the app bundle" "/s/Spectra.app" \
    "$("$BASH_BIN" "$HERE/release-darwin-targets.sh" "spectra-desktop_${TAG}_darwin_arm64" /s)"
check "other archive names fail" fail "$(passes "$BASH_BIN" "$HERE/release-darwin-targets.sh" "other_${TAG}_darwin_arm64" /s)"

# --- verify-darwin-signature.sh ------------------------------------------

B="$WORK/bin"
mkdir -p "$B"
echo plain > "$B/unsigned"
echo signed > "$B/signed"
codesign --force --timestamp --options runtime --sign ABC123 "$B/signed"
check "verify signed" pass "$(passes "$BASH_BIN" "$HERE/verify-darwin-signature.sh" "$B/signed")"
check "verify unsigned" fail "$(passes "$BASH_BIN" "$HERE/verify-darwin-signature.sh" "$B/signed" "$B/unsigned")"
check "verify notarized" pass "$(passes "$BASH_BIN" "$HERE/verify-darwin-signature.sh" --notarized "$B/signed")"
mkdir -p "$B/Spectra.app/Contents/MacOS"
echo desktop > "$B/Spectra.app/Contents/MacOS/spectra-desktop"
codesign --force --timestamp --options runtime --sign ABC123 "$B/Spectra.app"
: > "$FAKE_LOG"
check "verify signed bundle" pass "$(passes "$BASH_BIN" "$HERE/verify-darwin-signature.sh" "$B/Spectra.app")"
check "verify notarized bundle" pass "$(passes "$BASH_BIN" "$HERE/verify-darwin-signature.sh" --notarized "$B/Spectra.app")"
check "bundle is assessed as an app to run" 1 "$(grep -c -- '--type execute' "$FAKE_LOG")"
: > "$FAKE_LOG"
"$BASH_BIN" "$HERE/verify-darwin-signature.sh" --notarized "$B/signed" >/dev/null
check "binary is assessed as an install" 1 "$(grep -c -- '--type install' "$FAKE_LOG")"
# A signed binary inside an unsigned bundle: only the bundle is at fault.
mkdir -p "$B/Unsigned.app/Contents/MacOS"
echo desktop > "$B/Unsigned.app/Contents/MacOS/spectra-desktop"
codesign --force --timestamp --options runtime --sign ABC123 "$B/Unsigned.app/Contents/MacOS/spectra-desktop"
check "verify unsigned bundle" fail "$(passes "$BASH_BIN" "$HERE/verify-darwin-signature.sh" "$B/Spectra.app" "$B/Unsigned.app")"
cp "$WORK/out" "$WORK/verify.out"
check "unsigned bundle is named" pass "$(passes grep -q "FAIL $B/Unsigned.app: not signed" "$WORK/verify.out")"
check "verify not notarized" fail "$(passes env "FAKE_SPCTL_SOURCE=Unnotarized Developer ID" "$BASH_BIN" "$HERE/verify-darwin-signature.sh" --notarized "$B/signed")"

exit "$fail"
