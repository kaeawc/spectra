#!/usr/bin/env bash
# Tests scripts/mobile-prerelease.sh: the prerelease tag it picks, and the SHA256SUMS and notes it
# writes. No network and no build; runs on Linux and macOS.
set -euo pipefail

export LC_ALL=C
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/mobile-prerelease.sh"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

check() {
  local name=$1 want=$2 got=$3
  if [[ $got == "$want" ]]; then
    echo "PASS: $name"
  else
    echo "FAIL: $name: want '$want', got '$got'"
    fail=1
  fi
}

# tag EXISTING VERSION [N]: the tag picked given newline-separated existing tags, or "fail".
tag() {
  local existing=$1
  shift
  printf '%s' "$existing" | bash "$SCRIPT" tag "$@" 2>/dev/null || echo fail
}

check "first prerelease is dev.1" mobile-core-v0.3.0-dev.1 "$(tag '' 0.3.0)"
check "next after the highest" mobile-core-v0.3.0-dev.6 \
  "$(tag $'mobile-core-v0.3.0-dev.1\nmobile-core-v0.3.0-dev.5\nmobile-core-v0.3.0-dev.2' 0.3.0)"
check "numeric, not lexical, order" mobile-core-v0.3.0-dev.11 \
  "$(tag $'mobile-core-v0.3.0-dev.9\nmobile-core-v0.3.0-dev.10' 0.3.0)"
check "other versions and stable tags are ignored" mobile-core-v0.3.0-dev.1 \
  "$(tag $'mobile-core-v0.3.1-dev.9\nmobile-core-v0.3.0\nmobile-core-v0.3.0-dev.x\nmobile-core-v0.3.0-dev.3a\nmobile-core-v10.3.0-dev.4\nv0.3.0' 0.3.0)"
check "dots in the version are literal" mobile-core-v0.3.0-dev.1 "$(tag 'mobile-core-v0a3b0-dev.7' 0.3.0)"
check "an explicit unused N" mobile-core-v0.3.0-dev.3 "$(tag $'mobile-core-v0.3.0-dev.1\nmobile-core-v0.3.0-dev.5' 0.3.0 3)"
check "an explicit N that exists fails" fail "$(tag $'mobile-core-v0.3.0-dev.1\nmobile-core-v0.3.0-dev.5' 0.3.0 5)"
# shellcheck disable=SC2016 # a literal command substitution, which must not run
for bad in 0 01 -1 abc 1.5 '1 2' '$(id)'; do
  check "N '$bad' is refused" fail "$(tag '' 0.3.0 "$bad")"
done
for bad in 0.3 v0.3.0 0.3.0-dev.1 '0.3.0;id' ''; do
  check "version '$bad' is refused" fail "$(tag '' "$bad")"
done

# finish: a fake asset directory.
D="$WORK/dist"
mkdir -p "$D"
for name in SpectraMobileCore SpectraMobileFlow; do
  echo "zip $name" >"$D/$name.xcframework.zip"
  echo "swift $name" >"$D/$name.swift"
done
printf '%064d\n' 1 >"$D/SpectraMobileCore.xcframework.zip.checksum"
printf '%064d\n' 2 >"$D/SpectraMobileFlow.xcframework.zip.checksum"
echo aar >"$D/SpectraMobileCore.aar"
echo kt >"$D/spectra_mobile_core.kt"
SHA=0123456789abcdef0123456789abcdef01234567
TAG=mobile-core-v0.3.0-dev.2

passes() { if "$@" >"$WORK/out" 2>&1; then echo pass; else echo fail; fi; }

check "finish succeeds" pass "$(passes bash "$SCRIPT" finish "$D" "$TAG" "$SHA" owner/repo "$WORK/notes.md")"
check "SHA256SUMS lists every asset, sorted" \
  "SpectraMobileCore.aar SpectraMobileCore.swift SpectraMobileCore.xcframework.zip SpectraMobileCore.xcframework.zip.checksum SpectraMobileFlow.swift SpectraMobileFlow.xcframework.zip SpectraMobileFlow.xcframework.zip.checksum spectra_mobile_core.kt" \
  "$(awk '{ printf "%s%s", sep, $2; sep = " " }' "$D/SHA256SUMS")"
if command -v sha256sum >/dev/null; then verify=(sha256sum -c SHA256SUMS); else verify=(shasum -a 256 -c SHA256SUMS); fi
check "SHA256SUMS verifies" pass "$(cd "$D" && passes "${verify[@]}")"
check "notes carry the core checksum" 1 "$(grep -c "checksum: \"$(printf '%064d' 1)\"" "$WORK/notes.md")"
check "notes carry the flow checksum" 1 "$(grep -c "checksum: \"$(printf '%064d' 2)\"" "$WORK/notes.md")"
check "notes carry the download URL" 1 \
  "$(grep -c "url: \"https://github.com/owner/repo/releases/download/$TAG/SpectraMobileCore.xcframework.zip\"" "$WORK/notes.md")"
check "notes name the commit" 1 "$(grep -c "built from $SHA" "$WORK/notes.md")"

check "a stable tag is refused" fail "$(passes bash "$SCRIPT" finish "$D" mobile-core-v0.3.0 "$SHA" owner/repo "$WORK/n")"
check "a short SHA is refused" fail "$(passes bash "$SCRIPT" finish "$D" "$TAG" 0123456 owner/repo "$WORK/n")"
echo extra >"$D/stray.txt"
check "an unexpected file fails" fail "$(passes bash "$SCRIPT" finish "$D" "$TAG" "$SHA" owner/repo "$WORK/n")"
rm "$D/stray.txt" "$D/SpectraMobileCore.aar"
check "a missing asset fails" fail "$(passes bash "$SCRIPT" finish "$D" "$TAG" "$SHA" owner/repo "$WORK/n")"
echo aar >"$D/SpectraMobileCore.aar"
echo not-a-checksum >"$D/SpectraMobileFlow.xcframework.zip.checksum"
check "a malformed SwiftPM checksum fails" fail "$(passes bash "$SCRIPT" finish "$D" "$TAG" "$SHA" owner/repo "$WORK/n")"

exit "$fail"
