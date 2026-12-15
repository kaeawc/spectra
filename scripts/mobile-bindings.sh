#!/usr/bin/env bash
# Builds the Spectra Mobile bindings from kae-spectra-mobile-core (#1174) into target/mobile/.
#
#   scripts/mobile-bindings.sh            # iOS and Android (iOS only on macOS)
#   scripts/mobile-bindings.sh ios        # SpectraMobileCore and SpectraMobileFlow XCFrameworks
#   scripts/mobile-bindings.sh android    # SpectraMobileCore.aar and the Kotlin bindings
#
# iOS (macOS with Xcode): two static-library XCFrameworks, each with a device slice
# (aarch64-apple-ios) and a simulator slice (aarch64-apple-ios-sim + x86_64-apple-ios, one fat
# library), and the Swift file that goes with each:
#   target/mobile/ios/SpectraMobileCore.xcframework, target/mobile/ios/swift/SpectraMobileCore.swift
#     the full core (default features: tier-store + full), for the app
#   target/mobile/ios/SpectraMobileFlow.xcframework, target/mobile/ios/swift/SpectraMobileFlow.swift
#     the flow-only core (--no-default-features --features tier-store), built with the
#     size-tuned `mobile` profile, for the packet tunnel network extension's memory limit
#
# Android (cargo-ndk and an NDK in ANDROID_NDK_HOME): the full core as
#   target/mobile/android/SpectraMobileCore.aar      jni/{arm64-v8a,armeabi-v7a,x86_64,x86}/
#                                                    libspectra_mobile_core.so and a manifest
#   target/mobile/android/kotlin/uniffi/spectra_mobile_core/spectra_mobile_core.kt
# The .aar carries no compiled classes (an empty classes.jar): the app compiles the Kotlin file
# into its own module, with JNA (net.java.dev.jna:jna, the @aar artifact) on its classpath.
#
# The bindings come from the host build of each library (UniFFI's library mode reads the
# metadata the export macros compile in), through crates/mobile-bindgen, which pins the bindgen
# to the workspace's uniffi. Environment: CARGO (default cargo), ANDROID_PLATFORM (minimum API
# level, default 24).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
CARGO=${CARGO:-cargo}
# The script's own outputs stay under the repo's target/ (the documented, CI-uploaded location);
# cargo's build outputs follow CARGO_TARGET_DIR / build.target-dir.
OUT="$ROOT/target/mobile"
WORK="$ROOT/target/mobile-work"
PKG=kae-spectra-mobile-core
LIB=libspectra_mobile_core
FULL_FEATURES=(--features ffi)
FLOW_FEATURES=(--no-default-features --features "tier-store,ffi")
IOS_DEVICE=aarch64-apple-ios
IOS_SIM=(aarch64-apple-ios-sim x86_64-apple-ios)
ANDROID_ABIS=(arm64-v8a armeabi-v7a x86_64 x86)

log() { printf '==> %s\n' "$*" >&2; }
die() {
  printf 'mobile-bindings: %s\n' "$*" >&2
  exit 1
}

# Cargo's target directory, from cargo itself so CARGO_TARGET_DIR and build.target-dir apply.
cargo_target_dir() {
  "$CARGO" metadata --no-deps --format-version 1 |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])'
}
TARGET=$(cargo_target_dir)
[[ -n $TARGET ]] || die "could not resolve cargo's target directory"

# Removes one of this script's own output directories (always under target/).
clean_dir() {
  case $1 in
    "$ROOT"/target/mobile/* | "$ROOT"/target/mobile-work/*) rm -rf -- "$1" ;;
    *) die "refusing to remove $1" ;;
  esac
}

# The host shared library the bindgen reads, built with the given features.
host_cdylib() {
  "$CARGO" rustc --locked -p "$PKG" --lib --crate-type cdylib "$@" >&2 || return $?
  local ext=so
  [[ $(uname -s) == Darwin ]] && ext=dylib
  echo "$TARGET/debug/$LIB.$ext"
}

bindgen() {
  "$CARGO" build --locked -p spectra-mobile-bindgen >&2
  "$TARGET/debug/uniffi-bindgen" generate --no-format "$@"
}

# Fails unless the generated file defines the Engine type.
expect_engine() {
  grep -Eq "$2" "$1" || die "$1 has no Engine type (want /$2/)"
}

# ios_library PROFILE NAME UNIFFI-CONFIG-ARGS... -- FEATURES...
ios_library() {
  local profile=$1 name=$2
  shift 2
  local config=()
  while [[ $1 != -- ]]; do
    config+=("$1")
    shift
  done
  shift
  local features=("$@")
  local work="$WORK/ios/$name"
  clean_dir "$work"
  mkdir -p "$work/gen" "$work/headers/${name}FFI" "$OUT/ios/swift"

  log "$name: Swift bindings"
  local dylib
  dylib=$(host_cdylib "${features[@]}")
  bindgen "$dylib" --language swift ${config[@]+"${config[@]}"} --out-dir "$work/gen"
  expect_engine "$work/gen/$name.swift" '^(open|public) class Engine\b'
  cp "$work/gen/${name}FFI.h" "$work/headers/${name}FFI/"
  cp "$work/gen/${name}FFI.modulemap" "$work/headers/${name}FFI/module.modulemap"
  cp "$work/gen/$name.swift" "$OUT/ios/swift/"

  local profile_args=(--profile "$profile")
  if [[ $profile == release ]]; then profile_args=(--release); fi
  local target
  for target in "$IOS_DEVICE" "${IOS_SIM[@]}"; do
    log "$name: $target ($profile)"
    "$CARGO" rustc --locked -p "$PKG" --lib --crate-type staticlib "${profile_args[@]}" --target "$target" "${features[@]}"
    mkdir -p "$work/$target"
    cp "$TARGET/$target/$profile/$LIB.a" "$work/$target/"
  done
  mkdir -p "$work/sim"
  lipo -create "$work/${IOS_SIM[0]}/$LIB.a" "$work/${IOS_SIM[1]}/$LIB.a" -output "$work/sim/$LIB.a"

  clean_dir "$OUT/ios/$name.xcframework"
  xcodebuild -create-xcframework \
    -library "$work/$IOS_DEVICE/$LIB.a" -headers "$work/headers" \
    -library "$work/sim/$LIB.a" -headers "$work/headers" \
    -output "$OUT/ios/$name.xcframework" >&2

  # The Swift file must compile against the module the XCFramework's headers declare.
  log "$name: typecheck the Swift bindings (simulator)"
  xcrun --sdk iphonesimulator swiftc -typecheck -target arm64-apple-ios15.0-simulator \
    -I "$work/headers/${name}FFI" "$OUT/ios/swift/$name.swift"
}

# Runs scripts/mobile/smoke.swift against a macOS host build of the full core: the generated
# Swift calling the real library, without a simulator.
swift_host_smoke() {
  local work="$WORK/ios/SpectraMobileCore"
  log "SpectraMobileCore: Swift smoke test on the host"
  "$CARGO" rustc --locked -p "$PKG" --lib --crate-type staticlib "${FULL_FEATURES[@]}"
  # Top-level statements compile only in a file named main.swift.
  cp "$ROOT/scripts/mobile/smoke.swift" "$work/main.swift"
  # The host's own version, which the C objects (ring, SQLite) were built for.
  xcrun swiftc -target "$(uname -m)-apple-macosx$(sw_vers -productVersion)" -I "$work/headers/SpectraMobileCoreFFI" "$OUT/ios/swift/SpectraMobileCore.swift" \
    "$work/main.swift" "$TARGET/debug/$LIB.a" -o "$work/smoke"
  "$work/smoke"
}

build_ios() {
  [[ $(uname -s) == Darwin ]] || die "the iOS XCFrameworks need macOS and Xcode"
  command -v xcodebuild >/dev/null || die "xcodebuild not found (install Xcode)"
  ios_library release SpectraMobileCore -- "${FULL_FEATURES[@]}"
  swift_host_smoke
  ios_library mobile SpectraMobileFlow --config "$ROOT/scripts/mobile/uniffi-flow.toml" -- "${FLOW_FEATURES[@]}"
}

# Writes a zip of DIR's contents to FILE, entries sorted, with fixed timestamps.
zip_dir() {
  python3 - "$1" "$2" <<'PY'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames.sort()
        for f in sorted(filenames):
            path = os.path.join(dirpath, f)
            info = zipfile.ZipInfo(os.path.relpath(path, src), (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(path, "rb") as fh:
                z.writestr(info, fh.read())
PY
}

build_android() {
  command -v cargo-ndk >/dev/null || die "cargo-ndk not found (cargo install cargo-ndk --locked)"
  local ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
  [[ -n $ndk && -d $ndk ]] || die "set ANDROID_NDK_HOME to an Android NDK"
  export ANDROID_NDK_HOME=$ndk
  local name=SpectraMobileCore
  local work="$WORK/android"
  clean_dir "$work"
  mkdir -p "$work/gen" "$work/aar/jni" "$work/empty" "$OUT/android"

  log "$name: Kotlin bindings"
  local dylib
  dylib=$(host_cdylib "${FULL_FEATURES[@]}")
  bindgen "$dylib" --language kotlin --out-dir "$work/gen"
  local kt="$work/gen/uniffi/spectra_mobile_core/spectra_mobile_core.kt"
  expect_engine "$kt" '^open class Engine\b'
  clean_dir "$OUT/android/kotlin"
  mkdir -p "$OUT/android/kotlin"
  cp -R "$work/gen/uniffi" "$OUT/android/kotlin/"

  local abi
  for abi in "${ANDROID_ABIS[@]}"; do
    log "$name: $abi"
    # cargo-ndk sets the NDK's clang, ar and linker for the ABI and appends --target.
    "$CARGO" ndk --platform "${ANDROID_PLATFORM:-24}" -t "$abi" \
      rustc --locked -p "$PKG" --lib --crate-type cdylib --release "${FULL_FEATURES[@]}"
    local triple
    case $abi in
      arm64-v8a) triple=aarch64-linux-android ;;
      armeabi-v7a) triple=armv7-linux-androideabi ;;
      x86_64) triple=x86_64-linux-android ;;
      x86) triple=i686-linux-android ;;
    esac
    mkdir -p "$work/aar/jni/$abi"
    cp "$TARGET/$triple/release/$LIB.so" "$work/aar/jni/$abi/"
  done

  cat >"$work/aar/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="uniffi.spectra_mobile_core">
    <uses-sdk android:minSdkVersion="ANDROID_PLATFORM" />
</manifest>
XML
  sed -i.bak "s/ANDROID_PLATFORM/${ANDROID_PLATFORM:-24}/" "$work/aar/AndroidManifest.xml"
  rm -f "$work/aar/AndroidManifest.xml.bak"
  : >"$work/aar/R.txt"
  zip_dir "$work/empty" "$work/aar/classes.jar"
  zip_dir "$work/aar" "$OUT/android/$name.aar"
}

main() {
  local platforms=("$@")
  if [[ ${#platforms[@]} -eq 0 ]]; then
    platforms=(android)
    [[ $(uname -s) == Darwin ]] && platforms=(ios android)
  fi
  local p
  for p in "${platforms[@]}"; do
    case $p in
      ios) build_ios ;;
      android) build_android ;;
      *) die "usage: scripts/mobile-bindings.sh [ios] [android]" ;;
    esac
  done
  log "artifacts in $OUT"
  find "$OUT" -maxdepth 3 \( -name '*.xcframework' -o -name '*.aar' -o -name '*.swift' -o -name kotlin \) -print >&2
}

main "$@"
