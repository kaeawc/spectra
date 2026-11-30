#!/usr/bin/env bash
# Builds the window as a macOS app bundle with Spectra's icon (assets/brand/macos/spectra.icns),
# so the Dock and Finder show the mark: target/release/Spectra.app.
#
#   scripts/desktop-app.sh          # build the bundle and print its path
#   scripts/desktop-app.sh --open   # and open it
#
# The release workflow (scripts/dist-desktop.sh at the repository root) bundles a binary it built
# itself, with its own profile and target:
#   SPECTRA_DESKTOP_BIN=<built spectra-desktop>  use this binary, build nothing
#   SPECTRA_DESKTOP_OUT=<dir>                    put Spectra.app in this directory
#   SPECTRA_DESKTOP_VERSION=<x.y.z>              the bundle's version (default: Cargo.toml's)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
if [[ -z ${SPECTRA_DESKTOP_BIN:-} ]]; then
  cargo build --release --manifest-path "$root/Cargo.toml" --bin spectra-desktop
fi

bin=${SPECTRA_DESKTOP_BIN:-$root/target/release/spectra-desktop}
app=${SPECTRA_DESKTOP_OUT:-$root/target/release}/Spectra.app
version=${SPECTRA_DESKTOP_VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)}
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin" "$app/Contents/MacOS/spectra-desktop"
cp "$root/assets/brand/macos/spectra.icns" "$app/Contents/Resources/spectra.icns"
cat >"$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Spectra</string>
  <key>CFBundleDisplayName</key><string>Spectra</string>
  <key>CFBundleIdentifier</key><string>io.github.kaeawc.SpectraDesktop</string>
  <key>CFBundleExecutable</key><string>spectra-desktop</string>
  <key>CFBundleIconFile</key><string>spectra</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
echo "$app"
if [[ ${1:-} == --open ]]; then
  open "$app"
fi
