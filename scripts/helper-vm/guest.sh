#!/usr/bin/env bash
#
# Runs inside the disposable Tart VM that scripts/helper-vm-test.sh creates, as the image's admin
# user (tart exec). Never run it on a real machine: it creates a signing identity, trusts it
# system-wide and changes system launch daemons as root.
#
#   guest.sh make-identity   create a VM-only keychain and a self-signed code-signing identity
#   guest.sh build-fixture   build the fixture app from the vmfixture binary and sign it
#   guest.sh sign-helper     sign spectra-helper with the identity and verify it
#   guest.sh run-tests       run the launchd VM suite as root, write results/
#
# No real Developer ID is involved: the identity is generated here and dies with the VM.
# Bash 3.2 compatible (the macOS /bin/bash).
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KC="$DIR/spectra-vm.keychain-db"
KC_PASS_FILE="$DIR/keychain-password"
SHA_FILE="$DIR/signer-sha1"
RESULTS="$DIR/results"
APP="$DIR/fixture/SpectraVMFixture.app"
LABEL="dev.spectra.vmfixture.agentd"
BUNDLE_ID="dev.spectra.vmfixture"
CN="Spectra VM Test Signer"

die() {
  echo "guest.sh: $*" >&2
  exit 1
}

require_vm() {
  [ "$(/usr/sbin/sysctl -n kern.hv_vmm_present 2>/dev/null || echo 0)" = 1 ] ||
    die "refusing to run outside a virtual machine (kern.hv_vmm_present != 1)"
}

unlock_keychain() {
  [ -f "$KC_PASS_FILE" ] || die "no VM keychain; run make-identity first"
  /usr/bin/security unlock-keychain -p "$(cat "$KC_PASS_FILE")" "$KC"
}

make_identity() {
  local kcpass p12pass conf line sha
  umask 077
  kcpass="$(/usr/bin/openssl rand -hex 16)"
  p12pass="$(/usr/bin/openssl rand -hex 16)"
  printf '%s' "$kcpass" >"$KC_PASS_FILE"
  rm -f "$KC"
  /usr/bin/security create-keychain -p "$kcpass" "$KC"
  /usr/bin/security set-keychain-settings "$KC"
  /usr/bin/security unlock-keychain -p "$kcpass" "$KC"

  conf="$DIR/identity.cnf"
  cat >"$conf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $CN
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
CNF
  /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 3 -config "$conf" \
    -keyout "$DIR/identity.key" -out "$DIR/identity.pem" 2>/dev/null
  /usr/bin/openssl pkcs12 -export -inkey "$DIR/identity.key" -in "$DIR/identity.pem" \
    -out "$DIR/identity.p12" -passout "pass:$p12pass"
  /usr/bin/security import "$DIR/identity.p12" -k "$KC" -f pkcs12 -P "$p12pass" -T /usr/bin/codesign >/dev/null
  /usr/bin/security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kcpass" "$KC" >/dev/null 2>&1
  # Trust the certificate for code signing system-wide, so codesign --verify run by root accepts it.
  sudo -n /usr/bin/security add-trusted-cert -d -r trustRoot -p codeSign \
    -k /Library/Keychains/System.keychain "$DIR/identity.pem"
  rm -f "$DIR/identity.key" "$DIR/identity.p12" "$conf"

  # Put the VM keychain on the user search list so codesign finds the key.
  local search=("$KC")
  while IFS= read -r line; do
    line="$(echo "$line" | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//')"
    if [ -n "$line" ] && [ "$line" != "$KC" ]; then search+=("$line"); fi
  done < <(/usr/bin/security list-keychains -d user)
  /usr/bin/security list-keychains -d user -s "${search[@]}"

  line="$(/usr/bin/security find-identity -p codesigning "$KC" | grep "\"$CN\"" | head -n 1 || true)"
  [ -n "$line" ] || die "the generated identity is not in the VM keychain"
  sha="$(echo "$line" | awk '{print $2}')"
  printf '%s\n' "$sha" >"$SHA_FILE"
  mkdir -p "$RESULTS"
  printf 'signer: self-signed "%s" sha1 %s (VM only)\n' "$CN" "$sha" >"$RESULTS/identity.txt"
  echo "created self-signed identity $sha in the VM keychain"
}

info_plist() {
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>SpectraVMFixture</string>
	<key>CFBundleIdentifier</key>
	<string>$BUNDLE_ID</string>
	<key>CFBundleName</key>
	<string>SpectraVMFixture</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
</dict>
</plist>
PLIST
}

build_fixture() {
  local sha daemon
  [ -f "$DIR/vmfixture" ] || die "missing $DIR/vmfixture"
  [ -f "$SHA_FILE" ] || die "no signing identity; run make-identity first"
  sha="$(cat "$SHA_FILE")"
  unlock_keychain
  rm -rf "$DIR/fixture"
  daemon="$APP/Contents/Library/LaunchServices/$LABEL"
  mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Library/LaunchServices"
  install -m 0755 "$DIR/vmfixture" "$APP/Contents/MacOS/SpectraVMFixture"
  install -m 0755 "$DIR/vmfixture" "$daemon"
  info_plist >"$APP/Contents/Info.plist"
  # Nested code first, then the bundle. No timestamp: a self-signed identity has no timestamp service.
  /usr/bin/codesign --force --timestamp=none --keychain "$KC" --sign "$sha" --identifier "$LABEL" "$daemon"
  /usr/bin/codesign --force --timestamp=none --keychain "$KC" --sign "$sha" "$APP"
  /usr/bin/codesign --verify --strict --verbose=2 "$APP"
  echo "built and signed $APP"
}

sign_helper() {
  local sha
  [ -f "$DIR/spectra-helper" ] || die "missing $DIR/spectra-helper"
  [ -f "$SHA_FILE" ] || die "no signing identity; run make-identity first"
  sha="$(cat "$SHA_FILE")"
  unlock_keychain
  chmod 0755 "$DIR/spectra-helper"
  /usr/bin/codesign --force --timestamp=none --keychain "$KC" --sign "$sha" "$DIR/spectra-helper"
  /usr/bin/codesign --verify --strict --verbose=2 "$DIR/spectra-helper"
  /usr/bin/codesign -R="certificate leaf = H\"$sha\"" --verify "$DIR/spectra-helper"
  echo "signed spectra-helper with the VM test identity"
}

run_tests() {
  local uid rc sha
  [ -x "$DIR/launchd_vm" ] || die "missing $DIR/launchd_vm"
  [ -d "$APP" ] || die "no fixture app; run build-fixture first"
  sha="$(cat "$SHA_FILE")"
  uid="$(id -u)"
  mkdir -p "$RESULTS"
  /usr/bin/sw_vers >"$RESULTS/sw_vers.txt"
  /usr/bin/uname -a >"$RESULTS/uname.txt"
  set +e
  # shellcheck disable=SC2024 # the log is written by admin on purpose
  sudo -n /usr/bin/env \
    SPECTRA_VM_TEST=1 \
    SPECTRA_VM_FIXTURE_APP="$APP" \
    SPECTRA_VM_SIGNER_SHA1="$sha" \
    SPECTRA_VM_NONROOT_UID="$uid" \
    SPECTRA_VM_AUDIT_LOG="$RESULTS/audit.jsonl" \
    "$DIR/launchd_vm" --nocapture --test-threads=1 \
    >"$RESULTS/test.log" 2>&1
  rc=$?
  set -e
  sudo -n /usr/sbin/chown -R "$uid" "$RESULTS"
  printf '%s\n' "$rc" >"$RESULTS/exit_code"
  cat "$RESULTS/test.log"
  return "$rc"
}

[ "$#" -ge 1 ] || die "usage: guest.sh make-identity|build-fixture|sign-helper|run-tests"
require_vm
case "$1" in
  make-identity) make_identity ;;
  build-fixture) build_fixture ;;
  sign-helper) sign_helper ;;
  run-tests) run_tests ;;
  *) die "unknown command $1" ;;
esac
