#!/usr/bin/env bash
# Checks the TLA+ design models in verification/tla with TLC (#1226), for
# .github/workflows/tla.yml and for developers.
#
#   scripts/tlc.sh                    # every config in verification/tla
#   scripts/tlc.sh HelperTokensProperties.eviction.cfg   # the named configs only
#
# A config `<Module>.cfg` or `<Module>.<variant>.cfg` checks the root module `<Module>.tla`.
# First, every module holding a PlusCal algorithm must carry its current translation: the script
# translates a copy and fails when it differs from the committed file.
#
# Needs Java 11 or newer. tla2tools.jar is downloaded once, at the pinned version and checksum,
# into TLA_TOOLS_DIR (default ~/.cache/spectra/tla). Any failing config fails the script; the
# others still run.
set -euo pipefail

TLA_TOOLS_VERSION=1.8.0
TLA_TOOLS_SHA256=774754af3f523cc7c33185fe54af8db09323031c838aa04f27722340254a9017

root=$(cd "$(dirname "$0")/.." && pwd)
models="${TLA_MODELS_DIR:-$root/verification/tla}"
tools_dir=${TLA_TOOLS_DIR:-$HOME/.cache/spectra/tla}
jar="$tools_dir/tla2tools-$TLA_TOOLS_VERSION.jar"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch_tools() {
  if [ -f "$jar" ] && [ "$(sha256 "$jar")" = "$TLA_TOOLS_SHA256" ]; then
    return
  fi
  mkdir -p "$tools_dir"
  "$root/scripts/retry.sh" curl -fsSL -o "$jar.part" \
    "https://github.com/tlaplus/tlaplus/releases/download/v$TLA_TOOLS_VERSION/tla2tools.jar"
  local got
  got=$(sha256 "$jar.part")
  if [ "$got" != "$TLA_TOOLS_SHA256" ]; then
    rm -f "$jar.part"
    echo "tla2tools.jar $TLA_TOOLS_VERSION: sha256 $got, want $TLA_TOOLS_SHA256" >&2
    exit 1
  fi
  mv "$jar.part" "$jar"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# check_translations: every PlusCal module's committed translation is current.
check_translations() {
  local f name status=0
  for f in "$models"/*.tla; do
    grep -q -- '--algorithm' "$f" || continue
    name=$(basename "$f")
    mkdir -p "$work/pcal"
    cp "$f" "$work/pcal/$name"
    if ! (cd "$work/pcal" && java -cp "$jar" pcal.trans -nocfg "$name" >"$work/pcal.log" 2>&1); then
      cat "$work/pcal.log" >&2
      echo "PlusCal translation failed: $name" >&2
      status=1
    elif ! diff -u "$f" "$work/pcal/$name" >&2; then
      echo "$name: the PlusCal translation is stale; run: java -cp $jar pcal.trans -nocfg $name" >&2
      status=1
    fi
  done
  return $status
}

# check <cfg>: TLC on the cfg's root module, from a scratch copy of the models.
check() {
  local cfg=$1 module
  module=${cfg%%.*}
  echo "== TLC $module with $cfg"
  rm -rf "$work/tlc"
  mkdir -p "$work/tlc"
  cp "$models"/*.tla "$models"/*.cfg "$work/tlc/"
  (cd "$work/tlc" && java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers auto -cleanup \
    -metadir "$work/tlc/states" -config "$cfg" "$module.tla")
}

main() {
  fetch_tools
  local status=0 cfg cfgs=()
  if [ $# -gt 0 ]; then
    cfgs=("$@")
  else
    for cfg in "$models"/*.cfg; do cfgs+=("$(basename "$cfg")"); done
  fi
  check_translations || status=1
  for cfg in "${cfgs[@]}"; do
    check "$cfg" || { echo "TLC failed: $cfg" >&2; status=1; }
  done
  return $status
}

main "$@"
