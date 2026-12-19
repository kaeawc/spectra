#!/usr/bin/env bash
# Checks the TLA+ design models with TLC, for .github/workflows/tlc.yml and for developers.
#
#   scripts/tlc.sh                    # every verification/tla/MC*.cfg
#   scripts/tlc.sh MCPublishCrates    # the named models only
#
# A model is a frozen MC<Name>.tla (constants and properties) with its MC<Name>.cfg, extending a
# PlusCal spec in verification/tla. The PlusCal translation is not committed: the script copies the
# specs to a scratch directory, translates every algorithm there, then runs TLC, so what TLC checks
# always matches the algorithm. A failing model does not stop the others; the script then exits 1.
#
# Needs java (11 or later) and curl. tla2tools.jar is fetched once into TLA2TOOLS_DIR (default
# ~/.cache/spectra/tla2tools) and checked against the pinned sha256 before every run.
set -euo pipefail

# Exact pin: a bump is a dated, reviewed change here and in docs/development/testing.md.
# 2026-12-15: upstream replaced the v1.8.0 tla2tools.jar asset (rebuilt 2026.12.15);
# previous pin 774754af... is no longer served at this URL.
TLA2TOOLS_VERSION=1.8.0
TLA2TOOLS_SHA256=23fd7a13617b05a86f2ed3de0d86776968fa1f4096bbff2f5db98190728d091d
TLA2TOOLS_URL="https://github.com/tlaplus/tlaplus/releases/download/v$TLA2TOOLS_VERSION/tla2tools.jar"

root=$(cd "$(dirname "$0")/.." && pwd)
specs="$root/verification/tla"
dir=${TLA2TOOLS_DIR:-$HOME/.cache/spectra/tla2tools}
jar="$dir/tla2tools-$TLA2TOOLS_VERSION.jar"

if ! command -v java >/dev/null 2>&1; then
  echo "java not found: TLC needs Java 11 or later" >&2
  exit 2
fi

if [ ! -f "$jar" ]; then
  mkdir -p "$dir"
  "$root/scripts/retry.sh" curl -fsSL -o "$jar.part" "$TLA2TOOLS_URL"
  mv "$jar.part" "$jar"
fi
got=$(sha256sum "$jar" | cut -d' ' -f1)
if [ "$got" != "$TLA2TOOLS_SHA256" ]; then
  echo "tla2tools $TLA2TOOLS_VERSION sha256 is $got, pinned ${TLA2TOOLS_SHA256:-<none>}" >&2
  rm -f "$jar"
  exit 2
fi

if [ $# -gt 0 ]; then
  models=("$@")
else
  models=()
  for cfg in "$specs"/MC*.cfg; do
    [ -e "$cfg" ] || continue
    models+=("$(basename "$cfg" .cfg)")
  done
fi

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tlc.XXXXXX")
trap 'rm -rf "$work"' EXIT
cp "$specs"/*.tla "$specs"/*.cfg "$work"/

for spec in "$work"/*.tla; do
  if grep -qE -- '--(fair )?algorithm' "$spec"; then
    (cd "$work" && java -cp "$jar" pcal.trans -nocfg "$(basename "$spec")")
  fi
done

failed=()
for model in "${models[@]}"; do
  echo "::group::tlc $model"
  if ! (cd "$work" && java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers auto -cleanup \
    -metadir "$work/states/$model" -config "$model.cfg" "$model.tla"); then
    failed+=("$model")
  fi
  echo "::endgroup::"
done

if [ ${#failed[@]} -gt 0 ]; then
  printf 'tlc model failed: %s\n' "${failed[@]}" >&2
  exit 1
fi
