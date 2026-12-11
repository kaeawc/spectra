#!/usr/bin/env bash
# Tests that the TLA+ models in verification/tla are not vacuous (#1226): each mutant breaks one
# rule of the helper's token flow, and TLC, run through scripts/tlc.sh, must report the invariant
# that rule protects. A mutant that passes means the model or a property no longer checks it.
# Needs what scripts/tlc.sh needs (Java, and tla2tools.jar, which it fetches).
# The mutants' perl substitutions keep their `$1` in single quotes.
# shellcheck disable=SC2016
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
MODELS="$HERE/../verification/tla"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# mutant <name> <cfg> <invariant> <perl substitution on the PlusCal in HelperTokens.tla>
mutant() {
  local name=$1 cfg=$2 invariant=$3 subst=$4 dir="$work/$1"
  mkdir -p "$dir"
  cp "$MODELS"/*.tla "$MODELS"/*.cfg "$dir/"
  perl -0pi -e "$subst" "$dir/HelperTokens.tla"
  if cmp -s "$MODELS/HelperTokens.tla" "$dir/HelperTokens.tla"; then
    echo "FAIL $name: the substitution matched nothing" >&2
    failures=$((failures + 1))
    return
  fi
  (cd "$dir" && java -cp "$JAR" pcal.trans -nocfg HelperTokens.tla >/dev/null 2>&1)
  if TLA_MODELS_DIR="$dir" "$HERE/tlc.sh" "$cfg" >"$dir.log" 2>&1; then
    echo "FAIL $name: TLC passed" >&2
    failures=$((failures + 1))
  elif grep -q "Invariant $invariant is violated" "$dir.log"; then
    echo "ok   $name: $invariant violated"
  else
    echo "FAIL $name: TLC failed without violating $invariant:" >&2
    grep -v '^Picked up' "$dir.log" | tail -20 >&2
    failures=$((failures + 1))
  fi
}

# Fetch the tools once, through the real script, before the mutants use the jar.
"$HERE/tlc.sh" HelperTokensProperties.cfg >/dev/null
JAR="${TLA_TOOLS_DIR:-$HOME/.cache/spectra/tla}/tla2tools-$(sed -n 's/^TLA_TOOLS_VERSION=//p' "$HERE/tlc.sh").jar"

# A PlusCal change without its translation fails before TLC runs.
mkdir -p "$work/stale"
cp "$MODELS"/*.tla "$MODELS"/*.cfg "$work/stale/"
perl -0pi -e 's/await nextId <= MaxTokens;/await nextId < MaxTokens;/' "$work/stale/HelperTokens.tla"
if TLA_MODELS_DIR="$work/stale" "$HERE/tlc.sh" HelperTokensProperties.cfg >"$work/stale.log" 2>&1 ||
  ! grep -q "the PlusCal translation is stale" "$work/stale.log"; then
  echo "FAIL stale-translation: not reported" >&2
  failures=$((failures + 1))
else
  echo "ok   stale-translation: reported"
fi

C=HelperTokensProperties.cfg
E=HelperTokensProperties.eviction.cfg
mutant token-kept-in-store "$C" SingleUse 's/    store\[method\] := \{b \\in store\[method\] : b.id \/= reqId\};\n//'
mutant take-after-rate-limit "$C" SingleUse 's/(RateLimit:\n    either\n        )Done\(\);/${1}store[method] := store[method] \\cup (IF tok = NoToken THEN {} ELSE {tok});\n        Done();/'
mutant take-after-busy "$C" SingleUse 's/(if mutex \/= "free" then\n        )Done\(\);/${1}store[method] := store[method] \\cup (IF tok = NoToken THEN {} ELSE {tok});\n        Done();/'
mutant no-fact-check "$C" NoActOnChangedTarget 's/ \/\\ gen\[tok.pid\] = tok.gen then/ then/'
mutant no-expiry-check "$C" NoExpiredToken 's/ \/\\ at < tok.expires//'
mutant no-uid-check "$C" BoundToUid 's/ \/\\ tok.uid = uid//'
mutant one-store "$C" NoCrossMethodToken 's/store\[m\] := Put\(store\[m\], b\);/store["terminate"] := Put(store["terminate"], b);/'
mutant no-eviction "$E" AtMostFourLive 's/IF Cardinality\(mine\) >= MaxLive/IF Cardinality(mine) > MaxLive/'

if [ "$failures" -gt 0 ]; then
  echo "$failures mutant(s) not caught" >&2
  exit 1
fi
echo "every mutant caught"
