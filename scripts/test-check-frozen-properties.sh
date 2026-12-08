#!/usr/bin/env bash
# Tests scripts/check-frozen-properties.sh against a throwaway repository.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/check-frozen-properties.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
cd "$tmp"
git init -q -b main .
git config user.email t@example.com
git config user.name t
mkdir verification src
printf 'kani src/a.rs\nfile spec.tla\n' >verification/frozen.txt
cat >src/a.rs <<'R'
fn f() {}
#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn p() {
        let x: u8 = kani::any();
        assert!(x == x);
    }
}
R
echo 'INV == TRUE' >spec.tla
git add -A && git commit -qm base

expect() { # name want-exit [env]
  local name=$1 want=$2 got=0
  shift 2
  env "$@" bash "$SCRIPT" main HEAD >/dev/null 2>&1 || got=$?
  if [ "$got" = "$want" ]; then echo "PASS: $name"; else echo "FAIL: $name (exit $got, want $want)"; fail=1; fi
}

git checkout -q -b t1
sed -i 's/^fn f() {}/fn f() { let _ = 1; }/' src/a.rs
git commit -qam "code change outside proofs"
expect "non-property change passes" 0 X=1

git checkout -q -b t2 main
sed -i 's/x == x/true/' src/a.rs
git commit -qam "weaken assert"
expect "weakened assert fails" 1 X=1
expect "weakened assert passes when approved" 0 PROPERTY_CHANGE_APPROVED=1

git checkout -q -b t3 main
echo 'INV == FALSE' >spec.tla
git commit -qam "edit spec"
expect "spec edit fails" 1 X=1

git checkout -q -b t4 main
printf 'kani src/a.rs\n' >verification/frozen.txt
git commit -qam "drop entry"
expect "dropped manifest entry fails" 1 X=1

exit $fail
