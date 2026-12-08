#!/usr/bin/env bash
# Tests scripts/check-frozen-properties.sh and the way .github/workflows/frozen-properties.yml runs
# it, against a throwaway repository. Portable to macOS: no GNU-only sed.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/check-frozen-properties.sh"
WORKFLOW="$HERE/../.github/workflows/frozen-properties.yml"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

# The workflow must run the base commit's script, read-only, and never on pull_request_target.
# shellcheck disable=SC2016 # the pattern matches a literal $BASE_SHA
run_line=$(grep -E '^[[:space:]]*git show "\$BASE_SHA":scripts/check-frozen-properties\.sh \| bash -s' "$WORKFLOW" |
  sed -E 's/^[[:space:]]+//') || true
if [ -z "$run_line" ]; then
  echo "FAIL: workflow does not pipe the base commit's check script into bash"
  fail=1
fi
if grep -q 'pull_request_target' "$WORKFLOW" || ! grep -q 'contents: read' "$WORKFLOW"; then
  echo "FAIL: workflow must stay read-only on pull_request"
  fail=1
fi

cd "$tmp"
git init -q -b main .
git config user.email t@example.com
git config user.name t
mkdir verification src scripts
printf 'kani src/a.rs\nfile spec.tla\nfile scripts/check-frozen-properties.sh\n' >verification/frozen.txt
cp "$SCRIPT" scripts/check-frozen-properties.sh
cat >src/a.rs <<'R'
fn f() {}
#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn p() {
        const N: usize = 4;
        let bytes: [u8; N] = kani::any();
        assert!(bytes.len() == N);
        let _ = g(&bytes);
    }
}
fn h() {}
R
echo 'INV == TRUE' >spec.tla
git add -A && git commit -qm base

expect() { # name want-exit [env]
  local name=$1 want=$2 got=0
  shift 2
  env "$@" bash "$SCRIPT" main HEAD >/dev/null 2>&1 || got=$?
  if [ "$got" = "$want" ]; then echo "PASS: $name"; else echo "FAIL: $name (exit $got, want $want)"; fail=1; fi
}

# expect_workflow: runs the workflow's own command line, so the script comes from the base commit.
expect_workflow() { # name want-exit
  local name=$1 want=$2 got=0
  BASE_SHA=$(git rev-parse main) HEAD_SHA=$(git rev-parse HEAD) PROPERTY_CHANGE_APPROVED=0 \
    bash -o pipefail -c "$run_line" >/dev/null 2>&1 || got=$?
  if [ "$got" = "$want" ]; then echo "PASS: $name"; else echo "FAIL: $name (exit $got, want $want)"; fail=1; fi
}

edit() { # perl-expr file
  perl -pi -e "$1" "$2"
}

git checkout -q -b t1
edit 's/^fn f\(\) \{\}/fn f() { let _ = 1; }/; s/^fn h\(\) \{\}/fn h() { let _ = 2; }/' src/a.rs
git commit -qam "code change outside proofs"
expect "non-property change passes" 0 X=1

git checkout -q -b t1b main
edit 's/^        assert/            assert/' src/a.rs
git commit -qam "reindent inside proofs"
expect "whitespace-only change inside proofs passes" 0 X=1

git checkout -q -b t2 main
edit 's/bytes\.len\(\) == N/true/' src/a.rs
git commit -qam "weaken assert"
expect "weakened assert fails" 1 X=1
expect "weakened assert passes when approved" 0 PROPERTY_CHANGE_APPROVED=1

git checkout -q -b t2b main
edit 's/const N: usize = 4;/const N: usize = 0;/; s/let _ = g\(&bytes\);/let _ = 0;/' src/a.rs
git commit -qam "shrink the input and drop the call"
expect "non-assert change inside the proofs block fails" 1 X=1

git checkout -q -b t3 main
echo 'INV == FALSE' >spec.tla
git commit -qam "edit spec"
expect "spec edit fails" 1 X=1

git checkout -q -b t4 main
printf 'kani src/a.rs\nfile spec.tla\n' >verification/frozen.txt
git commit -qam "drop entry"
expect "dropped manifest entry fails" 1 X=1

git checkout -q -b t5 main
edit 's/bytes\.len\(\) == N/true/' src/a.rs
printf '#!/usr/bin/env bash\necho ok\n' >scripts/check-frozen-properties.sh
git commit -qam "weaken assert and neuter the check"
expect "editing the check script fails" 1 X=1
if [ -n "$run_line" ]; then
  expect_workflow "workflow runs the base check script, not the PR's" 1
fi

git checkout -q -b t6 main
edit 's/^fn f\(\) \{\}/fn f() { let _ = 1; }/' src/a.rs
git commit -qam "unrelated change"
if [ -n "$run_line" ]; then
  expect_workflow "workflow passes an unrelated change" 0
fi

exit $fail
