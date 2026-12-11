#!/usr/bin/env bash
# Tests scripts/check-dep-order.py against throwaway manifests.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/check-dep-order.py"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

check() { python3 -I "$SCRIPT" "$@"; }

expect_exit() { # name want-exit file [--fix]
  local name=$1 want=$2 got=0
  shift 2
  check "$@" >"$tmp/out" 2>&1 || got=$?
  if [ "$got" = "$want" ]; then echo "PASS: $name"; else echo "FAIL: $name (exit $got, want $want)"; cat "$tmp/out"; fail=1; fi
}

expect_file() { # name file want-file
  if cmp -s "$2" "$3"; then echo "PASS: $1"; else echo "FAIL: $1"; diff -u "$3" "$2" || true; fail=1; fi
}

cat >"$tmp/unsorted.toml" <<'T'
[package]
name = "x"

[dependencies]
serde = { workspace = true }
# Why base.
spectra-base = { workspace = true }
anyhow = "1"
kae-spectra-host = { path = "../host" }

[features]
z = []
a = ["dep:serde"]

# Introduces the next table.
[target.'cfg(unix)'.dev-dependencies]
# A preamble for the whole table.

zed = "1"
alpha = { version = "1", features = ["a", "b"] } # trailing note
# After the last entry.

[workspace.dependencies]
spectra-z = { path = "z" }
spectra-a = { path = "a" }

[patch.crates-io]
zz = { path = "zz" }
aa = { path = "aa" }
T

cat >"$tmp/sorted.toml" <<'T'
[package]
name = "x"

[dependencies]
kae-spectra-host = { path = "../host" }
# Why base.
spectra-base = { workspace = true }

anyhow = "1"
serde = { workspace = true }

[features]
z = []
a = ["dep:serde"]

# Introduces the next table.
[target.'cfg(unix)'.dev-dependencies]
# A preamble for the whole table.

alpha = { version = "1", features = ["a", "b"] } # trailing note
zed = "1"
# After the last entry.

[workspace.dependencies]
spectra-a = { path = "a" }
spectra-z = { path = "z" }

[patch.crates-io]
zz = { path = "zz" }
aa = { path = "aa" }
T

expect_exit "a sorted manifest passes" 0 "$tmp/sorted.toml"
expect_exit "an unsorted manifest fails" 1 "$tmp/unsorted.toml"
if grep -q '^+spectra-a' "$tmp/out"; then echo "PASS: the failure shows the diff"; else echo "FAIL: no diff in the output"; fail=1; fi
expect_exit "--fix rewrites it" 0 --fix "$tmp/unsorted.toml"
expect_file "--fix gives the expected order, leaving [features] and [patch] alone" "$tmp/unsorted.toml" "$tmp/sorted.toml"
cp "$tmp/sorted.toml" "$tmp/again.toml"
expect_exit "--fix on a sorted manifest" 0 --fix "$tmp/again.toml"
expect_file "--fix is idempotent" "$tmp/again.toml" "$tmp/sorted.toml"

printf '[dependencies]\nb = "1"\n\n\na = "1"\n' >"$tmp/blanks.toml"
printf '[dependencies]\na = "1"\nb = "1"\n' >"$tmp/blanks-want.toml"
expect_exit "blank lines inside a group are drift" 1 "$tmp/blanks.toml"
check --fix "$tmp/blanks.toml" >/dev/null
expect_file "--fix drops them" "$tmp/blanks.toml" "$tmp/blanks-want.toml"

printf '[dependencies]\na = { version = "1", features = [\n  "x",\n] }\n' >"$tmp/multiline.toml"
expect_exit "an entry spanning lines is an error" 1 "$tmp/multiline.toml"
if grep -q 'spans lines' "$tmp/out"; then echo "PASS: the error names the problem"; else echo "FAIL: unexpected error text"; cat "$tmp/out"; fail=1; fi
cp "$tmp/multiline.toml" "$tmp/multiline-before.toml"
expect_exit "--fix refuses it too" 1 --fix "$tmp/multiline.toml"
expect_file "--fix leaves it untouched" "$tmp/multiline.toml" "$tmp/multiline-before.toml"

printf '[dependencies]\na = "1"\n# Orphan.\n\nb = "1"\n' >"$tmp/orphan.toml"
expect_exit "a comment attached to no entry is an error" 1 "$tmp/orphan.toml"

printf '[dependencies]\na = "1"\n"b" = "1"\n' >"$tmp/quoted.toml"
expect_exit "quoted keys sort by their name" 0 "$tmp/quoted.toml"

printf '[dependencies]\nb = "1"\n' >"$tmp/ok.toml"
printf '[dependencies]\nb = "1"\na = "1"\n' >"$tmp/unsorted2.toml"
expect_exit "one bad manifest among several fails the run" 1 "$tmp/ok.toml" "$tmp/unsorted2.toml"

exit "$fail"
