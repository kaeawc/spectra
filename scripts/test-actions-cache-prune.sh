#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/actions-cache-prune.sh against a stub gh: no network, no token.

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/actions-cache-prune.sh"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The stub answers the cache listing with two pages (as --paginate prints them), records every
# DELETE in $WORK/deleted and fails the delete of id 404, as GitHub does for an evicted entry.
cat > "$WORK/gh" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == api && $2 == --paginate ]]; then
  [[ $3 == "repos/o/r/actions/caches?per_page=100" ]] || { echo "unexpected path: $3" >&2; exit 1; }
  cat "$STUB_DIR/page1.json" "$STUB_DIR/page2.json"
  exit 0
fi
if [[ $1 == api && $2 == -X && $3 == DELETE ]]; then
  echo "${4##*/}" >> "$STUB_DIR/deleted"
  [[ ${4##*/} != 404 ]]
  exit
fi
echo "unexpected gh call: $*" >&2
exit 1
EOF
chmod +x "$WORK/gh"

entry() { # id key ref created size
  printf '{"id":%s,"key":"%s","ref":"%s","created_at":"%s","size_in_bytes":%s}' "$@"
}
{
  printf '{"total_count":7,"actions_caches":['
  entry 1 v0-rust-test-linux-Linux-x64-311b9abe-16245f72 refs/heads/main 2026-12-02T00:04:22Z 1048576
  printf ,
  entry 2 v0-rust-test-linux-Linux-x64-14b8acc6-5891a3c7 refs/heads/main 2026-12-02T19:58:16Z 2097152
  printf ,
  entry 3 v0-rust-test-linux-Linux-x64-311b9abe-5891a3c7 refs/heads/main 2026-12-02T20:24:34Z 1048576
  printf ',%s]}\n' "$(entry 4 rustup-1.99.1-aarch64-apple-darwin-ecd7616b8d003ba76423fb344c0ca80999547ac575adfdb21f1fab549cf70eb1 refs/heads/main 2026-11-27T23:47:06Z 1048576)"
} > "$WORK/page1.json"
{
  printf '{"total_count":7,"actions_caches":['
  entry 5 v0-rust-release-dist-aarch64-apple-darwin-Darwin-arm64-2d76a4f4-5891a3c7 refs/tags/v0.3.0 2026-12-01T00:00:00Z 1048576
  printf ,
  entry 6 v0-rust-release-dist-aarch64-apple-darwin-Darwin-arm64-2d76a4f4-5891a3c7 refs/heads/main 2026-12-02T00:00:00Z 1048576
  printf ,
  entry 404 v0-rust-release-dist-aarch64-apple-darwin-Darwin-arm64-aa8383e4-16245f72 refs/heads/main 2026-12-01T00:00:00Z 1048576
  printf ']}\n'
} > "$WORK/page2.json"

# run [args...] prints "<exit>" and leaves stdout+stderr in $WORK/log.
run() {
  local rc=0
  rm -f "$WORK/deleted"
  env -u GITHUB_REPOSITORY GH="$WORK/gh" STUB_DIR="$WORK" bash "$SCRIPT" "$@" > "$WORK/log" 2>&1 || rc=$?
  echo "$rc"
}

check() {
  local name="$1" want="$2" got="$3"
  if [[ "$got" == "$want" ]]; then
    echo "PASS: $name"
  else
    echo "FAIL: $name: want '$want', got '$got'"
    sed 's/^/    /' "$WORK/log"
    fail=1
  fi
}

deleted() { [[ -f $WORK/deleted ]] && sort -n "$WORK/deleted" | tr '\n' ' ' | sed 's/ $//' || true; }
listed() { grep -c "^$1"$'\t' "$WORK/log" || true; }

check "dry run exits 0" 0 "$(run --repo o/r)"
check "dry run deletes nothing" "" "$(deleted)"
check "dry run lists the three superseded entries" 3 "$(listed 'would delete')"
grep -q $'\tv0-rust-test-linux-Linux-x64-311b9abe-5891a3c7$' "$WORK/log" && r=listed || r=kept
check "newest of a prefix is kept" kept "$r"
grep -q 'rustup-1.99.1' "$WORK/log" && r=listed || r=kept
check "a prefix with one entry is kept" kept "$r"
grep -q $'refs/tags/v0.3.0\t' "$WORK/log" && r=listed || r=kept
check "a tag's entry is grouped apart from main's" kept "$r"
check "dry run reports the total" yes "$(grep -q 'superseded entries: 3, would free 4 MiB' "$WORK/log" && echo yes)"

check "apply exits 0 when a delete fails" 0 "$(run --apply --repo o/r)"
check "apply deletes exactly the superseded ids" "1 2 404" "$(deleted)"
check "apply reports two deletions" 2 "$(listed deleted)"
check "a failed delete warns" yes "$(grep -q '::warning::could not delete cache 404' "$WORK/log" && echo yes)"
check "apply reports the failure count" yes "$(grep -q 'freed 4 MiB, failed deletes: 1' "$WORK/log" && echo yes)"

check "GITHUB_REPOSITORY stands in for --repo" 0 "$(
  rc=0
  GITHUB_REPOSITORY=o/r GH="$WORK/gh" STUB_DIR="$WORK" bash "$SCRIPT" > "$WORK/log" 2>&1 || rc=$?
  echo "$rc"
)"
check "no repository exits 2" 2 "$(run)"
check "an unknown argument exits 2" 2 "$(run --repo o/r --bogus)"

exit "$fail"
