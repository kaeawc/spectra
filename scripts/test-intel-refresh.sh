#!/usr/bin/env bash
# Tests scripts/intel-refresh.sh offline: a saved API response in, the normalized dataset and its
# provenance out.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FIX="$HERE/testdata/intel-refresh"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail=0

check() {
  if [[ $2 == "$3" ]]; then
    echo "PASS: $1"
  else
    echo "FAIL: $1: got $2, want $3"
    fail=1
  fi
}

bash "$HERE/intel-refresh.sh" --input "$FIX/trackers.json" --date 2026-01-02T03:04:05Z --out "$OUT" >/dev/null

data="$OUT/exodus-trackers.json"
prov="$OUT/PROVENANCE.json"
check "sorted by id" "$(jq -c '[.[].id]' "$data")" "[3,7]"
check "one tracker per line" "$(wc -l <"$data" | tr -d ' ')" "4"
check "categories sorted" "$(jq -c '.[1].categories' "$data")" '["Advertisement","Profiling"]'
check "only the kept fields" "$(jq -c '.[0] | keys_unsorted' "$data")" \
  '["id","name","categories","website","code_signature","network_signature","creation_date"]'
check "dataset version" "$(jq -r .dataset_version "$prov")" "2026.01.02"
check "retrieved at" "$(jq -r .retrieved_at "$prov")" "2026-01-02T03:04:05Z"
check "tracker count" "$(jq -r .tracker_count "$prov")" "2"
check "licences" "$(jq -c .licenses "$prov")" '["ODbL-1.0","DbCL-1.0"]'
if command -v sha256sum >/dev/null 2>&1; then
  sum=$(sha256sum "$data" | cut -d' ' -f1)
else
  sum=$(shasum -a 256 "$data" | cut -d' ' -f1)
fi
check "sha256" "$(jq -r .sha256 "$prov")" "$sum"

first=$(cat "$data")
bash "$HERE/intel-refresh.sh" --input "$FIX/trackers.json" --date 2026-01-02T03:04:05Z --out "$OUT" >/dev/null
check "a rerun is byte-identical" "$(cat "$data")" "$first"

if bash "$HERE/intel-refresh.sh" --input "$FIX/trackers.json" --date 2026-01-02 --out "$OUT" >/dev/null 2>&1; then
  echo "FAIL: a date without a time should fail"
  fail=1
fi
exit "$fail"
