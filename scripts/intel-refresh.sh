#!/usr/bin/env bash
# Refreshes crates/intel/data/ from Exodus Privacy's tracker list (docs/reference/intel.md).
#
#   scripts/intel-refresh.sh [--date YYYY-MM-DDTHH:MM:SSZ] [--input FILE] [--out DIR]
#
# Fetches https://reports.exodus-privacy.eu.org/api/trackers (public, no auth), keeps the fields
# kae-spectra-intel reads, sorts trackers by id and categories by name, and writes one tracker per
# line to exodus-trackers.json so a refresh reviews as a per-tracker diff. Then writes
# PROVENANCE.json: the source, the retrieval time, the licences, the tracker count and the
# SHA-256 of the normalized file. --date fixes the retrieval time (and the date-based
# dataset_version); --input reads a saved API response instead of fetching; --out writes
# somewhere other than crates/intel/data (the script test uses all three).
set -eu

URL="https://reports.exodus-privacy.eu.org/api/trackers"
HERE="$(cd "$(dirname "$0")" && pwd)"
out="$HERE/../crates/intel/data"
date=""
input=""

while [ $# -gt 0 ]; do
  case $1 in
    --date) date=${2:?--date needs a value}; shift 2 ;;
    --input) input=${2:?--input needs a file}; shift 2 ;;
    --out) out=${2:?--out needs a directory}; shift 2 ;;
    *) echo "usage: scripts/intel-refresh.sh [--date YYYY-MM-DDTHH:MM:SSZ] [--input FILE] [--out DIR]" >&2; exit 2 ;;
  esac
done

if [ -z "$date" ]; then
  date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
fi
case $date in
  [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) ;;
  *) echo "intel-refresh: --date must be UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ), got $date" >&2; exit 2 ;;
esac
valid_date() {
  awk -v d="$1" 'BEGIN {
    y = substr(d, 1, 4) + 0; m = substr(d, 6, 2) + 0; day = substr(d, 9, 2) + 0
    h = substr(d, 12, 2) + 0; mi = substr(d, 15, 2) + 0; s = substr(d, 18, 2) + 0
    dim = 31
    if (m == 4 || m == 6 || m == 9 || m == 11) dim = 30
    if (m == 2) dim = ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 29 : 28
    ok = m >= 1 && m <= 12 && day >= 1 && day <= dim && h <= 23 && mi <= 59 && s <= 60
    exit ok ? 0 : 1
  }'
}
if ! valid_date "$date"; then
  echo "intel-refresh: --date is not a real calendar date and time, got $date" >&2
  exit 2
fi
version=$(printf '%s' "${date%%T*}" | tr '-' '.')

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

mkdir -p "$out"
raw=$(mktemp)
trap 'rm -f "$raw" "$raw.lines"' EXIT
if [ -n "$input" ]; then
  cp "$input" "$raw"
else
  curl -fsSL --retry 3 -o "$raw" "$URL"
fi

# One compact object per line, keys in a fixed order, the array brackets on their own lines.
jq -c '
  [.trackers[]
   | {id: .id,
      name: .name,
      categories: ((.categories // []) | sort),
      website: (.website // ""),
      code_signature: (.code_signature // ""),
      network_signature: (.network_signature // ""),
      creation_date: (.creation_date // "")}]
  | sort_by(.id)
  | .[]' "$raw" >"$raw.lines"
count=$(wc -l <"$raw.lines" | tr -d ' ')
if [ "$count" -eq 0 ]; then
  echo "intel-refresh: no trackers in the response" >&2
  exit 1
fi
{
  echo "["
  sed '$!s/$/,/' "$raw.lines"
  echo "]"
} >"$out/exodus-trackers.json"

sum=$(sha256 "$out/exodus-trackers.json")
jq -n \
  --arg version "$version" \
  --arg url "$URL" \
  --arg date "$date" \
  --arg sum "$sum" \
  --argjson count "$count" \
  '{
    dataset_version: $version,
    source: "Exodus Privacy",
    url: $url,
    retrieved_at: $date,
    licenses: ["ODbL-1.0", "DbCL-1.0"],
    license_file: "LICENSE-ODbL",
    attribution: "Tracker data from Exodus Privacy (https://exodus-privacy.eu.org), made available under the Open Database License (ODbL) 1.0; individual contents under the Database Contents License (DbCL) 1.0.",
    file: "exodus-trackers.json",
    tracker_count: $count,
    sha256: $sum
  }' >"$out/PROVENANCE.json"

echo "intel-refresh: $count trackers, dataset $version, sha256 $sum"
