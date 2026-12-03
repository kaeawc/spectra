#!/usr/bin/env bash
# Deletes Actions cache entries that a newer entry of the same key prefix on the same ref has
# superseded (#1075), so old copies stop pushing the release-dist-* keys out of the 10 GB quota.
#
#   scripts/actions-cache-prune.sh [--apply] [--repo OWNER/NAME]
#
# A key's prefix is the key with its trailing hash segments (8 or more hex digits) removed:
# v0-rust-test-linux-Linux-x64-311b9abe-5891a3c7 and ...-14b8acc6-16245f72 share the prefix
# v0-rust-test-linux-Linux-x64. Per prefix and ref, the most recently created entry stays and the
# rest go: rust-cache only ever restores the newest one, and a lock-file or toolchain change
# makes a new entry the next main run writes anyway.
#
# Without --apply it only prints what it would delete (a dry run). The repository comes from
# --repo, else GITHUB_REPOSITORY. GH names the gh binary (tests point it at a stub).
set -euo pipefail

GH="${GH:-gh}"
apply=0
repo="${GITHUB_REPOSITORY:-}"

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --apply) apply=1 ;;
    --dry-run) apply=0 ;;
    --repo)
      repo="${2:?--repo needs OWNER/NAME}"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "actions-cache-prune: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [[ -z $repo ]]; then
  echo "actions-cache-prune: no repository: pass --repo OWNER/NAME or set GITHUB_REPOSITORY" >&2
  exit 2
fi

# --paginate prints one JSON object per page; -s gathers them. Output: one tab-separated line per
# superseded entry: id, size in bytes, ref, key.
stale="$("$GH" api --paginate "repos/$repo/actions/caches?per_page=100" | jq -rs '
  [.[].actions_caches[]]
  | map(. + {prefix: (.key | sub("(-[0-9a-f]{8,})+$"; ""))})
  | group_by([.prefix, .ref])[]
  | sort_by(.created_at) | reverse | .[1:][]
  | [.id, .size_in_bytes, .ref, .key] | @tsv
')"

count=0
bytes=0
failed=0
while IFS=$'\t' read -r id size ref key; do
  [[ -n $id ]] || continue
  count=$((count + 1))
  bytes=$((bytes + size))
  if [[ $apply == 1 ]]; then
    if "$GH" api -X DELETE "repos/$repo/actions/caches/$id" > /dev/null; then
      printf 'deleted\t%s\t%s\t%s\n' "$size" "$ref" "$key"
    else
      # Usually a 404: GitHub evicted it between the listing and the delete.
      echo "::warning::could not delete cache $id ($key on $ref)" >&2
      failed=$((failed + 1))
    fi
  else
    printf 'would delete\t%s\t%s\t%s\n' "$size" "$ref" "$key"
  fi
done <<< "$stale"

verb="would free"
[[ $apply == 1 ]] && verb="freed"
echo "superseded entries: $count, $verb $((bytes / 1048576)) MiB, failed deletes: $failed"
