#!/usr/bin/env bash
# Fails when a PR changes what a frozen property file proves (#1229), unless it is approved.
#
#   scripts/check-frozen-properties.sh <base-ref> [head-ref]    # head defaults to HEAD
#
# verification/frozen.txt lists the frozen files (`kani <path>` or `file <path>`). A file is
# changed when its frozen region differs between base and head, or when its entry disappears
# from the manifest. PROPERTY_CHANGE_APPROVED=1 (the workflow sets it from the owner-applied
# label) turns failures into a notice. Read-only: it only runs `git show`.
set -euo pipefail

base=${1:?usage: check-frozen-properties.sh <base-ref> [head-ref]}
head=${2:-HEAD}
manifest=verification/frozen.txt

# region <ref> <mode> <path>: the frozen text of the file at ref; "<absent>" when it is not there.
region() {
  local ref=$1 mode=$2 path=$3 text
  if ! text=$(git show "$ref:$path" 2>/dev/null); then
    echo "<absent>"
    return
  fi
  case "$mode" in
    file) printf '%s\n' "$text" ;;
    kani)
      printf '%s\n' "$text" | awk '/^[[:space:]]*#\[cfg\(kani\)\]/ {on=1} on' |
        grep -E 'assert|assume|kani::(proof|unwind|stub|any)|cover' |
        sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' || true
      ;;
    *) echo "unknown mode $mode" >&2; exit 2 ;;
  esac
}

if ! git show "$base:$manifest" >/dev/null 2>&1; then
  echo "no $manifest at $base: nothing is frozen yet"
  exit 0
fi

changed=()
while read -r mode path; do
  case "$mode" in ''|'#'*) continue ;; esac
  head_entry=$(git show "$head:$manifest" 2>/dev/null | awk -v p="$path" '$2 == p {print $1}')
  if [ -z "$head_entry" ]; then
    changed+=("$path (dropped from $manifest)")
  elif [ "$(region "$base" "$mode" "$path")" != "$(region "$head" "$head_entry" "$path")" ]; then
    changed+=("$path")
  fi
done < <(git show "$base:$manifest")

if [ ${#changed[@]} -eq 0 ]; then
  echo "frozen property files unchanged"
  exit 0
fi

printf 'frozen property file changed: %s\n' "${changed[@]}" >&2
if [ "${PROPERTY_CHANGE_APPROVED:-0}" = 1 ]; then
  echo "property-change-approved label present: the owner signed off"
  exit 0
fi
echo "A PR may add proofs but not change what is proved; the owner applies the 'property-change-approved' label to approve." >&2
exit 1
