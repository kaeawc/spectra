#!/usr/bin/env bash
# Fails when a PR changes what a frozen property file proves (#1229), unless it is approved.
#
#   scripts/check-frozen-properties.sh <base-ref> [head-ref]    # head defaults to HEAD
#
# verification/frozen.txt lists the frozen files (`kani <path>` or `file <path>`). A file is
# changed when its frozen region differs between base and head, or when its entry disappears
# from the manifest. PROPERTY_CHANGE_APPROVED=1 (the workflow sets it from the owner-applied
# `property-change` label) turns failures into a notice. Read-only: it only runs `git show`.
#
# The workflow runs this script as it is at the base commit, piped into `bash -s`, so a PR cannot
# weaken the check it is judged by. Everything is inside main, which runs only once bash has
# read the whole script from the pipe.
set -euo pipefail

manifest=verification/frozen.txt

# kani_blocks: every `#[cfg(kani)]` item of a Rust file, from the attribute to the brace that
# closes it, one whitespace-normalised line per source line, blank lines dropped.
kani_blocks() {
  awk '
    !on && /^[[:space:]]*#\[cfg\(kani\)\]/ { on = 1; depth = 0; opened = 0 }
    on {
      line = $0
      gsub(/[[:space:]]+/, " ", line); sub(/^ /, "", line); sub(/ $/, "", line)
      if (line != "") print line
      n = split($0, ch, "")
      for (i = 1; i <= n; i++) {
        if (ch[i] == "{") { depth++; opened = 1 }
        else if (ch[i] == "}") depth--
      }
      if (opened && depth <= 0) on = 0
    }
  '
}

# region <ref> <mode> <path>: the frozen text of the file at ref; "<absent>" when it is not there.
region() {
  local ref=$1 mode=$2 path=$3 text
  if ! text=$(git show "$ref:$path" 2>/dev/null); then
    echo "<absent>"
    return
  fi
  case "$mode" in
    file) printf '%s\n' "$text" ;;
    kani) printf '%s\n' "$text" | kani_blocks ;;
    *) echo "unknown mode $mode" >&2; exit 2 ;;
  esac
}

main() {
  local base=${1:?usage: check-frozen-properties.sh <base-ref> [head-ref]}
  local head=${2:-HEAD}

  if ! git show "$base:$manifest" >/dev/null 2>&1; then
    echo "no $manifest at $base: nothing is frozen yet"
    return 0
  fi

  local changed=() mode path head_entry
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
    return 0
  fi

  printf 'frozen property file changed: %s\n' "${changed[@]}" >&2
  if [ "${PROPERTY_CHANGE_APPROVED:-0}" = 1 ]; then
    echo "property-change label present: the owner signed off"
    return 0
  fi
  echo "A PR may add proofs but not change what is proved; the owner applies the 'property-change' label to approve." >&2
  return 1
}

main "$@"
