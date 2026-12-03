#!/usr/bin/env bash
# Detect and recover from a corrupt Cargo build cache.
#
#   cargo-heal.sh classify <log>
#       Print one of: incremental, crate:<name>, profile, disk, none.
#   cargo-heal.sh repair [--dry-run] [--profile <p>] <class>
#       Run the cheapest recovery step for the class (the ladder):
#         incremental  rm -rf <target>/<profile>/incremental
#         crate:<name> cargo clean -p <name>
#         profile      cargo clean --profile <p>
#         full         cargo clean            (last resort)
#       disk stops with a non-zero exit: free space first. If the build still
#       fails after a step, rerun with the next class on the ladder.
#
# Deletion is confined to the workspace's target directory (CARGO_TARGET_DIR, else
# `cargo metadata`). Nothing under ~/.cargo is ever touched. Compatible with bash 3.2.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"
ROOT="${HEAL_WORKSPACE_ROOT:-$(dirname "$HERE")}"

die() { echo "cargo-heal: $*" >&2; exit "${2:-1}"; }

usage() {
  sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 64
}

classify() {
  local log=$1 line name
  [ -f "$log" ] || die "no such log: $log" 66
  if grep -qi 'no space left on device' "$log"; then echo disk; return; fi
  if grep -qiE 'unstable fingerprints|failed to load dep[- ]graph|error loading dep[- ]graph|incremental compilation error' "$log"; then
    echo incremental; return
  fi
  line=$(grep -E "E0460|E0463|E0786|found possibly newer version of crate|can't find crate for|invalid metadata files" "$log" | head -n 1 || true)
  [ -n "$line" ] || { echo none; return; }
  # shellcheck disable=SC2016 # the backticks are literal characters in rustc's output
  name=$(printf '%s\n' "$line" | sed -n 's/.*crate\( for\)\{0,1\} `\([A-Za-z0-9_-]*\)`.*/\2/p' | head -n 1)
  if [ -n "$name" ]; then echo "crate:$name"; else echo profile; fi
}

# Print the absolute, symlink-resolved target directory, or die.
resolve_target() {
  local t="${CARGO_TARGET_DIR:-}" real root
  if [ -z "$t" ]; then
    t=$(cd "$ROOT" && cargo metadata --format-version 1 --no-deps 2>/dev/null |
      sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | head -n 1) || true
    [ -n "$t" ] || t="$ROOT/target"
  fi
  case "$t" in /*) ;; *) t="$PWD/$t" ;; esac
  case "/$t/" in */../*) die "target dir contains '..': $t" ;; esac
  [ -d "$t" ] || die "target dir does not exist, nothing to repair: $t"
  real=$(cd "$t" && pwd -P)
  root=$(cd "$ROOT" && pwd -P)
  case "$real/" in
    "$root"/*) ;;
    *) die "refusing target dir outside the workspace ($root): $real" ;;
  esac
  [ "$real" != "$root" ] || die "refusing to treat the workspace root as the target dir"
  case "$real/" in
    "$HOME/.cargo/"* | "${CARGO_HOME:-$HOME/.cargo}/"*) die "refusing to touch the cargo home: $real" ;;
  esac
  printf '%s\n' "$real"
}

free_disk() {
  local kb
  kb=$(df -k "$1" | awk 'NR==2 {print $4}')
  echo "free disk on $1: $((kb / 1024)) MiB"
}

# Delete $2 only when it is provably an `incremental` dir inside the target dir $1.
safe_rm_incremental() {
  local target=$1 path=$2 dry=$3 real
  [ -n "$path" ] || die "refusing to delete an empty path"
  case "$path" in /*) ;; *) die "refusing relative path: $path" ;; esac
  [ "$(basename "$path")" = incremental ] || die "refusing path not ending in /incremental: $path"
  case "$path/" in "$target"/*) ;; *) die "refusing path outside the target dir: $path" ;; esac
  case "/$path/" in */../*) die "refusing path with '..': $path" ;; esac
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then echo "nothing to delete: $path"; return; fi
  [ ! -L "$path" ] || die "refusing symlink: $path"
  real=$(cd "$path" && pwd -P)
  case "$real/" in "$target"/*) ;; *) die "refusing path that resolves outside the target dir: $real" ;; esac
  if [ "$dry" = 1 ]; then echo "would run: rm -rf $path"; return; fi
  echo "running: rm -rf $path"
  rm -rf -- "$path"
}

run_cargo_clean() {
  local target=$1 dry=$2
  shift 2
  if [ "$dry" = 1 ]; then echo "would run: cargo clean $*"; return; fi
  echo "running: cargo clean $*"
  CARGO_TARGET_DIR="$target" cargo clean "$@"
}

repair() {
  local dry=0 profile=debug class="" target dir name
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) dry=1 ;;
      --profile) shift; [ $# -gt 0 ] || usage; profile=$1 ;;
      -*) usage ;;
      *) [ -z "$class" ] || usage; class=$1 ;;
    esac
    shift
  done
  [ -n "$class" ] || usage
  printf '%s\n' "$profile" | grep -qE '^[A-Za-z0-9_-]+$' || die "invalid profile name: $profile"
  target=$(resolve_target)
  free_disk "$target"
  case "$class" in
    disk) die "the disk is the cause (no space left): free space, then rebuild; nothing was deleted" 2 ;;
    none) die "class none: not a cache problem, treat it as a code error; nothing was deleted" 3 ;;
    incremental)
      # cargo keeps the dev and test profiles in debug/ and bench in release/.
      dir=$profile
      case "$profile" in dev | test) dir=debug ;; bench) dir=release ;; esac
      safe_rm_incremental "$target" "$target/$dir/incremental" "$dry"
      echo "next if it still fails: repair crate:<name>, then profile, then full" ;;
    crate:*)
      name=${class#crate:}
      printf '%s\n' "$name" | grep -qE '^[A-Za-z0-9_-]+$' || die "invalid crate name: $name"
      run_cargo_clean "$target" "$dry" -p "$name"
      echo "next if it still fails: repair profile, then full" ;;
    profile)
      run_cargo_clean "$target" "$dry" --profile "$profile"
      echo "next if it still fails: repair full" ;;
    full)
      run_cargo_clean "$target" "$dry" ;;
    *) die "unknown class: $class" 64 ;;
  esac
}

main() {
  [ $# -ge 1 ] || usage
  local cmd=$1
  shift
  case "$cmd" in
    classify) [ $# -eq 1 ] || usage; classify "$1" ;;
    repair) repair "$@" ;;
    *) usage ;;
  esac
}

main "$@"
