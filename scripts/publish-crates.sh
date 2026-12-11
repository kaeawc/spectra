#!/usr/bin/env bash
set -euo pipefail

# Publishes the workspace's publishable crates (kae-spectra and its dependency closure) to
# crates.io with `cargo publish --workspace --locked`, for the release workflow's publish-crates
# job (#817).
#
#   publish-crates.sh --check-tag <vX.Y.Z>   fail unless the tag is v<workspace version>
#   publish-crates.sh --dry-run              package and verify every crate; uploads nothing
#   publish-crates.sh                        publish (needs CARGO_REGISTRY_TOKEN)
#
# A publish resumes: a crate whose version is already on crates.io (an earlier run, or a crate
# whose own version did not change) is excluded and the rest go on; when every crate is, the run
# is done. verification/tla/PublishCrates.tla models this resume. crates.io rate-limits new
# crates (HTTP 429): the script waits until the time the response names, or backs off, and
# tries again. Other failures stop the run.
#
# Environment (tests):
#   PUBLISH_CARGO         cargo to run (default cargo)
#   PUBLISH_SLEEP         sleep command (default sleep)
#   PUBLISH_MAX_ATTEMPTS  cargo publish runs before giving up (default 40)
#   PUBLISH_BACKOFF       first fallback wait in seconds, doubled per retry (default 60)
#   PUBLISH_BACKOFF_MAX   longest wait in seconds (default 1200)

CARGO="${PUBLISH_CARGO:-cargo}"
SLEEP="${PUBLISH_SLEEP:-sleep}"
MAX_ATTEMPTS="${PUBLISH_MAX_ATTEMPTS:-40}"
BACKOFF="${PUBLISH_BACKOFF:-60}"
BACKOFF_MAX="${PUBLISH_BACKOFF_MAX:-1200}"

usage() {
  sed -n '7,9p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 64
}

# Prints "<name> <version>" for each publishable workspace member.
publishable() {
  "$CARGO" metadata --no-deps --format-version 1 --locked |
    jq -r '.packages[] | select(.publish != []) | "\(.name) \(.version)"'
}

check_tag() {
  local tag="$1" want workspace name version
  want="${tag#v}"
  workspace=$("$CARGO" pkgid -p kae-spectra)
  workspace="${workspace##*@}"
  if [[ "$workspace" != "$want" ]]; then
    echo "tag $tag does not match the workspace version $workspace" >&2
    return 1
  fi
  while read -r name version; do
    if [[ "$version" != "$want" ]]; then
      echo "::warning::$name is $version, not $want: it publishes only if $version is not on crates.io yet"
    fi
  done < <(publishable)
  echo "tag $tag matches the workspace version $workspace"
}

# Seconds to wait after a 429, from "Please try again after <date>" when GNU date can read it.
rate_limit_wait() {
  local log="$1" fallback="$2" when until now wait
  when=$(sed -n 's/.*[Tt]ry again after \(.*[0-9][0-9]:[0-9][0-9]:[0-9][0-9] [A-Z]*\).*/\1/p' "$log" | tail -n 1)
  if [[ -n "$when" ]] && until=$(date -u -d "$when" +%s 2>/dev/null); then
    now=$(date -u +%s)
    wait=$((until - now + 5))
    if ((wait > 0 && wait <= BACKOFF_MAX)); then
      echo "$wait"
      return
    fi
  fi
  echo "$fallback"
}

# Succeeds when every publishable crate is in the exclude list ("--exclude <name>" pairs).
all_excluded() {
  local excluded=" $* " name version
  while read -r name version; do
    [[ "$excluded" == *" --exclude $name "* ]] || return 1
  done < <(publishable)
}

# Prints the crate the failed run found already published, or nothing.
already_published() {
  local log="$1" name
  name=$(sed -n 's/.*crate \([A-Za-z0-9_-]*\)@[0-9][^ ]* already exists.*/\1/p' "$log" | tail -n 1)
  if [[ -z "$name" ]] && grep -q 'is already uploaded' "$log"; then
    name=$(sed -n 's/^ *Uploading \([A-Za-z0-9_-]*\) v.*/\1/p' "$log" | tail -n 1)
  fi
  echo "$name"
}

publish() {
  local dry_run="$1" attempt=0 wait="$BACKOFF" status name delay log
  local -a excludes=() args
  if [[ "$dry_run" != true && -z "${CARGO_REGISTRY_TOKEN:-}" ]]; then
    echo "CARGO_REGISTRY_TOKEN is not set" >&2
    return 1
  fi
  log=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/publish-crates.XXXXXX")
  trap 'rm -f "$log"' RETURN
  while ((attempt < MAX_ATTEMPTS)); do
    attempt=$((attempt + 1))
    args=(publish --workspace --locked)
    [[ "$dry_run" == true ]] && args+=(--dry-run)
    args+=(${excludes[@]+"${excludes[@]}"})
    echo "+ $CARGO ${args[*]}"
    status=0
    "$CARGO" "${args[@]}" 2>&1 | tee "$log" || status=${PIPESTATUS[0]}
    if ((status == 0)); then
      return 0
    fi
    name=$(already_published "$log")
    if [[ -n "$name" ]]; then
      if [[ " ${excludes[*]-} " == *" --exclude $name "* ]]; then
        echo "$name is already published but was excluded; stopping" >&2
        return 1
      fi
      echo "::notice::$name is already on crates.io; continuing without it"
      excludes+=(--exclude "$name")
      # A run that crashed after its last upload leaves nothing to publish, and cargo refuses a
      # workspace with every member excluded: the rerun is done, not failed (#1228).
      if all_excluded "${excludes[@]}"; then
        echo "every publishable crate is already on crates.io"
        return 0
      fi
      continue
    fi
    if grep -qE 'status 429|Too Many Requests' "$log"; then
      delay=$(rate_limit_wait "$log" "$wait")
      echo "::notice::crates.io rate limit (attempt $attempt/$MAX_ATTEMPTS); waiting ${delay}s"
      "$SLEEP" "$delay"
      wait=$((wait * 2 > BACKOFF_MAX ? BACKOFF_MAX : wait * 2))
      continue
    fi
    return "$status"
  done
  echo "gave up after $MAX_ATTEMPTS attempts" >&2
  return 1
}

case "${1:-}" in
  --check-tag)
    [[ $# -eq 2 ]] || usage
    check_tag "$2"
    ;;
  --dry-run)
    [[ $# -eq 1 ]] || usage
    publish true
    ;;
  "")
    publish false
    ;;
  *)
    usage
    ;;
esac
