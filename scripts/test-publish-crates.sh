#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/publish-crates.sh against a fake cargo that plays back scripted publish
# outcomes. Needs jq; no network, no token, nothing is published.

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/publish-crates.sh"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The fake cargo: `publish` pops the next outcome from $WORK/outcomes and logs its arguments to
# $WORK/calls; `metadata` and `pkgid` describe a workspace at 0.4.0 whose protocol crate is 0.3.0.
cat > "$WORK/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  pkgid) echo "path+file:///w/crates/cli#kae-spectra@0.4.0" ;;
  metadata)
    echo '{"packages":[{"name":"kae-spectra","version":"0.4.0","publish":null},{"name":"kae-spectra-protocol","version":"0.3.0","publish":null},{"name":"spectra-contract","version":"0.4.0","publish":[]}]}'
    ;;
  publish)
    shift
    echo "$*" >> "$FAKE_DIR/calls"
    outcome=$(head -n 1 "$FAKE_DIR/outcomes")
    tail -n +2 "$FAKE_DIR/outcomes" > "$FAKE_DIR/outcomes.next"
    mv "$FAKE_DIR/outcomes.next" "$FAKE_DIR/outcomes"
    case "$outcome" in
      ok) echo "   Uploading kae-spectra v0.4.0" ;;
      exists:*) echo "error: crate ${outcome#exists:}@0.4.0 already exists on crates.io index"; exit 101 ;;
      uploaded:*)
        echo "   Uploading ${outcome#uploaded:} v0.4.0 (/w/crates/x)"
        echo "error: failed to publish to registry at https://crates.io"
        echo ""
        echo "Caused by:"
        echo "  the remote server responded with an error (status 400 Bad Request): crate version \`0.4.0\` is already uploaded"
        exit 101
        ;;
      429)
        echo "error: the remote server responded with an error (status 429 Too Many Requests): You have published too many new crates in a short period of time. Please try again after ${FAKE_AFTER:-Mon, 07 Dec 2020 12:00:00 GMT} or email help@crates.io to have your limit increased."
        exit 101
        ;;
      *) echo "error: could not compile"; exit 101 ;;
    esac
    ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$WORK/cargo"

cat > "$WORK/sleep" <<'EOF'
#!/usr/bin/env bash
echo "$1" >> "$FAKE_DIR/sleeps"
EOF
chmod +x "$WORK/sleep"

# run <outcomes...> -- <script args...>: plays the outcomes; sets $status, $calls, $sleeps, $out.
run() {
  rm -f "$WORK/calls" "$WORK/sleeps"
  : > "$WORK/outcomes"
  while [[ "$1" != -- ]]; do
    echo "$1" >> "$WORK/outcomes"
    shift
  done
  shift
  status=0
  out=$(FAKE_DIR="$WORK" PUBLISH_CARGO="$WORK/cargo" PUBLISH_SLEEP="$WORK/sleep" \
    PUBLISH_BACKOFF=60 PUBLISH_BACKOFF_MAX="${PUBLISH_BACKOFF_MAX:-1200}" PUBLISH_MAX_ATTEMPTS="${MAX:-40}" \
    CARGO_REGISTRY_TOKEN="${TOKEN-fake}" TMPDIR="$WORK" bash "$SCRIPT" "$@" 2>&1) || status=$?
  calls=$(cat "$WORK/calls" 2>/dev/null || true)
  sleeps=""
  if [[ -f "$WORK/sleeps" ]]; then
    sleeps=$(tr '\n' ' ' < "$WORK/sleeps")
  fi
}

check() {
  local name="$1" want="$2" got="$3"
  if [[ "$got" == "$want" ]]; then
    echo "PASS: $name"
  else
    echo "FAIL: $name: want '$want', got '$got'"
    fail=1
  fi
}

run -- --check-tag v0.4.0
check "matching tag passes" 0 "$status"
check "a crate at another version warns" 1 "$(grep -c '::warning::kae-spectra-protocol is 0.3.0' <<< "$out")"

run -- --check-tag v0.4.1
check "mismatched tag fails" 1 "$status"

run -- --check-tag 0.4.0
check "a tag without v is stripped the same way" 0 "$status"

run ok -- --dry-run
check "dry run passes --dry-run" "--workspace --locked --dry-run" "$calls"

TOKEN='' run ok --
check "publish without a token fails" 1 "$status"
check "publish without a token runs no cargo publish" "" "$calls"

run ok --
check "clean publish" 0 "$status"
check "clean publish runs once" "--workspace --locked" "$calls"

run exists:kae-spectra-base exists:kae-spectra-sys ok --
check "resume excludes published crates" 0 "$status"
check "resume excludes one crate per run" "--workspace --locked
--workspace --locked --exclude kae-spectra-base
--workspace --locked --exclude kae-spectra-base --exclude kae-spectra-sys" "$calls"

run exists:kae-spectra-protocol exists:kae-spectra --
check "a rerun with every crate published succeeds" 0 "$status"
check "a rerun with every crate published stops before an empty cargo run" "--workspace --locked
--workspace --locked --exclude kae-spectra-protocol" "$calls"

run uploaded:kae-spectra-host ok --
check "already uploaded resumes from the Uploading line" "--workspace --locked
--workspace --locked --exclude kae-spectra-host" "$calls"

run exists:kae-spectra-base exists:kae-spectra-base --
check "a crate found published twice stops the run" 1 "$status"

run 429 429 429 ok --
check "429 retries until it publishes" 0 "$status"
check "429 backs off" 4 "$(wc -l <<< "$calls" | tr -d ' ')"
check "429 doubles the fallback wait" "60 120 240 " "$sleeps"

MAX=2 PUBLISH_BACKOFF_MAX=100 run 429 429 429 --
check "the wait is capped" "60 100 " "$sleeps"

# GNU date reads the time crates.io names; BSD date cannot, and the fallback above applies.
if date -u -d "@0" +%s > /dev/null 2>&1; then
  FAKE_AFTER=$(date -u -d "@$(($(date -u +%s) + 300))" '+%a, %d %b %Y %H:%M:%S GMT')
  export FAKE_AFTER
  run 429 ok --
  unset FAKE_AFTER
  waited=${sleeps% }
  if ((waited >= 300 && waited <= 306)); then
    echo "PASS: 429 waits until the time crates.io names"
  else
    echo "FAIL: 429 waits until the time crates.io names: got '$waited'"
    fail=1
  fi
fi

run 429 exists:kae-spectra-base ok --
check "a rate limit then a resume" 0 "$status"
check "the resume after a rate limit excludes the uploaded crate" "--workspace --locked
--workspace --locked
--workspace --locked --exclude kae-spectra-base" "$calls"

MAX=2 run 429 429 429 --
check "gives up after the attempt cap" 1 "$status"
check "the attempt cap bounds cargo runs" 2 "$(wc -l <<< "$calls" | tr -d ' ')"

run broken --
check "another failure stops the run" 101 "$status"
check "another failure is not retried" "--workspace --locked" "$calls"

exit "$fail"
