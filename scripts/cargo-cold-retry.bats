#!/usr/bin/env bats
# Tests scripts/cargo-cold-retry.sh. Run: bats scripts/cargo-cold-retry.bats

setup() {
  RETRY="$BATS_TEST_DIRNAME/cargo-cold-retry.sh"
  FIX="$BATS_TEST_DIRNAME/testdata/cargo-heal"
  TMP="$(cd "$BATS_TEST_TMPDIR" && pwd -P)"
  export RUNNER_TEMP="$TMP"
  export GITHUB_ENV="$TMP/github_env"
  : > "$GITHUB_ENV"
  # A cargo stand-in that records each clean.
  export COLD_RETRY_CARGO="$TMP/cargo"
  printf '#!/usr/bin/env bash\necho "$*" >> "%s/cargo.calls"\n' "$TMP" > "$COLD_RETRY_CARGO"
  chmod +x "$COLD_RETRY_CARGO"
  # A build stand-in: it prints $LOG and exits $FIRST on its first run, then exits $THEN.
  BUILD="$TMP/build"
  cat > "$BUILD" <<EOF
#!/usr/bin/env bash
n=\$(cat "$TMP/runs" 2>/dev/null || echo 0); n=\$((n + 1)); echo "\$n" > "$TMP/runs"
if [ "\$n" -eq 1 ]; then cat "\$LOG" >&2; exit "\$FIRST"; fi
echo "run \$n"; exit "\$THEN"
EOF
  chmod +x "$BUILD"
}

runs() { cat "$TMP/runs"; }

@test "success: runs once, no clean, no marker" {
  LOG="$FIX/none-type-error.log" FIRST=0 THEN=0 run "$RETRY" "$BUILD"
  [ "$status" -eq 0 ]
  [ "$(runs)" = 1 ]
  [ ! -e "$TMP/cargo.calls" ]
  [ ! -s "$GITHUB_ENV" ]
}

@test "ordinary failure: keeps the status, no retry, no clean" {
  LOG="$FIX/none-type-error.log" FIRST=101 THEN=0 run "$RETRY" "$BUILD"
  [ "$status" -eq 101 ]
  [ "$(runs)" = 1 ]
  [ ! -e "$TMP/cargo.calls" ]
  [ ! -s "$GITHUB_ENV" ]
  [[ "$output" != *"::notice"* ]]
}

@test "E0786 (truncated .rmeta): notice, cargo clean, one retry that passes, no-save marker" {
  LOG="$FIX/crate-e0786.log" FIRST=101 THEN=0 run "$RETRY" "$BUILD"
  [ "$status" -eq 0 ]
  [ "$(runs)" = 2 ]
  [ "$(cat "$TMP/cargo.calls")" = clean ]
  grep -qx 'CARGO_COLD_RETRY=true' "$GITHUB_ENV"
  [[ "$output" == *"::notice title=Cold retry::"*"(crate:regex_syntax)"* ]]
  [[ "$output" == *"run 2"* ]]
}

@test "the retry runs once only: a second failure is the step's status" {
  LOG="$FIX/crate-e0460.log" FIRST=101 THEN=101 run "$RETRY" "$BUILD"
  [ "$status" -eq 101 ]
  [ "$(runs)" = 2 ]
  [ "$(wc -l < "$TMP/cargo.calls" | tr -d ' ')" = 1 ]
  grep -qx 'CARGO_COLD_RETRY=true' "$GITHUB_ENV"
}

@test "every cargo-heal signature triggers the retry" {
  for f in crate-e0460 crate-e0463 crate-e0786 profile-e0786-unnamed \
    incremental-fingerprints incremental-depgraph disk-nospace; do
    rm -f "$TMP/runs" "$TMP/cargo.calls"
    LOG="$FIX/$f.log" FIRST=101 THEN=0 run "$RETRY" "$BUILD"
    [ "$status" -eq 0 ] || { echo "$f: status $status"; return 1; }
    [ "$(runs)" = 2 ] || { echo "$f: runs $(runs)"; return 1; }
  done
}

@test "without GITHUB_ENV (local run) it still retries" {
  unset GITHUB_ENV
  LOG="$FIX/incremental-depgraph.log" FIRST=101 THEN=0 run "$RETRY" "$BUILD"
  [ "$status" -eq 0 ]
  [ "$(runs)" = 2 ]
}

@test "no command: usage, exit 64" {
  run "$RETRY"
  [ "$status" -eq 64 ]
}
