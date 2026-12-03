#!/usr/bin/env bats
# Tests scripts/cargo-heal.sh. Run: bats scripts/cargo-heal.bats

setup() {
  HEAL="$BATS_TEST_DIRNAME/cargo-heal.sh"
  FIX="$BATS_TEST_DIRNAME/testdata/cargo-heal"
  TMP="$(cd "$BATS_TEST_TMPDIR" && pwd -P)"
  WS="$TMP/ws"
  mkdir -p "$WS/target/debug/incremental/x"
  export HEAL_WORKSPACE_ROOT="$WS"
  export CARGO_TARGET_DIR="$WS/target"
}

@test "incremental: unstable fingerprints" {
  run "$HEAL" classify "$FIX/incremental-fingerprints.log"
  [ "$status" -eq 0 ]
  [ "$output" = incremental ]
}

@test "incremental: dep-graph load failure" {
  run "$HEAL" classify "$FIX/incremental-depgraph.log"
  [ "$output" = incremental ]
}

@test "crate: E0460 names the newer crate" {
  run "$HEAL" classify "$FIX/crate-e0460.log"
  [ "$output" = "crate:serde_core" ]
}

@test "crate: E0463 names the missing crate" {
  run "$HEAL" classify "$FIX/crate-e0463.log"
  [ "$output" = "crate:tokio" ]
}

@test "crate: E0786 names the crate" {
  run "$HEAL" classify "$FIX/crate-e0786.log"
  [ "$output" = "crate:regex_syntax" ]
}

@test "profile: metadata error with no crate name" {
  run "$HEAL" classify "$FIX/profile-e0786-unnamed.log"
  [ "$output" = profile ]
}

@test "disk: no space left on device" {
  run "$HEAL" classify "$FIX/disk-nospace.log"
  [ "$output" = disk ]
}

@test "none: an ordinary type error" {
  run "$HEAL" classify "$FIX/none-type-error.log"
  [ "$output" = none ]
}

@test "classify: missing log fails" {
  run "$HEAL" classify "$FIX/nope.log"
  [ "$status" -ne 0 ]
}

@test "repair incremental --dry-run prints disk then the rm, deletes nothing" {
  run "$HEAL" repair --dry-run incremental
  [ "$status" -eq 0 ]
  [[ "${lines[0]}" == "free disk on $WS/target: "* ]]
  [[ "$output" == *"would run: rm -rf $WS/target/debug/incremental"* ]]
  [ -d "$WS/target/debug/incremental/x" ]
}

@test "repair crate --dry-run plans cargo clean -p" {
  run "$HEAL" repair --dry-run crate:serde_core
  [ "$status" -eq 0 ]
  [[ "$output" == *"would run: cargo clean -p serde_core"* ]]
}

@test "repair profile --dry-run plans cargo clean --profile" {
  run "$HEAL" repair --dry-run --profile release profile
  [[ "$output" == *"would run: cargo clean --profile release"* ]]
}

@test "repair full --dry-run plans cargo clean" {
  run "$HEAL" repair --dry-run full
  [[ "$output" == *"would run: cargo clean"* ]]
}

@test "repair disk stops non-zero after reporting free disk" {
  run "$HEAL" repair --dry-run disk
  [ "$status" -eq 2 ]
  [[ "${lines[0]}" == "free disk on "* ]]
  [[ "$output" == *"disk is the cause"* ]]
}

@test "repair none is refused" {
  run "$HEAL" repair --dry-run none
  [ "$status" -ne 0 ]
}

@test "repair refuses a target dir outside the workspace" {
  mkdir -p "$TMP/elsewhere/debug/incremental"
  CARGO_TARGET_DIR="$TMP/elsewhere" run "$HEAL" repair --dry-run incremental
  [ "$status" -ne 0 ]
  [[ "$output" == *"outside the workspace"* ]]
  [ -d "$TMP/elsewhere/debug/incremental" ]
}

@test "repair refuses a target dir under the cargo home" {
  mkdir -p "$WS/.cargo/target"
  CARGO_HOME="$WS/.cargo" CARGO_TARGET_DIR="$WS/.cargo/target" run "$HEAL" repair --dry-run full
  [ "$status" -ne 0 ]
  [[ "$output" == *"cargo home"* ]]
}

@test "repair refuses a '..' escape in the target dir" {
  CARGO_TARGET_DIR="$WS/target/../.." run "$HEAL" repair --dry-run incremental
  [ "$status" -ne 0 ]
}

@test "repair refuses a symlinked incremental dir" {
  rm -rf "$WS/target/debug/incremental"
  mkdir -p "$TMP/victim"
  ln -s "$TMP/victim" "$WS/target/debug/incremental"
  run "$HEAL" repair --dry-run incremental
  [ "$status" -ne 0 ]
  [[ "$output" == *"symlink"* ]]
}

@test "repair rejects a bad profile name" {
  run "$HEAL" repair --dry-run --profile '../x' incremental
  [ "$status" -ne 0 ]
}
