#!/usr/bin/env bash
#
# Runs the Rust helper's launchd VM suite (crates/helper/tests/launchd_vm.rs) in a disposable Tart
# VM on an Apple silicon Mac, then deletes the VM. It runs locally on the owner's Mac, not in CI.
# See docs/design/helper-vm-test.md.
#
#   scripts/helper-vm-test.sh [--image ghcr.io/cirruslabs/macos-sequoia-base:latest]
#
# No certificate is needed. The signing identity is a self-signed code-signing certificate
# generated inside the VM; the helper accepts it only in a build compiled with
# `--cfg spectra_vm_test`, which this script sets and a release build refuses.
#
# Bash 3.2 compatible (the macOS /bin/bash).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="ghcr.io/cirruslabs/macos-sequoia-base:latest"
GUEST_DIR="/private/var/tmp/spectra-vm"
TARGET="aarch64-apple-darwin"
BOOT_TIMEOUT=600
EXPECTED_SCENARIOS=8
RESULTS=""
KEEP_VM=0
DRY_RUN=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
VM="spectra-helper-vm-$STAMP-$$"
WORK=""
PAYLOAD=""
VM_CREATED=0
RUN_PID=""
STEP=0
SUITE_RC=0

usage() {
  cat <<EOF2
usage: scripts/helper-vm-test.sh [options]

Clones a Tart macOS image into a throwaway VM, creates a self-signed code-signing identity inside
it, signs the helper and a fixture daemon with it, runs the launchd disable/enable suite as root
(SPECTRA_VM_TEST=1) against the real launchctl, copies the results out, and deletes the VM.

  --image REF                Tart base image (default: $IMAGE).
                             Needs the Tart guest agent: a Cirrus Labs "-base" image.
  --vm-name NAME             name of the throwaway VM (default: spectra-helper-vm-<time>-<pid>)
  --results DIR              where results go (default: helper-vm-results/<UTC timestamp>)
  --boot-timeout SECONDS     how long to wait for the guest agent (default: $BOOT_TIMEOUT)
  --keep-vm                  stop but do not delete the VM (debugging only)
  --dry-run                  print the steps and commands; change nothing
  -h, --help                 show this help

Needs on the host: Apple silicon macOS, tart, and a Rust toolchain with the $TARGET target.
Exit status: 0 suite passed, 1 suite failed or a step failed, 2 usage.
EOF2
}

die() {
  echo "helper-vm-test: $*" >&2
  exit 1
}

usage_error() {
  echo "helper-vm-test: $*" >&2
  echo "Run with --help for usage." >&2
  exit 2
}

need_value() {
  [ "$1" -ge 2 ] || usage_error "$2 needs a value"
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --image) need_value $# "$1"; IMAGE="$2"; shift 2 ;;
      --image=*) IMAGE="${1#*=}"; shift ;;
      --vm-name) need_value $# "$1"; VM="$2"; shift 2 ;;
      --vm-name=*) VM="${1#*=}"; shift ;;
      --results) need_value $# "$1"; RESULTS="$2"; shift 2 ;;
      --results=*) RESULTS="${1#*=}"; shift ;;
      --boot-timeout) need_value $# "$1"; BOOT_TIMEOUT="$2"; shift 2 ;;
      --boot-timeout=*) BOOT_TIMEOUT="${1#*=}"; shift ;;
      --keep-vm) KEEP_VM=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h | --help) usage; exit 0 ;;
      *) usage_error "unknown argument: $1" ;;
    esac
  done
  case "$BOOT_TIMEOUT" in
    '' | *[!0-9]*) usage_error "--boot-timeout must be a whole number of seconds" ;;
  esac
  case "$VM" in
    '' | *[!A-Za-z0-9._-]*) usage_error "--vm-name may hold only letters, digits, '.', '_' and '-'" ;;
  esac
  [ -n "$RESULTS" ] || RESULTS="$ROOT/helper-vm-results/$STAMP"
  # Resolve a relative path now: main changes to the repository root.
  case "$RESULTS" in /*) ;; *) RESULTS="$PWD/$RESULTS" ;; esac
}

step() {
  STEP=$((STEP + 1))
  printf '\n==> %d. %s\n' "$STEP" "$1"
}

# show prints a command with shell quoting; run shows it, then runs it unless this is a dry run.
show() {
  printf '    $'
  printf ' %q' "$@"
  printf '\n'
}

run() {
  show "$@"
  [ "$DRY_RUN" = 1 ] || "$@"
}

# showline prints a pipeline or redirection that run cannot express.
showline() {
  printf '    $ %s\n' "$1"
}

gexec() {
  run tart exec "$VM" "$@"
}

cleanup() {
  local rc=$?
  set +e
  if [ "$VM_CREATED" = 1 ]; then
    if [ "$KEEP_VM" = 1 ]; then
      tart stop "$VM" >/dev/null 2>&1
      echo "helper-vm-test: kept VM $VM; delete it with: tart delete $VM" >&2
    else
      echo "==> Stopping and deleting VM $VM"
      tart stop "$VM" >/dev/null 2>&1
      if [ -n "$RUN_PID" ]; then
        kill "$RUN_PID" >/dev/null 2>&1
        wait "$RUN_PID" >/dev/null 2>&1
      fi
      if ! tart delete "$VM"; then
        echo "helper-vm-test: could not delete VM $VM; delete it by hand: tart delete $VM" >&2
        [ "$rc" != 0 ] || rc=1
      fi
    fi
  fi
  [ -z "$WORK" ] || rm -rf "$WORK"
  exit "$rc"
}

check_host() {
  step "Check the host: Apple silicon macOS with tart (guest agent exec) and cargo"
  if [ "$DRY_RUN" = 1 ]; then
    showline 'uname -s = Darwin, uname -m = arm64; tart exec --help; cargo --version'
    showline "rustup target list --installed | grep $TARGET"
    return
  fi
  [ "$(uname -s)" = Darwin ] || die "Tart runs only on macOS"
  [ "$(uname -m)" = arm64 ] || die "Tart runs macOS guests only on Apple silicon"
  command -v tart >/dev/null 2>&1 || die "tart not found; install it with: brew install cirruslabs/cli/tart"
  tart exec --help >/dev/null 2>&1 || die "this tart has no 'exec' command; upgrade tart"
  command -v cargo >/dev/null 2>&1 || die "cargo not found"
  if command -v rustup >/dev/null 2>&1; then
    rustup target list --installed | grep -qx "$TARGET" || die "missing Rust target; run: rustup target add $TARGET"
  fi
}

# test_binary prints the path cargo built for the launchd_vm test, from its "Executable" line.
test_binary() {
  sed -n 's/^ *Executable tests\/launchd_vm\.rs (\(.*\))$/\1/p' "$1" | tail -n 1
}

build_payload() {
  step "Build the suite, the helper and the fixture daemon for $TARGET (debug, --cfg spectra_vm_test)"
  # Debug on purpose: the helper's build script refuses the cfg in a release build.
  local tdir="$ROOT/target/helper-vm" log bin
  if [ "$DRY_RUN" = 1 ]; then
    PAYLOAD="/tmp/tmp.XXXXXXXX/payload"
    log="/tmp/tmp.XXXXXXXX/cargo-test.log"
  else
    WORK="$(mktemp -d)"
    PAYLOAD="$WORK/payload"
    log="$WORK/cargo-test.log"
    mkdir -p "$PAYLOAD"
  fi
  showline "RUSTFLAGS='--cfg spectra_vm_test' cargo test -p kae-spectra-helper --test launchd_vm --no-run --target $TARGET --target-dir $tdir 2>$log"
  showline "RUSTFLAGS='--cfg spectra_vm_test' cargo build -p kae-spectra-helper --bin spectra-helper --example vmfixture --target $TARGET --target-dir $tdir"
  if [ "$DRY_RUN" = 0 ]; then
    RUSTFLAGS="--cfg spectra_vm_test" cargo test -p kae-spectra-helper --test launchd_vm --no-run \
      --target "$TARGET" --target-dir "$tdir" 2>"$log" || { cat "$log" >&2; die "cargo test --no-run failed"; }
    cat "$log" >&2
    bin="$(test_binary "$log")"
    [ -n "$bin" ] || die "could not find the built launchd_vm test binary"
    [ -f "$bin" ] || bin="$ROOT/$bin"
    [ -f "$bin" ] || die "the built launchd_vm test binary is missing: $bin"
    RUSTFLAGS="--cfg spectra_vm_test" cargo build -p kae-spectra-helper --bin spectra-helper --example vmfixture \
      --target "$TARGET" --target-dir "$tdir"
    cp "$bin" "$PAYLOAD/launchd_vm"
    cp "$tdir/$TARGET/debug/spectra-helper" "$PAYLOAD/spectra-helper"
    cp "$tdir/$TARGET/debug/examples/vmfixture" "$PAYLOAD/vmfixture"
    cp scripts/helper-vm/guest.sh "$PAYLOAD/guest.sh"
  else
    showline "cp <launchd_vm test binary> <spectra-helper> <vmfixture> scripts/helper-vm/guest.sh $PAYLOAD"
  fi
}

# probe_agent <deadline>: one tart exec probe, killed if it runs past 30s or past the boot
# deadline (SECONDS). macOS has no timeout(1).
probe_agent() {
  local limit=$((SECONDS + 30)) pid
  [ "$limit" -le "$1" ] || limit="$1"
  tart exec "$VM" /usr/bin/true >/dev/null 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$SECONDS" -ge "$limit" ]; then
      kill "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      return 1
    fi
    sleep 1
  done
  wait "$pid"
}

boot_vm() {
  step "Clone the base image into a throwaway VM"
  run tart clone "$IMAGE" "$VM"
  [ "$DRY_RUN" = 1 ] || VM_CREATED=1

  step "Boot it headless"
  showline "tart run --no-graphics $VM > $RESULTS/tart-run.log 2>&1 &"
  if [ "$DRY_RUN" = 0 ]; then
    mkdir -p "$RESULTS"
    tart run --no-graphics "$VM" >"$RESULTS/tart-run.log" 2>&1 &
    RUN_PID=$!
  fi

  step "Wait for the Tart guest agent (up to ${BOOT_TIMEOUT}s)"
  showline "until tart exec $VM /usr/bin/true; do sleep 5; done   # each probe bounded"
  [ "$DRY_RUN" = 1 ] && return 0
  local deadline=$((SECONDS + BOOT_TIMEOUT))
  until probe_agent "$deadline"; do
    kill -0 "$RUN_PID" 2>/dev/null || die "tart run exited; see $RESULTS/tart-run.log"
    [ "$SECONDS" -lt "$deadline" ] || die "the guest agent did not answer within ${BOOT_TIMEOUT}s"
    sleep 5
  done
}

copy_in() {
  step "Copy the suite, the helper, the fixture and guest.sh into the VM"
  gexec /bin/mkdir -m 0700 -p "$GUEST_DIR"
  showline "tar -C $PAYLOAD -cf - . | tart exec -i $VM /usr/bin/tar -xf - -C $GUEST_DIR"
  if [ "$DRY_RUN" = 0 ]; then
    tar -C "$PAYLOAD" -cf - . | tart exec -i "$VM" /usr/bin/tar -xf - -C "$GUEST_DIR"
  fi
}

sign_and_test() {
  step "Create the self-signed test identity inside the VM"
  gexec /bin/bash "$GUEST_DIR/guest.sh" make-identity

  step "Sign the helper and build and sign the fixture app in the VM"
  gexec /bin/bash "$GUEST_DIR/guest.sh" sign-helper
  gexec /bin/bash "$GUEST_DIR/guest.sh" build-fixture

  step "Run the launchd suite as root in the VM (SPECTRA_VM_TEST=1)"
  showline "tart exec $VM /bin/bash $GUEST_DIR/guest.sh run-tests"
  if [ "$DRY_RUN" = 0 ]; then
    tart exec "$VM" /bin/bash "$GUEST_DIR/guest.sh" run-tests || SUITE_RC=$?
  fi
}

collect() {
  step "Copy the results out of the VM"
  showline "tart exec $VM /usr/bin/tar -C $GUEST_DIR/results -cf - . | tar -xf - -C $RESULTS"
  if [ "$DRY_RUN" = 0 ]; then
    mkdir -p "$RESULTS"
    tart exec "$VM" /usr/bin/tar -C "$GUEST_DIR/results" -cf - . | tar -xf - -C "$RESULTS"
  fi
}

count_lines() {
  grep -c -- "$1" "$RESULTS/test.log" 2>/dev/null || true
}

summarize() {
  step "Write $RESULTS/summary.txt"
  [ "$DRY_RUN" = 1 ] && return 0
  local pass fail verdict commit dirty guest signer
  pass="$(count_lines '^VM-SCENARIO PASS ')"
  fail="$(count_lines '^VM-SCENARIO FAIL ')"
  verdict=FAIL
  if [ "$SUITE_RC" = 0 ] && [ "$pass" = "$EXPECTED_SCENARIOS" ] && [ "$fail" = 0 ]; then
    verdict=PASS
  fi
  commit="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  dirty=""
  if [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]; then
    dirty=" (uncommitted changes)"
  fi
  guest="$(awk -F':[[:space:]]*' '{printf "%s%s", sep, $2; sep=" "}' "$RESULTS/sw_vers.txt" 2>/dev/null || true)"
  signer="$(sed -n 's/^signer: //p' "$RESULTS/identity.txt" 2>/dev/null || true)"
  {
    echo "spectra helper VM suite: $verdict"
    echo "commit: $commit$dirty"
    echo "image: $IMAGE"
    echo "tart: $(tart --version 2>/dev/null || echo unknown)"
    echo "guest: ${guest:-unknown}"
    echo "signer: ${signer:-unknown}"
    echo "scenarios: $pass passed, $fail failed, $EXPECTED_SCENARIOS expected (suite exit $SUITE_RC)"
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >"$RESULTS/summary.txt"
  echo
  cat "$RESULTS/summary.txt"
  echo "Results: $RESULTS"
  [ "$verdict" = PASS ]
}

main() {
  parse_args "$@"
  cd "$ROOT"
  trap cleanup EXIT
  trap 'exit 130' INT TERM
  if [ "$DRY_RUN" = 1 ]; then
    echo "Dry run: nothing is built, cloned or deleted."
  fi
  check_host
  build_payload
  boot_vm
  copy_in
  sign_and_test
  collect
  local ok=0
  summarize || ok=1
  step "Stop and delete the VM (also on failure or Ctrl-C)"
  showline "tart stop $VM; tart delete $VM"
  return "$ok"
}

main "$@"
