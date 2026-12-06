#!/bin/sh
# Cross-distro Linux validation (CI jobs `linux-distros-build` and `linux-distros`).
#
# Each distro runs prebuilt static (musl) binaries, so no distro needs a Rust
# toolchain:
#
#   scripts/linux-distro-ci.sh build <tarball>
#       Host (needs cargo, the x86_64-unknown-linux-musl target and musl-gcc):
#       build the static spectra binaries and the test binaries of the
#       Linux-backend crates, and pack them with a manifest that maps each
#       test binary to its crate directory into <tarball>, at their paths
#       under target/. Unpack it at the root of the same checkout path: the
#       test binaries carry absolute CARGO_MANIFEST_DIR and CARGO_BIN_EXE paths.
#
#   scripts/linux-distro-ci.sh container <image>
#       Host (needs docker), from the repo root with the tarball unpacked:
#       start <image> with the checkout mounted read-only at its own path,
#       run `install` in it as root, then `run` as an unprivileged user (real
#       users are not root, and some tests refuse to act as root).
#
#   scripts/linux-distro-ci.sh install
#       In the container, as root: install the distro's real host tools
#       (ip/ss, ps, df, jq) and create the unprivileged test user.
#
#   scripts/linux-distro-ci.sh run
#       In the container, from the repo root: run every test binary from its
#       crate directory (as cargo test does, so test data resolves), then
#       smoke-test the OS-aware commands.
#
# Local example (amd64 Linux with Docker; the musl target is amd64 only):
#   CC_x86_64_unknown_linux_musl=musl-gcc scripts/linux-distro-ci.sh build /tmp/linux-dist.tar
#   tar -xf /tmp/linux-dist.tar && scripts/linux-distro-ci.sh container alpine:3.20
set -eu
# pipefail is not POSIX; enable it where the shell has it (bash, busybox, dash >= 0.5.12).
# shellcheck disable=SC3040
(set -o pipefail) 2>/dev/null && set -o pipefail

TARGET=x86_64-unknown-linux-musl
OUT=target/$TARGET/ci
# The crates with Linux backends: host facts (hostos), processes, network, storage, sysinfo,
# toolchain (base, host), the certificate and protocol parsers host uses (netcore), the snapshot store, the privileged helper, and the CLI with its
# contract replays.
CRATES="kae-spectra-base kae-spectra-netcore kae-spectra-host kae-spectra-store kae-spectra-helper kae-spectra"
MANIFEST=$OUT/distro-tests

TEST_USER=spectra-ci

usage() {
	echo "usage: $0 build <tarball> | container <image> | install | run" >&2
	exit 2
}

build() {
	tarball=$1
	pkgs=""
	for c in $CRATES; do pkgs="$pkgs -p $c"; done
		cargo build --locked --profile ci --target "$TARGET" --bin spectra --bin spectra-helper --bin spectra-mcp
	# One line per test binary: its path and its crate directory.
	# Keep cargo's JSON in a file so its exit status is checked: piping it straight into jq
	# would let a failed test compile pass with a short (or empty) manifest.
	# shellcheck disable=SC2086 # pkgs is a word list of flags.
	cargo test --locked --profile ci --target "$TARGET" $pkgs --no-run --message-format=json >"$MANIFEST.json" || {
		# Print the compiler's messages so the log (and cargo-cold-retry.sh) sees the error.
		jq -r 'select(.reason == "compiler-message") | .message.rendered' "$MANIFEST.json" >&2 || true
		echo "cargo test --no-run failed; refusing to pack a partial test set" >&2
		exit 1
	}
	jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable != null)
		| "\(.executable) \(.manifest_path | rtrimstr("/Cargo.toml"))"' "$MANIFEST.json" >"$MANIFEST" || {
		echo "could not parse cargo's test build output" >&2
		exit 1
	}
	rm -f "$MANIFEST.json"
	[ -s "$MANIFEST" ] || {
		echo "no test binaries found in cargo's output; refusing to pack an empty test set" >&2
		exit 1
	}
	root=$(pwd)
	sed "s#$root/##g" "$MANIFEST" >"$MANIFEST.rel"
	mv "$MANIFEST.rel" "$MANIFEST"
	# shellcheck disable=SC2046 # one path per test binary.
	tar -cf "$tarball" "$MANIFEST" "$OUT/spectra" "$OUT/spectra-helper" "$OUT/spectra-mcp" $(cut -d' ' -f1 "$MANIFEST")
	echo "packed $(wc -l <"$MANIFEST" | tr -d " ") test binaries into $tarball"
}

container() {
	image=$1
	src=$(pwd)
	[ -f "$MANIFEST" ] || {
		echo "no $MANIFEST: unpack the build tarball here first" >&2
		exit 1
	}
	cid=$(docker run -d --rm -v "$src:$src:ro" -w "$src" "$image" sleep 3600)
	# shellcheck disable=SC2064 # expand cid now.
	trap "docker rm -f $cid >/dev/null" EXIT
	docker exec "$cid" sh scripts/linux-distro-ci.sh install
	docker exec -u "$TEST_USER" -e HOME="/home/$TEST_USER" "$cid" \
		sh scripts/linux-distro-ci.sh run
}

install() {
	if command -v apt-get >/dev/null 2>&1; then
		apt-get update -qq
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
			iproute2 procps coreutils jq ca-certificates >/dev/null
	elif command -v dnf >/dev/null 2>&1; then
		dnf install -y -q iproute procps-ng coreutils jq shadow-utils >/dev/null
	elif command -v apk >/dev/null 2>&1; then
		apk add --no-cache -q iproute2 iproute2-ss procps-ng coreutils jq >/dev/null
	else
		echo "no supported package manager (apt-get, dnf, apk)" >&2
		exit 1
	fi
	if command -v useradd >/dev/null 2>&1; then
		useradd -m "$TEST_USER"
	else
		adduser -D "$TEST_USER"
	fi
}

# FAILED accumulates failures so one broken package or command does not hide
# the rest. (set -e is inert inside functions used in a || list, so each
# check records its own result instead.)
FAILED=""
fail() {
	FAILED="$FAILED
  $*"
}

run_tests() {
	root=$(pwd)
	while read -r exe dir; do
		echo "=== test $exe ($dir)"
		(cd "$root/$dir" && "$root/$exe") || fail "test $exe"
	done <"$root/$MANIFEST"
}

# check runs one spectra invocation and requires exit 0; output is shown
# truncated so logs stay readable.
check() {
	echo "+ spectra $*"
	if "$SPECTRA" "$@" >"$SCRATCH/out" 2>&1; then
		head -5 "$SCRATCH/out"
	else
		cat "$SCRATCH/out"
		fail "spectra $*"
	fi
}

# check_json additionally requires the --json output to parse.
check_json() {
	echo "+ spectra $* --json"
	if ! "$SPECTRA" "$@" --json >"$SCRATCH/out.json"; then
		fail "spectra $* --json (exit)"
	elif ! jq -e . "$SCRATCH/out.json" >/dev/null; then
		fail "spectra $* --json (invalid JSON)"
	fi
}

smoke() {
	SPECTRA="$(pwd)/$OUT/spectra"
	SCRATCH=$(mktemp -d)
	check process
	check storage
	check snapshot
	check network
	check system limits
	check_json process
	check_json storage
	check_json network
	check_json system limits
	# Captured first: under pipefail, grep -q closing the pipe early would fail the pipeline.
	"$SPECTRA" inspect /nonexistent.app >"$SCRATCH/inspect" 2>&1 || true
	if grep -qi 'unsupported' "$SCRATCH/inspect"; then
		echo "app inspection correctly refused on Linux"
	else
		fail "inspect did not report unsupported on Linux"
	fi
}

case ${1:-} in
build)
	[ $# -eq 2 ] || usage
	build "$2"
	;;
container)
	[ $# -eq 2 ] || usage
	container "$2"
	;;
install)
	[ $# -eq 1 ] || usage
	install
	;;
run)
	[ $# -eq 1 ] || usage
	# shellcheck disable=SC1091 # provided by the container image.
	. /etc/os-release
	echo "distro: $PRETTY_NAME (libc: $(ldd --version 2>&1 | head -1)), user: $(id -un)"
	run_tests
	smoke
	if [ -n "$FAILED" ]; then
		echo "FAILED on $PRETTY_NAME:$FAILED" >&2
		exit 1
	fi
	echo "all checks passed on $PRETTY_NAME"
	;;
*) usage ;;
esac
