.PHONY: pbt tear build build-mcp mcp-smoke build-helper build-agent agent build-all dist notarize test fmt lint complexity security licenses ci clean all core-boundary dep-order \
	release-check validate-workflows test-hive-setup mobile-bindings mobile-bindings-ios mobile-bindings-android \
	docs-validate docs-nav docs-lychee docs-build docs-serve docs-install \
	rust-check rust-test contract-update rust-lint rust-fmt rust-deny rust-ci rust-heal rust-watch rust-tools desktop-deny

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BIN ?= spectra
MCP_BIN ?= spectra-mcp
HELPER_BIN ?= spectra-helper
AGENT_JAR ?= agent/spectra-agent.jar

# --- Build -------------------------------------------------------------------
# build/test/ci/all run the Rust workspace (crates/; docs/design/rust-port.md).

RUST_BINS = spectra spectra-helper spectra-mcp

# The release binaries are copied to the repo root as $(BIN), $(HELPER_BIN) and $(MCP_BIN).
# SPECTRA_VERSION stamps the version.
build:
	SPECTRA_VERSION=$(VERSION) cargo build --release --locked $(addprefix --bin ,$(RUST_BINS))
	cp target/release/spectra $(BIN)
	cp target/release/spectra-helper $(HELPER_BIN)
	cp target/release/spectra-mcp $(MCP_BIN)

build-mcp build-helper build-all: build

build-agent:
	rm -rf agent/build
	mkdir -p agent/build/classes
	javac --add-modules jdk.attach -d agent/build/classes $$(find agent/src/main/java -name '*.java')
	jar cfm $(AGENT_JAR) agent/MANIFEST.MF -C agent/build/classes .

agent: build-agent

dist:
	bash scripts/dist.sh

notarize:
	bash scripts/notarize-archives.sh

# --- Quality -----------------------------------------------------------------

test: rust-test

# End-to-end: spawn the built spectra-mcp over stdio (initialize, tools/list,
# tools/call, EOF shutdown).
mcp-smoke:
	cargo test --locked -p kae-spectra-mcp --test stdio_e2e

fmt: rust-fmt

lint: rust-lint

# Cognitive complexity over 15 (clippy.toml), as CI's complexity job runs it.
complexity:
	cargo clippy --locked --all-targets --all-features -- -A clippy::all -D clippy::cognitive_complexity

security:
	cargo deny --locked check advisories bans sources

licenses:
	cargo deny --locked check licenses

# No Tailscale, Nebula or spectra-proxy crate in the shipped binaries (cargo tree).
core-boundary:
	bash scripts/check_no_remote_rust.sh

# Every Cargo.toml's dependency tables sorted (scripts/check-dep-order.py; --fix rewrites them).
dep-order:
	python3 -I scripts/check-dep-order.py

ci: rust-ci core-boundary docs-validate

# The Spectra Mobile bindings into target/mobile/ (scripts/mobile-bindings.sh): the iOS
# SpectraMobileCore and SpectraMobileFlow XCFrameworks with their Swift files (macOS only), the
# Android SpectraMobileCore.aar with its Kotlin file (cargo-ndk and ANDROID_NDK_HOME).
mobile-bindings:
	bash scripts/mobile-bindings.sh

mobile-bindings-ios:
	bash scripts/mobile-bindings.sh ios

mobile-bindings-android:
	bash scripts/mobile-bindings.sh android

release-check:
	bash scripts/release-check.sh

validate-workflows:
	bash scripts/test-validate-workflows.sh
	bash scripts/test-release-checksums.sh
	bash scripts/test-release-tap.sh
	bash scripts/test-release-macos-sign.sh
	bash scripts/test-release-desktop.sh --repo
	bash scripts/test-rust-ci-scope.sh
	bash scripts/test-intel-refresh.sh
	bash scripts/test-check-frozen-properties.sh
	bash scripts/test-check-dep-order.sh
	bash scripts/validate-workflows.sh

test-hive-setup:
	bash scripts/test-hive-setup.sh

# --- Rust port (docs/design/rust-port.md) ----------------------------------
# Plain cargo underneath; build/test/ci/all above are built from these.

rust-check:       ## type-check everything (no codegen, no link): the inner loop
	cargo check --all-targets

rust-test:        ## nextest when installed, else cargo test
	@if command -v cargo-nextest >/dev/null; then \
		cargo nextest run; \
	else \
		cargo test; \
	fi

# Every tear-pbt property at the nightly profile (1,000 cases; PBT_MAX_RUNS=n overrides), as the
# nightly pbt-nightly.yml job runs them.
pbt:
	PBT_PROFILE=nightly cargo nextest run --no-fail-fast -E 'binary(/_pbt$$/)'

# The tear model tests (crates/daemon/tear, crates/mcp/tear; #1289) at 200 trials each, as CI's
# `tear` job runs them. Needs the `tear` CLI (scripts/tear-install.sh). TEAR_ARGS adds flags:
# `make tear TEAR_ARGS='--plant-bug'` shows each model failing, `--schedule pct --runs 1000` is
# the nightly run.
TEAR_MODELS := crates/daemon/tear crates/mcp/tear
TEAR_ARGS ?= --runs 200
tear:
	tear test $(TEAR_MODELS) $(TEAR_ARGS)

# Never in CI. The first pass may fail where a section case it re-records is stale in an
# aggregate; the second folds re-recorded section cases into the aggregates that refer
# to them (docs/development/testing.md).
contract-update:  ## re-record the contract cases a run differs from, printing each change
	-SPECTRA_CONTRACT_UPDATE=1 cargo test --workspace --no-fail-fast
	SPECTRA_CONTRACT_UPDATE=1 cargo test --workspace

rust-lint:
	cargo clippy --all-targets -- -D warnings

rust-fmt:
	cargo fmt --all

rust-deny:        ## dependency policy: duplicates, banned crates, advisories, licenses
	cargo deny check

desktop-deny:     ## the desktop workspace's dependency policy (desktop/deny.toml): duplicates only warn
	cd desktop && cargo deny --locked check

rust-ci: rust-lint rust-deny rust-test ## what the Rust CI workflow runs, locally
	cargo fmt --all --check

rust-heal:        ## classify a failed cargo log and repair a corrupt cache: make rust-heal LOG=build.log [DRY=1]
	@test -n "$(LOG)" || { echo "usage: make rust-heal LOG=<cargo output log> [DRY=1]"; exit 64; }
	@class=$$(bash scripts/cargo-heal.sh classify "$(LOG)"); echo "class: $$class"; \
	if [ "$$class" = none ]; then echo "not a cache problem"; else bash scripts/cargo-heal.sh repair $(if $(DRY),--dry-run) "$$class"; fi

rust-watch:       ## re-check on save; `bacon test`, `bacon clippy` for other jobs
	bacon

rust-tools:       ## dev tools as prebuilt binaries: nextest, bacon, sccache, cargo-deny
	@command -v cargo-binstall >/dev/null || curl -L --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh | bash
	cargo binstall -y cargo-nextest bacon sccache cargo-deny

# --- Documentation -----------------------------------------------------------

docs-nav:
	./scripts/validate_mkdocs_nav.sh

docs-lychee:
	./scripts/lychee/validate_lychee.sh

docs-build:
	mkdocs build --strict

docs-serve:
	mkdocs serve --dev-addr 127.0.0.1:8080

docs-install:
	pip install --user mkdocs mkdocs-material
	./scripts/lychee/install_lychee.sh

docs-validate: docs-nav docs-lychee docs-build

# --- Cleanup -----------------------------------------------------------------

clean:
	rm -f $(BIN) $(MCP_BIN) $(HELPER_BIN) junit-report.xml
	rm -rf dist/ site/

all: build rust-lint test docs-validate
