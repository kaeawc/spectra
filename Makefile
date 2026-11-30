.PHONY: build build-mcp mcp-smoke build-helper build-agent agent build-all dist notarize test vet fmt lint complexity security licenses tidy ci clean all core-boundary \
	go-build go-build-mcp go-build-helper go-build-all go-test go-ci go-all go-core-boundary \
	release-check validate-workflows test-hive-setup test-helper-vm-script \
	docs-validate docs-nav docs-lychee docs-build docs-serve docs-install \
	rust-check rust-test rust-lint rust-fmt rust-deny rust-ci rust-watch rust-tools

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS = -s -w -X main.version=$(VERSION)
BIN ?= spectra
MCP_BIN ?= spectra-mcp
HELPER_BIN ?= spectra-helper
AGENT_JAR ?= agent/spectra-agent.jar

# --- Build -------------------------------------------------------------------
# build/test/ci/all run the Rust workspace (docs/design/rust-port.md). The Go build stays
# reachable under the go-* targets until the cutover deletes it (#818).

RUST_BINS = spectra spectra-helper spectra-mcp

# The release binaries land where the Go build put them ($(BIN), $(HELPER_BIN), $(MCP_BIN)).
# SPECTRA_VERSION stamps the version the way -X main.version does for Go.
build:
	SPECTRA_VERSION=$(VERSION) cargo build --release --locked $(addprefix --bin ,$(RUST_BINS))
	cp target/release/spectra $(BIN)
	cp target/release/spectra-helper $(HELPER_BIN)
	cp target/release/spectra-mcp $(MCP_BIN)

build-mcp build-helper build-all: build

go-build:
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/spectra/

go-build-mcp:
	go build -ldflags "$(LDFLAGS)" -o $(MCP_BIN) ./cmd/spectra-mcp/

go-build-helper:
	go build -ldflags "$(LDFLAGS)" -o $(HELPER_BIN) ./cmd/spectra-helper/

build-agent:
	rm -rf agent/build
	mkdir -p agent/build/classes
	javac --add-modules jdk.attach -d agent/build/classes $$(find agent/src/main/java -name '*.java')
	jar cfm $(AGENT_JAR) agent/MANIFEST.MF -C agent/build/classes .

agent: build-agent

go-build-all: go-build go-build-mcp go-build-helper

dist:
	bash scripts/dist.sh

notarize:
	bash scripts/notarize-archives.sh

# --- Quality -----------------------------------------------------------------

test: rust-test

go-test:
	go test ./... -count=1

# End-to-end: spawn the Go-built spectra-mcp over stdio (initialize, tools/list,
# tools/call, EOF shutdown).
mcp-smoke: go-build-mcp
	SPECTRA_MCP_BIN=$(CURDIR)/$(MCP_BIN) go test ./cmd/spectra-mcp/ -run TestStdioEndToEnd -count=1 -v

vet:
	go vet ./...

fmt:
	gofmt -s -w .

lint:
	golangci-lint run

complexity:
	gocyclo -over 15 -ignore '_test\.go$$' .

security:
	gosec -exclude-generated -exclude=G104,G204,G304,G602,G703,G704 ./...

licenses:
	go-licenses report ./...

tidy:
	go mod tidy

# No Tailscale, Nebula or spectra-proxy crate in the shipped binaries (cargo tree).
core-boundary:
	bash scripts/check_no_remote_rust.sh

go-core-boundary:
	bash scripts/check_no_remote.sh

ci: rust-ci core-boundary docs-validate

go-ci: vet go-test complexity lint security licenses docs-validate go-core-boundary

release-check:
	bash scripts/release-check.sh

validate-workflows:
	bash scripts/test-validate-workflows.sh
	bash scripts/test-release-checksums.sh
	bash scripts/test-release-tap.sh
	bash scripts/test-release-macos-sign.sh
	bash scripts/test-release-desktop.sh --repo
	bash scripts/test-rust-ci-scope.sh
	bash scripts/validate-workflows.sh

test-hive-setup:
	bash scripts/test-hive-setup.sh

# Shimmed test of scripts/helper-vm-test.sh; the VM run itself is manual
# (docs/design/helper-vm-test.md).
test-helper-vm-script:
	bash scripts/test-helper-vm-test.sh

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

rust-lint:
	cargo clippy --all-targets -- -D warnings

rust-fmt:
	cargo fmt --all

rust-deny:        ## dependency policy: duplicates, banned crates, advisories, licenses
	cargo deny check

rust-ci: rust-lint rust-deny rust-test ## what the Rust CI workflow runs, locally
	cargo fmt --all --check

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
	rm -f $(BIN) $(MCP_BIN) $(HELPER_BIN) junit-report.xml gosec-report.xml
	rm -rf dist/ site/

all: build rust-lint test docs-validate

go-all: go-build vet go-test docs-validate
