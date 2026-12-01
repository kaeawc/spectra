# Spectra

A diagnostic agent for macOS and Linux that combines static inspection of installed
apps with live process state and JVM toolchain awareness. Cross-machine access
belongs to Spectra Remote. See [docs/index.md](docs/index.md) for the
product framing.

## Working Rules

- Spectra is being ported to Rust ([docs/design/rust-port.md](docs/design/rust-port.md)).
  Go under `cmd/` and `internal/` stays the shipped build until the cutover
  wave; fixes land there as before. New Rust code goes in the Cargo workspace
  under `crates/` and follows the port's rules (byte-identical JSON, injected
  seams, `unsafe` only in `kae-spectra-sys`). Standard library first in
  both languages; only add dependencies for clear value.
  `github.com/kaeawc/spectra-protocol` is an intentionally minimal,
  standard-library-only dependency used for the capabilities contract.
- Detection logic lives in `internal/detect/`. Per-collector functions are
  short and single-purpose; new sub-detections add their own functions
  rather than overloading existing ones.
- New entry points go under `cmd/<name>/`. `cmd/spectra/` owns the CLI and
  local per-user daemon management commands; the helper has its own entry point.
- Internal packages (not part of any public API) live under `internal/`.
- Filesystem writes that must survive crashes go through
  `internal/fsutil.WriteFileAtomic`.
- Spectra runs on macOS and Linux and is **host-OS-aware**: anything that
  invokes or shells out to another tool must select the right binary, path,
  and parser per OS through `internal/hostos` (the OS-selection layer), while
  `internal/proc.Runner` stays the execution seam. Collectors take an
  `OS hostos.Kind` option whose zero value resolves to the host; prefer a
  runtime `Kind` switch in shared files over new `_linux.go` build-tag files
  wherever the code is pure Go (so Linux paths are testable on a macOS box).
- macOS-only concepts — `.app`/Mach-O inspection (`plutil`, `otool`,
  `codesign`, `spctl`, `file`), the TCC privacy DB, and launchd — have no
  Linux equivalent: gate them with `hostos.Unsupported(...)` off Darwin
  rather than shelling out to tools that do not exist. Cross-platform
  subsystems (host facts, processes, network, storage, sysinfo, toolchain)
  have real Linux backends reading `/proc`, `/sys`, `/etc/os-release`, and
  `ip`/`ss`/`df`; the daemon and privileged helper install via systemd.

## Build & Validate

```bash
make build       # cargo build --release: spectra, spectra-helper, spectra-mcp
make test        # cargo nextest run (cargo test without nextest)
make ci          # rust-ci + core-boundary + docs-validate
make all         # build + clippy + test + docs-validate
```

The Go build keeps its recipes under `go-*` until the cutover deletes it:
`make go-build`, `make go-test`, `make go-ci` (vet + test + complexity + lint +
security + licenses + docs + go-core-boundary), `make go-all`.

After any Go change, run `go build ./... && go vet ./...`.
Use focused package tests while iterating: `go test ./internal/detect/ -run TestX -count=1`.

For docs changes: `make docs-validate` (mkdocs nav + lychee link check).

Rust (toolchain pinned in `rust-toolchain.toml`):

```bash
cargo c          # check --all-targets (the inner loop)
cargo t          # nextest run; `make rust-test` falls back to cargo test
cargo lint       # clippy --all-targets -D warnings
cargo fmt --all
cargo deny check # one version per crate, no aws-lc/OpenSSL, advisories, licenses
make rust-ci     # what the Rust CI workflow runs
```

New Rust dependencies go in root `[workspace.dependencies]` with
`default-features = false` and only the features used; crates reference them
with `{ workspace = true }`. Keep `Cargo.lock` committed.

## Git

- Use branch prefix `work/` for agent-created branches.
- Never push to `main` directly; always open a PR.
- Each commit is one concern.

## Project Map

### Code

- `cmd/spectra/` — CLI entry point. Flag parsing, parallel scan worker pool,
  table + JSON output.
- `internal/capabilities/` — builds the capabilities manifest using the shared
  protocol types.
- `internal/daemon/` — local Unix-socket JSON-RPC server and lifecycle.
- `internal/daemonclient/` — persistent local client and detached startup.
- `internal/peercred/` — kernel-authenticated Unix peer UID checks.
- `cmd/spectra-helper/` — privileged helper entry point.
- `internal/cache/` — sharded blob store and async writer.
- `internal/snapshot/` — system-inventory collectors and SQLite persistence.
- `internal/detect/` — the entire static-inspection engine: framework
  classifier, sub-detections, metadata collectors, security/storage/network
  inspections, helpers, login items, processes, TCC reads.
  - `detect.go` — main `Detect()` entry, per-layer classifiers.
  - `syscall_darwin.go` / `syscall_other.go` — sparse-file-correct
    `Stat_t.Blocks` size on Darwin, fallback elsewhere.

Planned (per [docs/design/](docs/design/)):

- `internal/tui/` — Bubble Tea TUI (Phase pattern lifted from golang-build
  when the daemon RPC stabilizes).

### Docs

Living docs in `docs/`. mkdocs nav at `mkdocs.yml`. Validation:

- `scripts/validate_mkdocs_nav.sh` — orphan / missing / TODO checks.
- `scripts/lychee/validate_lychee.sh` — internal + external link checks.
- `make docs-validate` — both, plus `mkdocs build --strict` in CI.

### CI

`.github/workflows/ci.yml` jobs:

- `test` — macOS runner; `go vet`, `go build`, `gotestsum -race`, smoke
  tests against `/System/Applications/Calculator.app` etc.
- `darling-smoke` — always skipped (`if: false`); kept wired for when
  Darling can present macOS 12. Runs the darwin/amd64 cross-compile and
  test suite under Darling on a Linux runner via `scripts/darling-ci.sh`
  with the CI-only shims in `ci/` (plutil, sqlite3, Security stub — never
  part of macOS builds).
- `complexity` — `gocyclo -over 15`.
- `static-analysis` — `golangci-lint v2`.
- `check-licenses` — `go-licenses report`.
- `security` — `gosec` with documented exclusions, JUnit-formatted report.
- `codeql-analysis` — GitHub CodeQL on Go.
- `validate-workflows` — `shellcheck` + YAML parse on `.github/`.
- `docs` — mkdocs nav + lychee + `mkdocs build --strict`.

Go version comes from `go.mod`.

`docs` can also run on Buildkite's hosted Linux agents (`.buildkite/pipeline.yml`, a trial).
While the repository variable `CI_ON_BUILDKITE` is `true`, the `buildkite` job starts a Buildkite
build for same-repo PRs and pushes to `main` and the GitHub `docs` job is skipped; the Buildkite
step reports a commit status named `docs`. Switch with `scripts/ci-backend.sh buildkite|github`
(`status` shows the current state): it sets the variable and points the required `docs` check in
the green-main ruleset at the app that reports it, because a skipped GitHub job counts as passing.
The step runs in `.buildkite/images/docs` through `.buildkite/run-in.sh`, which works locally with
Docker. The trigger needs the `BUILDKITE_API_TOKEN` secret and the `BUILDKITE_ORG` and
`BUILDKITE_PIPELINE` variables.

## Conventions

- **Errors:** wrap with `fmt.Errorf("context: %w", err)` so callers can
  `errors.Is/As`.
- **Comments:** only when the *why* is non-obvious. Don't restate what the
  code does.
- **Tests:** live next to the code as `_test.go`. Use `t.TempDir()` for
  filesystem fixtures. Synthetic `.app` bundles are built via
  `makeBundle(t, name)` in `detect_test.go` — see
  [docs/development/testing.md](docs/development/testing.md).
- **Time, randomness, env, subprocess, filesystem:** when introducing testable
  code, inject via interfaces (per the krit / golang-build pattern). Never
  call `time.Now()`, `os.Getenv`, `os/exec`, or raw `os.ReadFile` from code
  paths that need to be testable.
## Reference docs

- [Architecture](docs/design/architecture.md) — daemon-with-clients model.
- [Distribution](docs/design/distribution.md) — Homebrew, sudo helper, why
  not MAS.
- [Storage](docs/design/storage.md) — SQLite + sharded blob store + ring
  buffer (krit-style patterns).
- [System inventory](docs/design/system-inventory.md) — snapshot data model.
- [Threat model](docs/design/threat-model.md) — security posture.
- [Privileged helper](docs/design/privileged-helper.md) — boundary + IPC.
- [Detection overview](docs/detection/overview.md) — the three-layer
  classifier.
- [Result schema](docs/reference/result-schema.md) — JSON output contract.
- [Glossary](docs/reference/glossary.md) — terminology.
