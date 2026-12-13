# Spectra

A diagnostic agent for macOS and Linux that combines static inspection of installed
apps with live process state and JVM toolchain awareness. Cross-machine access
belongs to Spectra Remote. See [docs/index.md](docs/index.md) for the
product framing.

Spectra is written in Rust. It was ported from Go ([docs/design/rust-port.md](docs/design/rust-port.md));
the Go implementation was removed in #818. `contract/cases` started as the Go build's recorded
output and is now the record of intended output. Never edit a case to make a test pass. A fix that
deliberately changes output (a Go bug the port inherited, say) updates the affected cases in the
same PR, and the PR body lists every changed case and why.

## Working Rules

- Code lives in the Cargo workspace under `crates/`; the desktop app is its own workspace under
  `desktop/` (it pulls Rune, a large git dependency). Standard library first; only add
  dependencies for clear value.
- **Byte-identical output.** JSON and text output keep the shape the contract cases record:
  field names and order, `omitempty`, `null` versus `[]`, float and time formats. Serialize
  through `spectra_base::gojson` (`gojson::is_empty` / `nil_or_empty` for `omitempty`,
  `GoTime`, `GoDuration`, `BTreeMap` for maps, `Encoder` for the CLI's indent and HTML-escape
  choices), not ad-hoc `serde_json` formatting.
- **Injected seams.** Time, environment, subprocesses and the filesystem go through
  `spectra_base::{clock::Clock, env::Env, proc::Runner, fs::Fs}`, carried by the command's
  `Ctx`. `clippy.toml` denies the direct std calls (`SystemTime::now`, `std::env::var`,
  `Command::new`, `std::fs::*`, `thread::sleep`, ...); only the real implementations in
  `spectra-base` allow them locally.
- **`unsafe` only in `kae-spectra-sys`** (`crates/sys`: Mach, sysctl, libproc, IOReport FFI).
  Every other crate forbids unsafe code.
- **Host-OS aware.** Anything that invokes or shells out to another tool selects the binary,
  path and parser per OS through `spectra_base::hostos::Kind`, while `proc::Runner` stays the
  execution seam. Collectors take a `Kind` whose default resolves to the host; prefer a runtime
  `match` on `Kind` over `#[cfg]` wherever the code is pure Rust, so Linux paths stay testable
  on macOS.
- macOS-only concepts (`.app`/Mach-O inspection through `plutil`, `otool`, `codesign`, `spctl`,
  `file`; the TCC privacy DB; launchd) have no Linux equivalent: return `hostos::Unsupported`
  off Darwin rather than shelling out to tools that do not exist. Cross-platform subsystems
  (host facts, processes, network, storage, sysinfo, toolchain) have real Linux backends
  reading `/proc`, `/sys`, `/etc/os-release`, and `ip`/`ss`/`df`; the daemon and privileged
  helper install via systemd.
- App-inspection logic lives in `crates/macos/src/detect.rs` and `detect/`. Per-collector
  functions are short and single-purpose; new sub-detections add their own functions rather
  than overloading existing ones.
- Filesystem writes that must survive crashes go through `spectra_base::fsutil`'s atomic write.
- New dependencies go in root `[workspace.dependencies]`, in sorted place (`make dep-order`), with `default-features = false` and
  only the features used; crates reference them with `{ workspace = true }`. `cargo deny check`
  must pass (one version per crate, no aws-lc/OpenSSL, advisories, licenses). Keep `Cargo.lock`
  committed; when a `crates/*/Cargo.toml` dependency changes, refresh `desktop/Cargo.lock` too
  (`cargo metadata --format-version 1 >/dev/null` in `desktop/`).
- `tear-pbt` (property tests, `crates/*/tests/*_pbt.rs`) is the one git dependency, a dev-dependency pinned
  to a `rev` in root `[workspace.dependencies]` and named in `deny.toml` `[sources] allow-git`
  (owner decision 2026-12-07, #1288). `tear-host`, from the same repository and `rev`, is used only by
  the test-only model-test hosts (`crates/*/tear`, #1289). Any other git source stays denied. See
  [docs/development/testing.md](docs/development/testing.md) for when to write a property or a model.
- `github.com/kaeawc/spectra-protocol` defines the capabilities contract that
  `kae-spectra-protocol` implements, and the release manifest format (`release/v1`) that
  `kae-spectra-protocol::release` and the `spectra-release` tool (`crates/release`, run by
  `scripts/spectra-release.sh`) implement. No CI or release step needs a Go toolchain.
- Nothing publishes to crates.io without the owner's explicit yes on names and version; the
  workspace is `publish = false`.

## Build & Validate

Toolchain pinned in `rust-toolchain.toml`.

```bash
make build       # cargo build --release: spectra, spectra-helper, spectra-mcp
make test        # cargo nextest run (cargo test without nextest)
make ci          # rust-ci + core-boundary + docs-validate
make tear        # tear model tests (needs scripts/tear-install.sh)
make all         # build + clippy + test + docs-validate

cargo c          # check --all-targets (the inner loop)
cargo t          # nextest run; `make rust-test` falls back to cargo test
cargo t -p kae-spectra-macos detect   # one crate, tests matching a filter
cargo lint       # clippy --all-targets -D warnings (cognitive complexity <= 15)
cargo fmt --all
cargo deny check # one version per crate, no aws-lc/OpenSSL, advisories, licenses
make rust-ci     # lint + deny + test + fmt --check
make core-boundary  # no Tailscale/Nebula/spectra-proxy crate in the shipped binaries
```

The desktop workspace: `cd desktop && cargo clippy --locked --all-targets -- -D warnings &&
cargo test --locked`.

For docs changes: `make docs-validate` (mkdocs nav + lychee link check).

## Git

- Use branch prefix `work/` for agent-created branches.
- Never push to `main` directly; always open a PR.
- Each commit is one concern.

## Project Map

### Code

| Path | Package | Holds |
| --- | --- | --- |
| `crates/protocol/` | `kae-spectra-protocol` | Wire contract: envelopes, framing, error codes, capabilities, release manifest |
| `crates/sys/` | `kae-spectra-sys` | All `unsafe` FFI |
| `crates/base/` | `kae-spectra-base` | Seams (`hostos`, `proc`, `clock`, `env`, `fs`), `fsutil`, `gojson`, plist |
| `crates/host/` | `kae-spectra-host` | Cross-platform collectors: memory, processes, network, storage, toolchain, load |
| `crates/macos/` | `kae-spectra-macos` | `.app` inspection (`detect`), launchd, TCC, crash reports, macOS tool wrappers |
| `crates/jvm/` | `kae-spectra-jvm` | JVM discovery, thread dumps, heap, GC, attach; embeds the agent jar |
| `crates/store/` | `kae-spectra-store` | SQLite store, snapshots, blob cache, diffs, database inspection |
| `crates/rules/` | `kae-spectra-rules` | Recommendation rules (CEL, YAML), issues, playbooks, fleet |
| `crates/flow/` | `kae-spectra-flow` | Raw IP packets to flows: IPv4/IPv6, TCP/UDP, DNS names, TLS SNI/ALPN/JA4, pcap reader; no I/O. Fuzz targets in `fuzz/` (own workspace) |
| `crates/netcore/` | `kae-spectra-netcore` | Network analysis without I/O: X.509 reader, given-roots chain verification, chain analysis, DNS/TLS/HTTP parsers; builds for Android and iOS. `host::netdiag` and `host::netproto` re-export it |
| `crates/intel/` | `kae-spectra-intel` | Tracker and SDK intelligence: the embedded Exodus Privacy tracker list (data is ODbL 1.0, see `crates/intel/data/PROVENANCE.json`), hostname and class-name lookups, category summaries; no I/O, builds for Android and iOS. Refresh with `scripts/intel-refresh.sh` |
| `crates/daemon/` | `kae-spectra-daemon` | Per-user Unix-socket JSON-RPC daemon, typed client, hostwatch, peer UID checks |
| `crates/daemon/tear/` | `spectra-daemon-tear` | Test-only: tear model tests of the daemon's RPC server and host-watch alerts (`make tear`) |
| `crates/helper/` | `kae-spectra-helper` | Privileged helper (`spectra-helper`), kept small |
| `crates/release/` | `kae-spectra-release` | `spectra-release`: writes, signs and verifies the release manifest (release tooling, not shipped) |
| `crates/cli/` | `kae-spectra` | Command layer (library) and the `spectra` binary |
| `crates/mcp/` | `kae-spectra-mcp` | MCP server (`spectra-mcp`) and its tools |
| `crates/mcp/tear/` | `spectra-mcp-tear` | Test-only: tear model test of the MCP server's detached jobs (`make tear`) |
| `crates/contract/` | `spectra-contract` | Test-only: replays `contract/cases` (never published) |
| `desktop/` | `spectra-desktop` | Rune desktop app; calls the command layer and the daemon's typed client directly |

- `contract/cases/<kind>/<name>/`: recorded cases (inputs, recorded subprocess calls, file trees,
  expected stdout/stderr/exit), first recorded from the Go build. Replayed with
  `spectra_contract::cases(kind)` and `Case::assert_stdout`. Case-count assertions in the
  replays must not change. An intended output change re-records the affected cases' expected
  files and fixtures in the same PR, listed in the PR body; new behaviour with no case yet gets
  a new case. `contract/known-divergences.json` lists the few accepted differences from a
  recording that is still right (`crates/contract/tests/known_divergences.rs` caps it).
  `make contract-update` (`SPECTRA_CONTRACT_UPDATE=1`, never in CI) re-records the cases a run
  differs from and prints each diff; the PR still lists every changed case and why. The Linux
  snapshot aggregates refer to per-collector cases in `contract/cases/snapshot-collector/`.
- `agent/`: the Java agent's source and `spectra-agent.jar` (`make build-agent`);
  `crates/jvm/agent/spectra-agent.jar` is an identical copy the crate embeds.
- `packaging/`, `scripts/dist.sh`, `scripts/release-*.sh`: release archives, signing, Homebrew.

### Docs

Living docs in `docs/`. mkdocs nav at `mkdocs.yml`. Validation:

- `scripts/validate_mkdocs_nav.sh` — orphan / missing / TODO checks.
- `scripts/lychee/validate_lychee.sh` — internal + external link checks.
- `make docs-validate` — both, plus `mkdocs build --strict` in CI.
- CLI commands: one page per command at `docs/operations/cli/<command>.md`; add a
  row to the table in `docs/operations/cli.md` (the index) and a nav line in `mkdocs.yml`.

### CI

`.github/workflows/ci.yml` reports the required checks on `main`:

- `test` — macOS: clippy, `cargo nextest run` with its JUnit report published as
  `JUnit Test Report`, smoke tests against `/System/Applications/Calculator.app` etc., then
  scoped steps for the desktop workspace, the iOS checks and the iOS bindings. It is the only
  macOS job a PR runs: macOS runners are the scarcest capacity, so add macOS work as a step
  here, never as a new job. Superseded PR runs are cancelled; `main` runs are not.
- `test-linux` — Linux: `cargo nextest run` and OS-aware smoke commands.
- `tear` — the tear model tests (`make tear`, 200 trials each; not required).
- `linux-distros (<image>)` — static musl binaries and the Linux-backend crates' test binaries
  (built once by `linux-distros-build`) run inside Ubuntu, Debian, Fedora and Alpine
  (`scripts/linux-distro-ci.sh`).
- `linux-systemd` — the daemon as a systemd `--user` unit and the helper as a system unit.
- `mcp-stdio-linux` — `spectra-mcp` over stdio on amd64 and arm64 (with mcpcheck's error rules
  on the live `tools/list`), agent CLI contract.
- `complexity` — clippy `cognitive_complexity` (threshold 15 in `clippy.toml`).
- `static-analysis` — `cargo clippy --all-targets --all-features -D warnings`.
- `check-licenses` / `security` — `cargo deny check licenses` / `advisories bans sources`.
- `codeql-analysis` — CodeQL for Rust and the workflows.
- `core-boundary` — `scripts/check_no_remote_rust.sh`.
- `validate-workflows` — `shellcheck` + YAML parse on `.github/`, script tests.
- `docs` — mkdocs nav + lychee + `mkdocs build --strict`.

Renaming a required job (or a `linux-distros` image) renames its check: update the green-main
ruleset in the same change ([docs/development/testing.md](docs/development/testing.md)).

`.github/workflows/cache-prune.yml` runs `scripts/actions-cache-prune.sh --apply` after each CI and Rust run
on `main`, daily and on demand; its one job has `actions: write` to delete superseded cache entries.

`.github/workflows/rust.yml` runs the scoped extras (`scripts/rust-ci-scope.sh`), all on Linux:
`cargo fmt --check`, the desktop workspace, `cargo package`, the Android checks and bindings, and
the `rust-ok` summary.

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

- **Errors:** return `Result` with context in the message (`format!("context: {e}")` or a
  typed error); match the recorded stderr text where a contract case pins it.
- **Comments:** only when the *why* is non-obvious. Don't restate what the code does.
- **Tests:** unit tests live next to the code in a `tests.rs` module; integration tests and
  contract replays in each crate's `tests/`. Use the in-memory `Fs`, scripted `Runner` and fake
  `Clock` rather than the real host. Synthetic `.app` bundles are built with `make_bundle` in
  `crates/macos/src/detect/tests.rs` — see
  [docs/development/testing.md](docs/development/testing.md).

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
