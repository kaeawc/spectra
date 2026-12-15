# Rust port

**Status:** approved 2026-11-27. Cutover done: the Go implementation was removed in [#818](https://github.com/tinkworks/spectra/issues/818)
and Rust is the only build. Instructions below that run Go (recording cases, the shape diff, the
cross-wire tests) describe the port as it ran; they no longer work.

Spectra moves from Go to Rust, and spectra-desktop (the Rune desktop app) moves into this repo
under `desktop/`. Go stays the shipped build until the Rust output is byte-identical to Go's
JSON. One cutover PR then removes Go, and a tag-triggered workflow publishes the CLI crates to
crates.io once the owner confirms the crate names and the first version.

## Rules for the port

- **Byte parity.** For the same inputs, Rust's stdout, stderr shape and exit code equal Go's.
  The JSON contract ([result schema](../reference/result-schema.md)) is read by name by waaagh's
  `spectra-contract.tsv`, spectra-desktop and MCP clients, so field names, order, `omitempty`
  behaviour, `null` versus `[]`, float text and timestamps must match Go's `encoding/json`.
- **Host-OS aware.** `spectra_base::hostos::Kind` selects binaries, paths and parsers per OS;
  macOS-only features return `Unsupported` elsewhere. Prefer a runtime `Kind` match over
  `#[cfg]` where the code is pure Rust, so Linux paths stay testable on macOS.
- **Testability.** Time, env, subprocess and filesystem go through the traits in
  `spectra-base`. `clippy.toml` denies the direct std calls everywhere else.
- **Unsafe code** is forbidden in every crate except `kae-spectra-sys`, which holds the Mach,
  sysctl and IOReport FFI.
- **Nothing publishes** to crates.io without the owner's explicit yes on names and version. The
  owner approved the `kae-spectra-*` names for the CLI's dependency closure (#819); the release
  workflow's `publish-crates` job publishes them, and each run waits for the owner's approval
  ([Releasing](../operations/releasing.md#cratesio)). The rest of the workspace stays
  `publish = false`.

## Workspace

One repo, two Cargo workspaces. The root workspace holds the CLI, daemon, helper and MCP server
under `crates/`; `desktop/` is its own workspace because Rune is a large git dependency with a
GPU stack. Package names carry the `kae-spectra` prefix (`spectra` is taken on crates.io);
library names are `spectra_*`, and crates refer to each other through `spectra-*` aliases in
`[workspace.dependencies]`, so a prefix change touches only manifests.

| Package | Holds |
| --- | --- |
| `kae-spectra-protocol` | Capabilities contract, error codes, framing, limits, the signed release manifest's format |
| `kae-spectra-sys` | All `unsafe` FFI |
| `kae-spectra-base` | Seams: `hostos`, `Runner`, `Clock`, `Env`, `Fs`, atomic writes, the Go-compatible JSON writer |
| `kae-spectra-host` | Cross-platform collectors (memory, processes, network, storage, toolchain, load...) |
| `kae-spectra-macos` | `.app` inspection, launchd, TCC and macOS tool wrappers |
| `kae-spectra-jvm` | JVM, heap, GC log, attach; embeds `agent/spectra-agent.jar` |
| `kae-spectra-store` | SQLite store (same schema), snapshots, cache, diff, metrics |
| `kae-spectra-rules` | CEL and YAML rules, issues, whatswrong, playbooks, fleet |
| `kae-spectra-flow` | Raw IP packets to flows (IPv4/IPv6, TCP/UDP, DNS names, TLS SNI/ALPN/JA4 over TCP and QUIC v1/v2 Initial packets, a pcap reader); no I/O, for the mobile core; bolero fuzz targets in `crates/flow/tests/fuzz.rs` |
| `kae-spectra-netcore` | Network analysis without I/O for the mobile core: the X.509 reader and signature checks, chain verification against given roots, chain analysis, DNS/TLS ClientHello/HTTP parsers; `kae-spectra-host` re-exports it |
| `kae-spectra-intel` | Tracker and SDK intelligence without I/O for the mobile core: the embedded Exodus Privacy tracker list (ODbL 1.0 data) and its hostname and class-name lookups; [Tracker intelligence](../reference/intel.md) |
| `kae-spectra-daemon` | Unix-socket JSON-RPC server and typed client, hostwatch, peer credentials |
| `kae-spectra-helper` | Privileged helper binary, kept small |
| `kae-spectra-release` | `spectra-release`, the release manifest tool (keygen, manifest, sign, verify); release tooling only |
| `kae-spectra` | Command layer (library) and the `spectra` binary |
| `kae-spectra-mcp` | MCP server binary and its tools |
| `spectra-desktop` (`desktop/`) | Rune desktop app; never published (git dependencies) |

The desktop calls the command layer directly instead of parsing `spectra --json` output, and
the daemon's typed client instead of hand-written JSON-RPC.

## Build conventions

Taken from [rust-build](https://github.com/kaeawc/rust-build): toolchain pinned in
`rust-toolchain.toml` (1.99.1, the same as Rune); all dependencies in `[workspace.dependencies]`
with default features off; `deny.toml` allows one version of each crate and bans aws-lc and
OpenSSL; `dev`, `release`, `dist` and `ci` profiles; `cargo c`, `cargo t` and `cargo lint`
aliases; bacon; nextest; doctests off. Argument parsing stays Go-`flag` compatible (single-dash
long flags), so `clap` is not used.

CI: `.github/workflows/ci.yml` runs the required checks (tests and clippy per OS, the Linux
distro and systemd suites, cargo deny, CodeQL, the core boundary; see
[testing](../development/testing.md#running-tests-in-ci)). `.github/workflows/rust.yml`
follows [simee](https://github.com/kaeawc/simee)'s layout for the scoped extras: a `changes`
job (`scripts/rust-ci-scope.sh`) skips formatting, the desktop and packaging for changes that
can't reach them, and `rust-ok` sums the run up in one check. Its jobs all run on Linux; the
macOS halves (the desktop, the iOS checks and bindings) are scoped steps of `ci.yml`'s `test`, the
one macOS job a pull request runs.

```bash
cargo c          # check --all-targets
cargo t          # nextest run (or: make rust-test)
cargo lint       # clippy --all-targets -D warnings
cargo fmt --all
cargo deny check
make rust-ci     # all of the above, like the Rust CI workflow
```

## Waves

| Wave | Contents | Gate |
| --- | --- | --- |
| 1 | Workspace, conventions, Rust CI; Go-compatible JSON writer; seams; protocol and FFI crates; parity harness | JSON writer and protocol vectors pass |
| 2 | Import spectra-desktop with its history; desktop CI and release; archive the old repo | Desktop tests pass in Spectra CI |
| 3 | `capabilities`, `version`, `help`; command layer; first direct desktop call | `capabilities` matches Go byte for byte |
| 4–7 | In parallel: host collectors; macOS inspection; JVM and crash; store and rules. Each ends by moving the desktop's reads to direct calls | All waaagh contract rows pass on Rust |
| 8 | Daemon, hostwatch, alerts, jobs; privileged helper | Go/Rust cross-wire tests and the Tart VM suite pass |
| 9 | MCP server and database inspection | All four parity layers at 100% |
| 10 | Cutover: release builds Rust, Go deleted, docs and Homebrew updated | Owner's yes on crate names and version |
| 11 | First crates.io release; signed desktop binaries on the same GitHub release | |

## Parity proof

Recorded cases live in `contract/cases/<kind>/<name>/`. A Go test writes each one from the
Go build with `-contract-update` (helpers in `internal/contracttest`) and otherwise fails when
the checked-in case no longer matches Go; the Rust crate `spectra-contract` replays the same
inputs (recorded subprocess calls, environment, clock, filesystem tree) and asserts the same
stdout bytes and exit code. `contracttest.Recorder` records a case's subprocess calls once on
a real host.

Since the cutover the Go recorders are gone and nothing rewrites the cases automatically. They
record intended output: a fix that deliberately changes output edits the affected cases by hand
in the same PR and lists them in the PR body; a case is never edited just to make a test pass.

```bash
cargo t -p spectra-contract                                 # check Rust against them
```

Daemon RPC methods have no stdout, so their cases script a service instead: a
`contract/cases/daemon-watch/<name>/case.json` is a list of steps (the host's `ps` output and
`/proc` files, probe tables, clock moves, subscriptions and requests), and `expected.stdout` is
every response and notification line the Go daemon wrote, in order. The Go recorder
(`internal/hostwatch/contract_test.go`) drives the real service over a real socket;
`crates/daemon/tests/contract_watch.rs` drives the Rust one over the same steps. The RPC cases
are recorded from the host-watch service because it runs the same code on every OS; anything
a case reads from the host is scripted through the same seams the daemon's code takes
(`Runner`, `Fs`, `Clock`, `hostos::Kind`, `HostSys` for syscalls).

The host-facts methods (`memory.current`, `thermal.current`, `power.current`, `network.current`,
`load.report`, `idle.report`) are recorded the same way as `contract/cases/daemon-host/`
(`internal/daemonhost/contract_test.go`, replayed by `crates/daemon/tests/contract_host.rs`), the process methods as `contract/cases/daemon-process/`
(`contract_process.rs`), the JVM methods as `contract/cases/daemon-jvm/` (`contract_jvm.rs`), the crash and symbolicate methods as
`daemon-crash/` and `daemon-crash-host/` (`contract_crash.rs` in the daemon and cli crates), the inventory
methods (`toolchain.current`, `timeline.report`, `snapshot.list`, `snapshot.diff`) as `daemon-inventory/`
(`contract_inventory.rs`: timeline sources and the live capture are scripted, and the store is a scripted
reader), the profile jobs' parameter checks and unsupported answers as `daemon-profile/`
(`contract_profile.rs`), and lineage/owner/services/logs
as `contract/cases/daemon-procinfo/` and
`daemon-procinfo-host/` (`contract_procinfo.rs` in the daemon and cli crates), but the scripted part is the collector (and the classifier) behind each method: a case says what each collection
returns, fails with, panics with or waits for, and moves the clock by hand, so the cache, the
stale marking, the timeouts and the parameter checks are compared byte for byte. What a
collector reads from the host is the CLI's own and is held by the command's cases. The CLI side
of `load` and `idle` asking the daemon first is recorded as `load-daemon/` and `idle-daemon/`:
the same host fixtures with a scripted daemon that checks the one request it should receive.

`daemon run --assess-gatekeeper` is accepted but does nothing in the Rust build until the on-disk
seal and verdict cache `inspect` reads is ported (#932): the refresher exists
(`crates/daemon/src/gatekeeper_refresh.rs`) but is not wired in, since its verdicts would reach no one.

The layers:

1. **Replay fixtures, byte-equal:** recorded subprocess calls, a fake filesystem root, a fixed
   clock and env; Go (test-only hook) and Rust run the same fixture and must print the same
   bytes.
2. **Live shape diff** on the macOS and Linux CI runners: same key paths, JSON types, and
   `null` versus absent.
3. **Outside consumers:** waaagh's contract rows, the desktop's fixtures, and MCP
   `initialize` and `tools/list`.
4. **Cross-wire:** Go client against the Rust daemon and the reverse; the helper VM suite.
   `crates/daemon/tests/crosswire.rs` runs against Go and Rust builds named by
   `SPECTRA_GO_BIN` and `SPECTRA_RUST_BIN` (skipped without them), with every daemon on a
   temporary `HOME`, `TMPDIR` and short socket directory, killed by the pid it was started with.

Where each layer stands before the cutover, and what still needs a recording from the Go build:
[Cutover gate audit](cutover-gate.md).

**Known divergences.** A Rust replay that differs from a recording that is still the intended
output must be listed in `contract/known-divergences.json` with its issue
(`{"case": "<kind>/<name>", "layers": ["stdout"|"stderr"|"exit"], "issue": N, "reason": "…"}`).
Every replay compares through `spectra_contract::Case::check`, which applies the list: an
unlisted difference fails as before, a listed one passes with a note, and a listed case that now
matches Go fails until its entry is removed. `crates/contract/tests/known_divergences.rs` fails an
entry that names no existing case, lacks an issue or a one-line reason, is a duplicate or out of
order, and a list longer than its checked-in `CEILING`. The list is empty today: every case
passes. Rules and examples: [Testing](../development/testing.md#contract-cases-and-known-divergences);
the design: [Cutover gate audit](cutover-gate.md#3-proposal-the-known-divergence-mechanism-step-3).

Divergences no case shows:

- Linux system roots (`netdiag::sysroots`) skip certificate files whose names aren't valid
  UTF-8, since `Fs::read_dir` returns `String` names; Go's `os.ReadDir` reads them (#1137).
- Go-syntax patterns (`spectra_base::goregexp`) take Unicode classes and case folding from the
  `regex` crate's Unicode 16.0 tables, not Go 1.26's 15.0. They differ only on code points
  assigned since 15.0, such as U+2EBF0 for `\p{Han}`. A unit test pins two examples (#984).
- The Gatekeeper seal cache keys each `codesign --verify` outcome on the bundle path, CDHash
  and a stat fingerprint of the bundle's files (schema `seal-v2`), not Go's path and CDHash
  (`seal-v1`): editing a sealed resource leaves the CDHash unchanged, and Go served the old
  clean seal for up to 30 days. Go's `seal-v1` entries are never read (#1140).
- `network diagnose` verifies a TLS chain against recorded roots, and against the Linux system
  roots, with rustls-webpki instead of a port of Go's `Certificate.Verify` (#1153, #987); macOS
  keeps the platform verifier. The verdicts and `trust_error` texts the `network-diagnose`,
  `x509-verify-names` and `x509-verify-policies` cases record are webpki's: the path is checked
  before the host name, an expired root still anchors, a CA certificate is never the leaf (a
  chain that reaches no trusted root still reads as an unknown authority), certificate
  policies are not evaluated, and email and URI name constraints fail closed.
- `network diagnose` decodes certificates with RustCrypto's `x509-cert` instead of a port of
  Go's `x509.ParseCertificate` (#1153). Names print as `x509-cert`'s RFC 4514 text: every
  attribute in reverse encoding order, by its short name (`EMAIL=`), where Go grouped its named
  fields and printed the rest as `oid=#hex`. Parse errors are short `der` texts (`x509: unexpected
  SET, want SEQUENCE`, `x509: malformed basic constraints extension`). The `x509-parse` cases
  record the new verdicts: DER times must be `Z`-only with seconds, and UTCTime before 1970 is
  refused; serials over 21 octets and EKU OIDs `const-oid` cannot hold are refused; negative
  serials, string attributes with bad contents, URI SANs that are not URLs, and malformed name
  constraints, policies, CRL distribution points and AIA (and the criticality Go checked on SKI,
  AKI and AIA) are accepted, since only chain verification (webpki) acts on them. Duplicate
  extensions, inner and outer algorithm mismatches and trailing data are still refused.
