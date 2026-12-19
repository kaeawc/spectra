# Testing

## Test layout

Unit tests live next to the code they exercise, in a `tests.rs` (or `tests/` directory) module
beside each source file; integration tests and contract replays live in each crate's `tests/`.
Fixture files the tests read are under `crates/<crate>/testdata/`.

- `crates/macos/src/detect/tests.rs`: unit tests for every collector and classifier of the
  app-inspection engine. Builds synthetic `.app` bundles in an in-memory `Fs` and drives the
  detector against them with a scripted `Runner`.

## Running

```bash
make test                                    # nextest when installed, else cargo test
cargo t                                      # cargo nextest run
cargo t -p kae-spectra-macos                 # one crate
cargo t -p kae-spectra-macos detect::tests::electron   # tests whose name matches
cargo test -p kae-spectra-mcp --test stdio_e2e         # one integration test target
```

## Synthetic bundles

`crates/macos/src/detect/tests.rs` exposes `make_bundle(&fs, name)`, which builds a minimal
`.app` skeleton at `/Apps/<name>.app` in a `MemFs` with:

- `Contents/MacOS`, `Contents/Resources` and `Contents/Frameworks`
- A minimal XML `Info.plist` setting `CFBundleExecutable` to `main`
- A placeholder executable at `Contents/MacOS/main`

Tests then add the markers they care about to the same `MemFs`, script the tools the detector
runs (`plutil`, `otool`, ...) on a `FakeRunner`, and assert on the result. Nothing touches the
real filesystem or `/Applications`, so every Layer 1 marker gets a fast unit test.

## Fuzz targets

Every parser that reads untrusted bytes has a [bolero](https://github.com/camshaft/bolero) fuzz
target, one harness for three engines: `crates/flow/tests/fuzz.rs` (IPv4/IPv6, TCP/UDP, DNS,
TLS ClientHello with ECH, QUIC Initial headers and decryption, the CRYPTO-stream reassembly and
ClientHello bound behind built Initials, the pcap reader, the whole flow table) and `crates/protocol/tests/fuzz.rs` (NDJSON framing, request and response decoding). Each
`fuzz_*` test asserts that the parser never panics on any input of up to 64 KiB; the
`*_roundtrip` targets build a packet, capture or frame with the synthetic builders and assert
that parsing returns what was built.

- **Stable, as property tests.** They are ordinary `#[test]`s, so `cargo test -p
  kae-spectra-flow --test fuzz` runs each on random inputs (set `BOLERO_RANDOM_ITERATIONS` for
  more) and replays any corpus under `tests/__fuzz__/<target>/`. `seeds_pass_every_target` runs
  the committed fixtures through every byte target.
- **Nightly, under libFuzzer.** With a nightly toolchain and `cargo install cargo-bolero
  --locked --version 0.13.5`:

  ```bash
  FUZZ_TOOLCHAIN=nightly-2026-12-01 scripts/fuzz.sh 30 kae-spectra-flow kae-spectra-protocol
  ```

  writes the seed corpus from the fixtures (the ignored `write_seed_corpus` test), then runs
  every target for 30 s. A crash leaves its input under `tests/__fuzz__/<target>/crashes/`
  (git-ignored); reproduce it with `cargo test --test fuzz fuzz_<target>`, which replays the
  crashes directory, and turn it into a named regression test in the PR that fixes it.

CI runs the flow targets for 30 s each in `rust.yml`'s `fuzz-flow` job when a change reaches the
crate, and every target for 5 minutes in the nightly `fuzz.yml`, which keeps the grown corpus in
the Actions cache and uploads crashing inputs as the `fuzz-crashes` artifact.

## Property tests (tear-pbt)

[tear-pbt](https://github.com/anomalyco/tear) (Anomaly's deterministic simulation and
model-based testing toolkit, property-testing half) checks a property over generated input and
**shrinks** a failure to a minimal counterexample. Properties live in `crates/<crate>/tests/<module>_pbt.rs`
and run under plain `cargo test` and nextest, on stable. `tear-pbt` is a dev-dependency of the library
crates; it is not on crates.io, so the root `[workspace.dependencies]` pins the git source to a
`rev` and `deny.toml` allows only that repository under `[sources] allow-git` (owner decision,
2026-12-07, #1288). Bump the `rev` deliberately, never to a branch.

```rust
use tear_pbt::prelude::*;

#[tear_pbt::test]
fn clean_is_idempotent() {
    property(gens::string_of(gens::constant_from(['a', '/', '.']), 0..=12), |cx, p| {
        cx.collect(if p.is_empty() { "empty" } else { "non-empty" });
        prop_assert_eq!(gopath::clean(&gopath::clean(&p)), gopath::clean(&p));
    })
    .check();
}
```

### Which test for what

| Write | When |
| --- | --- |
| **Unit test** (`tests.rs`) | One known input and output, a regression for a specific bug, behaviour needing a real-shaped fixture (`make_bundle`). |
| **Contract case** | Output that must stay byte-identical to the recorded Go build (stdout, JSON shape). |
| **tear-pbt property** | A rule that holds for every input of a pure function: round trips (encode, decode), idempotence (`clean(clean(x))`), ordering and stability, mirror symmetry (`diff(a, b)` against `diff(b, a)`), bounds (shares in `0..=1`, no overflow), no panic on arbitrary or semi-structured text and bytes, and Go parity against a small model. Prefer it when you want the *minimal* failing input and a replay token. |
| **bolero fuzz target** (`fuzz.rs`) | Parsers of untrusted bytes where coverage-guided libFuzzer search under nightly pays off (flow, protocol framing). Keep them; tear properties add models and shrinking, not coverage guidance. |
| **tear model test** (`crates/*/tear`) | Sequences of actions against stateful code (daemon RPC, jobs, hostwatch, store lifecycle), interleavings and temporal rules. See [Model tests (tear)](#model-tests-tear). |
| **Kani / loom / TLA+** | Proofs and exhaustive interleavings of small state machines (below). |

### Profiles, replay and pinning

- Default is the `pr` profile: 100 cases per property, in every nextest run. Do not set `.runs(n)` in
  a property; the profile decides. `PBT_PROFILE=nightly` runs 1,000 cases (`make pbt`, and the
  nightly `pbt-nightly.yml` job on Linux); `PBT_MAX_RUNS=n` overrides the count for one run.
- **Replay.** A failure prints the shrunk input and a `PBT_REPLAY=tpbt2_...` command. Run it with the
  token against the same test: `PBT_REPLAY=tpbt2_... cargo test -p kae-spectra-base --test
  go_helpers_pbt duration_round_is_nearest_multiple`. `PBT_SEED=<seed>` reruns the whole campaign.
- **Saved failures.** A failing run writes `.tear-failures/<test>.jsonl` (git-ignored) next to the
  test; the next run replays it first. Delete the file when the fix lands, or set
  `PBT_FAILURE_DIR=none` for throwaway runs.
- **Pinning a known bug.** File an issue, then keep the property and add
  `#[should_panic(expected = "Minimal counterexample")]` with `.failure_dir("none")` and a
  `// BUG #NNNN: ...` comment. The test goes red when the bug is fixed; the fix PR removes the
  attribute and the comment becomes `// Regression for #NNNN`. For one known-bad input, use
  `.xfail_example(value)` instead.
- **Keep generators small.** Short strings (`0..=12`), few elements (`0..=16`), a small alphabet that
  hits the interesting characters (`/`, `.`, `"`, `\`, multi-byte, surrogates). Small inputs shrink
  fast and collide more, which is what finds bugs. Use `cx.collect(..)` to see that both branches run
  (`PBT_STATS=1`).
- In a property, `prop_assert*!` or plain `assert*!` both work. Test helpers cannot `?`: the macros
  panic, so a helper returns `()`. Clippy bans `.unwrap()` even in tests: use `.expect("why")`.

## Model tests (tear)

A tear model test drives a real piece of stateful code with seeded sequences of actions, some steps
running two actions at once on scoped threads, and checks named invariants at quiet. A failure
**shrinks** to the fewest steps and prints a `--replay tpbt1_...` command. Each model is a host
binary on [`tear-host`](https://github.com/anomalyco/tear/blob/dev/web/book/src/content/docs/reference/rust-api.mdx)
(`serve_tests`), a test-only workspace member that `tear test` builds and runs. `tear-host` comes
from the same pinned tear `rev` as `tear-pbt` (#1289).

| Test | Host | Drives | Invariants | Planted bug |
| --- | --- | --- | --- | --- |
| `daemon-rpc` | `crates/daemon/tear` | A real daemon `Server` on a Unix socket; up to three `Client`s connect, echo, hold a call, close mid-call and reconnect, two actions per step | `one-response`, `closed-client-isolated`, `no-leaked-handlers` | `ignore-done`: a handler ignores `Request::done` |
| `hostwatch-alerts` | `crates/daemon/tear` | The host-watch `Service::tick` with a scripted sampler, a fake `Clock`, an in-memory store and notifier; load and memory levels, and clock gaps longer than the two-hour window | `fires-once-per-episode`, `debounce`, `clears-after-recovery` | `no-debounce`: a sustain count of one |
| `mcp-jobs` | `crates/mcp/tear` | `JobStore` on a fake clock; gated tools start, finish, fail, cancel, are polled and are read, two actions per step | `one-terminal-state`, `cancelled-never-succeeds`, `results-kept-until-read` | `evict-early`: one finished job kept instead of 32 |

```bash
scripts/tear-install.sh          # the tear CLI, from the checkout Cargo.lock pins (~/.cargo/bin)
make tear                        # every model, 200 trials each (CI's `tear` job)
make tear TEAR_ARGS='--plant-bug --runs 50'   # each model fails on its planted bug
tear test crates/mcp/tear --test mcp-jobs --replay tpbt1_... --twice   # replay a failure twice
```

- The nightly `pbt-nightly.yml` runs the models under the PCT schedule (`--schedule pct`) with
  1,000 trials each.
- Track only what the code can't report: the model keeps the inputs it sent and judges the code's
  own answers. Keep replies deterministic (judge racy answers in the host and reply `Ok`), so
  `--twice` compares equal.
- No wall clock in the model: time-driven code takes the fake `Clock`. A host waits for its own
  threads in `settle`, against a deadline on the clock, never a count of polls.
- Start a new model with one host, two to four actions, one or two invariants and about ten steps;
  add `concurrency` once it is green. Plant one bug (`TestInfo::bug`, read from `HostCtx::bug`) so
  the model is known to fail, and cover the planted bug in the host's unit tests too.
- Anything a model finds gets its own issue, masked with `Failure::known_bug(..).with_issue(..)`
  until it is fixed.

## Kani proofs

[Kani](https://github.com/model-checking/kani) model-checks `#[kani::proof]` harnesses: where a
fuzz target samples inputs, a harness proves its assertions for every input within its bounds.
Harnesses live beside the code in a `#[cfg(kani)] mod proofs`, which only `cargo kani` compiles
(the workspace lints declare the `kani` cfg). Each harness states its bound in its doc comment:

| Harness | Proves | Bound |
| --- | --- | --- |
| `framing::proofs::read_message_accepts_exactly_the_lines_within_the_limit` | `read_message` returns exactly the first line within the limit, `TooLarge` past it, never panics | inputs up to 4 bytes, limit up to 5, split across reads |
| `framing::proofs::write_encoded_writes_exactly_the_frames_within_the_limit` | `write_encoded` writes the frame and a newline within the limit, nothing past it | inputs up to 4 bytes, limit up to 5 |
| `quic::proofs::decode_packet_number_matches_rfc_9000_a3` | `decode_packet_number` equals the RFC 9000 A.3 reference | every packet-number length and value, every largest packet number below 2^62 - 1 |
| `quic::proofs::long_header_never_panics` | `long_header` never panics, overflows or indexes out of bounds | inputs up to 24 bytes |
| `tls::proofs::handshake_record_len_never_panics` | `handshake_record_len` never panics | inputs up to 8 bytes |
| `tls::proofs::parse_client_hello_never_panics` | `parse_client_hello` never panics, overflows or indexes out of bounds (stand-ins for `String::from_utf8_lossy` and `str::to_ascii_lowercase`, so text content is not checked) | inputs up to 12 bytes |
| `dns::proofs::read_name_never_panics` | `read_name` never panics, overflows or indexes out of bounds, from any start offset (stand-in for `push_char`, so escaped text is not checked) | inputs up to 11 bytes |
| `bytes::proofs::varint_matches_rfc_9000_16` | `Reader::varint` never panics, consumes 1, 2, 4 or 8 bytes per the prefix bits, and returns the RFC 9000 section 16 value | inputs up to 9 bytes |

`quic::crypto_frames` and `dns::parse_dns` have no harness: at their smallest useful bounds (4 and 13 bytes) the solver ran past the 300-second cap, so they are checked by the `fuzz_quic` and `fuzz_dns` targets only.

Kani is pinned to an exact version, because its releases carry soundness fixes: `KANI_VERSION` in
`.github/workflows/kani.yml`, currently 0.68.0. Install it once, then run every package that holds
harnesses, or name packages:

```bash
cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
scripts/kani.sh                       # the packages in the script's KANI_PACKAGES
scripts/kani.sh kae-spectra-protocol
```

Harnesses may replace string-building calls with `#[kani::stub]` stand-ins (`scripts/kani.sh` passes `-Z stubbing`); each names its stubs. Each harness bounds its loops with `#[kani::unwind]`; `KANI_HARNESS_TIMEOUT` (default `300s`)
caps each harness's solver time, and `KANI_SARIF_DIR` writes one SARIF file per package. A new
package with harnesses goes into `KANI_PACKAGES` and the workflow's path filter.

`kani.yml` runs on pull requests and pushes to `main` that touch those packages, the workspace
manifests or the workflow, and on demand; failed proofs are uploaded to code scanning as SARIF.
It is not a required check yet: it joins the green-main ruleset after a week of green runs.

## TLA+ models

Design models in TLA+ (PlusCal), checked by [TLC](https://github.com/tlaplus/tlaplus), cover
flows where ordering and a crash at any step matter. Each model is a PlusCal spec in
`verification/tla/<Name>.tla` with a frozen `MC<Name>.tla` (constants, invariants, temporal
properties) and `MC<Name>.cfg` (which of them TLC checks, and the bounds):

| Model | Properties | Bound |
| --- | --- | --- |
| `PublishCrates` (`scripts/publish-crates.sh` resume) | no crate uploaded twice or before its dependencies; a crate already on crates.io is never uploaded; a successful job published every crate; reruns end in a successful job | four crates, any already-published subset, up to two crashes or 429s, five cargo runs per job |
| `HelperTokens` (the helper's confirmation tokens: [launchd mutation](../design/helper-launchd-mutation.md), [process terminate](../design/helper-process-terminate.md)) | single use, even when refused busy or rate-limited; no act on a target whose bound facts changed; no token accepted 60 s or more after prepare, by the clock read when the execution takes it (as `launchd.rs` does); at most four live tokens per uid per store; no launchd token valid for terminate, nor for another uid | `MCHelperTokens`: two concurrent requests, two uids, two tokens, one fact change; `MCHelperTokensEviction` (same properties): one request, one uid, five tokens |

The PlusCal translation is not committed: `scripts/tlc.sh` copies the specs to a scratch
directory, translates them there and runs TLC on every `MC*.cfg`, so the checked TLA+ always
matches the algorithm. It needs Java 11 or later and fetches `tla2tools.jar` at the version and
sha256 the script pins (1.8.0):

```bash
scripts/tlc.sh                    # every model
scripts/tlc.sh MCPublishCrates
scripts/test-tlc.sh               # the HelperTokens mutants each property must catch
```

`HelperTokens` abstracts a target's facts to one version per pid, the rate limit to a
nondeterministic refusal, and the final re-check and signal to one step: the design's remaining
race between the kqueue poll and `kill(2)` is out of scope. `scripts/test-tlc.sh` breaks one rule
of the model at a time and requires TLC to report the property that protects it, so a property
that no longer checks anything fails CI.

`tlc.yml` runs on pull requests and pushes to `main` that touch `verification/tla`,
`scripts/tlc.sh` or `tlc.yml`, and on demand. `tlc-mutants.yml` runs `scripts/test-tlc.sh` on those
paths except `tlc.yml`, plus `scripts/test-tlc.sh` and `tlc-mutants.yml`, so a change to the
mutation script alone starts only the mutants. Neither is a required check yet.

## Interleaving models

[loom](https://github.com/tokio-rs/loom) runs a test under every schedule of the locks it
reaches, so a race fails every run instead of once in a while. A crate's `sync` module
re-exports std's locks, or loom's under `--cfg spectra_loom` (a cfg of our own: `cfg(loom)` would
also switch dependencies such as tokio to their loom builds). The models are `loom_*` unit tests,
compiled only under that cfg; the code they run is the real one with only the locks swapped.

| Model | Property | Scope |
| --- | --- | --- |
| `mobile-core` `tests::persist::loom_persist_timestamps_never_go_backwards` | two racing `Engine::persist` calls never commit an older snapshot after a newer one: the newest stored timestamp is the issue's last-seen snapshot | the real persist, report and SQLite store; 9 schedules, about a second |
| `daemon` `hostwatch::tests::ticker::loom_shutdown_completes_and_no_tick_outlives_it` | shutdown racing the host-watch ticks always completes (the loop and every tick thread finish; no deadlock) and no tick takes effect after it has | the real tick loop (`hostwatch/ticker.rs`), `Stop` and the shutdown hook's `stop_and_wait`; a stand-in tick body; up to three ticks and two timer firings, at most five preemptions per schedule; about 270,000 schedules, under a minute |

```bash
scripts/concurrency.sh             # every package in the script's LOOM_PACKAGES
LOOM_LOG=1 scripts/concurrency.sh  # print the failing schedule's steps
```

The cfg changes every crate's flags, so the script builds in `target/concurrency` and leaves the
ordinary build's cache alone. Loom models std's `Mutex`, `Condvar`, atomics and channels; it does
not model tokio, sockets or time (its `wait_timeout` never times out and `recv_timeout` is
unimplemented), so code that waits on a timer or runs on tokio needs a seam before it can be
modelled. `rust.yml`'s `concurrency` job runs the script when a change can reach a package in
`LOOM_PACKAGES` (the `concurrency` output of `scripts/rust-ci-scope.sh`).

The daemon's seam is `stop::Timer`: the tick loop and the shutdown hook wait on a `Stop` through
it, the daemon passes `RealTimer` (a condition-variable wait on the real clock), and the model
passes a timer whose bounded waits end either when their flag rises or when the model's shutdown
thread fires them first, so "the interval passed" and "shutdown was asked for" are two schedules
rather than a race against the clock. Waits as long as the shutdown bounds (2 s for the tick in
flight, 10 s for the watch loop) never time out in the model: D1 holds only for ticks that finish
within them, and a model that let them run out would leave a tick behind by design. The accept
loop and its drain run on tokio and are not modelled; their shutdown is tested on a current-thread
runtime with paused time (`server::tests::on_shutdown_runs_before_drain`), where a timeout passes
only if the server waits it out.

The model's preemption bound trades coverage for time: `LOOM_MAX_PREEMPTIONS=6
scripts/concurrency.sh` explores more schedules than CI does.

## What we test today

- Layer 1 markers: Electron, Flutter, Qt, Compose Desktop, Eclipse RCP
- Layer 3: Rust binary detection from synthetic panic strings
- Metadata extraction (Info.plist parsing)
- npm package enumeration (with scoped packages)
- Network endpoint extraction (regex correctness)
- Helper / XPC / plugin enumeration
- Privacy description parsing
- Bundle ID prefix and SQL safety (`spectra_macos::bundleid`)
- Wrapper following on small main executables
- Error path: rejecting non-`.app` paths

## Contract cases and known divergences

`contract/cases/<kind>/<name>/` holds the frozen recordings of the removed Go build; the Rust
crates replay them
([parity proof](../design/rust-port.md#parity-proof)). Every replay compares through one
function, `spectra_contract::Case::check(layer, got)` (or `assert_stdout`, `assert_stderr`,
`assert_exit`), for the three layers a case records: stdout, stderr and the exit code.

The MCP tool surface has one golden, `contract/cases/mcp/tools-list`. A case that lists tools
for another reason (session gating, params handling) sets `"stdout_surface_from":
"mcp/tools-list"` in its `case.json` and writes `"$surface"` in its `expected.stdout` where the
`tools` array goes; `Case::expected_stdout` puts that case's array back before comparing. A
schema change (`crates/mcp/schemas/<name>.json`, one file per tool) re-records only
`mcp/tools-list`. A new tool adds its schema file (`crates/mcp/build.rs` lists the directory, in
name order, into the `tools/list` table) and its handler module, and re-records the same one
golden; the tests compare tool names with that directory, not with a count.

The Linux snapshot works the same way per collector. Each top-level value of the snapshot
(`host`, `processes`, `system_limits`, `storage`, ...) has its own case under
`contract/cases/snapshot-collector/`, whose `case.json` names the fixture it is collected from
(`"fixture_from": "snapshot/create-json-linux"`) and the `section`. The aggregate cases
(`snapshot/create-json-linux`, `mcp/tool-apps-snapshot-linux`) write
`"$section:snapshot-collector/<name>"` where that value goes, and `Case::expected_stdout` puts
the section back, laid out as the placeholder's surroundings say: indented to its line, inside an
indented document carried as a JSON string (an MCP tool's `text`), or compact. A collector change
re-records only its own case.

### Re-recording cases

`make contract-update` (`SPECTRA_CONTRACT_UPDATE=1` on `cargo test --workspace`) re-records what
a run differs from instead of failing: `Case::check` writes the Rust output over the layer it
compared (`expected.stdout`, `expected.stderr` or `expected.exit`) and prints the change as a line
diff. It keeps the `"$surface"` and `"$section:..."` placeholders, leaves a listed known
divergence alone, and refuses to run when `CI` is set. The target runs twice: the first pass may
re-record a section case after an aggregate that shows it was compared, and the second folds it
in. A conflict in a golden is resolved by taking either side and running it.

The output it records is Rust's, so the PR that re-records cases lists every changed case and why,
as for any intended output change; a replay that compares outside `Case::check` (a shape check,
a value derived from a recording) is not re-recorded.

`contract/known-divergences.json` lists the cases whose Rust replay may still differ from the
frozen Go recording. It starts empty. One entry per case, sorted by `case`:

```json
[
  {"case": "timeline/darwin-example", "layers": ["stdout"], "issue": 881, "reason": "Rust drops the stale row Go keeps"}
]
```

`case` is the path under `contract/cases`, `layers` the comparisons that may differ (`stdout`,
`stderr`, `exit`), `issue` the GitHub issue tracking the difference and `reason` one line.

| Listed for this layer? | Equal to Go's recording? | Result |
| --- | --- | --- |
| no | yes | pass |
| no | no | fail, with the first differing line |
| yes | no | pass, printing `known divergence #N` on stderr |
| yes | yes | **fail**: remove the entry, the divergence is fixed |

`crates/contract/tests/known_divergences.rs` fails when the file doesn't parse (unknown fields
are refused), an entry names a case that doesn't exist, `issue` is 0, `reason` is empty or more
than one line, a case or layer is listed twice, the entries aren't sorted, or the list holds more
entries than the `CEILING` constant in that test. Raising `CEILING` is how a growth of the list
is reviewed: the owner accepts it by approving that line.

An entry's key is the case alone, with no OS or replayer, so it covers every replay of that case:
the alerts replay runs each case on Linux and Darwin, and `daemon-procinfo` is replayed by the
daemon and CLI crates. A case that differs in only one of its replays can't be listed (the other
replay would fail as "now matches"); split it into two recordings first. One test compares Rust
with a value derived from a recording rather than through `Case::check`, and the list doesn't
excuse it: `a_job_answers_what_go_answered_a_direct_call` in `crates/mcp/tests/tools_report.rs`
(`mcp/tool-report-orphans-darwin`). Listing that case means changing that test in the same PR.
"Now matches" fires only when some test replays the listed case and layer.

A difference no case can show (timeouts, cancellation, live-only error text) is not listed here;
it goes in prose with its issue in [the Rust port design](../design/rust-port.md).

## What we deliberately do not test

- **Real `/Applications` apps** — too much install-state-dependent.
  CI smoke-tests against `/System/Applications/Calculator.app` and
  `/System/Applications/Chess.app` which exist on every macOS runner.
- **TCC.db reads** — requires a real SQLite database with an
  applicable `client` row. The bundle ID validation gate is unit-tested; the integration is smoke-tested end-to-end.

## Running tests in CI

`.github/workflows/ci.yml` reports the required checks:

| Job | What it runs |
| --- | --- |
| `test` | macOS: `cargo clippy -D warnings`, `cargo nextest run` with its JUnit report published as `JUnit Test Report`, then `spectra` against `/System/Applications/Calculator.app` and `Chess.app`; then, when `scripts/rust-ci-scope.sh` says a change reaches them, the desktop workspace's clippy and tests, the iOS `cargo check`s and the iOS bindings (`spectra-mobile-ios` artifact) |
| `test-linux` | Linux: `cargo nextest run`, then the OS-aware commands against the runner's host |
| `linux-distros (<image>)` | Static musl `spectra` and the Linux-backend crates' test binaries (built once by `linux-distros-build`) run inside each distro as an unprivileged user (`scripts/linux-distro-ci.sh`) |
| `linux-systemd` | The per-user daemon as a systemd `--user` unit and the privileged helper as a system unit |
| `mcp-stdio-linux` | `spectra-mcp` over stdio on amd64 and arm64 (with mcpcheck's error-severity schema rules on the live `tools/list`, in `stdio_e2e`) and the agent CLI contract |
| `complexity` | clippy's `cognitive_complexity` only (threshold 15 in `clippy.toml`) |
| `static-analysis` | `cargo clippy --all-targets --all-features -D warnings` |
| `check-licenses` / `security` | `cargo deny check licenses` / `cargo deny check advisories bans sources` |
| `codeql-analysis` | CodeQL for Rust and the workflows |
| `core-boundary` | `scripts/check_no_remote_rust.sh` |
| `docs` | mkdocs nav, lychee and `mkdocs build --strict` |

`.github/workflows/rust.yml` runs the scoped extras, all on Linux: `cargo fmt --check`, the
desktop workspace, `cargo package`, the Android checks and bindings, and the interleaving models
([Interleaving models](#interleaving-models)).

**One macOS job per pull request.** macOS runners are the scarcest CI capacity (the account runs
five at once), so `ci.yml`'s `test` is the only macOS job a pull request starts: macOS work goes
there as a scoped step, never as a new job. `ci.yml` cancels a pull request's superseded run;
runs on `main` are never cancelled.
`.github/workflows/kani.yml` runs the Kani proofs ([Kani proofs](#kani-proofs)); not required yet.
`.github/workflows/tlc.yml` checks the TLA+ models ([TLA+ models](#tla-models)) and
`.github/workflows/tlc-mutants.yml` the `HelperTokens` mutants; not required yet.
`.github/workflows/frozen-properties.yml` fails a PR that changes a frozen property file
([Frozen properties](#frozen-properties)); not required yet.

CI steps that only fetch from the network (`docker pull`, package installs) run through
`scripts/retry.sh`, which retries up to 3 attempts with 5s/15s backoff so a transient mirror
error does not fail a required check. Scan, test, and lint steps are never wrapped, so a real
failure still fails the job immediately.

### Required checks on main

The `green-main` ruleset blocks a merge to `main` until its required checks
pass. `ci.yml`'s `ci-ok` job is the stable one to require: it needs `test`,
`test-linux`, every `linux-distros` matrix entry, `linux-systemd`,
`complexity`, `static-analysis`, `security`, `check-licenses`,
`codeql-analysis`, `core-boundary`, `validate-workflows` and every
`mcp-stdio-linux` matrix entry, and fails unless each of them succeeded (a
skip counts as a failure). Keep `docs` required on its own, because `scripts/ci-backend.sh`
moves that check between GitHub and Buildkite. `JUnit Test Report` and
`CodeQL` are reported by apps, not jobs, so the gate does not cover them.

GitHub matches a required check by its exact name, and a matrix job's name
includes its matrix value. With `ci-ok` required, renaming a job or changing
a `linux-distros` image no longer strands a check. Adding a job that must
block merges means adding it to `ci-ok`'s `needs`. To change the ruleset:

```bash
gh api repos/tinkworks/spectra/rulesets            # find the green-main id
gh api repos/tinkworks/spectra/rulesets/<id> > ruleset.json
# edit required_status_checks, then PUT back only name/target/enforcement/
# conditions/rules/bypass_actors:
gh api --method PUT repos/tinkworks/spectra/rulesets/<id> --input ruleset.json
```

`ci.yml` has no `paths` filters and no job-level `if:` on required jobs, so
every PR, including docs-only ones, reports every required check. Keep it
that way: a filtered or skipped workflow leaves its required checks pending
forever.

## Adding a test for a new framework

When you add detection for a new framework, the test pattern:

1. Build a synthetic bundle with `make_bundle`.
2. Add the minimal markers your detector looks for.
3. Run the detector and assert on UI, runtime, language and confidence.

See the Electron and Flutter tests in `crates/macos/src/detect/tests.rs` for the shape.

## Frozen properties

Agents may write proofs and harnesses but not change what is proved. `verification/frozen.txt`
lists the frozen files, one `<mode> <path>` per line: `kani` freezes each `#[cfg(kani)]` block of
the file whole, from the attribute to its closing brace, compared with whitespace normalised;
`file` freezes a whole file (a TLA+ model's properties and config, the TLC runner and its
workflow, the check script and its workflow, and the Kani runner and its workflow).
`scripts/check-frozen-properties.sh <base> [head]` fails when
a frozen region differs between the two refs or an entry is dropped from the manifest; adding
entries or harnesses in new files is free. The `frozen-properties` workflow runs the script as it
is at the PR's base commit, so a PR cannot weaken the check it is judged by. The owner approves a
deliberate change by applying the `property-change` label to the PR, which the workflow reads. The
script's test is `scripts/test-check-frozen-properties.sh`.
